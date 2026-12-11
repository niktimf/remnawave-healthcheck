//! The addresses an edge name resolves to for a mobile subscriber in Russia.
//! A CDN's balancer picks the edge by the client's subnet, and the runner's
//! own resolver would get the edge served abroad. Google's DNS-over-HTTPS
//! JSON API forwards a client subnet (EDNS Client Subnet) to the balancer, so
//! the subscriber's subnet is sent with the question.

use crate::panel::{USER_AGENT, error_chain};
use remnawave_healthcheck_core::checks::edge::{EdgeLookup, EdgeName};
use reqwest::Client;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

/// Google's JSON API for DNS over HTTPS.
pub const GOOGLE_DOH: &str = "https://dns.google/resolve";

/// MegaFon's mobile data pool in Moscow (`MF-MOSCOW-MBB-FIXEDIP-31-173-0-0`):
/// the edge a balancer hands this subnet is the one a subscriber reaches.
const CLIENT_SUBNET: &str = "31.173.0.0/16";

/// The record types asked for: a subscriber may reach the edge over either.
#[derive(Debug, Clone, Copy)]
enum RecordType {
    A,
    Aaaa,
}

impl RecordType {
    /// The name the API takes in `type=`.
    fn name(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
        }
    }

    /// The number the API reports in an answer's `type`.
    fn code(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Aaaa => 28,
        }
    }
}

#[derive(Debug, Deserialize)]
struct RecordDto {
    #[serde(rename = "type")]
    kind: u16,
    data: String,
}

#[derive(Debug, Deserialize)]
struct AnswerDto {
    #[serde(rename = "Status")]
    status: u16,
    /// The API leaves the list out when the name has no record of the type
    /// asked, so an absent list is an empty one by its contract.
    #[serde(rename = "Answer", default)]
    answer: Vec<RecordDto>,
}

impl AnswerDto {
    const NOERROR: u16 = 0;
    const NXDOMAIN: u16 = 3;

    /// The addresses of the type asked. A chain through CNAMEs lists the
    /// CNAMEs too, and they are skipped. A name that does not exist has no
    /// address; any other DNS status is a lookup that did not happen.
    fn addresses(self, kind: RecordType) -> Result<Vec<IpAddr>, String> {
        if !matches!(self.status, Self::NOERROR | Self::NXDOMAIN) {
            return Err(format!(
                "{} lookup: DNS status {}",
                kind.name(),
                self.status
            ));
        }
        self.answer
            .into_iter()
            .filter(|record| record.kind == kind.code())
            .map(|record| {
                record.data.parse::<IpAddr>().map_err(|e| {
                    format!("{} record '{}': {e}", kind.name(), record.data)
                })
            })
            .collect()
    }
}

async fn records(
    client: &Client,
    resolver: &str,
    name: &EdgeName,
    kind: RecordType,
) -> Result<Vec<IpAddr>, String> {
    let response = client
        .get(resolver)
        .query(&[
            ("name", name.as_str()),
            ("type", kind.name()),
            ("edns_client_subnet", CLIENT_SUBNET),
        ])
        .send()
        .await
        .map_err(error_chain)?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("{} lookup: {status}", kind.name()));
    }
    let answer: AnswerDto = response
        .json()
        .await
        .map_err(|e| format!("parsing the {} answer: {e}", kind.name()))?;
    answer.addresses(kind)
}

async fn addresses(
    resolver: &str,
    name: &EdgeName,
    timeout: Duration,
) -> Result<BTreeSet<IpAddr>, String> {
    let client = Client::builder()
        .timeout(timeout)
        .user_agent(USER_AGENT)
        .build()
        .map_err(error_chain)?;
    let (v4, v6) = tokio::try_join!(
        records(&client, resolver, name, RecordType::A),
        records(&client, resolver, name, RecordType::Aaaa),
    )?;
    Ok(v4.into_iter().chain(v6).collect())
}

/// Both record types of `name`, asked of `resolver` (a JSON API in Google's
/// format) at once; `timeout` bounds each request.
pub async fn resolve(
    resolver: &str,
    name: &EdgeName,
    timeout: Duration,
) -> EdgeLookup {
    match addresses(resolver, name, timeout).await {
        Ok(addresses) => EdgeLookup::from_addresses(addresses),
        Err(why) => EdgeLookup::Failed(why),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const NAME: &str = "assets.example.com";

    /// Answers one record type, and only when asked with the subscriber's
    /// subnet: a question without it gets a 404 from the mock.
    async fn answer(
        server: &MockServer,
        kind: &str,
        response: ResponseTemplate,
    ) {
        Mock::given(method("GET"))
            .and(path("/resolve"))
            .and(query_param("name", NAME))
            .and(query_param("type", kind))
            .and(query_param("edns_client_subnet", CLIENT_SUBNET))
            .respond_with(response)
            .mount(server)
            .await;
    }

    fn json_answer(body: &Value) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(body)
    }

    fn nxdomain() -> ResponseTemplate {
        json_answer(&json!({"Status": 3}))
    }

    async fn lookup(server: &MockServer, timeout: Duration) -> EdgeLookup {
        let resolver = format!("{}/resolve", server.uri());
        resolve(&resolver, &NAME.parse().unwrap(), timeout).await
    }

    #[tokio::test]
    async fn both_record_types_behind_a_cname_make_the_edge() {
        let server = MockServer::start().await;
        answer(
            &server,
            "A",
            json_answer(&json!({"Status": 0, "Answer": [
                {"type": 5, "data": "edge.cdn.example.net."},
                {"type": 1, "data": "192.0.2.1"},
            ]})),
        )
        .await;
        answer(
            &server,
            "AAAA",
            json_answer(&json!({"Status": 0, "Answer": [
                {"type": 5, "data": "edge.cdn.example.net."},
                {"type": 28, "data": "2001:db8::1"},
            ]})),
        )
        .await;

        let found = lookup(&server, Duration::from_secs(5)).await;

        let expected = ["192.0.2.1", "2001:db8::1"]
            .iter()
            .map(|a| a.parse().unwrap())
            .collect();
        assert_eq!(found, EdgeLookup::Resolved(expected));
    }

    #[tokio::test]
    async fn a_name_that_does_not_exist_has_no_address() {
        let server = MockServer::start().await;
        answer(&server, "A", nxdomain()).await;
        answer(&server, "AAAA", nxdomain()).await;

        let found = lookup(&server, Duration::from_secs(5)).await;

        assert_eq!(found, EdgeLookup::NoAddress);
    }

    #[tokio::test]
    async fn a_failing_resolver_is_a_lookup_that_did_not_happen() {
        let server = MockServer::start().await;
        answer(&server, "A", json_answer(&json!({"Status": 2}))).await;
        answer(&server, "AAAA", nxdomain()).await;

        let found = lookup(&server, Duration::from_secs(5)).await;

        assert_eq!(found, EdgeLookup::Failed("A lookup: DNS status 2".into()));
    }

    #[tokio::test]
    async fn a_record_that_is_not_an_address_fails_the_lookup() {
        let server = MockServer::start().await;
        answer(
            &server,
            "A",
            json_answer(&json!({"Status": 0, "Answer": [
                {"type": 1, "data": "not-an-address"},
            ]})),
        )
        .await;
        answer(&server, "AAAA", nxdomain()).await;

        let found = lookup(&server, Duration::from_secs(5)).await;

        assert!(
            matches!(&found, EdgeLookup::Failed(why) if why.contains("'not-an-address'")),
            "{found:?}"
        );
    }

    #[tokio::test]
    async fn an_http_error_fails_the_lookup() {
        let server = MockServer::start().await;
        answer(&server, "A", ResponseTemplate::new(500)).await;
        answer(&server, "AAAA", nxdomain()).await;

        let found = lookup(&server, Duration::from_secs(5)).await;

        assert!(
            matches!(&found, EdgeLookup::Failed(why) if why.contains("500")),
            "{found:?}"
        );
    }

    #[tokio::test]
    async fn a_resolver_that_does_not_answer_in_time_fails_the_lookup() {
        let server = MockServer::start().await;
        let slow = nxdomain().set_delay(Duration::from_secs(5));
        answer(&server, "A", slow).await;
        answer(&server, "AAAA", nxdomain()).await;

        let found = lookup(&server, Duration::from_millis(200)).await;

        assert!(matches!(found, EdgeLookup::Failed(_)), "{found:?}");
    }
}
