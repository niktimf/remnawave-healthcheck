use super::reply::Reply;
use super::xray::ProbeName;
use hickory_proto::op::ResponseCode;
use std::fmt;
use std::str::FromStr;
use url::Url;

/// An entry of `dns.servers` that is not a DoH server, or a DoH entry that is
/// not a URL.
#[derive(Debug, thiserror::Error)]
pub enum BadDohServer {
    #[error("'{0}' is not an https:// or https+local:// server")]
    NotDoh(String),
    #[error("'{text}' is not a URL")]
    NotUrl {
        text: String,
        #[source]
        source: url::ParseError,
    },
}

/// A server of a node's Xray DNS asked over DNS-over-HTTPS (RFC 8484),
/// written `https://` or `https+local://`. Xray sends the query of the
/// first through its routing and of the second straight from the node; the
/// probe asks straight from the node either way, so the URL kept is the
/// `https://` one curl understands.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DohServer(Url);

impl DohServer {
    const HTTPS: &str = "https://";
    const LOCAL: &str = "https+local://";

    pub fn url(&self) -> &Url {
        &self.0
    }
}

impl FromStr for DohServer {
    type Err = BadDohServer;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let https = match text.strip_prefix(Self::LOCAL) {
            Some(rest) => format!("{}{rest}", Self::HTTPS),
            None if text.starts_with(Self::HTTPS) => text.to_owned(),
            None => return Err(BadDohServer::NotDoh(text.to_owned())),
        };
        let url =
            Url::parse(&https).map_err(|source| BadDohServer::NotUrl {
                text: text.to_owned(),
                source,
            })?;
        Ok(Self(url))
    }
}

/// The host, and the port when the URL names one: what tells the servers of
/// one profile apart in a report line.
impl fmt::Display for DohServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let host = self.0.host_str().unwrap_or_default();
        match self.0.port() {
            Some(port) => write!(f, "{host}:{port}"),
            None => write!(f, "{host}"),
        }
    }
}

/// One query the node posts to a DoH server of its Xray DNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DohProbe {
    pub server: DohServer,
    pub name: ProbeName,
}

impl DohProbe {
    /// The body of the POST, `application/dns-message`, as Xray sends it.
    pub fn payload(&self) -> Vec<u8> {
        self.name.query()
    }

    /// What keeps the reply from giving Xray an address for the name; `None`
    /// when it gives one.
    pub(super) fn problem(&self, reply: &Reply) -> Option<String> {
        match reply {
            Reply::Answered(answer)
                if answer.code == ResponseCode::NoError
                    && !answer.addresses.is_empty() =>
            {
                None
            }
            Reply::Answered(answer) if answer.code == ResponseCode::NoError => {
                Some(format!("{self}: an answer without an address"))
            }
            other => Some(format!("{self}: {other}")),
        }
    }
}

impl fmt::Display for DohProbe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} over DoH", self.server, self.name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;
    use rstest::rstest;

    #[rstest]
    #[case::local(
        "https+local://1.1.1.1/dns-query",
        "https://1.1.1.1/dns-query"
    )]
    #[case::routed("https://8.8.8.8/dns-query", "https://8.8.8.8/dns-query")]
    fn a_doh_entry_becomes_the_https_url_curl_asks(
        #[case] entry: &str,
        #[case] expected: &str,
    ) {
        let server: DohServer = entry.parse().unwrap();

        assert_eq!(server.url().as_str(), expected);
    }

    #[rstest]
    #[case::plain("77.88.8.8")]
    #[case::tcp("tcp+local://1.1.1.1")]
    #[case::localhost("localhost")]
    fn an_entry_xray_asks_otherwise_is_not_a_doh_server(#[case] entry: &str) {
        let parsed = entry.parse::<DohServer>();

        assert!(matches!(parsed, Err(BadDohServer::NotDoh(_))), "{parsed:?}");
    }

    #[rstest]
    #[case::address("https+local://1.1.1.1/dns-query", "1.1.1.1")]
    #[case::port(
        "https://dns.example.net:8443/dns-query",
        "dns.example.net:8443"
    )]
    fn a_server_is_named_by_its_host_and_a_port_it_names(
        #[case] entry: &str,
        #[case] expected: &str,
    ) {
        let server: DohServer = entry.parse().unwrap();

        assert_eq!(server.to_string(), expected);
    }
}
