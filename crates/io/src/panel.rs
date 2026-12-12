//! The panel API: five requests, one `Snapshot`. Only the fields this tool
//! uses are described; everything else in a response is ignored, which is what
//! keeps the client alive across panel upgrades.

use anyhow::{Context, Result, anyhow};
use backon::{ExponentialBuilder, Retryable};
use chrono::{DateTime, Utc};
use remnawave_healthcheck_core::model::{
    Channel, Endpoint, HTTPS_PORT, HostStats, Node, Placement, Profile,
    Reported, Served, Snapshot, Unserved, UnservedHost, XhttpPlacements,
};
use remnawave_healthcheck_core::topology;
use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::{Client, Url};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::HashMap;
use std::time::Duration;

pub const USER_AGENT: &str =
    concat!("remnawave-healthcheck/", env!("CARGO_PKG_VERSION"));

/// Headers of a device registered for the monitoring user. Without them a
/// panel with a device limit answers the subscription with a placeholder.
#[derive(Debug, Clone)]
pub struct Hwid {
    pub hwid: String,
    pub os: String,
    pub os_version: String,
    pub model: String,
}

impl Hwid {
    fn headers(&self) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in [
            ("x-hwid", &self.hwid),
            ("x-device-os", &self.os),
            ("x-ver-os", &self.os_version),
            ("x-device-model", &self.model),
        ] {
            if let Ok(value) = HeaderValue::from_str(v) {
                h.insert(k, value);
            }
        }
        h
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Auth {
    Token,
    /// The rendered subscription: the point is to see what a client gets.
    Anonymous,
}

pub struct PanelClient {
    http: Client,
    base: Url,
    token: String,
    hwid: Option<Hwid>,
}

/// What a POST does with a 5xx answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerError {
    /// The request may have taken effect, so it is not asked again.
    Final,
    /// The request only reads, so it is asked again like a GET.
    Retried,
}

/// A request that may be worth repeating (transport error, 5xx) or not (4xx).
#[derive(Debug)]
enum RequestError {
    Transient(String),
    Final(String),
}

impl std::fmt::Display for RequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transient(s) | Self::Final(s) => f.write_str(s),
        }
    }
}

fn backoff() -> ExponentialBuilder {
    ExponentialBuilder::default()
        .with_min_delay(Duration::from_secs(1))
        .with_max_delay(Duration::from_secs(4))
        .with_max_times(2)
}

fn head(body: &str) -> String {
    body.chars().take(300).collect()
}

/// The whole reason chain of a reqwest error, without the URL: the top-level
/// Display is a generic "error sending request", while the DNS/TLS/socket
/// cause an operator can act on sits in the sources.
pub fn error_chain(e: reqwest::Error) -> String {
    let e = e.without_url();
    let sources =
        std::iter::successors(std::error::Error::source(&e), |source| {
            source.source()
        });
    let mut chain: Vec<String> = std::iter::once(e.to_string())
        .chain(sources.map(ToString::to_string))
        .collect();
    // reqwest repeats a cause verbatim at more than one level; only runs of
    // the same text are noise, so consecutive duplicates go.
    chain.dedup();
    chain.join(": ")
}

#[derive(Deserialize)]
struct Envelope<T> {
    response: T,
}

impl PanelClient {
    pub fn new(
        base_url: &str,
        token: &str,
        timeout: Duration,
        hwid: Option<Hwid>,
    ) -> Result<Self> {
        let base = Url::parse(base_url).with_context(|| {
            format!("REMNAWAVE_PANEL_URL is not a URL: {base_url}")
        })?;
        anyhow::ensure!(
            base.host_str().is_some(),
            "REMNAWAVE_PANEL_URL has no host: {base_url}"
        );
        let http = Client::builder()
            .timeout(timeout)
            .user_agent(USER_AGENT)
            .build()?;
        Ok(Self {
            http,
            base,
            token: token.to_string(),
            hwid,
        })
    }

    /// Where the panel answers, port included: a panel behind a reverse proxy
    /// on a non-standard port is checked there, not on 443.
    pub fn endpoint(&self) -> Endpoint {
        Endpoint {
            host: self.base.host_str().unwrap_or_default().to_string(),
            port: self.base.port_or_known_default().unwrap_or(HTTPS_PORT),
            server_name: None,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base.as_str().trim_end_matches('/'))
    }

    fn apply(
        &self,
        mut req: reqwest::RequestBuilder,
        auth: Auth,
    ) -> reqwest::RequestBuilder {
        if auth == Auth::Token {
            req = req.bearer_auth(&self.token);
        }
        if let Some(h) = &self.hwid {
            req = req.headers(h.headers());
        }
        req
    }

    async fn finish(
        url: &str,
        resp: reqwest::Result<reqwest::Response>,
    ) -> Result<String, RequestError> {
        let resp = resp.map_err(|e| {
            RequestError::Transient(format!("{url}: {}", error_chain(e)))
        })?;
        let status = resp.status();
        let body = resp.text().await.map_err(|e| {
            RequestError::Transient(format!(
                "{url}: reading body: {}",
                error_chain(e)
            ))
        })?;
        if status.is_server_error() {
            return Err(RequestError::Transient(format!(
                "{url} returned {status}"
            )));
        }
        if !status.is_success() {
            return Err(RequestError::Final(format!(
                "{url} returned {status}: {}",
                head(&body)
            )));
        }
        Ok(body)
    }

    async fn with_retries<F, Fut>(what: &str, send: F) -> Result<String>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<String, RequestError>>,
    {
        send.retry(backoff())
            .when(|e| matches!(e, RequestError::Transient(_)))
            .notify(|e, delay| {
                tracing::warn!("panel: {e}; retrying in {delay:?}");
            })
            .await
            .map_err(|e| anyhow!("{what} {e}"))
    }

    pub(crate) async fn get_text(
        &self,
        path: &str,
        auth: Auth,
    ) -> Result<String> {
        let url = self.url(path);
        Self::with_retries("GET", || async {
            let resp = self.apply(self.http.get(&url), auth).send().await;
            Self::finish(&url, resp).await
        })
        .await
    }

    pub(crate) async fn get_json<T: DeserializeOwned>(
        &self,
        path: &str,
        auth: Auth,
    ) -> Result<T> {
        let body = self.get_text(path, auth).await?;
        tracing::debug!(path, bytes = body.len(), "panel response");
        Ok(serde_json::from_str::<Envelope<T>>(&body)
            .with_context(|| format!("parsing the response of {path}"))?
            .response)
    }

    /// POST with retries on transport errors only: a 5xx from a job start is
    /// not retried, so a job is never queued twice.
    pub(crate) async fn post_json<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &Value,
    ) -> Result<T> {
        self.post(path, body, ServerError::Final).await
    }

    /// A POST that only reads: the panel takes some filters in the body. It
    /// changes nothing, so it is retried like a GET, 5xx included.
    pub(crate) async fn post_read<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &Value,
    ) -> Result<T> {
        self.post(path, body, ServerError::Retried).await
    }

    async fn post<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &Value,
        on_5xx: ServerError,
    ) -> Result<T> {
        let url = self.url(path);
        let text = Self::with_retries("POST", || async {
            let resp = self
                .apply(self.http.post(&url).json(body), Auth::Token)
                .send()
                .await;
            match Self::finish(&url, resp).await {
                Err(RequestError::Transient(e))
                    if on_5xx == ServerError::Final
                        && e.contains("returned 5") =>
                {
                    Err(RequestError::Final(e))
                }
                other => other,
            }
        })
        .await?;
        tracing::debug!(path, bytes = text.len(), "panel response");
        Ok(serde_json::from_str::<Envelope<T>>(&text)
            .with_context(|| format!("parsing the response of {path}"))?
            .response)
    }

    /// Everything one run needs, in six requests.
    pub async fn snapshot(&self, user_id: u64) -> Result<Snapshot> {
        let user: UserDto = self
            .get_json(&format!("/api/users/{user_id}"), Auth::Token)
            .await?;
        // The panel's own version is one line of the report and no reason to
        // abandon the run: a token without the `metadata` scope answers 403,
        // and that is a verdict of its own rather than a dead run.
        let panel_version = match self
            .get_json::<SystemMetadataDto>("/api/system/metadata", Auth::Token)
            .await
        {
            Ok(meta) => Reported::Known(meta.version),
            Err(e) => Reported::Failed(format!("{e:#}")),
        };
        let nodes: Vec<NodeDto> =
            self.get_json("/api/nodes", Auth::Token).await?;
        let profiles: ProfilesDto =
            self.get_json("/api/config-profiles", Auth::Token).await?;
        let raw: RawDto = self
            .get_json(
                &format!(
                    "/api/subscriptions/by-short-uuid/{}/raw?withDisabledHosts=true",
                    user.short_uuid
                ),
                Auth::Token,
            )
            .await?;
        let rendered = self
            .get_text(
                &format!("/api/sub/{}/json", user.short_uuid),
                Auth::Anonymous,
            )
            .await?;
        let rendered = parse_rendered(&rendered)
            .context("parsing the JSON subscription")?;
        let mut snapshot = build_snapshot(
            &self.endpoint(),
            &user,
            panel_version,
            nodes,
            profiles.config_profiles,
            raw,
            rendered,
        );
        // The hosts are only known once the profiles are in hand, and the pure
        // crate cannot look them up itself.
        snapshot.resolved =
            resolve_hosts(topology::hosts_to_resolve(&snapshot)).await;
        Ok(snapshot)
    }
}

// --- DTOs --------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UserDto {
    short_uuid: String,
    #[serde(default)]
    subscription_url: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NodeDto {
    uuid: String,
    name: String,
    address: String,
    #[serde(default)]
    country_code: String,
    #[serde(default)]
    is_disabled: bool,
    #[serde(default)]
    is_connected: bool,
    #[serde(default)]
    is_connecting: bool,
    #[serde(default)]
    last_status_message: Option<String>,
    #[serde(default)]
    users_online: f64,
    #[serde(default)]
    xray_uptime: f64,
    #[serde(default)]
    versions: Option<VersionsDto>,
    #[serde(default)]
    system: Option<SystemDto>,
    #[serde(default)]
    config_profile: Option<NodeProfileDto>,
}

#[derive(Debug, Deserialize)]
struct VersionsDto {
    #[serde(default)]
    xray: Option<String>,
    #[serde(default)]
    node: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SystemDto {
    info: SystemInfoDto,
    stats: SystemStatsDto,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SystemInfoDto {
    #[serde(default)]
    cpus: u32,
    #[serde(default)]
    memory_total: f64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SystemStatsDto {
    #[serde(default)]
    memory_free: f64,
    #[serde(default)]
    uptime: f64,
    #[serde(default)]
    load_avg: Vec<f64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NodeProfileDto {
    #[serde(default)]
    active_config_profile_uuid: Option<String>,
    #[serde(default)]
    active_inbounds: Vec<InboundDto>,
}

#[derive(Debug, Deserialize)]
struct InboundDto {
    tag: String,
    #[serde(default)]
    port: Option<u16>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProfilesDto {
    #[serde(default)]
    config_profiles: Vec<ProfileDto>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProfileDto {
    uuid: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    config: Value,
    #[serde(default)]
    updated_at: Option<DateTime<Utc>>,
}

/// `/api/system/metadata`: the panel's version, build and commit. Only the
/// version is read.
#[derive(Debug, Deserialize)]
struct SystemMetadataDto {
    version: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawDto {
    #[serde(default)]
    resolved_proxy_configs: Vec<ResolvedDto>,
    #[serde(default)]
    converted_user_info: Option<ConvertedUserInfoDto>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConvertedUserInfoDto {
    #[serde(default)]
    hwid_checkup: Option<HwidCheckupDto>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HwidCheckupDto {
    #[serde(default = "yes")]
    subscription_allowed: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResolvedDto {
    final_remark: String,
    address: String,
    port: u16,
    #[serde(default)]
    transport: Option<String>,
    #[serde(default)]
    security: Option<String>,
    /// `ResolvedProxyConfigSchema` is an intersection of four schemas, and only
    /// the shared fields sit at the top level: `path` and `host` belong to the
    /// transport, `serverName` to the security. Reading them one level too high
    /// yields `None` for every channel — silently, which is how it went
    /// unnoticed until xhttp probes started reporting "channel has no path".
    #[serde(default)]
    transport_options: Option<TransportOptionsDto>,
    #[serde(default)]
    security_options: Option<SecurityOptionsDto>,
    metadata: MetadataDto,
}

/// Only the parts the checks need; a transport that carries none of them
/// leaves them absent.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TransportOptionsDto {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    host: Option<String>,
    /// xhttp only: the settings beyond path, host and mode, `null` when
    /// neither the host nor its inbound sets any. The panel stores it
    /// unchecked, so it is kept as the JSON it holds.
    #[serde(default)]
    extra: Option<Value>,
}

/// The placements the `extra` of host `remark` gives its clients. xray
/// refuses to load an outbound whose `extra` is not an object or holds a
/// placement that is not a string, and the tunnel of that channel reports
/// it; here either counts as unset and is logged with the host.
fn xhttp_placements(extra: Option<&Value>, remark: &str) -> XhttpPlacements {
    if let Some(other) = extra.filter(|extra| !extra.is_object()) {
        tracing::warn!(
            host = remark,
            extra = %other,
            "xhttp extra: not an object, placements read as unset"
        );
    }
    let read = |key: &str| match extra.and_then(|extra| extra.get(key)) {
        None | Some(Value::Null) => Placement::from_setting(None),
        Some(Value::String(setting)) => Placement::from_setting(Some(setting)),
        Some(other) => {
            tracing::warn!(
                host = remark,
                key,
                value = %other,
                "xhttp extra: placement is not a string, read as unset"
            );
            Placement::from_setting(None)
        }
    };
    XhttpPlacements {
        session_id: read("sessionIDPlacement"),
        seq: read("seqPlacement"),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SecurityOptionsDto {
    #[serde(default)]
    server_name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MetadataDto {
    inbound_tag: String,
    /// Subscription renderings this host is kept out of. The panel drops such a
    /// host before generating (`xray-json.generator.service.ts`), so the
    /// coverage check must not expect back what was never promised.
    #[serde(default)]
    exclude_from_subscription_types: Vec<String>,
    /// Switched off by an administrator. Such a host is asked for on purpose
    /// (`withDisabledHosts=true`): it is served to nobody, but an inbound
    /// whose only host is off is a different state from one with no host at
    /// all, and the report says which.
    #[serde(default)]
    is_disabled: bool,
    /// `null` for a host without a profile — a real panel state.
    #[serde(default)]
    config_profile_uuid: Option<String>,
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub(crate) fn to_u64(n: f64) -> u64 {
    if n.is_finite() && n > 0.0 {
        n as u64
    } else {
        0
    }
}

impl From<NodeDto> for Node {
    fn from(d: NodeDto) -> Self {
        let profile = d.config_profile;
        let inbounds = profile
            .as_ref()
            .map_or(&[][..], |p| p.active_inbounds.as_slice());
        Self {
            uuid: d.uuid,
            name: d.name,
            address: d.address,
            country_code: d.country_code,
            is_disabled: d.is_disabled,
            is_connected: d.is_connected,
            is_connecting: d.is_connecting,
            last_status_message: d.last_status_message,
            users_online: to_u64(d.users_online),
            xray_uptime_secs: to_u64(d.xray_uptime),
            xray_version: d.versions.as_ref().and_then(|v| v.xray.clone()),
            node_version: d.versions.as_ref().and_then(|v| v.node.clone()),
            system: d.system.map(|s| HostStats {
                cpus: s.info.cpus,
                memory_total: to_u64(s.info.memory_total),
                memory_free: to_u64(s.stats.memory_free),
                load_avg: s.stats.load_avg,
                uptime_secs: to_u64(s.stats.uptime),
            }),
            inbound_tags: inbounds.iter().map(|i| i.tag.clone()).collect(),
            inbound_ports: inbounds.iter().filter_map(|i| i.port).collect(),
            profile_uuid: profile.and_then(|p| p.active_config_profile_uuid),
        }
    }
}

// --- rendered subscription -----------------------------------------------

/// One config the subscription rendered: its remark and what it serves.
#[derive(Debug, Clone, PartialEq)]
struct RenderedConfig {
    remark: String,
    served: Served,
}

fn is_proxy(outbound: &Value) -> bool {
    !matches!(
        outbound
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        "freedom" | "blackhole" | "dns" | ""
    )
}

/// A host carrying an XRAY-JSON template with a `remnawave.injectHosts` block
/// is served a balancer over outbounds injected from other hosts instead of an
/// outbound of its own. The balancer is what tells the two apart: the injector
/// is stripped from the served config, its candidates are not.
fn balances(config: &Value) -> bool {
    config
        .pointer("/routing/balancers")
        .and_then(Value::as_array)
        .is_some_and(|balancers| !balancers.is_empty())
}

/// The remark is mandatory: it is the only join to the resolved channel.
fn config_entry(config: &Value) -> Option<RenderedConfig> {
    let remark = config.get("remarks").and_then(Value::as_str)?.to_string();
    let proxies = config
        .get("outbounds")?
        .as_array()?
        .iter()
        .filter(|o| is_proxy(o));
    let served = if balances(config) {
        Served::Selector(proxies.cloned().collect())
    } else {
        Served::Direct(proxies.into_iter().next()?.clone())
    };
    Some(RenderedConfig { remark, served })
}

fn channel_of(r: ResolvedDto, served: Served) -> Channel {
    let transport = r.transport_options.unwrap_or_default();
    let xhttp_placements =
        xhttp_placements(transport.extra.as_ref(), &r.final_remark);
    let server_name = r
        .security_options
        .and_then(|s| s.server_name)
        .filter(|s| !s.is_empty());
    Channel {
        served,
        security: r.security.filter(|s| !s.is_empty()),
        sni: server_name,
        host: transport.host.filter(|s| !s.is_empty()),
        remark: r.final_remark,
        inbound_tag: r.metadata.inbound_tag,
        profile_uuid: r.metadata.config_profile_uuid,
        address: r.address,
        port: r.port,
        transport: r.transport,
        path: transport.path.filter(|s| !s.is_empty()),
        xhttp_placements,
    }
}

/// Where an outbound sends traffic, as the host that would carry it: address,
/// port and the transport path. Address and port alone are not enough — four
/// hosts of this panel share `tw.vlnxflow.com:443` and differ only by path.
fn outbound_target(outbound: &Value) -> Option<(&str, u64, Option<&str>)> {
    let settings = outbound.get("settings")?;
    let first = ["vnext", "servers"]
        .iter()
        .find_map(|k| settings.get(k)?.as_array()?.first())?;
    let stream = outbound.get("streamSettings");
    let path = ["xhttpSettings", "wsSettings", "httpSettings"]
        .iter()
        .find_map(|k| stream?.get(k)?.get("path")?.as_str());
    Some((first.get("address")?.as_str()?, first.get("port")?.as_u64()?, path))
}

/// The candidate that carries this host, if a balancer does. Matching is by
/// where the outbound points rather than by remark: the injector renames the
/// outbound, and the remark of the entry it lands in belongs to the selector.
fn candidate_for(r: &ResolvedDto, candidates: &[&Value]) -> Option<Value> {
    let path = r
        .transport_options
        .as_ref()
        .and_then(|t| t.path.as_deref())
        .filter(|p| !p.is_empty());
    let mine = (r.address.as_str(), u64::from(r.port), path);
    candidates
        .iter()
        .find(|c| outbound_target(c) == Some(mine))
        .map(|c| (*c).clone())
}

/// The panel serves an array of per-host configs, or one config for a
/// single-host subscription. Anything else yields nothing rather than a guess.
fn parse_rendered(raw: &str) -> Result<Vec<RenderedConfig>> {
    let value: Value = serde_json::from_str(raw)?;
    if let Some(configs) = value.as_array() {
        return Ok(configs.iter().filter_map(config_entry).collect());
    }
    Ok(config_entry(&value).into_iter().collect())
}

/// The HWID placeholder: outbounds aimed at `0.0.0.0:1`.
fn is_hwid_stub(rendered: &[RenderedConfig]) -> bool {
    let target = |o: &Value| {
        let first = o
            .pointer("/settings/vnext/0")
            .or_else(|| o.pointer("/settings/servers/0"))?;
        Some((
            first.get("address")?.as_str()?.to_string(),
            first.get("port")?.as_u64()?,
        ))
    };
    !rendered.is_empty()
        && rendered.iter().all(|c| {
            c.served
                .outbound()
                .and_then(target)
                .is_some_and(|(a, p)| a == "0.0.0.0" && p == 1)
        })
}

/// Addresses for the hosts `core` may have to compare. A cascade can point at
/// a front domain for a node the panel records by address, and only an address
/// tells that the two name one machine; the pure crate opens no sockets, so
/// the lookups happen here. A name that resolves to nothing is left out, and
/// the topology then reports it as an unknown next hop.
async fn resolve_hosts(
    hosts: std::collections::BTreeSet<String>,
) -> HashMap<String, std::net::IpAddr> {
    const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
    let mut resolved = HashMap::new();
    for host in hosts {
        let lookup = tokio::net::lookup_host((host.as_str(), 0));
        let Ok(Ok(addrs)) = tokio::time::timeout(LOOKUP_TIMEOUT, lookup).await
        else {
            tracing::debug!(%host, "dns: no answer");
            continue;
        };
        // IPv4 first: the panel records node addresses that way, and a match
        // across families would be a coincidence rather than a fact.
        let addrs: Vec<std::net::IpAddr> = addrs.map(|a| a.ip()).collect();
        if let Some(ip) =
            addrs.iter().find(|a| a.is_ipv4()).or_else(|| addrs.first())
        {
            resolved.insert(host, *ip);
        }
    }
    resolved
}

/// The rendering this tool asks for: `/api/sub/{shortUuid}/json`.
const SUBSCRIPTION_TYPE: &str = "XRAY_JSON";

fn endpoint_of(url: &str) -> Option<Endpoint> {
    let url = Url::parse(url).ok()?;
    Some(Endpoint {
        host: url.host_str()?.to_string(),
        port: url.port_or_known_default().unwrap_or(HTTPS_PORT),
        server_name: None,
    })
}

fn build_snapshot(
    panel: &Endpoint,
    user: &UserDto,
    panel_version: Reported,
    nodes: Vec<NodeDto>,
    profiles: Vec<ProfileDto>,
    raw: RawDto,
    rendered: Vec<RenderedConfig>,
) -> Snapshot {
    let hwid_stub = is_hwid_stub(&rendered)
        || raw
            .converted_user_info
            .as_ref()
            .and_then(|c| c.hwid_checkup.as_ref())
            .is_some_and(|h| !h.subscription_allowed);
    let served_remarks: Vec<String> =
        rendered.iter().map(|c| c.remark.clone()).collect();
    let served: HashMap<String, Served> = if hwid_stub {
        HashMap::new()
    } else {
        rendered.into_iter().map(|c| (c.remark, c.served)).collect()
    };
    let (disabled_here, enabled_here): (Vec<_>, Vec<_>) = raw
        .resolved_proxy_configs
        .into_iter()
        .partition(|r| r.metadata.is_disabled);
    let mut unserved: Vec<UnservedHost> = disabled_here
        .into_iter()
        .map(|r| UnservedHost {
            remark: r.final_remark,
            inbound_tag: r.metadata.inbound_tag,
            why: Unserved::Disabled,
        })
        .collect();
    let (rendered_here, excluded_here): (Vec<_>, Vec<_>) =
        enabled_here.into_iter().partition(|r| {
            !r.metadata
                .exclude_from_subscription_types
                .iter()
                .any(|t| t == SUBSCRIPTION_TYPE)
        });
    let mut channels: Vec<Channel> = rendered_here
        .into_iter()
        .map(|r| {
            let served =
                served.get(&r.final_remark).cloned().unwrap_or_default();
            channel_of(r, served)
        })
        .collect();
    // A host kept out of this subscription type still reaches clients when a
    // balancer carries it: auto-select is then the only way its clients get
    // it, and it is a channel like any other. One that no balancer carries is
    // reachable by nobody here, and only its name is kept, for the check that
    // says so.
    let candidates: Vec<&Value> =
        served.values().flat_map(Served::candidates).collect();
    for r in excluded_here {
        match candidate_for(&r, &candidates) {
            Some(outbound) => {
                channels.push(channel_of(r, Served::Candidate(outbound)));
            }
            None => unserved.push(UnservedHost {
                remark: r.final_remark,
                inbound_tag: r.metadata.inbound_tag,
                why: Unserved::ExcludedFromType,
            }),
        }
    }
    let sub = endpoint_of(&user.subscription_url).filter(|e| e != panel);
    Snapshot {
        panel_version,
        unserved,
        nodes: nodes.into_iter().map(Node::from).collect(),
        profiles: profiles
            .into_iter()
            .map(|p| {
                (
                    p.uuid.clone(),
                    Profile {
                        uuid: p.uuid,
                        name: p.name,
                        config: p.config,
                        updated_at: p.updated_at,
                    },
                )
            })
            .collect(),
        channels,
        served_remarks,
        hwid_stub,
        panel: panel.clone(),
        sub,
        // Filled by `snapshot`: the names are only known once the
        // profiles are in hand.
        resolved: HashMap::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{client, client_with, envelope, hwid};
    use pretty_assertions::assert_eq;
    use rstest::rstest;
    use serde_json::json;
    use std::collections::BTreeSet;
    use std::net::IpAddr;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// wiremock 0.6 has no built-in "header absent" matcher.
    struct NoHeader(&'static str);
    impl wiremock::Match for NoHeader {
        fn matches(&self, request: &wiremock::Request) -> bool {
            !request.headers.contains_key(self.0)
        }
    }

    fn node_fixture() -> Value {
        json!({
            "uuid": "11111111-1111-4111-8111-111111111111", "id": 1, "name": "alpha", "address": "192.0.2.10",
            "port": 2222, "isConnected": true, "isDisabled": false, "isConnecting": false,
            "lastStatusMessage": null, "countryCode": "DE", "ips": [],
            "configProfile": {"activeConfigProfileUuid": "p-1",
                "activeInbounds": [{"uuid": "i-1", "profileUuid": "p-1", "tag": "in-a", "type": "vless", "network": "xhttp", "security": "reality", "port": 443, "rawInbound": null}]},
            "system": {"info": {"arch": "x64", "cpus": 2, "cpuModel": "x", "memoryTotal": 4000, "hostname": "alpha", "platform": "linux", "release": "6", "type": "Linux", "version": "1", "networkInterfaces": ["eth0"]},
                       "stats": {"memoryFree": 1000, "memoryUsed": 3000, "uptime": 864_000, "loadAvg": [0.5, 0.4, 0.3], "interface": null}},
            "versions": {"xray": "26.6.27", "node": "3.3.2"},
            "xrayUptime": 172_800, "usersOnline": 12,
            "somethingInventedNextYear": {"deeply": ["nested", 1, true]}
        })
    }

    fn rendered_fixture() -> Value {
        json!([{"remarks": "alpha direct", "outbounds": [
            {"protocol": "vless", "tag": "proxy", "settings": {"vnext": [{"address": "alpha.example.com", "port": 443, "users": [{"id": "u"}]}]}},
            {"protocol": "freedom", "tag": "direct"}]}])
    }

    /// `path`, `host` and `serverName` sit inside the transport and security
    /// objects, per `ResolvedProxyConfigSchema`: the shape is an intersection,
    /// and only the shared fields are at the top.
    fn raw_body() -> Value {
        json!({"response": {"resolvedProxyConfigs": [{
            "finalRemark": "alpha direct", "address": "alpha.example.com", "port": 443,
            "protocol": "vless",
            "transport": "xhttp",
            "transportOptions": {"path": "/p", "host": "cdn.example.com", "mode": "auto", "extra": null},
            "security": "tls",
            "securityOptions": {"serverName": "edge.example.net", "alpn": null, "fingerprint": null},
            "metadata": {"inboundTag": "in-a", "configProfileUuid": "p-1", "excludeFromSubscriptionTypes": []}}],
            "convertedUserInfo": {"hwidCheckup": {"subscriptionAllowed": true}}}})
    }

    async fn mount_all(server: &MockServer, rendered: Value) {
        mount_all_with_raw(server, rendered, raw_body()).await;
    }

    async fn mount_all_with_raw(
        server: &MockServer,
        rendered: Value,
        raw: Value,
    ) {
        Mock::given(method("GET")).and(path("/api/users/42")).and(header("authorization", "Bearer tok"))
            .respond_with(envelope(&json!({"id": 42, "shortUuid": "abc123", "subscriptionUrl": "https://sub.example.com/abc123"})))
            .mount(server).await;
        Mock::given(method("GET"))
            .and(path("/api/system/metadata"))
            .respond_with(envelope(&json!({
                "version": "3.3.2",
                "build": {"time": "2026-08-20T00:00:00Z", "number": "1"}
            })))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/nodes"))
            .respond_with(envelope(&json!([node_fixture()])))
            .mount(server)
            .await;
        Mock::given(method("GET")).and(path("/api/config-profiles"))
            .respond_with(envelope(&json!({"configProfiles": [{"uuid": "p-1", "name": "main", "updatedAt": "2026-01-02T03:04:05.678Z", "config": {"outbounds": [{"tag": "direct", "protocol": "freedom"}]}}]})))
            .mount(server).await;
        Mock::given(method("GET"))
            .and(path("/api/subscriptions/by-short-uuid/abc123/raw"))
            .and(query_param("withDisabledHosts", "true"))
            .and(header("x-hwid", "dev-1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(raw))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/sub/abc123/json"))
            .and(header("x-hwid", "dev-1"))
            .and(NoHeader("authorization"))
            .respond_with(ResponseTemplate::new(200).set_body_json(rendered))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn a_snapshot_is_built_from_five_requests() {
        let server = MockServer::start().await;
        mount_all(&server, rendered_fixture()).await;
        let sut = client_with(&server, Some(hwid()));

        let snapshot = sut.snapshot(42).await.unwrap();

        let node = &snapshot.nodes[0];
        assert_eq!(
            (
                node.name.as_str(),
                node.country_code.as_str(),
                node.users_online,
                node.xray_uptime_secs
            ),
            ("alpha", "DE", 12, 172_800)
        );
        assert_eq!(node.node_version.as_deref(), Some("3.3.2"));
        assert_eq!(
            node.system.as_ref().map(|s| (
                s.cpus,
                s.memory_free,
                s.uptime_secs
            )),
            Some((2, 1000, 864_000))
        );
        assert_eq!(node.inbound_ports, vec![443]);
        let channel = &snapshot.channels[0];
        assert_eq!(
            (
                channel.transport.as_deref(),
                channel.path.as_deref(),
                channel.sni.as_deref(),
                channel.host.as_deref()
            ),
            (
                Some("xhttp"),
                Some("/p"),
                Some("edge.example.net"),
                Some("cdn.example.com")
            )
        );
        assert_eq!(channel.served.outbound().unwrap()["protocol"], "vless");
        assert_eq!(snapshot.served_remarks, vec!["alpha direct".to_string()]);
        assert_eq!(
            snapshot.profiles["p-1"].updated_at.map(|t| t.to_rfc3339()),
            Some("2026-01-02T03:04:05.678+00:00".to_string())
        );
        assert!(!snapshot.hwid_stub);
        assert_eq!(
            snapshot.sub.as_ref().map(|e| e.host.as_str()),
            Some("sub.example.com")
        );
        assert_eq!(snapshot.panel.host, "127.0.0.1");
    }

    #[tokio::test]
    async fn the_hwid_placeholder_is_recognised_and_serves_nothing() {
        let server = MockServer::start().await;
        let stub = json!([{"remarks": "📱 unsupported", "outbounds": [{"protocol": "vless", "settings": {"vnext": [{"address": "0.0.0.0", "port": 1}]}}]}]);
        mount_all(&server, stub).await;
        let sut = client_with(&server, Some(hwid()));

        let snapshot = sut.snapshot(42).await.unwrap();

        assert!(snapshot.hwid_stub);
        assert_eq!(snapshot.channels[0].served, Served::Nothing);
    }

    #[tokio::test]
    async fn a_5xx_is_retried() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/nodes"))
            .respond_with(ResponseTemplate::new(502))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/nodes"))
            .respond_with(envelope(&json!([])))
            .mount(&server)
            .await;
        let sut = client(&server);

        let nodes: Vec<NodeDto> =
            sut.get_json("/api/nodes", Auth::Token).await.unwrap();

        assert!(nodes.is_empty());
    }

    #[tokio::test]
    async fn a_4xx_is_final_and_tried_once() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/config-profiles"))
            .respond_with(
                ResponseTemplate::new(401).set_body_string("Unauthorized"),
            )
            .expect(1)
            .mount(&server)
            .await;
        let sut = client(&server);

        let err = sut
            .get_json::<Vec<ProfileDto>>("/api/config-profiles", Auth::Token)
            .await
            .unwrap_err();

        assert!(err.to_string().contains("401"), "{err:#}");
    }

    /// The panel drops a host excluded from this subscription type before
    /// rendering it (`xray-json.generator.service.ts`), so expecting it back is
    /// expecting what was never promised.
    #[tokio::test]
    async fn a_host_excluded_from_this_subscription_type_is_not_a_channel() {
        let server = MockServer::start().await;
        let mut raw = raw_body();
        raw["response"]["resolvedProxyConfigs"][0]["metadata"]["excludeFromSubscriptionTypes"] =
            json!(["XRAY_JSON"]);
        mount_all_with_raw(&server, rendered_fixture(), raw).await;
        let sut = client_with(&server, Some(hwid()));

        let snapshot = sut.snapshot(42).await.unwrap();

        assert!(snapshot.channels.is_empty(), "{:?}", snapshot.channels);
        assert_eq!(
            snapshot.unserved,
            vec![UnservedHost {
                remark: "alpha direct".into(),
                inbound_tag: "in-a".into(),
                why: Unserved::ExcludedFromType,
            }],
            "an unserved host is kept, so a check can name it"
        );
    }

    /// The panel writes `""` for a field a host does not set, and an empty
    /// name is no name: kept, it would be presented as the SNI.
    #[tokio::test]
    async fn an_empty_server_name_is_no_sni() {
        let server = MockServer::start().await;
        let mut raw = raw_body();
        raw["response"]["resolvedProxyConfigs"][0]["securityOptions"]["serverName"] =
            json!("");
        mount_all_with_raw(&server, rendered_fixture(), raw).await;
        let sut = client_with(&server, Some(hwid()));

        let snapshot = sut.snapshot(42).await.unwrap();

        assert_eq!(snapshot.channels[0].sni, None);
    }

    /// Which path forms xhttp clients request depends on where they carry
    /// the session ID and seq, and a host keeps that in its `extra`. Each
    /// case sets one of the two, so neither can be read in place of the
    /// other.
    #[rstest]
    #[case::session_id(
        json!({"sessionIDPlacement": "cookie"}),
        Placement::Elsewhere,
        Placement::Path
    )]
    #[case::seq(
        json!({"seqPlacement": "query"}),
        Placement::Path,
        Placement::Elsewhere
    )]
    #[tokio::test]
    async fn the_placements_of_an_xhttp_host_come_from_its_extra(
        #[case] extra: Value,
        #[case] session_id: Placement,
        #[case] seq: Placement,
    ) {
        let server = MockServer::start().await;
        let mut raw = raw_body();
        raw["response"]["resolvedProxyConfigs"][0]["transportOptions"]["extra"] =
            extra;
        mount_all_with_raw(&server, rendered_fixture(), raw).await;
        let sut = client_with(&server, Some(hwid()));

        let snapshot = sut.snapshot(42).await.unwrap();

        assert_eq!(
            snapshot.channels[0].xhttp_placements,
            XhttpPlacements { session_id, seq }
        );
    }

    /// The panel stores `extra` unchecked. A placement xray cannot read
    /// breaks only its own channel, whose tunnel fails on the same outbound;
    /// the rest of the run goes on.
    #[tokio::test]
    async fn a_placement_that_is_not_a_string_is_read_as_unset() {
        let server = MockServer::start().await;
        let mut raw = raw_body();
        raw["response"]["resolvedProxyConfigs"][0]["transportOptions"]["extra"] =
            json!({"sessionIDPlacement": 1, "seqPlacement": "query"});
        mount_all_with_raw(&server, rendered_fixture(), raw).await;
        let sut = client_with(&server, Some(hwid()));

        let snapshot = sut.snapshot(42).await.unwrap();

        assert_eq!(
            snapshot.channels[0].xhttp_placements,
            XhttpPlacements {
                session_id: Placement::Path,
                seq: Placement::Elsewhere,
            }
        );
    }

    /// The panel's editor saves a quoted string as it is, and the panel
    /// passes any non-empty `extra` on. One that is not an object holds no
    /// placements, whatever its elements are, and the run goes on.
    #[rstest]
    #[case::double_encoded(json!(r#"{"sessionIDPlacement":"cookie"}"#))]
    #[case::array(json!(["cookie", "query"]))]
    #[tokio::test]
    async fn an_extra_that_is_not_an_object_holds_no_placements(
        #[case] extra: Value,
    ) {
        let server = MockServer::start().await;
        let mut raw = raw_body();
        raw["response"]["resolvedProxyConfigs"][0]["transportOptions"]["extra"] =
            extra;
        mount_all_with_raw(&server, rendered_fixture(), raw).await;
        let sut = client_with(&server, Some(hwid()));

        let snapshot = sut.snapshot(42).await.unwrap();

        assert_eq!(
            snapshot.channels[0].xhttp_placements,
            XhttpPlacements::default()
        );
    }

    /// Reality answers with someone else's certificate, so which security a
    /// channel uses decides whether its certificate is ours to check.
    #[tokio::test]
    async fn a_channel_carries_the_security_the_panel_resolved() {
        let server = MockServer::start().await;
        mount_all(&server, rendered_fixture()).await;
        let sut = client_with(&server, Some(hwid()));

        let snapshot = sut.snapshot(42).await.unwrap();

        assert_eq!(snapshot.channels[0].security.as_deref(), Some("tls"));
    }

    #[tokio::test]
    async fn the_panel_reports_its_own_version() {
        let server = MockServer::start().await;
        mount_all(&server, rendered_fixture()).await;
        let sut = client_with(&server, Some(hwid()));

        let snapshot = sut.snapshot(42).await.unwrap();

        assert_eq!(
            snapshot.panel_version,
            Reported::Known("3.3.2".to_string())
        );
    }

    /// The `metadata` scope may be missing from the token. One line of the
    /// report is then unknown; the other hundred are not.
    #[tokio::test]
    async fn a_refused_metadata_request_does_not_end_the_run() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/system/metadata"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server)
            .await;
        mount_all(&server, rendered_fixture()).await;
        let sut = client_with(&server, Some(hwid()));

        let snapshot = sut.snapshot(42).await.unwrap();

        assert!(
            matches!(&snapshot.panel_version, Reported::Failed(why) if why.contains("403")),
            "{:?}",
            snapshot.panel_version
        );
        assert!(!snapshot.nodes.is_empty(), "the rest of the run stands");
    }

    /// The run asks for disabled hosts on purpose: an inbound whose only host
    /// is switched off is a node listening for nobody, and that is worth a
    /// different sentence than an inbound with no host at all. It is not a
    /// channel — there is nothing to probe.
    #[tokio::test]
    async fn a_disabled_host_is_no_channel_but_is_remembered_as_disabled() {
        let server = MockServer::start().await;
        let mut raw = raw_body();
        raw["response"]["resolvedProxyConfigs"][0]["metadata"]["isDisabled"] =
            json!(true);
        mount_all_with_raw(&server, rendered_fixture(), raw).await;
        let sut = client_with(&server, Some(hwid()));

        let snapshot = sut.snapshot(42).await.unwrap();

        assert!(snapshot.channels.is_empty(), "{:?}", snapshot.channels);
        assert_eq!(
            snapshot.unserved,
            vec![UnservedHost {
                remark: "alpha direct".into(),
                inbound_tag: "in-a".into(),
                why: Unserved::Disabled,
            }]
        );
    }

    /// The panel keeps this host out of the subscription type, and a balancer
    /// in another entry carries it: that is how auto-select-only hosts reach
    /// clients, so it is a channel and gets probed like one.
    #[tokio::test]
    async fn a_host_a_balancer_carries_is_a_channel_after_all() {
        let server = MockServer::start().await;
        let mut raw = raw_body();
        raw["response"]["resolvedProxyConfigs"][0]["metadata"]["excludeFromSubscriptionTypes"] =
            json!(["XRAY_JSON"]);
        let rendered = json!([{"remarks": "auto", "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "cand-1", "protocol": "vless",
             "settings": {"vnext": [{"address": "alpha.example.com", "port": 443}]},
             "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": "/p"}}}],
            "routing": {"balancers": [{"tag": "lb", "selector": ["cand-"]}]}}]);
        mount_all_with_raw(&server, rendered, raw).await;
        let sut = client_with(&server, Some(hwid()));

        let snapshot = sut.snapshot(42).await.unwrap();

        let channel = snapshot
            .channels
            .iter()
            .find(|c| c.remark == "alpha direct")
            .expect("the balancer carries it");
        assert!(channel.served.is_candidate(), "{:?}", channel.served);
        assert_eq!(channel.served.outbound().unwrap()["tag"], "cand-1");
        assert!(snapshot.unserved.is_empty(), "{:?}", snapshot.unserved);
    }

    /// `core` compares a cascade's front domain against the node the panel
    /// records by address, and it opens no sockets — so the answers are looked
    /// up here.
    #[tokio::test]
    async fn hosts_are_resolved_to_addresses() {
        let hosts = BTreeSet::from(["localhost".to_string()]);

        let resolved = resolve_hosts(hosts).await;

        assert!(
            resolved.get("localhost").is_some_and(IpAddr::is_loopback),
            "{resolved:?}"
        );
    }

    /// A name that resolves to nothing is simply absent: the topology then
    /// reports an unknown next hop, which is the honest answer.
    #[tokio::test]
    async fn a_name_that_does_not_resolve_is_left_out() {
        let hosts = BTreeSet::from(["nowhere.invalid".to_string()]);

        let resolved = resolve_hosts(hosts).await;

        assert!(resolved.is_empty(), "{resolved:?}");
    }

    #[test]
    fn a_list_of_configs_yields_one_channel_each() {
        let body = json!([{"remarks": "a", "outbounds": [{"protocol": "vless"}]},
                          {"remarks": "b", "outbounds": [{"protocol": "trojan"}]}])
        .to_string();

        let channels = parse_rendered(&body).unwrap();

        assert_eq!(channels.len(), 2);
    }

    #[test]
    fn a_lone_config_is_read_as_one_channel_with_its_proxy_outbound() {
        let body = json!({"remarks": "a", "outbounds": [{"protocol": "freedom"}, {"protocol": "vless"}]})
            .to_string();

        let channels = parse_rendered(&body).unwrap();

        assert_eq!(channels[0].served.outbound().unwrap()["protocol"], "vless");
    }

    /// The auto-select entry: a balancer over the outbounds the panel's
    /// injector copied from other hosts. Its own address is a placeholder, so
    /// the candidates are the only thing to read.
    #[test]
    fn a_config_carrying_a_balancer_is_read_as_its_candidates() {
        let body = json!({"remarks": "auto", "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "cand-1", "protocol": "vless"},
            {"tag": "cand-2", "protocol": "vless"},
            {"tag": "block", "protocol": "blackhole"}],
            "routing": {"balancers": [{"tag": "lb", "selector": ["cand-"]}]}})
        .to_string();

        let channels = parse_rendered(&body).unwrap();

        assert_eq!(channels[0].served.candidates().len(), 2);
    }

    /// The selector matched no host: the balancer is served over nothing, and
    /// that is a state to report rather than a config to drop.
    #[test]
    fn a_balancer_the_injector_filled_with_nothing_is_still_a_selector() {
        let body = json!({"remarks": "auto", "outbounds": [
            {"tag": "direct", "protocol": "freedom"}],
            "routing": {"balancers": [{"tag": "lb", "selector": ["cand-"]}]}})
        .to_string();

        let channels = parse_rendered(&body).unwrap();

        assert_eq!(channels[0].served, Served::Selector(vec![]));
    }

    #[test]
    fn a_config_without_a_remark_is_dropped() {
        let body = json!({"outbounds": [{"protocol": "vless"}]}).to_string();

        let channels = parse_rendered(&body).unwrap();

        assert_eq!(channels, Vec::<RenderedConfig>::new());
    }

    #[test]
    fn a_body_that_is_not_json_is_an_error() {
        let result = parse_rendered("nonsense");

        assert!(result.is_err());
    }

    #[test]
    fn a_panel_url_without_a_host_is_refused() {
        let result =
            PanelClient::new("not a url", "t", Duration::from_secs(1), None);

        assert!(result.is_err());
    }

    #[test]
    fn the_endpoint_comes_from_the_panel_url() {
        let sut = PanelClient::new(
            "https://panel.example.com/",
            "t",
            Duration::from_secs(1),
            None,
        )
        .unwrap();

        let endpoint = sut.endpoint();

        assert_eq!(endpoint.host, "panel.example.com");
        assert_eq!(endpoint.port, 443);
    }

    /// A panel behind a reverse proxy on another port is checked there, not
    /// on 443.
    #[test]
    fn a_non_default_port_in_the_panel_url_is_kept() {
        let sut = PanelClient::new(
            "https://panel.example.com:8443/",
            "t",
            Duration::from_secs(1),
            None,
        )
        .unwrap();

        let endpoint = sut.endpoint();

        assert_eq!(endpoint.port, 8443);
        assert_eq!(endpoint.label(), "panel.example.com:8443");
    }
}
