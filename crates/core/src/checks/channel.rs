//! Everything about one channel that is decided without opening a tunnel, and
//! the verdict once the tunnel has answered.

use super::{KIB, size};
use crate::model::{
    Channel, CheckResult, Download, Node, PathForms, ProbeOutcome, Snapshot,
    XhttpFacts,
};
use crate::topology::Resolver;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::num::NonZeroU16;

/// The three ways a pre-probe examination ends: probe it, here is the result,
/// or it is a selector and its verdict waits for the other channels.
#[derive(Debug)]
pub enum Precheck<'a> {
    Probe(&'a Node),
    Decided(CheckResult),
    Selector,
}

/// Resolve the expected exit and rule out channels that must not be probed:
/// an unresolvable route, a disabled exit node, a config the subscription never
/// served (probing `Null` would blame the tunnel after two full timeouts).
pub fn precheck<'a>(
    channel: &Channel,
    snapshot: &'a Snapshot,
    echo_port: NonZeroU16,
) -> Precheck<'a> {
    let name = channel.name();
    if channel.served.is_selector() {
        return Precheck::Selector;
    }
    let expect = match Resolver::new(snapshot).exit_of(channel, echo_port) {
        Ok(expect) => expect,
        Err(e) => {
            return Precheck::Decided(CheckResult::fail(
                name,
                format!("cannot tell where this channel should exit: {e}"),
            ));
        }
    };
    if !expect.is_enabled() {
        return Precheck::Decided(CheckResult::warn(
            name,
            format!("expected exit '{}' is disabled in the panel", expect.name),
        ));
    }
    if channel.served.outbound().is_none() {
        return Precheck::Decided(CheckResult::fail(
            name,
            "the panel resolved this channel but the subscription served no config for it, so there is nothing to probe",
        ));
    }
    Precheck::Probe(expect)
}

/// Compare where the tunnel came out with where the exit node says it leaves.
/// An unknown expected address downgrades to WARN: the report never claims a
/// verification it did not perform. The download is judged only behind a
/// right exit.
pub fn classify(
    channel: &Channel,
    expect: &Node,
    expect_ip: Option<IpAddr>,
    outcome: &ProbeOutcome,
    target: &Target,
) -> CheckResult {
    let name = channel.name();
    match (outcome.exit_ip, expect_ip) {
        (None, _) => {
            let xray = if outcome.stderr_tail.is_empty() {
                String::new()
            } else {
                format!(" | xray: {}", outcome.stderr_tail)
            };
            CheckResult::fail(name, format!("no exit (tunnel dead){xray}"))
        }
        (Some(got), None) => CheckResult::warn(
            name,
            format!(
                "exit {got}, but the egress address of expected node '{}' is unknown",
                expect.name
            ),
        ),
        (Some(got), Some(want)) if got == want => {
            let exit = format!("exit {got} ({})", expect.name);
            downloaded(name, exit, &outcome.downloads, target)
        }
        (Some(got), Some(want)) => CheckResult::fail(
            name,
            format!("wrong exit {got} (want {want} = {})", expect.name),
        ),
    }
}

/// Where a freeze on a filtered path stops a TCP transfer: after the first
/// 16-20 KB, widened for the window sizes either side.
const FREEZE: std::ops::RangeInclusive<u64> = 14 * KIB..=34 * KIB;

/// A right exit, with what the downloads through it showed. One download
/// that went wrong is enough to warn: a path that holds some transfers and
/// lets the others through is the finding the repeat is there for. A target
/// that answered no channel at all failed every download, and that says
/// nothing about this tunnel; the `download target` row names it instead.
fn downloaded(
    name: String,
    exit: String,
    downloads: &[Download],
    target: &Target,
) -> CheckResult {
    if target.is_unreachable() {
        return CheckResult::ok(name, exit);
    }
    let attempts = downloads.len();
    let wrong: Vec<String> = downloads.iter().filter_map(went_wrong).collect();
    match (attempts, wrong.as_slice()) {
        (1, [why]) => {
            CheckResult::warn(name, format!("exit ok, download {why}"))
        }
        (_, [_, ..]) => CheckResult::warn(
            name,
            format!(
                "exit ok, {} of {attempts} downloads went wrong: {}",
                wrong.len(),
                wrong.join("; ")
            ),
        ),
        (_, []) => completed(name, exit, downloads),
    }
}

/// Every download completed: how big they were and how long the slowest
/// one took.
fn completed(
    name: String,
    exit: String,
    downloads: &[Download],
) -> CheckResult {
    let slowest = downloads
        .iter()
        .filter_map(|download| match download {
            Download::Complete { bytes, elapsed } => Some((*bytes, *elapsed)),
            _ => None,
        })
        .max_by_key(|&(_, elapsed)| elapsed);
    let detail = match (downloads.len(), slowest) {
        (_, None) => exit,
        (1, Some((bytes, elapsed))) => {
            format!("{exit}, {} in {:.1} s", size(bytes), elapsed.as_secs_f64())
        }
        (attempts, Some((bytes, elapsed))) => format!(
            "{exit}, {attempts} downloads of {}, slowest {:.1} s",
            size(bytes),
            elapsed.as_secs_f64()
        ),
    };
    CheckResult::ok(name, detail)
}

/// What went wrong with one download, or `None` when it completed.
fn went_wrong(download: &Download) -> Option<String> {
    match download {
        Download::Complete { .. } => None,
        Download::Stalled { bytes, of, .. } => {
            Some(format!("stalled at {}", progress(*bytes, *of)))
        }
        Download::TimedOut { bytes, of } => {
            Some(format!("timed out at {}", progress(*bytes, *of)))
        }
        Download::Failed(why) => Some(format!("failed: {why}")),
    }
}

/// How far a download got, and whether that is where a freeze stops one.
fn progress(bytes: u64, of: Option<u64>) -> String {
    let total = of.map(|of| format!(" of {}", size(of))).unwrap_or_default();
    let freeze = if FREEZE.contains(&bytes) {
        " (matches the 16-20 KB freeze)"
    } else {
        ""
    };
    format!("{}{total}{freeze}", size(bytes))
}

/// Whether the download target answered at all. Judged over every channel
/// whose exit was right before any one of them is judged: a target that
/// answers none of them says nothing about the tunnels, and would otherwise
/// turn every channel yellow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Answering,
    /// Every download failed; `first` is the reason the first one gave.
    Unreachable {
        first: String,
    },
}

impl Target {
    /// From every download attempt of the channels whose exit was right. No
    /// download at all is no evidence against the target.
    pub fn of<'a>(downloads: impl IntoIterator<Item = &'a Download>) -> Self {
        let mut first = None;
        for download in downloads {
            let Download::Failed(why) = download else {
                return Self::Answering;
            };
            first.get_or_insert_with(|| why.clone());
        }
        first.map_or(Self::Answering, |first| Self::Unreachable { first })
    }

    pub const fn is_unreachable(&self) -> bool {
        matches!(self, Self::Unreachable { .. })
    }

    /// The one row that stands in for every failed download when the target
    /// itself answered nobody.
    pub fn verdict(&self, url: &str) -> Option<CheckResult> {
        match self {
            Self::Answering => None,
            Self::Unreachable { first } => Some(CheckResult::warn(
                "download target",
                format!("{url} answered no channel: {first}"),
            )),
        }
    }
}

/// What the tunnels found, when they were run at all. Without them a
/// balancer's size is all that can be verified, and the verdict says so.
#[derive(Debug, Clone, Copy)]
pub enum Liveness<'a> {
    NotRun,
    /// Indices, into `Snapshot::channels`, of the channels whose tunnel came
    /// out somewhere.
    Alive(&'a HashSet<usize>),
}

/// The candidates of a selector, as indices of the channels they were injected
/// from. The injector copies a host's outbound and only renames its tag, so
/// that is what the two are compared by; a candidate matching nothing is left
/// out rather than counted as dead.
fn matched_candidates(channel: &Channel, snapshot: &Snapshot) -> Vec<usize> {
    let same = |a: &Value, b: &Value| {
        let untagged = |v: &Value| {
            let mut v = v.clone();
            v.as_object_mut().map(|o| o.remove("tag"));
            v
        };
        untagged(a) == untagged(b)
    };
    channel
        .served
        .candidates()
        .iter()
        .filter_map(|candidate| {
            snapshot.channels.iter().position(|c| {
                c.served.outbound().is_some_and(|o| same(o, candidate))
            })
        })
        .collect()
}

/// A selector routes through a balancer over other channels, so what it can
/// break in is its own way: the injector selecting nobody, or every channel it
/// selected being dead. Its own `address:port` is a placeholder and there is no
/// tunnel of its own to run.
pub fn selector(
    channel: &Channel,
    snapshot: &Snapshot,
    liveness: Liveness<'_>,
) -> CheckResult {
    let name = format!("{} / balancer", channel.name());
    let total = channel.served.candidates().len();
    if total == 0 {
        return CheckResult::fail(
            name,
            "the subscription served a balancer with no candidates: the injector's selector matched no host, so this channel routes nowhere",
        );
    }
    let unjudged = |why: &str| {
        let detail = format!("balancer over {total} candidates, {why}");
        if total == 1 {
            CheckResult::warn(
                name.clone(),
                format!(
                    "{detail}; a balancer over one candidate has nothing to choose between"
                ),
            )
        } else {
            CheckResult::ok(name.clone(), detail)
        }
    };
    let Liveness::Alive(alive) = liveness else {
        return unjudged("their tunnels were not run");
    };
    let matched = matched_candidates(channel, snapshot);
    if matched.is_empty() {
        return unjudged(
            "none of them could be matched to a channel of this subscription, so their tunnels were not judged",
        );
    }
    let live = matched.iter().filter(|i| alive.contains(i)).count();
    match live {
        0 => CheckResult::fail(
            name,
            format!(
                "no live candidate out of {total}: every channel this selector routes through is dead, so auto-select is dead"
            ),
        ),
        1 => CheckResult::warn(
            name,
            format!(
                "only one live candidate out of {total}: auto-select has nothing to choose between"
            ),
        ),
        _ => CheckResult::ok(
            name,
            format!("balancer over {total} candidates, {live} of {total} live"),
        ),
    }
}

/// The one result that stands in for every channel when probing could not be
/// set up at all.
pub fn setup_failed(detail: impl Into<String>) -> CheckResult {
    CheckResult::fail("channels setup", detail)
}

/// What a live xhttp inbound answers a probe that is not a real client: xray
/// read the request and refused its contents. Every path form clients request
/// must give this, so here it is the healthy status rather than a complaint.
const XHTTP_ALIVE: u16 = 400;

/// What the path without the trailing slash gets from a node running xray
/// from before XTLS/Xray-core#6307, while the slash form still works.
const XHTTP_STALE_PATH: u16 = 404;

pub fn xhttp(channel: &Channel, facts: &XhttpFacts) -> CheckResult {
    // The full channel name, not just the remark: a remark template can
    // collapse several hosts onto one name, and two such rows would otherwise
    // be indistinguishable in the report.
    let name = format!("{} / xhttp path", channel.name());
    match channel.xhttp_path_forms() {
        PathForms::WithSlash => with_slash_only(name, facts),
        PathForms::WithAndWithoutSlash => with_and_without_slash(name, facts),
    }
}

/// Clients request only the path with the trailing slash: what the path
/// without it answers never reaches them.
fn with_slash_only(name: String, facts: &XhttpFacts) -> CheckResult {
    match &facts.with_slash {
        Ok(XHTTP_ALIVE) => CheckResult::ok(
            name,
            format!(
                "{XHTTP_ALIVE} with the trailing slash, the only path form clients request here"
            ),
        ),
        Ok(status) => CheckResult::fail(
            name,
            format!(
                "{status} with the trailing slash, the only path form clients request here (want {XHTTP_ALIVE})"
            ),
        ),
        Err(e) => CheckResult::fail(name, format!("request failed: {e}")),
    }
}

/// Clients on xray 26.7.11+ request the path as written, older ones with the
/// slash appended: both forms have to reach xray.
fn with_and_without_slash(name: String, facts: &XhttpFacts) -> CheckResult {
    match (&facts.without_slash, &facts.with_slash) {
        (Ok(XHTTP_ALIVE), Ok(XHTTP_ALIVE)) => CheckResult::ok(
            name,
            format!("both path forms answer {XHTTP_ALIVE}"),
        ),
        (Ok(XHTTP_STALE_PATH), Ok(XHTTP_ALIVE)) => CheckResult::fail(
            name,
            format!(
                "{XHTTP_STALE_PATH} without the trailing slash, {XHTTP_ALIVE} with it, and clients on xray 26.7.11+ request this path without the slash: xray #6307 on a node older than 26.7.11, or an inbound path or a proxy in front of it that takes only the slash form"
            ),
        ),
        (Ok(a), Ok(b)) => CheckResult::fail(
            name,
            format!(
                "unexpected statuses: {a} without slash, {b} with slash (want {XHTTP_ALIVE}/{XHTTP_ALIVE})"
            ),
        ),
        (Err(e), _) | (_, Err(e)) => {
            CheckResult::fail(name, format!("request failed: {e}"))
        }
    }
}

/// The version the enabled nodes run, most common one when they disagree —
/// `xray version drift` has already warned about that.
pub fn required_xray_version(snapshot: &Snapshot) -> Option<String> {
    let mut tally: HashMap<&str, usize> = HashMap::new();
    for version in snapshot
        .nodes
        .iter()
        .filter(|n| n.is_enabled())
        .filter_map(|n| n.xray_version.as_deref())
    {
        *tally.entry(version).or_default() += 1;
    }
    tally
        .into_iter()
        .max_by_key(|&(version, count)| (count, version))
        .map(|(version, _)| version.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        Placement, Profile, Served, Severity, XhttpPlacements, parse_ip,
    };
    use rstest::rstest;
    use serde_json::{Value, json};
    use std::collections::HashSet;
    use std::time::Duration;

    const ECHO_PORT: NonZeroU16 = NonZeroU16::new(443).unwrap();

    fn snapshot(outbound: Value) -> Snapshot {
        let served = if outbound.is_null() {
            Served::Nothing
        } else {
            Served::Direct(outbound)
        };
        let node = Node {
            name: "beta".into(),
            address: "beta.example.com".into(),
            inbound_tags: vec!["in-exit".into()],
            profile_uuid: Some("p-exit".into()),
            is_connected: true,
            xray_version: Some("26.6.27".into()),
            ..Default::default()
        };
        let profile = Profile {
            updated_at: None,
            uuid: "p-exit".into(),
            name: "exit".into(),
            config: json!({
                "inbounds": [{"tag": "in-exit", "port": 443}],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}]
            }),
        };
        Snapshot {
            nodes: vec![node],
            profiles: HashMap::from([("p-exit".to_string(), profile)]),
            channels: vec![Channel {
                remark: "beta direct".into(),
                inbound_tag: "in-exit".into(),
                profile_uuid: Some("p-exit".into()),
                address: "beta.example.com".into(),
                port: 443,
                served,
                ..Default::default()
            }],
            served_remarks: vec!["beta direct".into()],
            ..Default::default()
        }
    }

    /// A snapshot whose nodes carry the given xray versions, the first one
    /// being the channel's exit.
    fn fleet(versions: &[(&str, &str, bool)]) -> Snapshot {
        let mut s = snapshot(json!({}));
        let template = s.nodes[0].clone();
        s.nodes.clear();
        for (name, version, disabled) in versions {
            let mut node = template.clone();
            node.name = (*name).to_string();
            node.xray_version = Some((*version).to_string());
            node.is_disabled = *disabled;
            s.nodes.push(node);
        }
        s
    }

    fn decided(p: Precheck<'_>) -> CheckResult {
        match p {
            Precheck::Decided(r) => r,
            Precheck::Probe(n) => {
                panic!("expected a decided channel, got exit {}", n.name)
            }
            Precheck::Selector => panic!("expected a decided channel"),
        }
    }

    /// A snapshot whose second channel is a selector over the given candidate
    /// outbounds. The first channel stays an ordinary one, so a candidate can
    /// be matched back to it.
    fn snapshot_with_selector(candidates: Vec<Value>) -> Snapshot {
        let mut s = snapshot(json!({"tag": "proxy", "protocol": "vless"}));
        let mut auto = s.channels[0].clone();
        auto.remark = "auto".into();
        auto.address = "auto.wifi.host.com".into();
        auto.port = 1234;
        auto.served = Served::Selector(candidates);
        s.channels.push(auto);
        s
    }

    /// The injector copies a host's outbound and only renames its tag, so the
    /// candidate below is the first channel of the snapshot.
    fn candidate_of_the_first_channel() -> Value {
        json!({"tag": "cand-1", "protocol": "vless"})
    }

    #[test]
    fn a_selector_has_no_exit_of_its_own_and_is_not_probed() {
        let s = snapshot_with_selector(vec![candidate_of_the_first_channel()]);

        let precheck = precheck(&s.channels[1], &s, ECHO_PORT);

        assert!(matches!(precheck, Precheck::Selector), "{precheck:?}");
    }

    /// The selector matched no host — the tag it selects on was renamed, say.
    /// Every channel stays green and the auto-select entry routes nowhere.
    #[test]
    fn a_balancer_over_no_candidates_fails() {
        let s = snapshot_with_selector(vec![]);

        let result = selector(&s.channels[1], &s, Liveness::NotRun);

        assert_eq!(
            result.name,
            "channel auto (auto.wifi.host.com:1234) / balancer"
        );
        assert_eq!(result.severity, Severity::Fail);
        assert!(result.detail.contains("no candidates"), "{}", result.detail);
    }

    #[rstest]
    #[case::several_live(2, Severity::Ok, "2 of 2 live")]
    #[case::one_live(1, Severity::Warn, "only one live candidate")]
    #[case::none_live(0, Severity::Fail, "no live candidate")]
    fn balancer_table(
        #[case] live: usize,
        #[case] expected: Severity,
        #[case] mentions: &str,
    ) {
        let mut s = snapshot_with_selector(vec![]);
        let mut second = s.channels[0].clone();
        second.remark = "gamma direct".into();
        second.served =
            Served::Direct(json!({"tag": "proxy", "protocol": "trojan"}));
        s.channels.insert(1, second);
        s.channels[2].served = Served::Selector(vec![
            candidate_of_the_first_channel(),
            json!({"tag": "cand-2", "protocol": "trojan"}),
        ]);
        let alive: HashSet<usize> = (0..live).collect();

        let result = selector(&s.channels[2], &s, Liveness::Alive(&alive));

        assert_eq!(result.severity, expected, "{}", result.detail);
        assert!(result.detail.contains(mentions), "{}", result.detail);
    }

    /// Without tunnels the size of the balancer is all that was verified, and
    /// the verdict says so rather than implying the candidates answered.
    #[test]
    fn a_balancer_judged_without_tunnels_reports_only_its_size() {
        let s = snapshot_with_selector(vec![candidate_of_the_first_channel()]);

        let result = selector(&s.channels[1], &s, Liveness::NotRun);

        assert!(result.detail.contains("not run"), "{}", result.detail);
    }

    /// A candidate that matches no channel cannot be judged live or dead;
    /// counting it as dead would turn a matching bug into a fleet-wide alarm.
    #[test]
    fn candidates_that_match_no_channel_leave_liveness_unjudged() {
        let s = snapshot_with_selector(vec![
            json!({"tag": "cand-1", "protocol": "trojan"}),
            json!({"tag": "cand-2", "protocol": "trojan"}),
        ]);
        let alive = HashSet::new();

        let result = selector(&s.channels[1], &s, Liveness::Alive(&alive));

        assert_eq!(result.severity, Severity::Ok, "{}", result.detail);
        assert!(result.detail.contains("matched"), "{}", result.detail);
    }

    #[test]
    fn a_probeable_channel_yields_its_expected_exit() {
        let s = snapshot(json!({"protocol": "vless"}));

        let precheck = precheck(&s.channels[0], &s, ECHO_PORT);

        match precheck {
            Precheck::Probe(node) => assert_eq!(node.name, "beta"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn a_channel_the_subscription_never_served_fails_without_a_probe() {
        let s = snapshot(Value::Null);

        let result = decided(precheck(&s.channels[0], &s, ECHO_PORT));

        assert_eq!(result.name, "channel beta direct (beta.example.com:443)");
        assert_eq!(result.severity, Severity::Fail);
        assert!(
            result.detail.contains("subscription")
                && !result.detail.contains("tunnel"),
            "{}",
            result.detail
        );
    }

    #[test]
    fn a_channel_whose_exit_is_disabled_only_warns() {
        let mut s = snapshot(json!({"protocol": "vless"}));
        s.nodes[0].is_disabled = true;

        let result = decided(precheck(&s.channels[0], &s, ECHO_PORT));

        assert_eq!(result.severity, Severity::Warn);
        assert!(result.detail.contains("beta"), "{}", result.detail);
    }

    #[test]
    fn an_unresolvable_route_fails_with_the_resolver_reason() {
        let mut s = snapshot(json!({"protocol": "vless"}));
        s.channels[0].profile_uuid = None;

        let result = decided(precheck(&s.channels[0], &s, ECHO_PORT));

        assert_eq!(result.severity, Severity::Fail);
        assert!(
            result.detail.contains("cannot tell where"),
            "{}",
            result.detail
        );
    }

    #[rstest]
    #[case::matching(
        Some("192.0.2.20"),
        Some("192.0.2.20"),
        "",
        Severity::Ok,
        "exit 192.0.2.20 (beta)"
    )]
    #[case::wrong(
        Some("203.0.113.7"),
        Some("192.0.2.20"),
        "",
        Severity::Fail,
        "wrong exit 203.0.113.7 (want 192.0.2.20 = beta)"
    )]
    #[case::dead(
        None,
        Some("192.0.2.20"),
        "failed to dial",
        Severity::Fail,
        "no exit (tunnel dead) | xray: failed to dial"
    )]
    #[case::unverified(
        Some("203.0.113.7"),
        None,
        "",
        Severity::Warn,
        "exit 203.0.113.7, but the egress address of expected node 'beta' is unknown"
    )]
    fn classify_table(
        #[case] got: Option<&str>,
        #[case] want: Option<&str>,
        #[case] stderr: &str,
        #[case] expected: Severity,
        #[case] detail: &str,
    ) {
        let s = snapshot(json!({"protocol": "vless"}));
        let outcome = ProbeOutcome {
            exit_ip: got.and_then(parse_ip),
            stderr_tail: stderr.into(),
            downloads: Vec::new(),
        };

        let result = classify(
            &s.channels[0],
            &s.nodes[0],
            want.and_then(parse_ip),
            &outcome,
            &Target::Answering,
        );

        assert_eq!(result.name, "channel beta direct (beta.example.com:443)");
        assert_eq!(result.severity, expected);
        assert_eq!(result.detail, detail);
    }

    const MIB: u64 = 1_048_576;

    fn right_exit(downloads: Vec<Download>, target: &Target) -> CheckResult {
        let s = snapshot(json!({"protocol": "vless"}));
        let outcome = ProbeOutcome {
            exit_ip: parse_ip("192.0.2.20"),
            stderr_tail: String::new(),
            downloads,
        };
        classify(
            &s.channels[0],
            &s.nodes[0],
            parse_ip("192.0.2.20"),
            &outcome,
            target,
        )
    }

    #[rstest]
    #[case::complete(
        Download::Complete { bytes: MIB, elapsed: Duration::from_millis(2400) },
        Severity::Ok,
        "exit 192.0.2.20 (beta), 1.0 MB in 2.4 s"
    )]
    #[case::stalled_at_the_freeze(
        Download::Stalled { bytes: 17 * 1024, of: Some(MIB), after: Duration::from_secs(10) },
        Severity::Warn,
        "exit ok, download stalled at 17 KB of 1.0 MB (matches the 16-20 KB freeze)"
    )]
    #[case::stalled_past_the_freeze(
        Download::Stalled { bytes: 300 * 1024, of: Some(MIB), after: Duration::from_secs(12) },
        Severity::Warn,
        "exit ok, download stalled at 300 KB of 1.0 MB"
    )]
    #[case::stalled_without_a_length(
        Download::Stalled { bytes: 17 * 1024, of: None, after: Duration::from_secs(10) },
        Severity::Warn,
        "exit ok, download stalled at 17 KB (matches the 16-20 KB freeze)"
    )]
    #[case::timed_out(
        Download::TimedOut { bytes: 600 * 1024, of: Some(MIB) },
        Severity::Warn,
        "exit ok, download timed out at 600 KB of 1.0 MB"
    )]
    #[case::failed(
        Download::Failed("HTTP 503".into()),
        Severity::Warn,
        "exit ok, download failed: HTTP 503"
    )]
    fn a_right_exit_is_judged_by_its_one_download(
        #[case] download: Download,
        #[case] expected: Severity,
        #[case] detail: &str,
    ) {
        let result = right_exit(vec![download], &Target::Answering);

        assert_eq!(
            (result.severity, result.detail.as_str()),
            (expected, detail)
        );
    }

    #[test]
    fn a_right_exit_without_a_download_is_ok_on_its_exit_alone() {
        let result = right_exit(Vec::new(), &Target::Answering);

        assert_eq!(
            (result.severity, result.detail.as_str()),
            (Severity::Ok, "exit 192.0.2.20 (beta)")
        );
    }

    fn complete_in(millis: u64) -> Download {
        Download::Complete {
            bytes: MIB,
            elapsed: Duration::from_millis(millis),
        }
    }

    fn stalled_at(bytes: u64) -> Download {
        Download::Stalled {
            bytes,
            of: Some(MIB),
            after: Duration::from_secs(10),
        }
    }

    #[test]
    fn downloads_that_all_completed_name_the_slowest() {
        let downloads =
            vec![complete_in(1200), complete_in(3100), complete_in(1800)];

        let result = right_exit(downloads, &Target::Answering);

        assert_eq!(
            (result.severity, result.detail.as_str()),
            (
                Severity::Ok,
                "exit 192.0.2.20 (beta), 3 downloads of 1.0 MB, slowest 3.1 s"
            )
        );
    }

    /// The finding this repeat exists for: a path that holds the tail of
    /// some transfers and lets the others through warns in every run, not
    /// in every other one.
    #[test]
    fn one_download_of_three_going_wrong_warns_with_the_count() {
        let downloads = vec![
            complete_in(1200),
            stalled_at(1011 * 1024),
            complete_in(1800),
        ];

        let result = right_exit(downloads, &Target::Answering);

        assert_eq!(
            (result.severity, result.detail.as_str()),
            (
                Severity::Warn,
                "exit ok, 1 of 3 downloads went wrong: stalled at 1011 KB of 1.0 MB"
            )
        );
    }

    #[test]
    fn every_download_that_went_wrong_is_named_in_order() {
        let downloads = vec![
            Download::Failed("no answer within 10s".into()),
            complete_in(1800),
            stalled_at(17 * 1024),
        ];

        let result = right_exit(downloads, &Target::Answering);

        assert_eq!(
            (result.severity, result.detail.as_str()),
            (
                Severity::Warn,
                "exit ok, 2 of 3 downloads went wrong: failed: no answer within 10s; stalled at 17 KB of 1.0 MB (matches the 16-20 KB freeze)"
            )
        );
    }

    #[test]
    fn a_failed_download_from_an_unreachable_target_leaves_the_exit_ok() {
        let target = Target::Unreachable {
            first: "HTTP 503".into(),
        };

        let result = right_exit(
            vec![
                Download::Failed("HTTP 503".into()),
                Download::Failed("HTTP 503".into()),
            ],
            &target,
        );

        assert_eq!(
            (result.severity, result.detail.as_str()),
            (Severity::Ok, "exit 192.0.2.20 (beta)")
        );
    }

    /// A wrong exit fails on its own; how the download went behind it is
    /// not evidence about the channel that was meant.
    #[test]
    fn a_wrong_exit_is_not_judged_by_its_download() {
        let s = snapshot(json!({"protocol": "vless"}));
        let outcome = ProbeOutcome {
            exit_ip: parse_ip("203.0.113.7"),
            stderr_tail: String::new(),
            downloads: vec![Download::Stalled {
                bytes: 17 * 1024,
                of: None,
                after: Duration::from_secs(10),
            }],
        };

        let result = classify(
            &s.channels[0],
            &s.nodes[0],
            parse_ip("192.0.2.20"),
            &outcome,
            &Target::Answering,
        );

        assert_eq!(
            result.detail,
            "wrong exit 203.0.113.7 (want 192.0.2.20 = beta)"
        );
    }

    #[test]
    fn a_target_every_channel_failed_to_download_is_unreachable() {
        let downloads = [
            Download::Failed("connection refused".into()),
            Download::Failed("timeout".into()),
        ];

        let target = Target::of(&downloads);

        assert_eq!(
            target,
            Target::Unreachable {
                first: "connection refused".into()
            }
        );
        assert_eq!(
            target
                .verdict("https://dl.example.com/1m")
                .map(|r| (r.name, r.severity, r.detail)),
            Some((
                "download target".to_string(),
                Severity::Warn,
                "https://dl.example.com/1m answered no channel: connection refused"
                    .to_string()
            ))
        );
    }

    /// One channel downloading is proof the target answers: the channels
    /// that failed are each a finding of their own.
    #[test]
    fn a_target_that_answered_some_channels_is_answering() {
        let downloads = [
            Download::Failed("connection reset".into()),
            Download::Complete {
                bytes: MIB,
                elapsed: Duration::from_secs(2),
            },
        ];

        let target = Target::of(&downloads);

        assert_eq!(target, Target::Answering);
        assert_eq!(target.verdict("https://dl.example.com/1m"), None);
    }

    #[test]
    fn no_download_at_all_is_no_evidence_against_the_target() {
        let target = Target::of(&[] as &[Download]);

        assert_eq!(target, Target::Answering);
    }

    fn xhttp_channel(
        path: &str,
        session_id: Placement,
        seq: Placement,
    ) -> Channel {
        Channel {
            remark: "beta direct".into(),
            address: "beta.example.com".into(),
            port: 443,
            path: Some(path.into()),
            xhttp_placements: XhttpPlacements { session_id, seq },
            ..Default::default()
        }
    }

    /// A path ending in a slash is the only form its clients request: what
    /// the path without it answers never reaches them, so a 404 from a proxy
    /// that routes only the slash form is no fault.
    #[rstest]
    #[case::not_found_without_the_slash(
        Ok(404),
        Ok(400),
        Severity::Ok,
        "400 with the trailing slash"
    )]
    #[case::landing_page_without_the_slash(
        Ok(200),
        Ok(400),
        Severity::Ok,
        "400 with the trailing slash"
    )]
    #[case::no_answer_without_the_slash(
        Err("timeout".to_string()),
        Ok(400),
        Severity::Ok,
        "400 with the trailing slash"
    )]
    #[case::not_found_with_the_slash(
        Ok(400),
        Ok(404),
        Severity::Fail,
        "404 with the trailing slash"
    )]
    #[case::no_answer_with_the_slash(
        Ok(404),
        Err("reset".to_string()),
        Severity::Fail,
        "request failed: reset"
    )]
    fn a_path_ending_in_a_slash_is_judged_by_its_slash_form_alone(
        #[case] without_slash: Result<u16, String>,
        #[case] with_slash: Result<u16, String>,
        #[case] expected: Severity,
        #[case] mentions: &str,
    ) {
        let channel = xhttp_channel(
            "/video/download/",
            Placement::Elsewhere,
            Placement::Elsewhere,
        );
        let facts = XhttpFacts {
            without_slash,
            with_slash,
        };

        let result = xhttp(&channel, &facts);

        assert_eq!(result.severity, expected, "{}", result.detail);
        assert!(
            result.detail.contains(mentions),
            "detail missing '{}': {}",
            mentions,
            result.detail
        );
    }

    /// With the session ID in the path, the default, every client appends
    /// the slash itself, and xray takes it as part of its prefix: the 404
    /// to the path without it is what a healthy inbound answers.
    #[test]
    fn a_bare_path_404_is_no_fault_when_the_session_id_goes_in_the_path() {
        let channel =
            xhttp_channel("/api/v1/vless/de", Placement::Path, Placement::Path);
        let facts = XhttpFacts {
            without_slash: Ok(404),
            with_slash: Ok(400),
        };

        let result = xhttp(&channel, &facts);

        assert_eq!(result.severity, Severity::Ok, "{}", result.detail);
    }

    /// Clients of a slashless path with the session ID and seq out of it
    /// request both forms, and each form has to reach xray.
    #[rstest]
    #[case::healthy(
        Ok(400),
        Ok(400),
        Severity::Ok,
        "both path forms answer 400"
    )]
    #[case::bug_6307(Ok(404), Ok(400), Severity::Fail, "xray #6307")]
    #[case::something_else(Ok(200), Ok(200), Severity::Fail, "want 400/400")]
    #[case::unreachable_without(
        Err("connect timeout".to_string()),
        Ok(400),
        Severity::Fail,
        "request failed: connect timeout"
    )]
    #[case::unreachable_with(
        Ok(400),
        Err("reset".to_string()),
        Severity::Fail,
        "request failed: reset"
    )]
    fn both_path_forms_are_judged_when_clients_request_both(
        #[case] without_slash: Result<u16, String>,
        #[case] with_slash: Result<u16, String>,
        #[case] expected: Severity,
        #[case] mentions: &str,
    ) {
        let channel = xhttp_channel(
            "/api/v1/telemetry/ingest",
            Placement::Elsewhere,
            Placement::Elsewhere,
        );
        let facts = XhttpFacts {
            without_slash,
            with_slash,
        };

        let result = xhttp(&channel, &facts);

        assert_eq!(
            result.name,
            "channel beta direct (beta.example.com:443) / xhttp path"
        );
        assert_eq!(result.severity, expected, "{}", result.detail);
        assert!(
            result.detail.contains(mentions),
            "detail missing '{}': {}",
            mentions,
            result.detail
        );
    }

    #[test]
    fn a_disabled_node_does_not_vote_on_the_xray_version() {
        let s = fleet(&[
            ("beta", "26.6.27", false),
            ("gamma", "26.3.27", false),
            ("delta", "26.3.27", true),
        ]);

        let version = required_xray_version(&s);

        assert_eq!(version.as_deref(), Some("26.6.27"));
    }

    #[test]
    fn a_true_majority_beats_a_lexicographically_larger_minority() {
        let s = fleet(&[
            ("beta", "24.0.0", false),
            ("gamma", "24.0.0", false),
            ("delta", "30.0.0", false),
        ]);

        let version = required_xray_version(&s);

        assert_eq!(version.as_deref(), Some("24.0.0"));
    }

    #[test]
    fn a_fleet_that_reports_no_version_pins_nothing() {
        let mut s = fleet(&[("beta", "26.6.27", false)]);
        s.nodes.iter_mut().for_each(|n| n.xray_version = None);

        let version = required_xray_version(&s);

        assert_eq!(version, None);
    }

    #[test]
    fn setup_failure_is_the_channels_setup_result() {
        let result = setup_failed("obtaining xray: connection refused");

        assert_eq!(result.name, "channels setup");
        assert_eq!(result.severity, Severity::Fail);
    }
}
