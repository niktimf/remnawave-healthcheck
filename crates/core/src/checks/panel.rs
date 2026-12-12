use super::commas;
use crate::model::{
    CheckResult, Node, PanelState, Profile, Reported, Severity, Snapshot,
    Unserved, node_check,
};
use crate::topology::Resolver;
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// What the panel itself thinks of each node. Costs no SSH and no tunnels.
fn node_status(nodes: &[Node]) -> Vec<CheckResult> {
    nodes
        .iter()
        .map(|n| {
            // Which state a node is in is the node's question; what it is worth
            // in a report is this module's. A reconnecting node warns rather
            // than fails because the panel retries on its own, and carries no
            // reason: the message the panel left is about the attempt before.
            let (severity, detail) = match n.panel_state() {
                PanelState::Disabled => {
                    (Severity::Warn, "disabled by an administrator".to_string())
                }
                PanelState::Connecting => {
                    (Severity::Warn, "connecting".to_string())
                }
                PanelState::Disconnected { reason } => (
                    Severity::Fail,
                    format!(
                        "not connected: {}",
                        reason.unwrap_or("no reason given")
                    ),
                ),
                PanelState::Connected => {
                    (Severity::Ok, "connected".to_string())
                }
            };
            CheckResult::new(
                node_check(&n.name, "panel status"),
                severity,
                detail,
            )
        })
        .collect()
}

/// Whether the subscription served exactly the channels the panel resolved.
///
/// The join by remark is what gives every channel its outbound, so a mismatch
/// means channels are probed with the wrong config or not at all while the
/// panel still looks healthy. Sets and not counts: one channel dropped and
/// another duplicated leaves the counts equal.
fn subscription_coverage(snapshot: &Snapshot) -> CheckResult {
    if snapshot.hwid_stub {
        return CheckResult::fail(
            "subscription coverage",
            super::HWID_STUB_DETAIL,
        );
    }
    let coverage = Coverage::of(snapshot);
    // Asked for once and used for both: a run is healthy exactly when there is
    // nothing to report.
    let gaps = coverage.gaps();
    let (severity, detail) = if gaps.is_empty() {
        (
            Severity::Ok,
            format!(
                "subscription served all {} resolved channels",
                coverage.resolved
            ),
        )
    } else {
        (Severity::Fail, gaps.join("; "))
    };
    CheckResult::new("subscription coverage", severity, detail)
}

/// How the channels the panel resolved and the remarks the subscription served
/// failed to line up.
///
/// Ordered sets, not lists: a remark can be missing, unexpected or duplicated
/// only once, and the order should not depend on how the snapshot was built.
/// Both hold today because these come out of a `BTree*`; keeping them in the
/// types stops a rewrite from quietly reporting a name twice.
struct Coverage<'a> {
    /// How many channels the panel resolved, for the healthy message.
    resolved: usize,
    /// Resolved by the panel, never served by the subscription.
    missing: BTreeSet<&'a str>,
    /// Served by the subscription, never resolved by the panel.
    unexpected: BTreeSet<&'a str>,
    /// Served more than once, with how many. The count says which mistake this
    /// is: twice is one duplicated host, a dozen is a remark template
    /// collapsing that many hosts onto one name.
    duplicated: BTreeMap<&'a str, usize>,
}

impl<'a> Coverage<'a> {
    fn of(snapshot: &'a Snapshot) -> Self {
        // A host another entry's balancer carries is rendered inside that
        // entry, not as one of its own, so it is neither missing here nor
        // unexpected there.
        let resolved: BTreeSet<&str> = snapshot
            .channels
            .iter()
            .filter(|c| !c.served.is_candidate())
            .map(|c| c.remark.as_str())
            .collect();
        // One pass: the served set and the ones served more than once come out
        // of the same tally.
        let mut tally: BTreeMap<&str, usize> = BTreeMap::new();
        for remark in &snapshot.served_remarks {
            *tally.entry(remark.as_str()).or_default() += 1;
        }
        let served: BTreeSet<&str> = tally.keys().copied().collect();

        Self {
            resolved: resolved.len(),
            missing: resolved.difference(&served).copied().collect(),
            unexpected: served.difference(&resolved).copied().collect(),
            // A remark served twice makes the join ambiguous: both channels
            // would be probed with whichever outbound won, so one is reported
            // on evidence that is not its own.
            duplicated: tally
                .into_iter()
                .filter(|(_, times)| *times > 1)
                .collect(),
        }
    }

    /// Every way the two sides disagree, one description apiece.
    ///
    /// The only place that enumerates the kinds of disagreement: a fourth kind
    /// is a row here and nothing else.
    fn gaps(&self) -> Vec<String> {
        let named = |remarks: &BTreeSet<&str>| commas(remarks.iter().copied());
        let counted = commas(
            self.duplicated
                .iter()
                .map(|(remark, times)| format!("{remark} \u{00d7}{times}")),
        );

        // An empty rendering is an absent gap.
        [
            ("not served", named(&self.missing)),
            ("served but not resolved by the panel", named(&self.unexpected)),
            (
                "served more than once, so their configs cannot be told apart",
                counted,
            ),
        ]
        .into_iter()
        .filter(|(_, remarks)| !remarks.is_empty())
        .map(|(what, remarks)| format!("{what}: {remarks}"))
        .collect()
    }
}

/// The panel's own version against the newest stable release upstream.
///
/// A major version behind fails: the upgrade is no longer a routine one and the
/// API this tool reads may have moved. A minor behind warns. A patch behind is
/// named and nothing more — patches land within days of each other, and a
/// verdict that is yellow most of the time is one nobody reads.
pub fn version(ours: &Reported, upstream: &Reported) -> CheckResult {
    const NAME: &str = "panel version";
    let ours = match ours {
        Reported::Known(v) => v,
        Reported::NotRead => {
            return CheckResult::warn(NAME, "the panel reported no version");
        }
        Reported::Failed(why) => {
            return CheckResult::warn(
                NAME,
                format!("the panel's version could not be read: {why}"),
            );
        }
    };
    let latest = match upstream {
        Reported::Known(v) => v,
        Reported::NotRead => {
            return CheckResult::ok(
                NAME,
                format!("{ours}; the latest release was not looked up"),
            );
        }
        Reported::Failed(why) => {
            return CheckResult::warn(
                NAME,
                format!("{ours}; the latest release could not be read: {why}"),
            );
        }
    };
    compared(NAME, ours, latest)
}

/// Both versions in hand. A suffix (`3.3.2-fork.1`) is part of the name shown
/// and no part of the comparison: a fork is judged by the release it is built
/// on.
fn compared(name: &str, ours: &str, latest: &str) -> CheckResult {
    let (Some(mine), Some(theirs)) = (triple(ours), triple(latest)) else {
        return CheckResult::warn(
            name,
            format!("running {ours}, latest release {latest}: not comparable"),
        );
    };
    if mine >= theirs {
        let how = if mine == theirs {
            "the latest release"
        } else {
            "newer than the latest release"
        };
        return CheckResult::ok(
            name,
            format!("running {ours}, {how} {latest}"),
        );
    }
    let behind = format!("running {ours}, latest release {latest}");
    if mine.0 < theirs.0 {
        CheckResult::fail(name, format!("{behind}: a major version behind"))
    } else if mine.1 < theirs.1 {
        CheckResult::warn(name, format!("{behind}: a minor version behind"))
    } else {
        CheckResult::ok(name, behind)
    }
}

/// `major.minor.patch`, ignoring anything a fork or a pre-release appends.
fn triple(version: &str) -> Option<(u64, u64, u64)> {
    let core = version
        .trim_start_matches('v')
        .split(['-', '+'])
        .next()
        .unwrap_or_default();
    let mut parts = core.split('.').map(str::parse::<u64>);
    match (parts.next(), parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor)), Some(Ok(patch))) => {
            Some((major, minor, patch))
        }
        _ => None,
    }
}

/// Why one inbound serves no channel here, when that is worth reporting.
fn uncovered(
    snapshot: &Snapshot,
    resolver: Resolver<'_>,
    node: &Node,
    tag: &str,
) -> Option<CheckResult> {
    let name = format!("inbound {tag} monitored");
    // A host kept out of this subscription type is the more actionable of the
    // two states — the channel works and goes unchecked — so it is named first
    // when an inbound has both kinds.
    let hosts = |why| {
        let named: Vec<&str> = snapshot
            .unserved
            .iter()
            .filter(|h| h.inbound_tag == tag && h.why == why)
            .map(|h| h.remark.as_str())
            .collect();
        (!named.is_empty()).then(|| commas(named))
    };
    if let Some(named) = hosts(Unserved::ExcludedFromType) {
        return Some(CheckResult::warn(
            name,
            format!(
                "inbound '{tag}' on node '{}' is served by {named}, which the panel keeps out of this subscription type and no balancer carries: nothing here checks that channel",
                node.name
            ),
        ));
    }
    if let Some(named) = hosts(Unserved::Disabled) {
        return Some(CheckResult::warn(
            name,
            format!(
                "inbound '{tag}' on node '{}' is served only by {named}, disabled in the panel: the node is listening for nobody",
                node.name
            ),
        ));
    }
    // A cascade's receiving end: clients never dial it, so no host points at
    // it and none can. The cascade itself is checked end to end by the
    // channel that enters it.
    if resolver.is_cascade_target(node, tag) {
        return None;
    }
    Some(CheckResult::warn(
        name,
        format!(
            "inbound '{tag}' on node '{}' is in no subscription, no host of the panel leads to it and no cascade routes into it",
            node.name
        ),
    ))
}

/// Whether the enabled nodes agree on one version of `what`.
fn version_drift(
    name: &str,
    nodes: &[Node],
    version: impl Fn(&Node) -> Option<&str>,
) -> CheckResult {
    let versions: Vec<&str> = nodes
        .iter()
        .filter(|n| n.is_enabled())
        .filter_map(&version)
        .collect::<BTreeSet<&str>>()
        .into_iter()
        .collect();
    match versions.as_slice() {
        [] => CheckResult::ok(name, "no versions reported"),
        [only] => CheckResult::ok(name, format!("all nodes on {only}")),
        several => CheckResult::warn(
            name,
            format!("nodes disagree: {}", several.join(", ")),
        ),
    }
}

/// Client and node must agree on Xray features; drift has broken channels before.
fn xray_version_drift(nodes: &[Node]) -> CheckResult {
    version_drift("xray version drift", nodes, |n| n.xray_version.as_deref())
}

/// The node agent (`remnanode`) drifting is the same signal one layer up.
fn remnanode_version_drift(nodes: &[Node]) -> CheckResult {
    version_drift("remnanode version drift", nodes, |n| {
        n.node_version.as_deref()
    })
}

/// A tag given twice in the list of unmonitored inbounds: a sign the list
/// was edited by hand and another tag was meant.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("inbound '{0}' is listed more than once")]
pub struct RepeatedInbound(String);

/// Inbounds the operator expects to serve no channel of the monitoring user,
/// such as a private one reached by a config handed out outside the panel.
/// Written as tags separated by commas; empty lists none. Tags compare as
/// Xray does, case and all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnmonitoredInbounds(BTreeSet<String>);

impl UnmonitoredInbounds {
    fn contains(&self, tag: &str) -> bool {
        self.0.contains(tag)
    }
}

impl std::str::FromStr for UnmonitoredInbounds {
    type Err = RepeatedInbound;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let tags = text
            .split(',')
            .map(str::trim)
            .filter(|tag| !tag.is_empty())
            .try_fold(BTreeSet::new(), |mut tags, tag| {
                if !tags.insert(tag.to_string()) {
                    return Err(RepeatedInbound(tag.to_string()));
                }
                Ok(tags)
            })?;
        Ok(Self(tags))
    }
}

/// Reads what the panel API said and turns it into verdicts. Carries the
/// judgement calls the operator gets to make, so they stop travelling as an
/// argument through every check.
#[derive(Debug, Clone)]
pub struct PanelChecker {
    /// WARN when the 1-minute load exceeds `factor × cpus`.
    pub load_warn_factor: f64,
    pub mem_free_warn_pct: u8,
    /// Inbounds without a channel by design: named in an OK row instead of
    /// a warning.
    pub unmonitored: UnmonitoredInbounds,
}

const DAY_SECS: u64 = 86_400;

/// Nobody online on a node the panel calls connected. Worth looking at, but not
/// a failure: every node is hosting space that can legitimately be idle — a
/// fresh node, a quiet hour — and the panel itself keeps `node_status` and
/// `node_online_users` as separate metrics rather than deriving one from the
/// other.
fn users_online(nodes: &[Node]) -> Vec<CheckResult> {
    nodes
        .iter()
        .filter(|n| n.is_active())
        .map(|n| {
            let name = node_check(&n.name, "users online");
            if n.users_online == 0 {
                CheckResult::warn(name, "0 users online on a connected node")
            } else {
                CheckResult::ok(name, format!("{} online", n.users_online))
            }
        })
        .collect()
}

/// Whether each active node runs its profile as the panel now stores it.
fn profiles_applied(
    snapshot: &Snapshot,
    now: DateTime<Utc>,
) -> Vec<CheckResult> {
    snapshot
        .nodes
        .iter()
        .filter(|n| n.is_active())
        .map(|n| profile_applied(n, &snapshot.profiles, now))
        .collect()
}

/// Saving a profile with a new config makes the panel push it to every node
/// on the profile, and a node whose config changed restarts xray. A profile
/// saved after xray last started is therefore a push the node did not apply:
/// it keeps the previous config until it is restarted, and the panel shows
/// it as connected all the while. A save that changed nothing this node runs
/// (another node's inbound, only the name) leaves xray running as well, so
/// this warns rather than fails.
fn profile_applied(
    node: &Node,
    profiles: &HashMap<String, Profile>,
    now: DateTime<Utc>,
) -> CheckResult {
    // Allowance for the runner's clock against the panel's, and for the
    // uptime the panel relays being one poll old.
    const SLACK_SECS: i64 = 60;
    let name = node_check(&node.name, "profile applied");
    if node.xray_uptime_secs == 0 {
        return CheckResult::fail(
            name,
            "xray uptime is 0 on a connected node: the core did not start",
        );
    }
    let up = span(node.xray_uptime_secs);
    let Some(uuid) = node.profile_uuid.as_deref() else {
        return CheckResult::warn(
            name,
            format!("xray up {up}; the panel names no profile for this node"),
        );
    };
    let Some(profile) = profiles.get(uuid) else {
        return CheckResult::warn(
            name,
            format!(
                "xray up {up}; profile {uuid} of this node is not among the panel's profiles"
            ),
        );
    };
    let Some(saved) = profile.updated_at else {
        return CheckResult::warn(
            name,
            format!(
                "xray up {up}; the panel does not say when profile '{}' was saved",
                profile.name
            ),
        );
    };
    let since_saved = (now - saved).num_seconds();
    let ago = span(since_saved.max(0).unsigned_abs());
    let restarted_since = i128::from(node.xray_uptime_secs)
        <= i128::from(since_saved) + i128::from(SLACK_SECS);
    if restarted_since {
        CheckResult::ok(
            name,
            format!(
                "xray up {up}, restarted after profile '{}' was saved {ago} ago",
                profile.name
            ),
        )
    } else {
        CheckResult::warn(
            name,
            format!(
                "profile '{}' was saved {ago} ago and xray has run {up} without a restart: if the change reached this node's config, the node still runs the previous one, and restarting the node makes it pull the profile again",
                profile.name
            ),
        )
    }
}

impl PanelChecker {
    /// Load and memory as the agent reports them. Nodes without `system`
    /// are skipped.
    #[allow(clippy::cast_precision_loss)]
    fn host(&self, nodes: &[Node]) -> Vec<CheckResult> {
        nodes
            .iter()
            .filter(|n| n.is_active())
            .filter_map(|n| {
                let s = n.system.as_ref()?;
                let name = node_check(&n.name, "host");
                let load1 = s.load_avg.first().copied().unwrap_or(0.0);
                let cpus = s.cpus.max(1);
                let mem_free_pct = if s.memory_total == 0 {
                    100.0
                } else {
                    s.memory_free as f64 * 100.0 / s.memory_total as f64
                };
                let overloaded = load1 > self.load_warn_factor * f64::from(cpus);
                let short_on_memory =
                    mem_free_pct < f64::from(self.mem_free_warn_pct);
                let problems: Vec<String> = [
                    overloaded
                        .then(|| format!("load {load1:.2} on {cpus} cpu(s)")),
                    short_on_memory
                        .then(|| format!("{mem_free_pct:.0}% memory free")),
                ]
                .into_iter()
                .flatten()
                .collect();
                let summary = format!(
                    "load {load1:.2}/{cpus} cpu, {mem_free_pct:.0}% mem free, up {}d",
                    s.uptime_secs / DAY_SECS
                );
                Some(if problems.is_empty() {
                    CheckResult::ok(name, summary)
                } else {
                    CheckResult::warn(
                        name,
                        format!("{}; {summary}", problems.join(", ")),
                    )
                })
            })
            .collect()
    }

    /// Inbounds that run on a node and serve no channel of the monitoring
    /// user. The panel knows why in each case, and the reasons are not the
    /// same fault: a cascade's receiving end is unreachable by any client and
    /// belongs to no subscription by construction, while an inbound nothing
    /// at all leads to is a node listening on a port for nobody.
    fn monitoring_coverage(&self, snapshot: &Snapshot) -> Vec<CheckResult> {
        let covered: BTreeSet<&str> = snapshot
            .channels
            .iter()
            .map(|c| c.inbound_tag.as_str())
            .collect();
        let resolver = Resolver::new(snapshot);
        let mut seen: BTreeSet<&str> = BTreeSet::new();

        snapshot
            .nodes
            .iter()
            .filter(|n| n.is_enabled())
            .flat_map(|node| {
                node.inbound_tags.iter().map(move |tag| (node, tag))
            })
            .filter(|(_, tag)| {
                !covered.contains(tag.as_str()) && seen.insert(tag.as_str())
            })
            .filter_map(|(node, tag)| {
                let warning = uncovered(snapshot, resolver, node, tag)?;
                Some(self.unless_unmonitored(warning, node, tag))
            })
            .collect()
    }

    /// The warning about an inbound without a channel, or an OK row naming it
    /// when the operator listed it as unmonitored.
    fn unless_unmonitored(
        &self,
        warning: CheckResult,
        node: &Node,
        tag: &str,
    ) -> CheckResult {
        if !self.unmonitored.contains(tag) {
            return warning;
        }
        CheckResult::ok(
            warning.name,
            format!(
                "inbound '{tag}' on node '{}' serves no channel here and is listed as unmonitored",
                node.name
            ),
        )
    }

    /// Every panel-derived check, in report order. `now` is when the panel
    /// was read, against which xray's uptime is placed in time.
    pub fn all(
        &self,
        snapshot: &Snapshot,
        now: DateTime<Utc>,
    ) -> Vec<CheckResult> {
        let nodes = &snapshot.nodes;
        node_status(nodes)
            .into_iter()
            .chain(users_online(nodes))
            .chain(profiles_applied(snapshot, now))
            .chain(self.host(nodes))
            .chain([
                xray_version_drift(nodes),
                remnanode_version_drift(nodes),
                subscription_coverage(snapshot),
            ])
            .chain(self.monitoring_coverage(snapshot))
            .collect()
    }
}

/// A span of seconds as the report states it: whole days, else hours, else
/// minutes.
fn span(secs: u64) -> String {
    const HOUR_SECS: u64 = 3_600;
    const MINUTE_SECS: u64 = 60;
    if secs >= DAY_SECS {
        format!("{}d", secs / DAY_SECS)
    } else if secs >= HOUR_SECS {
        format!("{}h", secs / HOUR_SECS)
    } else {
        format!("{}m", secs / MINUTE_SECS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Channel, HostStats, Served, Unserved, UnservedHost};
    use chrono::{TimeDelta, TimeZone};
    use rstest::rstest;
    use serde_json::json;

    const HOUR: u64 = 3_600;
    const DAY: u64 = 24 * HOUR;

    fn node(
        name: &str,
        disabled: bool,
        connected: bool,
        version: &str,
        tags: &[&str],
    ) -> Node {
        Node {
            name: name.into(),
            address: format!("192.0.2.{}", name.len()),
            profile_uuid: Some("p".into()),
            inbound_tags: tags
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            inbound_ports: vec![443],
            is_disabled: disabled,
            is_connected: connected,
            last_status_message: Some("boom".into()),
            xray_version: Some(version.into()),
            node_version: Some("3.3.2".into()),
            ..Default::default()
        }
    }

    fn snap(
        nodes: Vec<Node>,
        channel_tags: &[&str],
        served: &[&str],
    ) -> Snapshot {
        Snapshot {
            nodes,
            channels: channel_tags
                .iter()
                .map(|t| Channel {
                    remark: format!("ch-{t}"),
                    inbound_tag: (*t).to_string(),
                    profile_uuid: Some("p".into()),
                    address: "edge.example.com".into(),
                    port: 443,
                    ..Default::default()
                })
                .collect(),
            served_remarks: served
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            ..Default::default()
        }
    }

    fn checker() -> PanelChecker {
        PanelChecker {
            load_warn_factor: 2.0,
            mem_free_warn_pct: 10,
            unmonitored: UnmonitoredInbounds::default(),
        }
    }

    /// When the panel was read in these tests.
    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 12, 7, 0, 0).unwrap()
    }

    fn row<'a>(results: &'a [CheckResult], name: &str) -> &'a CheckResult {
        results
            .iter()
            .find(|r| r.name == name)
            .unwrap_or_else(|| panic!("no row {name} in {results:?}"))
    }

    /// One active node on profile `main`, its xray up for `up` seconds and
    /// the profile saved `saved_ago` seconds before the panel was read.
    fn on_profile(up: u64, saved_ago: Option<u64>) -> Snapshot {
        let mut node = active("alpha");
        node.profile_uuid = Some("p".into());
        node.xray_uptime_secs = up;
        let saved = saved_ago.map(|secs| {
            now() - TimeDelta::seconds(i64::try_from(secs).unwrap())
        });
        let profile = Profile {
            uuid: "p".into(),
            name: "main".into(),
            config: json!({}),
            updated_at: saved,
        };
        Snapshot {
            nodes: vec![node],
            profiles: HashMap::from([("p".to_string(), profile)]),
            ..Default::default()
        }
    }

    fn active(name: &str) -> Node {
        Node {
            name: name.into(),
            address: "192.0.2.10".into(),
            is_connected: true,
            users_online: 12,
            xray_uptime_secs: 3 * 86_400,
            ..Default::default()
        }
    }

    #[rstest]
    #[case::disabled(true, true, Severity::Warn)]
    #[case::disconnected(false, false, Severity::Fail)]
    #[case::healthy(false, true, Severity::Ok)]
    fn the_panel_state_decides_the_node_status(
        #[case] disabled: bool,
        #[case] connected: bool,
        #[case] expected: Severity,
    ) {
        let nodes = [node("alpha", disabled, connected, "26.6.27", &["in-a"])];

        let results = node_status(&nodes);

        assert_eq!(results[0].name, "node alpha / panel status");
        assert_eq!(results[0].severity, expected, "{}", results[0].detail);
    }

    #[test]
    fn a_disconnected_node_carries_the_panels_own_message() {
        let nodes = [node("beta", false, false, "26.6.27", &["in-b"])];

        let results = node_status(&nodes);

        assert!(
            results[0].detail.contains("boom"),
            "the panel's own message must reach the report: {}",
            results[0].detail
        );
    }

    /// `node` leaves a "boom" in `last_status_message`, as the panel does: it
    /// sets `isConnecting` without clearing the reason of the attempt before.
    #[test]
    fn a_reconnecting_node_warns_without_repeating_a_stale_reason() {
        let mut reconnecting =
            node("alpha", false, false, "26.6.27", &["in-a"]);
        reconnecting.is_connecting = true;

        let results = node_status(&[reconnecting]);

        assert_eq!(results[0].name, "node alpha / panel status");
        assert_eq!(results[0].severity, Severity::Warn);
        assert_eq!(results[0].detail, "connecting");
    }

    #[test]
    fn subscription_coverage_is_ok_when_the_two_sets_match() {
        let snapshot = snap(vec![], &["in-a", "in-b"], &["ch-in-a", "ch-in-b"]);

        let result = subscription_coverage(&snapshot);

        assert_eq!(result.severity, Severity::Ok);
    }

    #[test]
    fn a_subscription_that_served_nothing_fails_naming_every_channel() {
        let snapshot = snap(vec![], &["in-a", "in-b"], &[]);

        let result = subscription_coverage(&snapshot);

        assert_eq!(result.severity, Severity::Fail);
        assert!(
            result.detail.contains("ch-in-a")
                && result.detail.contains("ch-in-b")
        );
    }

    #[test]
    fn subscription_coverage_names_the_channel_the_subscription_dropped() {
        let snapshot = snap(vec![], &["in-a", "in-b"], &["ch-in-a"]);

        let result = subscription_coverage(&snapshot);

        assert_eq!(result.severity, Severity::Fail);
        assert!(result.detail.contains("ch-in-b"), "{}", result.detail);
        assert!(!result.detail.contains("ch-in-a"), "{}", result.detail);
    }

    /// The counts match — two resolved, two served — but the join is broken.
    #[test]
    fn one_channel_dropped_and_another_duplicated_no_longer_cancels_out() {
        let snapshot = snap(vec![], &["in-a", "in-b"], &["ch-in-a", "ch-in-a"]);

        let result = subscription_coverage(&snapshot);

        assert_eq!(result.severity, Severity::Fail);
        assert!(result.detail.contains("ch-in-b"), "{}", result.detail);
        assert!(result.detail.contains("more than once"), "{}", result.detail);
        // The count is part of the reason: two is a duplicated host, a dozen is
        // a remark template collapsing that many hosts onto one name.
        assert!(
            result.detail.contains("ch-in-a \u{00d7}2"),
            "{}",
            result.detail
        );
    }

    #[test]
    fn a_remark_served_but_never_resolved_also_fails() {
        let snapshot = snap(vec![], &["in-a"], &["ch-in-a", "ch-ghost"]);

        let result = subscription_coverage(&snapshot);

        assert_eq!(result.severity, Severity::Fail);
        assert!(result.detail.contains("ch-ghost"), "{}", result.detail);
    }

    /// The subscription renders such a host inside the auto-select entry, so
    /// expecting an entry of its own would report a gap that is not one.
    #[test]
    fn a_channel_a_balancer_carries_is_not_expected_as_an_entry_of_its_own() {
        let mut snapshot = snap(vec![], &["in-a"], &["ch-in-a"]);
        let mut carried = snapshot.channels[0].clone();
        carried.remark = "ch-private".into();
        carried.served = Served::Candidate(json!({"protocol": "vless"}));
        snapshot.channels.push(carried);

        let result = subscription_coverage(&snapshot);

        assert_eq!(result.severity, Severity::Ok, "{}", result.detail);
    }

    #[test]
    fn the_hwid_stub_fails_coverage_with_the_fix_in_the_detail() {
        let mut snapshot = snap(vec![], &["in-a"], &[]);
        snapshot.hwid_stub = true;

        let result = subscription_coverage(&snapshot);

        assert_eq!(result.severity, Severity::Fail);
        assert!(result.detail.contains("REMNAWAVE_HWID"), "{}", result.detail);
    }

    #[test]
    fn an_inbound_nothing_leads_to_warns() {
        let snapshot = snap(
            vec![node(
                "alpha",
                false,
                true,
                "26.6.27",
                &["in-a", "in-lonely"],
            )],
            &["in-a"],
            &["ch-in-a"],
        );

        let results = checker().monitoring_coverage(&snapshot);

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].name, "inbound in-lonely monitored");
        assert_eq!(results[0].severity, Severity::Warn);
        assert!(
            results[0]
                .detail
                .contains("no host of the panel leads to it"),
            "{}",
            results[0].detail
        );
    }

    fn known(v: &str) -> Reported {
        Reported::Known(v.to_string())
    }

    #[rstest]
    #[case::same("3.4.3", "3.4.3", Severity::Ok, "the latest release")]
    #[case::patch_behind(
        "3.4.1",
        "3.4.3",
        Severity::Ok,
        "running 3.4.1, latest release 3.4.3"
    )]
    #[case::minor_behind(
        "3.3.2",
        "3.4.3",
        Severity::Warn,
        "a minor version behind"
    )]
    #[case::major_behind(
        "3.3.2",
        "4.0.0",
        Severity::Fail,
        "a major version behind"
    )]
    #[case::ahead(
        "3.5.0",
        "3.4.3",
        Severity::Ok,
        "newer than the latest release"
    )]
    // A fork carries its own suffix; it is judged by the release it is built on.
    #[case::fork("3.4.3-fork.1", "3.4.3", Severity::Ok, "running 3.4.3-fork.1")]
    #[case::tagged("v3.4.3", "3.4.3", Severity::Ok, "the latest release")]
    #[case::unparseable("nightly", "3.4.3", Severity::Warn, "not comparable")]
    fn version_table(
        #[case] ours: &str,
        #[case] latest: &str,
        #[case] expected: Severity,
        #[case] mentions: &str,
    ) {
        let result = version(&known(ours), &known(latest));

        assert_eq!(result.name, "panel version");
        assert_eq!(result.severity, expected, "{}", result.detail);
        assert!(result.detail.contains(mentions), "{}", result.detail);
    }

    /// The upstream release is read over the network, and a network that did
    /// not answer is not a panel that is out of date.
    #[test]
    fn an_unreadable_upstream_release_warns_and_still_names_our_version() {
        let result = version(
            &known("3.3.2"),
            &Reported::Failed("403 rate limit exceeded".into()),
        );

        assert_eq!(result.severity, Severity::Warn);
        assert!(
            result.detail.contains("3.3.2")
                && result.detail.contains("rate limit"),
            "{}",
            result.detail
        );
    }

    #[test]
    fn a_lookup_that_was_switched_off_is_not_a_complaint() {
        let result = version(&known("3.3.2"), &Reported::NotRead);

        assert_eq!(result.severity, Severity::Ok);
        assert!(result.detail.contains("not looked up"), "{}", result.detail);
    }

    /// The token may lack the `metadata` scope. That is worth a line, not a
    /// silent green.
    #[test]
    fn a_panel_that_did_not_report_its_version_warns() {
        let result = version(&Reported::Failed("403".into()), &known("3.4.3"));

        assert_eq!(result.severity, Severity::Warn);
        assert!(result.detail.contains("403"), "{}", result.detail);
    }

    /// The switch an administrator threw, as opposed to an inbound no host
    /// was ever made for: the report names the host so the choice is visible.
    #[test]
    fn an_inbound_whose_only_host_is_disabled_names_it() {
        let mut snapshot = snap(
            vec![node("alpha", false, true, "26.6.27", &["in-off"])],
            &[],
            &[],
        );
        snapshot.unserved = vec![UnservedHost {
            remark: "Анти-БПЛА-1".into(),
            inbound_tag: "in-off".into(),
            why: Unserved::Disabled,
        }];

        let results = checker().monitoring_coverage(&snapshot);

        assert_eq!(results.len(), 1);
        assert!(
            results[0].detail.contains("Анти-БПЛА-1")
                && results[0].detail.contains("disabled"),
            "{}",
            results[0].detail
        );
    }

    /// The receiving end of a cascade. No host points at it and none can:
    /// traffic arrives from the node before it, not from a client.
    #[test]
    fn an_inbound_a_cascade_routes_into_is_not_reported() {
        let mut snapshot = snap(
            vec![
                node("alpha", false, true, "26.6.27", &["in-a"]),
                node("beta", false, true, "26.6.27", &["in-bridge"]),
            ],
            &["in-a"],
            &["ch-in-a"],
        );
        snapshot.nodes[1].profile_uuid = Some("p-exit".into());
        snapshot.profiles = HashMap::from([
            (
                "p".to_string(),
                Profile {
                    updated_at: None,
                    uuid: "p".into(),
                    name: "gateway".into(),
                    config: json!({
                        "inbounds": [{"tag": "in-a", "port": 443}],
                        "outbounds": [{"tag": "to-beta", "protocol": "vless",
                            "settings": {"vnext": [{"address": snapshot.nodes[1].address, "port": 8443}]}}]
                    }),
                },
            ),
            (
                "p-exit".to_string(),
                Profile {
                    updated_at: None,
                    uuid: "p-exit".into(),
                    name: "exit".into(),
                    config: json!({
                        "inbounds": [{"tag": "in-bridge", "port": 8443}],
                        "outbounds": [{"tag": "direct", "protocol": "freedom"}]
                    }),
                },
            ),
        ]);

        let results = checker().monitoring_coverage(&snapshot);

        assert!(results.is_empty(), "{results:?}");
    }

    /// The host exists and works; the panel simply never renders it in this
    /// subscription type, so the channel is checked by nothing here. Naming
    /// the host is what makes that actionable.
    #[test]
    fn an_inbound_whose_host_is_kept_out_of_this_subscription_names_it() {
        let mut snapshot = snap(
            vec![node("alpha", false, true, "26.6.27", &["in-private"])],
            &[],
            &[],
        );
        snapshot.unserved = vec![UnservedHost {
            remark: "Россия-1".into(),
            inbound_tag: "in-private".into(),
            why: Unserved::ExcludedFromType,
        }];

        let results = checker().monitoring_coverage(&snapshot);

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].severity, Severity::Warn);
        assert!(
            results[0].detail.contains("Россия-1"),
            "{}",
            results[0].detail
        );
    }

    #[test]
    fn disabled_nodes_do_not_produce_coverage_warnings() {
        let snapshot = snap(
            vec![node("alpha", true, true, "26.6.27", &["in-lonely"])],
            &[],
            &[],
        );

        let results = checker().monitoring_coverage(&snapshot);

        assert_eq!(results, Vec::<CheckResult>::new());
    }

    #[test]
    fn one_xray_version_across_the_fleet_is_no_drift() {
        let nodes = [
            node("alpha", false, true, "26.6.27", &[]),
            node("beta", false, true, "26.6.27", &[]),
        ];

        let result = xray_version_drift(&nodes);

        assert_eq!(result.severity, Severity::Ok);
    }

    #[test]
    fn xray_version_drift_names_both_versions() {
        let nodes = [
            node("alpha", false, true, "26.6.27", &[]),
            node("beta", false, true, "26.3.27", &[]),
        ];

        let result = xray_version_drift(&nodes);

        assert_eq!(result.severity, Severity::Warn);
        assert!(
            result.detail.contains("26.3.27")
                && result.detail.contains("26.6.27")
        );
    }

    #[test]
    fn remnanode_version_drift_reads_the_agent_version() {
        let mut alpha = node("alpha", false, true, "26.6.27", &[]);
        let mut beta = node("beta", false, true, "26.6.27", &[]);
        alpha.node_version = Some("3.3.2".into());
        beta.node_version = Some("3.2.3".into());

        let result = remnanode_version_drift(&[alpha, beta]);

        assert_eq!(result.name, "remnanode version drift");
        assert_eq!(result.severity, Severity::Warn);
        assert!(
            result.detail.contains("3.2.3") && result.detail.contains("3.3.2"),
            "{}",
            result.detail
        );
    }

    #[rstest]
    #[case::connected_with_users(false, true, 12, Some(Severity::Ok))]
    #[case::connected_with_nobody(false, true, 0, Some(Severity::Warn))]
    #[case::disconnected_is_skipped(false, false, 0, None)]
    #[case::disabled_is_skipped(true, true, 0, None)]
    fn users_online_judges_only_active_nodes(
        #[case] disabled: bool,
        #[case] connected: bool,
        #[case] online: u64,
        #[case] expected: Option<Severity>,
    ) {
        let mut node = active("alpha");
        node.is_disabled = disabled;
        node.is_connected = connected;
        node.users_online = online;

        let results = users_online(&[node]);

        assert_eq!(results.first().map(|r| r.severity), expected);
        if let Some(result) = results.first() {
            assert_eq!(result.name, "node alpha / users online");
        }
    }

    /// A month without a profile change is no fault: only a save the node
    /// did not restart for is.
    #[rstest]
    #[case::restarted_after_the_save(3 * DAY, Some(30 * DAY), Severity::Ok)]
    #[case::saved_after_the_start(5 * DAY, Some(2 * HOUR), Severity::Warn)]
    #[case::started_within_the_clock_slack(HOUR + 30, Some(HOUR), Severity::Ok)]
    #[case::started_past_the_clock_slack(HOUR + 90, Some(HOUR), Severity::Warn)]
    #[case::core_never_started(0, Some(DAY), Severity::Fail)]
    #[case::save_time_not_reported(3 * DAY, None, Severity::Warn)]
    fn a_profile_saved_after_xray_started_warns(
        #[case] up: u64,
        #[case] saved_ago: Option<u64>,
        #[case] expected: Severity,
    ) {
        let snapshot = on_profile(up, saved_ago);
        let sut = checker();

        let results = sut.all(&snapshot, now());

        let result = row(&results, "node alpha / profile applied");
        assert_eq!(result.severity, expected, "{}", result.detail);
    }

    #[test]
    fn a_missed_save_names_the_profile_and_the_restart() {
        let snapshot = on_profile(5 * DAY, Some(2 * HOUR));
        let sut = checker();

        let results = sut.all(&snapshot, now());

        assert_eq!(
            row(&results, "node alpha / profile applied").detail,
            "profile 'main' was saved 2h ago and xray has run 5d without a restart: if the change reached this node's config, the node still runs the previous one, and restarting the node makes it pull the profile again"
        );
    }

    #[test]
    fn a_node_on_a_profile_the_panel_did_not_list_warns() {
        let mut snapshot = on_profile(3 * DAY, Some(30 * DAY));
        snapshot.nodes[0].profile_uuid = Some("gone".into());
        let sut = checker();

        let results = sut.all(&snapshot, now());

        let result = row(&results, "node alpha / profile applied");
        assert_eq!(result.severity, Severity::Warn);
        assert_eq!(
            result.detail,
            "xray up 3d; profile gone of this node is not among the panel's profiles"
        );
    }

    #[test]
    fn an_inbound_listed_as_unmonitored_is_named_in_an_ok_row() {
        let snapshot = snap(
            vec![node(
                "alpha",
                false,
                true,
                "26.6.27",
                &["in-a", "in-private"],
            )],
            &["in-a"],
            &["ch-in-a"],
        );
        let sut = PanelChecker {
            unmonitored: "in-private".parse().unwrap(),
            ..checker()
        };

        let results = sut.all(&snapshot, now());

        let result = row(&results, "inbound in-private monitored");
        assert_eq!(result.severity, Severity::Ok);
        assert_eq!(
            result.detail,
            "inbound 'in-private' on node 'alpha' serves no channel here and is listed as unmonitored"
        );
    }

    #[rstest]
    #[case::nothing("", &[])]
    #[case::spaces_and_a_trailing_comma(" in-a , in-b ,", &["in-a", "in-b"])]
    fn unmonitored_inbounds_are_tags_separated_by_commas(
        #[case] text: &str,
        #[case] tags: &[&str],
    ) {
        let parsed = text.parse::<UnmonitoredInbounds>();

        let expected =
            UnmonitoredInbounds(tags.iter().map(ToString::to_string).collect());
        assert_eq!(parsed, Ok(expected));
    }

    #[test]
    fn an_inbound_listed_twice_is_refused() {
        let parsed = "in-a, in-b, in-a".parse::<UnmonitoredInbounds>();

        assert_eq!(parsed, Err(RepeatedInbound("in-a".into())));
    }

    #[rstest]
    #[case::calm(0.5, 2, 50, Severity::Ok)]
    #[case::overloaded(5.0, 2, 50, Severity::Warn)]
    #[case::out_of_memory(0.5, 2, 5, Severity::Warn)]
    fn host_warns_on_load_or_memory(
        #[case] load1: f64,
        #[case] cpus: u32,
        #[case] mem_free_pct: u64,
        #[case] expected: Severity,
    ) {
        let mut node = active("alpha");
        node.system = Some(HostStats {
            cpus,
            memory_total: 1_000,
            memory_free: mem_free_pct * 10,
            load_avg: vec![load1, load1, load1],
            uptime_secs: 40 * 86_400,
        });
        let sut = checker();

        let results = sut.host(&[node]);

        assert_eq!(results[0].name, "node alpha / host");
        assert_eq!(results[0].severity, expected, "{}", results[0].detail);
        assert!(results[0].detail.contains("40d"), "{}", results[0].detail);
    }

    #[test]
    fn a_node_without_system_stats_has_no_host_result() {
        let nodes = [active("alpha")];
        let sut = checker();

        let results = sut.host(&nodes);

        assert_eq!(results, Vec::<CheckResult>::new());
    }

    #[test]
    fn all_runs_every_panel_family_in_report_order() {
        let snapshot = snap(vec![active("alpha")], &["in-a"], &["ch-in-a"]);
        let sut = checker();

        let results = sut.all(&snapshot, now());

        let names: Vec<String> = results.into_iter().map(|r| r.name).collect();
        assert_eq!(
            names,
            vec![
                "node alpha / panel status",
                "node alpha / users online",
                "node alpha / profile applied",
                "xray version drift",
                "remnanode version drift",
                "subscription coverage",
            ]
        );
    }
}
