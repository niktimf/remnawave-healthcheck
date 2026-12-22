//! Turning collected facts into verdicts. Nothing here opens a socket: the
//! whole module is a function of the snapshot and what the families gathered.

use chrono::{DateTime, Utc};
use remnawave_healthcheck_core::checks::channel::{self, Liveness, Target};
use remnawave_healthcheck_core::checks::edge::{
    EdgeLookup, EdgeName, ExpectedEdges,
};
use remnawave_healthcheck_core::checks::geo::GeoChecker;
use remnawave_healthcheck_core::checks::panel::{
    self as panel_checks, PanelChecker,
};
use remnawave_healthcheck_core::checks::services::{self, ExitServices};
use remnawave_healthcheck_core::checks::ssh::{self, SshChecker};
use remnawave_healthcheck_core::checks::tls;
use remnawave_healthcheck_core::checks::usage::{UsageChecker, UsageOutcome};
use remnawave_healthcheck_core::checks::youtube::{self, ExpectedYoutube};
use remnawave_healthcheck_core::model::{
    CheckResult, GeoOutcome, ProbeOutcome, Reported, Snapshot, SshOutcome,
    TlsFacts, XhttpFacts,
};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

/// Facts of every family, keyed so `judge` can pair them with the snapshot.
pub struct Collected {
    pub geo: HashMap<String, GeoOutcome>,
    pub ssh: SshStage,
    pub tls: Vec<(String, TlsFacts)>,
    /// What each configured edge name resolved to.
    pub edge: Vec<(EdgeName, EdgeLookup)>,
    pub xhttp: Vec<(usize, XhttpFacts)>,
    pub probes: ProbeStage,
    /// The newest stable panel release upstream, when it was looked up.
    pub upstream: Reported,
    /// What the services stage found per exit, by node name. Empty when no
    /// tunnel ran, since then no exit can be shown reachable.
    pub services: Vec<(String, ExitServices)>,
    /// The panel's per-day traffic and users, or why it was not read.
    pub usage: UsageOutcome,
}

/// Why a family produced nothing is worth a line in the report, so the stages
/// it can end in are spelled out rather than collapsed into an empty map.
pub enum SshStage {
    Skipped,
    SetupFailed(String),
    Done(HashMap<String, SshOutcome>),
}

impl SshStage {
    /// What each node's run produced, when the family got to run at all.
    fn reached(&self) -> Option<&HashMap<String, SshOutcome>> {
        match self {
            Self::Done(reached) => Some(reached),
            Self::Skipped | Self::SetupFailed(_) => None,
        }
    }
}

pub enum ProbeStage {
    Skipped,
    SetupFailed(String),
    Done(Vec<(usize, ProbeResult)>),
}

pub enum ProbeResult {
    Decided(CheckResult),
    Probed {
        expect: String,
        outcome: ProbeOutcome,
    },
}

/// The address a completed geocheck saw the node leave from. A job that never
/// completed contributes nothing rather than an absent address.
fn done_egress(outcome: &GeoOutcome) -> Option<IpAddr> {
    match outcome {
        GeoOutcome::Done(facts) => facts.egress,
        GeoOutcome::Failed(_) => None,
    }
}

/// Everything needed to turn facts into verdicts, and nothing else. `Config`
/// carries two dozen settings — panel URL, tokens, timeouts, Telegram — of
/// which exactly these decide a verdict.
#[derive(Debug, Clone)]
pub struct Judge {
    pub panel: PanelChecker,
    pub geo: GeoChecker,
    pub ssh: SshChecker,
    pub usage: UsageChecker,
    pub cert_warn_days: u32,
    pub expected_youtube: ExpectedYoutube,
    /// The addresses each CDN channel's edge name is known to resolve to.
    pub expected_edge: ExpectedEdges,
    /// Named in the one row that stands in for the channels when the
    /// download target answered none of them.
    pub download_url: reqwest::Url,
}

impl Judge {
    /// Pure: pair the snapshot with the collected facts.
    pub fn verdicts(
        &self,
        snapshot: &Snapshot,
        now: DateTime<Utc>,
        c: Collected,
    ) -> Vec<CheckResult> {
        let egress = egress_by_node(snapshot, &c.geo);
        let mut results = self.panel.all(snapshot, now);
        results
            .push(panel_checks::version(&snapshot.panel_version, &c.upstream));
        results.extend(ssh_setup(&c.ssh));
        results.extend(self.per_node(snapshot, now, &c));
        results.extend(self.usage.all(snapshot, now.date_naive(), &c.usage));
        results.extend(c.tls.iter().map(|(host, facts)| {
            tls::check(host, facts, now, self.cert_warn_days)
        }));
        results.extend(
            c.edge
                .iter()
                .map(|(name, lookup)| self.expected_edge.check(name, lookup)),
        );
        results.extend(c.xhttp.iter().map(|(idx, facts)| {
            channel::xhttp(&snapshot.channels[*idx], facts)
        }));
        results.extend(channels(
            snapshot,
            c.probes,
            &egress,
            &self.download_url,
        ));
        for (exit, outcome) in &c.services {
            let expected = self.expected_youtube.get(exit);
            results.push(services::verdict(exit, expected, outcome));
            results.push(youtube::verdict(exit, expected, outcome));
        }
        results
    }

    /// What geocheck and ssh found on each enabled node, in node order.
    fn per_node(
        &self,
        snapshot: &Snapshot,
        now: DateTime<Utc>,
        c: &Collected,
    ) -> Vec<CheckResult> {
        let reached = c.ssh.reached();
        let mut out = Vec::new();
        for node in snapshot.nodes.iter().filter(|n| n.is_enabled()) {
            if let Some(outcome) = c.geo.get(&node.name) {
                out.extend(self.geo.check_node(node, outcome));
            }
            let outcome = reached.and_then(|r| r.get(&node.name));
            if let Some(outcome) = outcome {
                out.extend(self.ssh.check_node(node, outcome, now));
            }
            if let Some(SshOutcome::Reached(facts)) = outcome {
                out.extend(facts.dns.check(node, &snapshot.resolved));
            }
        }
        out
    }
}

/// A family that could not start is one result, not a silence.
fn ssh_setup(stage: &SshStage) -> Option<CheckResult> {
    match stage {
        SshStage::SetupFailed(detail) => {
            Some(ssh::setup_failed(detail.as_str()))
        }
        SshStage::Skipped | SshStage::Done(_) => None,
    }
}

/// One verdict per channel: what the tunnel did, or why none was run — then
/// the download target when it answered no channel, then one per selector,
/// which has no tunnel of its own and is judged by the candidates it routes
/// through.
fn channels(
    snapshot: &Snapshot,
    probes: ProbeStage,
    egress: &HashMap<&str, IpAddr>,
    download_url: &reqwest::Url,
) -> Vec<CheckResult> {
    let alive = alive_channels(&probes);
    let liveness = alive.as_ref().map_or(Liveness::NotRun, Liveness::Alive);
    let target = download_target(&probes, egress);
    let selectors = snapshot
        .channels
        .iter()
        .filter(|c| c.served.is_selector())
        .map(|c| channel::selector(c, snapshot, liveness));
    let tunnels = match probes {
        ProbeStage::Skipped => Vec::new(),
        ProbeStage::SetupFailed(detail) => vec![channel::setup_failed(detail)],
        ProbeStage::Done(list) => list
            .into_iter()
            .map(|(idx, result)| {
                channel_verdict(snapshot, idx, result, egress, &target)
            })
            .collect(),
    };
    tunnels
        .into_iter()
        .chain(target.verdict(download_url.as_str()))
        .chain(selectors)
        .collect()
}

/// Where each probed channel's tunnel came out, by channel index. `None` when
/// no tunnel ran at all.
pub(crate) fn tunnel_exits(
    probes: &ProbeStage,
) -> Option<HashMap<usize, IpAddr>> {
    let ProbeStage::Done(list) = probes else {
        return None;
    };
    Some(
        list.iter()
            .filter_map(|(idx, result)| match result {
                ProbeResult::Probed { outcome, .. } => {
                    Some((*idx, outcome.exit_ip?))
                }
                ProbeResult::Decided(_) => None,
            })
            .collect(),
    )
}

/// The channels whose tunnel came out somewhere. `None` when no tunnel ran at
/// all: a balancer is then judged by its size alone rather than declared dead.
fn alive_channels(probes: &ProbeStage) -> Option<HashSet<usize>> {
    tunnel_exits(probes).map(|exits| exits.into_keys().collect())
}

/// The download target, judged over the channels whose exit was right:
/// only their downloads could have reached it.
fn download_target(
    probes: &ProbeStage,
    egress: &HashMap<&str, IpAddr>,
) -> Target {
    let ProbeStage::Done(list) = probes else {
        return Target::Answering;
    };
    Target::of(list.iter().flat_map(|(_, result)| match result {
        ProbeResult::Probed { expect, outcome }
            if outcome.exit_ip.is_some()
                && outcome.exit_ip == egress.get(expect.as_str()).copied() =>
        {
            outcome.downloads.as_slice()
        }
        ProbeResult::Probed { .. } | ProbeResult::Decided(_) => &[],
    }))
}

/// The exit a tunnel came out of, against the egress its expected node was
/// seen at.
fn channel_verdict(
    snapshot: &Snapshot,
    idx: usize,
    result: ProbeResult,
    egress: &HashMap<&str, IpAddr>,
    target: &Target,
) -> CheckResult {
    match result {
        ProbeResult::Decided(decided) => decided,
        ProbeResult::Probed { expect, outcome } => {
            let node = snapshot
                .nodes
                .iter()
                .find(|n| n.name == expect)
                .expect("the expected exit came out of this snapshot");
            let want = egress.get(expect.as_str()).copied();
            channel::classify(
                &snapshot.channels[idx],
                node,
                want,
                &outcome,
                target,
            )
        }
    }
}

/// The address each enabled node's completed geocheck saw it leave from. A job
/// that never completed contributes nothing rather than an absent address.
pub(crate) fn egress_by_node<'a>(
    snapshot: &'a Snapshot,
    geo: &HashMap<String, GeoOutcome>,
) -> HashMap<&'a str, IpAddr> {
    snapshot
        .nodes
        .iter()
        .filter(|n| n.is_enabled())
        .filter_map(|n| {
            let ip = done_egress(geo.get(&n.name)?)?;
            Some((n.name.as_str(), ip))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{by_name, judge, snapshot};
    use remnawave_healthcheck_core::checks::usage::UsageOutcome;
    use remnawave_healthcheck_core::model::{
        Download, GeoFacts, HostFacts, Served, Severity, parse_ip,
    };
    use remnawave_healthcheck_core::report::{Outcome, Report};
    use serde_json::json;

    fn healthy_ssh() -> SshOutcome {
        SshOutcome::Reached(Box::new(HostFacts {
            docker_ps: "remnanode\trunning\n".into(),
            listening: "LISTEN 0 4096 0.0.0.0:443 0.0.0.0:*\n".into(),
            cert: Some("notAfter=Nov 20 10:00:00 2036 GMT\n".into()),
            renewal: "PORT80=open\n".into(),
            ..Default::default()
        }))
    }

    /// A geocheck that completed, in the shape the panel stores it.
    fn healthy_geo() -> GeoOutcome {
        GeoOutcome::Done(GeoFacts {
            egress: parse_ip("192.0.2.20"),
            report: json!({"schema": 1, "identity": {"ipv4": "192.0.2.20"}}),
        })
    }

    fn probed(exit: &str) -> ProbeStage {
        ProbeStage::Done(vec![(
            0,
            ProbeResult::Probed {
                expect: "beta".into(),
                outcome: ProbeOutcome {
                    exit_ip: parse_ip(exit),
                    stderr_tail: String::new(),
                    downloads: Vec::new(),
                },
            },
        )])
    }

    #[test]
    fn every_family_is_paired_with_the_snapshot() {
        let s = snapshot();
        let now = Utc::now();
        let collected = Collected {
            geo: HashMap::from([("beta".to_string(), healthy_geo())]),
            ssh: SshStage::Done(HashMap::from([(
                "beta".to_string(),
                healthy_ssh(),
            )])),
            edge: vec![],
            tls: vec![(
                "panel.example.com".into(),
                TlsFacts {
                    not_after: Some(now + chrono::Duration::days(60)),
                    error: None,
                },
            )],
            xhttp: vec![(
                0,
                XhttpFacts {
                    without_slash: Ok(400),
                    with_slash: Ok(400),
                },
            )],
            probes: probed("192.0.2.20"),
            upstream: Reported::NotRead,
            usage: UsageOutcome::Disabled,
            services: Vec::new(),
        };
        let sut = judge();

        let results = sut.verdicts(&s, now, collected);

        for name in [
            "node beta / panel status",
            "node beta / users online",
            "node beta / egress address",
            "node beta / containers",
            "tls panel.example.com",
            "channel beta direct (beta.example.com:443) / xhttp path",
            "channel beta direct (beta.example.com:443)",
        ] {
            let result = by_name(&results, name);
            assert_eq!(
                result.severity,
                Severity::Ok,
                "{name}: {}",
                result.detail
            );
        }
        let report = Report::of(&results);
        assert_eq!(report.overall(), Severity::Ok, "{}", report.table());
    }

    #[test]
    fn a_setup_failure_and_an_unreachable_host_degrade_without_hiding_the_rest()
    {
        let s = snapshot();
        let collected = Collected {
            geo: HashMap::from([(
                "beta".to_string(),
                GeoOutcome::Failed("timeout".into()),
            )]),
            ssh: SshStage::Done(HashMap::from([(
                "beta".to_string(),
                SshOutcome::Unreachable("Connection refused".into()),
            )])),
            edge: vec![],
            tls: vec![],
            xhttp: vec![],
            probes: ProbeStage::SetupFailed("obtaining xray: boom".into()),
            upstream: Reported::NotRead,
            usage: UsageOutcome::Disabled,
            services: Vec::new(),
        };
        let sut = judge();

        let results = sut.verdicts(&s, Utc::now(), collected);

        assert_eq!(
            by_name(&results, "node beta / geocheck").severity,
            Severity::Warn
        );
        assert_eq!(
            by_name(&results, "node beta / ssh").severity,
            Severity::Warn
        );
        assert_eq!(
            by_name(&results, "channels setup").severity,
            Severity::Fail
        );
        assert!(results.iter().all(|r| r.name != "node beta / containers"));
        assert_eq!(Report::of(&results).outcome(), Outcome::Failed);
    }

    /// A local misconfiguration must not make a whole family disappear: the
    /// run was asked for node-side checks and produced none.
    #[test]
    fn an_ssh_setup_failure_is_reported_rather_than_dropped() {
        let s = snapshot();
        let collected = Collected {
            geo: HashMap::new(),
            ssh: SshStage::SetupFailed(
                "writing the key file: permission denied".into(),
            ),
            edge: vec![],
            tls: vec![],
            xhttp: vec![],
            probes: ProbeStage::Skipped,
            upstream: Reported::NotRead,
            usage: UsageOutcome::Disabled,
            services: Vec::new(),
        };
        let sut = judge();

        let results = sut.verdicts(&s, Utc::now(), collected);

        let setup = by_name(&results, "ssh setup");
        assert_eq!(setup.severity, Severity::Fail);
        assert!(setup.detail.contains("permission denied"), "{}", setup.detail);
    }

    /// The version line is one of the run's verdicts, not a log note: a panel
    /// a major version behind fails the run.
    #[test]
    fn the_panel_version_is_judged_against_the_newest_release() {
        let s = snapshot();
        let collected = Collected {
            geo: HashMap::new(),
            ssh: SshStage::Skipped,
            edge: vec![],
            tls: vec![],
            xhttp: vec![],
            probes: ProbeStage::Skipped,
            upstream: Reported::Known("3.4.3".into()),
            usage: UsageOutcome::Disabled,
            services: Vec::new(),
        };
        let sut = judge();

        let results = sut.verdicts(&s, Utc::now(), collected);

        let version = by_name(&results, "panel version");
        assert_eq!(version.severity, Severity::Warn, "{}", version.detail);
        assert!(
            version.detail.contains("3.3.2")
                && version.detail.contains("3.4.3"),
            "{}",
            version.detail
        );
    }

    /// The auto-select entry: no tunnel of its own, one verdict about the
    /// candidates it routes through.
    #[test]
    fn a_selector_is_judged_by_the_candidates_that_are_live() {
        let mut s = snapshot();
        let mut auto = s.channels[0].clone();
        auto.remark = "auto".into();
        auto.address = "auto.wifi.host.com".into();
        auto.port = 1234;
        auto.served = Served::Selector(vec![
            json!({"tag": "cand-1", "protocol": "vless"}),
        ]);
        s.channels.push(auto);
        let collected = Collected {
            geo: HashMap::new(),
            ssh: SshStage::Skipped,
            edge: vec![],
            tls: vec![],
            xhttp: vec![],
            probes: probed("192.0.2.20"),
            upstream: Reported::NotRead,
            usage: UsageOutcome::Disabled,
            services: Vec::new(),
        };
        let sut = judge();

        let results = sut.verdicts(&s, Utc::now(), collected);

        let balancer = by_name(
            &results,
            "channel auto (auto.wifi.host.com:1234) / balancer",
        );
        assert_eq!(balancer.severity, Severity::Warn, "{}", balancer.detail);
        assert!(
            balancer.detail.contains("only one live candidate"),
            "{}",
            balancer.detail
        );
        assert!(
            !results
                .iter()
                .any(|r| r.name == "channel auto (auto.wifi.host.com:1234)"),
            "a selector has no tunnel verdict of its own"
        );
    }

    /// The services stage's findings are verdicts like any other: a refusal
    /// through the exit fails the run.
    #[test]
    fn a_service_refused_through_an_exit_fails_the_run() {
        use remnawave_healthcheck_core::checks::services::{
            Access, Answers, Service,
        };
        use remnawave_healthcheck_core::checks::youtube::Country;
        let s = snapshot();
        let collected = Collected {
            geo: HashMap::new(),
            ssh: SshStage::Skipped,
            edge: vec![],
            tls: vec![],
            xhttp: vec![],
            probes: ProbeStage::Skipped,
            upstream: Reported::NotRead,
            usage: UsageOutcome::Disabled,
            services: vec![(
                "beta".to_string(),
                ExitServices::Checked {
                    via: "beta direct".into(),
                    answers: Answers {
                        services: vec![(
                            Service::Gemini,
                            Access::Blocked {
                                region: Some("RUS".into()),
                            },
                        )],
                        youtube: Country::Seen("DE".parse().unwrap()),
                    },
                },
            )],
        };
        let sut = judge();

        let results = sut.verdicts(&s, Utc::now(), collected);

        let row = by_name(&results, "node beta / services");
        assert_eq!(row.severity, Severity::Fail);
        assert_eq!(row.detail, "blocked: gemini (RUS)");
        assert_eq!(Report::of(&results).outcome(), Outcome::Failed);
    }

    /// An exit kept in RU for YouTube: the country row confirms it, and the
    /// Premium refusal that follows from it does not fail the run.
    #[test]
    fn an_exit_expected_in_ru_reports_the_country_and_passes_premium() {
        use crate::config::Config;
        use crate::test_util::args;
        use remnawave_healthcheck_core::checks::services::{
            Access, Answers, Service,
        };
        use remnawave_healthcheck_core::checks::youtube::{
            Country, CountryCode,
        };
        let s = snapshot();
        let collected = Collected {
            geo: HashMap::new(),
            ssh: SshStage::Skipped,
            edge: vec![],
            tls: vec![],
            xhttp: vec![],
            probes: ProbeStage::Skipped,
            upstream: Reported::NotRead,
            usage: UsageOutcome::Disabled,
            services: vec![(
                "beta".to_string(),
                ExitServices::Checked {
                    via: "beta direct".into(),
                    answers: Answers {
                        services: vec![(
                            Service::YoutubePremium,
                            Access::Blocked { region: None },
                        )],
                        youtube: Country::Seen(CountryCode::RU),
                    },
                },
            )],
        };
        let sut = Config::from_args(args(&["--expected-youtube", "beta=RU"]))
            .unwrap()
            .judge;

        let results = sut.verdicts(&s, Utc::now(), collected);

        let country = by_name(&results, "node beta / youtube country");
        assert_eq!(
            (country.severity, country.detail.as_str()),
            (Severity::Ok, "YouTube sees RU (expected)")
        );
        assert_eq!(
            by_name(&results, "node beta / services").severity,
            Severity::Ok
        );
        assert_eq!(Report::of(&results).outcome(), Outcome::Ok);
    }

    /// Two channels out at the right exit, each with its own downloads.
    fn two_downloads(
        first: Vec<Download>,
        second: Vec<Download>,
    ) -> (Snapshot, Collected) {
        let mut s = snapshot();
        let mut second_channel = s.channels[0].clone();
        second_channel.remark = "beta backup".into();
        s.channels.push(second_channel);
        let probed = |downloads| ProbeResult::Probed {
            expect: "beta".into(),
            outcome: ProbeOutcome {
                exit_ip: parse_ip("192.0.2.20"),
                stderr_tail: String::new(),
                downloads,
            },
        };
        let collected = Collected {
            geo: HashMap::from([("beta".to_string(), healthy_geo())]),
            ssh: SshStage::Skipped,
            edge: vec![],
            tls: vec![],
            xhttp: vec![],
            probes: ProbeStage::Done(vec![
                (0, probed(first)),
                (1, probed(second)),
            ]),
            upstream: Reported::NotRead,
            usage: UsageOutcome::Disabled,
            services: Vec::new(),
        };
        (s, collected)
    }

    /// A target that answered nobody is one finding about the target, not
    /// one per channel.
    #[test]
    fn a_target_no_channel_could_download_is_one_row() {
        let (s, collected) = two_downloads(
            vec![Download::Failed("HTTP 503".into())],
            vec![Download::Failed("HTTP 503".into())],
        );
        let sut = judge();

        let results = sut.verdicts(&s, Utc::now(), collected);

        let target = by_name(&results, "download target");
        assert_eq!(
            (target.severity, target.detail.as_str()),
            (
                Severity::Warn,
                "https://speed.cloudflare.com/__down?bytes=1048576 answered no channel: HTTP 503"
            )
        );
        assert_eq!(
            by_name(&results, "channel beta backup (beta.example.com:443)")
                .severity,
            Severity::Ok
        );
    }

    /// The target answered one channel, so the other channel's failure is
    /// that channel's own.
    #[test]
    fn a_target_that_answered_some_channels_leaves_the_failure_on_its_channel()
    {
        let (s, collected) = two_downloads(
            vec![Download::Complete {
                bytes: 1_048_576,
                elapsed: std::time::Duration::from_secs(2),
            }],
            vec![Download::Failed("connection reset".into())],
        );
        let sut = judge();

        let results = sut.verdicts(&s, Utc::now(), collected);

        assert!(results.iter().all(|r| r.name != "download target"));
        let failed =
            by_name(&results, "channel beta backup (beta.example.com:443)");
        assert_eq!(
            (failed.severity, failed.detail.as_str()),
            (Severity::Warn, "exit ok, download failed: connection reset")
        );
    }

    /// Any one download that got through, even a later attempt of a channel
    /// whose first one failed, is proof the target answers.
    #[test]
    fn a_target_that_answered_a_later_attempt_is_answering() {
        let (s, collected) = two_downloads(
            vec![
                Download::Failed("HTTP 503".into()),
                Download::Complete {
                    bytes: 1_048_576,
                    elapsed: std::time::Duration::from_secs(2),
                },
            ],
            vec![Download::Failed("HTTP 503".into())],
        );
        let sut = judge();

        let results = sut.verdicts(&s, Utc::now(), collected);

        assert!(results.iter().all(|r| r.name != "download target"));
        let failed =
            by_name(&results, "channel beta backup (beta.example.com:443)");
        assert_eq!(
            (failed.severity, failed.detail.as_str()),
            (Severity::Warn, "exit ok, download failed: HTTP 503")
        );
    }

    /// A channel that came out at the wrong exit says nothing about the
    /// target: only a channel at the right exit could have reached it.
    #[test]
    fn a_failed_download_behind_a_wrong_exit_does_not_condemn_the_target() {
        let (s, mut collected) = two_downloads(
            vec![Download::Failed("HTTP 503".into())],
            vec![Download::Failed("HTTP 503".into())],
        );
        let ProbeStage::Done(list) = &mut collected.probes else {
            unreachable!()
        };
        for (_, result) in list {
            let ProbeResult::Probed { outcome, .. } = result else {
                unreachable!()
            };
            outcome.exit_ip = parse_ip("192.0.2.99");
        }
        let sut = judge();

        let results = sut.verdicts(&s, Utc::now(), collected);

        assert!(results.iter().all(|r| r.name != "download target"));
    }

    /// A token without the history scopes costs one warning: the nodes get
    /// no trend rows and the run is not failed.
    #[test]
    fn an_unread_usage_history_is_one_warning_in_place_of_the_trends() {
        let s = snapshot();
        let collected = Collected {
            geo: HashMap::new(),
            ssh: SshStage::Skipped,
            edge: vec![],
            tls: vec![],
            xhttp: vec![],
            probes: ProbeStage::Skipped,
            upstream: Reported::NotRead,
            usage: UsageOutcome::Failed(
                "GET /api/bandwidth-stats/nodes returned 403 Forbidden".into(),
            ),
            services: Vec::new(),
        };
        let sut = judge();

        let results = sut.verdicts(&s, Utc::now(), collected);

        let history = by_name(&results, "panel usage history");
        assert_eq!(
            (history.severity, history.detail.as_str()),
            (
                Severity::Warn,
                "not read: GET /api/bandwidth-stats/nodes returned 403 Forbidden"
            )
        );
        assert!(results.iter().all(|r| !r.name.ends_with("/ usage trend")));
        assert_eq!(Report::of(&results).outcome(), Outcome::Ok);
    }

    /// An edge that moved is a warning in the report, and it does not fail
    /// the run: the channel may still work, the operator has to look.
    #[test]
    fn an_edge_on_a_new_address_is_a_warning_in_the_report() {
        let s = snapshot();
        let name: EdgeName = "assets.example.com".parse().unwrap();
        let moved = EdgeLookup::Resolved(
            ["198.51.100.7".parse().unwrap()].into_iter().collect(),
        );
        let collected = Collected {
            geo: HashMap::new(),
            ssh: SshStage::Skipped,
            edge: vec![(name, moved)],
            tls: vec![],
            xhttp: vec![],
            probes: ProbeStage::Skipped,
            upstream: Reported::NotRead,
            usage: UsageOutcome::Disabled,
            services: Vec::new(),
        };
        let sut = Judge {
            expected_edge: "assets.example.com=192.0.2.1".parse().unwrap(),
            ..judge()
        };

        let results = sut.verdicts(&s, Utc::now(), collected);

        let edge = by_name(&results, "edge assets.example.com");
        assert_eq!(
            (edge.severity, edge.detail.as_str()),
            (Severity::Warn, "new 198.51.100.7 (known 192.0.2.1)")
        );
        assert_eq!(Report::of(&results).outcome(), Outcome::Ok);
    }

    /// Without geocheck there is no address to compare the tunnel's exit
    /// against, and an unverified exit is not a passing one.
    #[test]
    fn a_probe_without_a_known_egress_is_unverified_not_green() {
        let s = snapshot();
        let collected = Collected {
            geo: HashMap::new(),
            ssh: SshStage::Skipped,
            edge: vec![],
            tls: vec![],
            xhttp: vec![],
            probes: probed("192.0.2.20"),
            upstream: Reported::NotRead,
            usage: UsageOutcome::Disabled,
            services: Vec::new(),
        };
        let sut = judge();

        let results = sut.verdicts(&s, Utc::now(), collected);

        assert_eq!(
            by_name(&results, "channel beta direct (beta.example.com:443)")
                .severity,
            Severity::Warn
        );
    }
}
