use super::plan::DnsPlan;
use super::reply::Reply;
use super::xray::Comparison;
use crate::checks::{Verdict, commas};
use crate::model::{CheckResult, Node, node_check};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

/// Starts the line the node prints before each step of a DNS command, so the
/// output splits back into steps: `== 0` before the first cascade name,
/// `== 0 udp` and `== 0 tcp` before the replies to the first plain probe,
/// `== 0 doh` before the reply to the first DoH probe.
pub const MARK: &str = "== ";
pub const UDP: &str = "udp";
pub const TCP: &str = "tcp";
pub const DOH: &str = "doh";

/// What a node printed for its DNS plan, kept with the plan so judging needs
/// no second look at the panel's data.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsFacts {
    pub plan: DnsPlan,
    /// Output of the `getent` command, one section per cascade name.
    pub cascades: String,
    /// Output of the query command, one section per reply.
    pub xray: String,
}

impl DnsFacts {
    /// Up to two rows: `cascade names` when the node's cascades dial a host
    /// by name, `xray dns` when its Xray DNS has a server to ask. `resolved`
    /// is what the runner resolved the panel's host names to.
    pub fn check(
        &self,
        node: &Node,
        resolved: &HashMap<String, IpAddr>,
    ) -> Vec<CheckResult> {
        let cascades = (!self.plan.cascades.is_empty())
            .then(|| ("cascade names", self.cascade_verdict(resolved)));
        let asks_xray =
            !self.plan.plain.is_empty() || !self.plan.doh.is_empty();
        let xray = asks_xray.then(|| ("xray dns", self.xray_verdict()));
        cascades
            .into_iter()
            .chain(xray)
            .map(|(aspect, v)| {
                CheckResult::new(
                    node_check(&node.name, aspect),
                    v.severity,
                    v.detail,
                )
            })
            .collect()
    }

    fn cascade_verdict(&self, resolved: &HashMap<String, IpAddr>) -> Verdict {
        let sections = Self::sections(&self.cascades);
        let verdicts =
            self.plan
                .cascades
                .iter()
                .enumerate()
                .map(|(index, cascade)| {
                    let output = sections.get(&index.to_string());
                    cascade.judge(
                        output.map(String::as_str),
                        resolved.get(&cascade.host),
                    )
                });
        Verdict::combined(verdicts)
    }

    /// The plain servers and the DoH servers are judged apart; the row takes
    /// the worse.
    fn xray_verdict(&self) -> Verdict {
        let sections = Self::sections(&self.xray);
        let plain = (!self.plan.plain.is_empty())
            .then(|| self.plain_verdict(&sections));
        let doh =
            (!self.plan.doh.is_empty()).then(|| self.doh_verdict(&sections));
        Verdict::combined(plain.into_iter().chain(doh))
    }

    fn plain_verdict(&self, sections: &HashMap<String, String>) -> Verdict {
        let problems: Vec<String> = self
            .plan
            .plain
            .iter()
            .enumerate()
            .filter_map(|(index, probe)| {
                let udp = Self::reply(
                    sections,
                    &format!("{index} {UDP}"),
                    Reply::from_od,
                );
                let tcp = Self::reply(
                    sections,
                    &format!("{index} {TCP}"),
                    Reply::from_od,
                );
                match probe.compare(&udp, &tcp) {
                    Comparison::Agree => None,
                    Comparison::Unknown(why) | Comparison::Differ(why) => {
                        Some(why)
                    }
                }
            })
            .collect();
        if problems.is_empty() {
            Verdict::ok(self.plain_agreement())
        } else {
            Verdict::warn(problems.join("; "))
        }
    }

    /// OK when every DoH server gives an address for every name; FAIL when
    /// none gives one for any, since Xray on the node then has no address to
    /// route by; a warning between the two.
    fn doh_verdict(&self, sections: &HashMap<String, String>) -> Verdict {
        let problems: Vec<String> = self
            .plan
            .doh
            .iter()
            .enumerate()
            .filter_map(|(index, probe)| {
                let reply = Self::reply(
                    sections,
                    &format!("{index} {DOH}"),
                    Reply::from_doh,
                );
                probe.problem(&reply)
            })
            .collect();
        let listed = problems.join("; ");
        if problems.is_empty() {
            Verdict::ok(self.doh_answers())
        } else if problems.len() == self.plan.doh.len() {
            Verdict::fail(format!(
                "no DoH server gave an address, Xray on this node resolves \
                 no name: {listed}"
            ))
        } else {
            Verdict::warn(listed)
        }
    }

    /// The reply printed in the section `key`, read by `read`; a section the
    /// node did not print is garbled.
    fn reply(
        sections: &HashMap<String, String>,
        key: &str,
        read: fn(&str) -> Reply,
    ) -> Reply {
        sections.get(key).map_or_else(
            || Reply::Garbled("the node printed nothing for it".into()),
            |text| read(text),
        )
    }

    /// The part of the row for plain servers that all agreed: which servers,
    /// which names.
    fn plain_agreement(&self) -> String {
        let servers: BTreeSet<IpAddr> =
            self.plan.plain.iter().map(|p| p.server.ip()).collect();
        let names: BTreeSet<String> =
            self.plan.plain.iter().map(|p| p.name.to_string()).collect();
        format!(
            "{}: {} agree over UDP and TCP",
            commas(&servers),
            commas(&names)
        )
    }

    /// The part of the row for DoH servers that all answered.
    fn doh_answers(&self) -> String {
        let servers: BTreeSet<String> =
            self.plan.doh.iter().map(|p| p.server.to_string()).collect();
        let names: BTreeSet<String> =
            self.plan.doh.iter().map(|p| p.name.to_string()).collect();
        format!("{} over DoH: {} answer", commas(&servers), commas(&names))
    }

    /// The output split at every [`MARK`] line, by what follows the mark.
    /// Whatever comes before the first mark (an ssh error) belongs to no
    /// step.
    fn sections(output: &str) -> HashMap<String, String> {
        let line_mark = format!("\n{MARK}");
        format!("\n{output}")
            .split(&line_mark)
            .skip(1)
            .map(|section| {
                let (key, body) =
                    section.split_once('\n').unwrap_or((section, ""));
                (key.trim().to_owned(), body.to_owned())
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::dns::{CascadeName, DohProbe, PlainProbe, ProbeNames};
    use crate::model::{Profile, Severity, Snapshot};
    use crate::test_util::{by_aspect, node};
    use hickory_proto::op::{Edns, Message, OpCode, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::rdata::opt::{EdnsOption, NSIDPayload};
    use hickory_proto::rr::{Name, RData, Record};
    use pretty_assertions::assert_eq;
    use rstest::rstest;
    use serde_json::json;
    use std::fmt::Write as _;
    use std::net::Ipv4Addr;

    const EXIT_HOST: &str = "app.example.net";
    const SERVER: &str = "77.88.8.8:53";
    const CLOUDFLARE: &str = "https+local://1.1.1.1/dns-query";
    const GOOGLE: &str = "https+local://8.8.8.8/dns-query";
    const YOUTUBE: Ipv4Addr = Ipv4Addr::new(142, 251, 150, 4);

    fn probe(name: &str) -> PlainProbe {
        PlainProbe {
            server: SERVER.parse().unwrap(),
            name: name.parse().unwrap(),
        }
    }

    /// The bytes as `od -An -v -tx1` lays them out: sixteen to a line.
    fn od(bytes: &[u8]) -> String {
        bytes
            .chunks(16)
            .map(|line| {
                line.iter().fold(String::new(), |mut text, byte| {
                    let _ = write!(text, " {byte:02x}");
                    text
                })
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn doh_probe(server: &str) -> DohProbe {
        DohProbe {
            server: server.parse().unwrap(),
            name: "youtube.com".parse().unwrap(),
        }
    }

    /// A reply to the query every probe sends, as a DNS message.
    fn message(
        code: ResponseCode,
        addresses: &[Ipv4Addr],
        nsid: Option<&str>,
    ) -> Vec<u8> {
        let query =
            Message::from_vec(&probe("youtube.com").udp_payload()).unwrap();
        let name = Name::from_ascii("youtube.com.").unwrap();
        let mut message = Message::response(query.metadata.id, OpCode::Query);
        message.metadata.response_code = code;
        message.add_answers(
            addresses.iter().map(|&ip| {
                Record::from_rdata(name.clone(), 60, RData::A(A(ip)))
            }),
        );
        if let Some(nsid) = nsid {
            let mut edns = Edns::new();
            edns.options_mut().insert(EdnsOption::NSID(
                NSIDPayload::new(nsid.as_bytes()).unwrap(),
            ));
            message.set_edns(edns);
        }
        message.to_vec().unwrap()
    }

    /// A reply as the node prints it for a plain query.
    fn reply(
        code: ResponseCode,
        addresses: &[Ipv4Addr],
        nsid: Option<&str>,
    ) -> String {
        od(&message(code, addresses, nsid))
    }

    fn answered(addresses: &[Ipv4Addr]) -> String {
        reply(ResponseCode::NoError, addresses, None)
    }

    /// A DoH section as the node prints it: the body, then the newline and
    /// the status curl writes after it, all through `od`.
    fn doh_section(body: &[u8], status: &str) -> String {
        let bytes: Vec<u8> = body
            .iter()
            .copied()
            .chain(*b"\n")
            .chain(status.bytes())
            .collect();
        od(&bytes)
    }

    fn doh_answered() -> String {
        doh_section(&message(ResponseCode::NoError, &[YOUTUBE], None), "200")
    }

    /// Facts for DoH probes, one section each, in order.
    fn doh_facts(probes: Vec<DohProbe>, sections: &[String]) -> DnsFacts {
        let xray = sections.iter().enumerate().fold(
            String::new(),
            |mut xray, (index, section)| {
                let _ = write!(xray, "{MARK}{index} {DOH}\n{section}\n");
                xray
            },
        );
        DnsFacts {
            plan: DnsPlan {
                cascades: Vec::new(),
                plain: Vec::new(),
                doh: probes,
            },
            xray,
            ..Default::default()
        }
    }

    fn xray_facts(udp: &str, tcp: &str) -> DnsFacts {
        DnsFacts {
            plan: DnsPlan {
                cascades: Vec::new(),
                plain: vec![probe("youtube.com")],
                doh: Vec::new(),
            },
            xray: format!("{MARK}0 {UDP}\n{udp}\n{MARK}0 {TCP}\n{tcp}\n"),
            ..Default::default()
        }
    }

    fn cascade_facts(output: &str) -> DnsFacts {
        DnsFacts {
            plan: DnsPlan {
                cascades: vec![CascadeName {
                    host: EXIT_HOST.into(),
                    tags: vec!["TO_EXIT".into()],
                }],
                plain: Vec::new(),
                doh: Vec::new(),
            },
            cascades: output.into(),
            ..Default::default()
        }
    }

    fn runner_sees(address: &str) -> HashMap<String, IpAddr> {
        HashMap::from([(EXIT_HOST.to_owned(), address.parse().unwrap())])
    }

    fn xray_row(facts: &DnsFacts) -> CheckResult {
        let results = facts.check(&node("bridge", "RU"), &HashMap::new());
        by_aspect(&results, "xray dns")
    }

    #[test]
    fn a_plan_asks_about_named_cascades_plain_servers_and_doh_servers() {
        let config = json!({
            "outbounds": [
                {"tag": "TO_FI", "protocol": "vless", "settings": {"vnext": [
                    {"address": "fi.example.net", "port": 443}]}},
                {"tag": "TO_DE", "protocol": "vless", "settings": {"vnext": [
                    {"address": "192.0.2.7", "port": 443}]}},
                {"tag": "TO_NL", "protocol": "trojan", "settings": {"servers": [
                    {"address": "fi.example.net", "port": 8443}]}},
                {"tag": "DIRECT", "protocol": "freedom"}
            ],
            "dns": {"servers": [
                "77.88.8.8",
                {"address": "77.88.8.1", "port": 5353},
                "https+local://1.1.1.1/dns-query",
                {"address": "https://8.8.8.8/dns-query"},
                "tcp+local://9.9.9.9",
                "localhost"
            ]}
        });
        let snapshot = Snapshot {
            profiles: HashMap::from([(
                "p".to_owned(),
                Profile {
                    uuid: "p".into(),
                    name: "gateway".into(),
                    config,
                    updated_at: None,
                },
            )]),
            ..Default::default()
        };
        let bridge = Node {
            profile_uuid: Some("p".into()),
            ..node("bridge", "RU")
        };
        let names: ProbeNames = "youtube.com".parse().unwrap();

        let sut = DnsPlan::for_node(&snapshot, &bridge, &names);

        let expected = DnsPlan {
            cascades: vec![CascadeName {
                host: "fi.example.net".into(),
                tags: vec!["TO_FI".into(), "TO_NL".into()],
            }],
            plain: vec![
                PlainProbe {
                    server: "77.88.8.1:5353".parse().unwrap(),
                    name: "youtube.com".parse().unwrap(),
                },
                probe("youtube.com"),
            ],
            doh: vec![doh_probe(CLOUDFLARE), doh_probe(GOOGLE)],
        };
        assert_eq!(sut, expected);
    }

    #[test]
    fn a_node_without_a_profile_gets_no_dns_rows() {
        let snapshot = Snapshot::default();
        let names: ProbeNames = "youtube.com".parse().unwrap();
        let plan = DnsPlan::for_node(&snapshot, &node("bridge", "RU"), &names);
        let sut = DnsFacts {
            plan,
            ..Default::default()
        };

        let results = sut.check(&node("bridge", "RU"), &HashMap::new());

        assert_eq!(results, Vec::new());
    }

    #[test]
    fn a_cascade_name_resolving_as_the_runner_sees_it_passes() {
        let sut = cascade_facts(
            "== 0\n192.0.2.10      STREAM app.example.net\n192.0.2.10      DGRAM\n",
        );

        let results =
            sut.check(&node("bridge", "RU"), &runner_sees("192.0.2.10"));

        let row = by_aspect(&results, "cascade names");
        assert_eq!(row.severity, Severity::Ok);
        assert_eq!(row.detail, "app.example.net -> 192.0.2.10");
    }

    #[test]
    fn a_cascade_name_without_an_address_on_the_node_fails_with_its_outbounds()
    {
        let sut = cascade_facts("== 0\n");

        let results =
            sut.check(&node("bridge", "RU"), &runner_sees("192.0.2.10"));

        let row = by_aspect(&results, "cascade names");
        assert_eq!(row.severity, Severity::Fail);
        assert!(row.detail.contains("TO_EXIT cannot dial"), "{}", row.detail);
    }

    #[test]
    fn a_cascade_name_resolving_elsewhere_than_for_the_runner_warns() {
        let sut =
            cascade_facts("== 0\n203.0.113.5     STREAM app.example.net\n");

        let results =
            sut.check(&node("bridge", "RU"), &runner_sees("192.0.2.10"));

        let row = by_aspect(&results, "cascade names");
        assert_eq!(row.severity, Severity::Warn);
        assert_eq!(
            row.detail,
            "app.example.net: the node gets 203.0.113.5, the runner 192.0.2.10"
        );
    }

    #[test]
    fn a_cascade_name_the_runner_could_not_resolve_warns() {
        let sut =
            cascade_facts("== 0\n203.0.113.5     STREAM app.example.net\n");

        let results = sut.check(&node("bridge", "RU"), &HashMap::new());

        let row = by_aspect(&results, "cascade names");
        assert_eq!(row.severity, Severity::Warn);
        assert!(row.detail.contains("no address to compare"), "{}", row.detail);
    }

    #[test]
    fn a_command_that_printed_no_sections_warns_instead_of_failing() {
        let sut = cascade_facts("ssh timeout");

        let results =
            sut.check(&node("bridge", "RU"), &runner_sees("192.0.2.10"));

        let row = by_aspect(&results, "cascade names");
        assert_eq!(row.severity, Severity::Warn);
        assert!(row.detail.contains("printed nothing"), "{}", row.detail);
    }

    #[test]
    fn the_same_answer_over_udp_and_tcp_passes() {
        let answer = answered(&[Ipv4Addr::new(142, 251, 150, 4)]);
        let sut = xray_facts(&answer, &answer);

        let row = xray_row(&sut);

        assert_eq!(row.severity, Severity::Ok);
        assert_eq!(row.detail, "77.88.8.8: youtube.com agree over UDP and TCP");
    }

    #[test]
    fn a_cdn_rotating_addresses_inside_its_network_passes() {
        let udp = answered(&[Ipv4Addr::new(57, 144, 155, 32)]);
        let tcp = answered(&[Ipv4Addr::new(57, 144, 35, 32)]);
        let sut = xray_facts(&udp, &tcp);

        let row = xray_row(&sut);

        assert_eq!(row.severity, Severity::Ok);
    }

    #[test]
    fn a_udp_address_in_another_network_warns_about_direct_routing() {
        let udp = answered(&[Ipv4Addr::new(95, 167, 1, 1)]);
        let tcp = answered(&[Ipv4Addr::new(142, 251, 150, 4)]);
        let sut = xray_facts(&udp, &tcp);

        let row = xray_row(&sut);

        assert_eq!(row.severity, Severity::Warn);
        assert!(row.detail.contains("95.167.1.1"), "{}", row.detail);
        assert!(row.detail.contains("DIRECT"), "{}", row.detail);
    }

    #[test]
    fn a_udp_reply_signed_by_another_server_warns_with_its_signature() {
        let udp = reply(ResponseCode::NXDomain, &[], Some("m9-rns-03.ix.ru"));
        let tcp = answered(&[Ipv4Addr::new(142, 251, 150, 4)]);
        let sut = xray_facts(&udp, &tcp);

        let row = xray_row(&sut);

        assert_eq!(row.severity, Severity::Warn);
        assert_eq!(
            row.detail,
            "77.88.8.8 youtube.com: UDP answered by m9-rns-03.ix.ru, \
             TCP by an unsigned server"
        );
    }

    #[test]
    fn nxdomain_over_udp_against_addresses_over_tcp_warns() {
        let udp = reply(ResponseCode::NXDomain, &[], None);
        let tcp = answered(&[Ipv4Addr::new(142, 251, 150, 4)]);
        let sut = xray_facts(&udp, &tcp);

        let row = xray_row(&sut);

        assert_eq!(row.severity, Severity::Warn);
        assert!(
            row.detail.starts_with("77.88.8.8 youtube.com: UDP"),
            "{}",
            row.detail
        );
    }

    #[test]
    fn silence_over_udp_while_tcp_answers_warns() {
        let tcp = answered(&[Ipv4Addr::new(142, 251, 150, 4)]);
        let sut = xray_facts("", &tcp);

        let row = xray_row(&sut);

        assert_eq!(row.severity, Severity::Warn);
        assert!(row.detail.contains("no UDP reply"), "{}", row.detail);
    }

    #[test]
    fn silence_over_tcp_leaves_nothing_to_compare_and_warns() {
        let udp = answered(&[Ipv4Addr::new(142, 251, 150, 4)]);
        let sut = xray_facts(&udp, "");

        let row = xray_row(&sut);

        assert_eq!(row.severity, Severity::Warn);
        assert!(row.detail.contains("nothing to compare"), "{}", row.detail);
    }

    #[test]
    fn a_udp_reply_to_another_query_is_not_taken_as_the_answer() {
        let other = Message::response(1, OpCode::Query).to_vec().unwrap();
        let tcp = answered(&[Ipv4Addr::new(142, 251, 150, 4)]);
        let sut = xray_facts(&od(&other), &tcp);

        let row = xray_row(&sut);

        assert_eq!(row.severity, Severity::Warn);
        assert!(row.detail.contains("not the reply"), "{}", row.detail);
    }

    #[test]
    fn doh_servers_giving_an_address_for_every_name_pass() {
        let sut = doh_facts(
            vec![doh_probe(CLOUDFLARE), doh_probe(GOOGLE)],
            &[doh_answered(), doh_answered()],
        );

        let row = xray_row(&sut);

        assert_eq!(row.severity, Severity::Ok);
        assert_eq!(row.detail, "1.1.1.1, 8.8.8.8 over DoH: youtube.com answer");
    }

    #[rstest]
    #[case::timeout(
        "curl: (28) Connection timed out after 3001 milliseconds\n 0a 30 30 30",
        "curl: (28) Connection timed out after 3001 milliseconds"
    )]
    #[case::redirect(doh_section(&[], "301"), "HTTP 301 Moved Permanently")]
    #[case::nxdomain(
        doh_section(&message(ResponseCode::NXDomain, &[], None), "200"),
        "Non-Existent Domain"
    )]
    #[case::no_address(
        doh_section(&message(ResponseCode::NoError, &[], None), "200"),
        "an answer without an address"
    )]
    #[case::no_curl(
        "bash: line 1: curl: command not found",
        "not a reply: bash: line 1: curl: command not found"
    )]
    #[case::no_status(od(&message(ResponseCode::NoError, &[YOUTUBE], None)), "curl printed no HTTP status")]
    fn a_doh_server_giving_no_address_warns_saying_why(
        #[case] section: impl Into<String>,
        #[case] why: &str,
    ) {
        let sut = doh_facts(
            vec![doh_probe(CLOUDFLARE), doh_probe(GOOGLE)],
            &[section.into(), doh_answered()],
        );

        let row = xray_row(&sut);

        assert_eq!(row.severity, Severity::Warn);
        assert_eq!(row.detail, format!("1.1.1.1 youtube.com over DoH: {why}"));
    }

    #[test]
    fn a_doh_reply_to_another_query_is_not_taken_as_the_answer() {
        let other = Message::response(1, OpCode::Query).to_vec().unwrap();
        let sut = doh_facts(
            vec![doh_probe(CLOUDFLARE), doh_probe(GOOGLE)],
            &[doh_section(&other, "200"), doh_answered()],
        );

        let row = xray_row(&sut);

        assert_eq!(row.severity, Severity::Warn);
        assert!(row.detail.contains("not the reply"), "{}", row.detail);
    }

    #[test]
    fn no_doh_server_giving_an_address_fails() {
        let timeout = "curl: (28) Connection timed out after 3001 milliseconds";
        let sut = doh_facts(
            vec![doh_probe(CLOUDFLARE), doh_probe(GOOGLE)],
            &[timeout.to_owned(), timeout.to_owned()],
        );

        let row = xray_row(&sut);

        assert_eq!(row.severity, Severity::Fail);
        assert!(
            row.detail.starts_with("no DoH server gave an address"),
            "{}",
            row.detail
        );
    }

    #[test]
    fn plain_and_doh_servers_of_one_node_share_its_row() {
        let answer = answered(&[YOUTUBE]);
        let sut = DnsFacts {
            plan: DnsPlan {
                cascades: Vec::new(),
                plain: vec![probe("youtube.com")],
                doh: vec![doh_probe(CLOUDFLARE)],
            },
            xray: format!(
                "{MARK}0 {UDP}\n{answer}\n{MARK}0 {TCP}\n{answer}\n\
                 {MARK}0 {DOH}\n{}\n",
                doh_answered()
            ),
            ..Default::default()
        };

        let row = xray_row(&sut);

        assert_eq!(row.severity, Severity::Ok);
        assert_eq!(
            row.detail,
            "77.88.8.8: youtube.com agree over UDP and TCP; \
             1.1.1.1 over DoH: youtube.com answer"
        );
    }
}
