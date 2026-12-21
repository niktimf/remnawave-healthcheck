use super::cascade::CascadeName;
use super::xray::{Comparison, ProbeNames, Reply, XrayProbe};
use crate::checks::{Verdict, commas};
use crate::model::{
    CheckResult, Node, Severity, Snapshot, node_check, parse_ip,
};
use crate::topology;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};

/// Starts the line the node prints before each step of a DNS command, so the
/// output splits back into steps: `== 0` before the first cascade name,
/// `== 0 udp` and `== 0 tcp` before the replies to the first probe.
pub const MARK: &str = "== ";
pub const UDP: &str = "udp";
pub const TCP: &str = "tcp";

/// What a node is asked about DNS. Built from the node's profile; empty for a
/// node without one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsPlan {
    /// The hosts its cascades dial by name.
    pub cascades: Vec<CascadeName>,
    /// Every server of its Xray DNS reached over plain UDP, with every
    /// configured name.
    pub xray: Vec<XrayProbe>,
}

impl DnsPlan {
    pub fn for_node(
        snapshot: &Snapshot,
        node: &Node,
        names: &ProbeNames,
    ) -> Self {
        let profile = node
            .profile_uuid
            .as_deref()
            .and_then(|uuid| snapshot.profiles.get(uuid));
        let Some(profile) = profile else {
            return Self::default();
        };
        let cascades = topology::named_destinations(&profile.config)
            .into_iter()
            .map(|(host, tags)| CascadeName { host, tags })
            .collect();
        let xray = Self::xray_servers(&profile.config)
            .into_iter()
            .flat_map(|server| {
                names.iter().map(move |name| XrayProbe {
                    server,
                    name: name.clone(),
                })
            })
            .collect();
        Self { cascades, xray }
    }

    /// The servers of `dns.servers` written as an address, a bare string or
    /// an object's `address` and `port`: Xray asks those over UDP. Its
    /// `https://`, `tcp://`, `localhost` and `fakedns` entries are left out,
    /// since what is checked is an answer to plain UDP on the way.
    fn xray_servers(config: &Value) -> BTreeSet<SocketAddr> {
        config
            .pointer("/dns/servers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|entry| match entry {
                Value::String(text) => parse_ip(text)
                    .map(|ip| SocketAddr::new(ip, XrayProbe::DNS_PORT)),
                Value::Object(object) => {
                    let ip = parse_ip(object.get("address")?.as_str()?)?;
                    let port = match object.get("port") {
                        Some(port) => u16::try_from(port.as_u64()?).ok()?,
                        None => XrayProbe::DNS_PORT,
                    };
                    Some(SocketAddr::new(ip, port))
                }
                _ => None,
            })
            .collect()
    }
}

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
        let xray = (!self.plan.xray.is_empty())
            .then(|| ("xray dns", self.xray_verdict()));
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
        let verdicts: Vec<Verdict> = self
            .plan
            .cascades
            .iter()
            .enumerate()
            .map(|(index, cascade)| {
                let output = sections.get(&index.to_string());
                cascade.judge(
                    output.map(String::as_str),
                    resolved.get(&cascade.host),
                )
            })
            .collect();
        let severity = verdicts
            .iter()
            .map(|v| v.severity)
            .max()
            .unwrap_or(Severity::Ok);
        let detail = verdicts
            .into_iter()
            .map(|v| v.detail)
            .collect::<Vec<_>>()
            .join("; ");
        Verdict { severity, detail }
    }

    fn xray_verdict(&self) -> Verdict {
        let sections = Self::sections(&self.xray);
        let reply = |index: usize, transport: &str| {
            sections.get(&format!("{index} {transport}")).map_or_else(
                || Reply::Garbled("the node printed nothing for it".into()),
                |text| Reply::from_od(text),
            )
        };
        let problems: Vec<String> = self
            .plan
            .xray
            .iter()
            .enumerate()
            .filter_map(|(index, probe)| {
                match probe.compare(&reply(index, UDP), &reply(index, TCP)) {
                    Comparison::Agree => None,
                    Comparison::Unknown(why) | Comparison::Differ(why) => {
                        Some(why)
                    }
                }
            })
            .collect();
        if problems.is_empty() {
            Verdict::ok(self.agreement())
        } else {
            Verdict::warn(problems.join("; "))
        }
    }

    /// The row for a node whose every probe agreed: which servers, which
    /// names.
    fn agreement(&self) -> String {
        let servers: BTreeSet<IpAddr> =
            self.plan.xray.iter().map(|p| p.server.ip()).collect();
        let names: BTreeSet<String> =
            self.plan.xray.iter().map(|p| p.name.to_string()).collect();
        format!(
            "{}: {} agree over UDP and TCP",
            commas(&servers),
            commas(&names)
        )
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
    use crate::model::Profile;
    use crate::test_util::{by_aspect, node};
    use hickory_proto::op::{Edns, Message, OpCode, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::rdata::opt::{EdnsOption, NSIDPayload};
    use hickory_proto::rr::{Name, RData, Record};
    use pretty_assertions::assert_eq;
    use serde_json::json;
    use std::fmt::Write as _;
    use std::net::Ipv4Addr;

    const EXIT_HOST: &str = "app.example.net";
    const SERVER: &str = "77.88.8.8:53";

    fn probe(name: &str) -> XrayProbe {
        XrayProbe {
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

    /// A reply to `probe`'s own query, as the node would print it.
    fn reply(
        probe: &XrayProbe,
        code: ResponseCode,
        addresses: &[Ipv4Addr],
        nsid: Option<&str>,
    ) -> String {
        let query = Message::from_vec(&probe.udp_payload()).unwrap();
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
        od(&message.to_vec().unwrap())
    }

    fn answered(addresses: &[Ipv4Addr]) -> String {
        reply(&probe("youtube.com"), ResponseCode::NoError, addresses, None)
    }

    fn xray_facts(udp: &str, tcp: &str) -> DnsFacts {
        DnsFacts {
            plan: DnsPlan {
                cascades: Vec::new(),
                xray: vec![probe("youtube.com")],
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
                xray: Vec::new(),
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
    fn a_plan_asks_about_named_cascades_and_plain_udp_servers() {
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
                "https://1.1.1.1/dns-query",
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
            xray: vec![
                XrayProbe {
                    server: "77.88.8.1:5353".parse().unwrap(),
                    name: "youtube.com".parse().unwrap(),
                },
                probe("youtube.com"),
            ],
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
        let p = probe("youtube.com");
        let udp =
            reply(&p, ResponseCode::NXDomain, &[], Some("m9-rns-03.ix.ru"));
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
        let udp =
            reply(&probe("youtube.com"), ResponseCode::NXDomain, &[], None);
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
}
