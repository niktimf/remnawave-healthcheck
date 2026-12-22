use super::reply::{QUERY_ID, Reply};
use hickory_proto::ProtoError;
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::opt::{EdnsOption, NSIDPayload};
use hickory_proto::rr::{Name, RecordType};
use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;

/// A configured name that is not a DNS name.
#[derive(Debug, thiserror::Error)]
#[error("'{text}' is not a DNS name")]
pub struct BadProbeName {
    text: String,
    #[source]
    source: ProtoError,
}

/// A name the Xray DNS of a node is asked about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeName(Name);

impl ProbeName {
    /// Under the 1232 bytes DNS Flag Day 2020 settled on, so no reply is
    /// fragmented, and room for eight addresses and a long NSID.
    const MAX_PAYLOAD: u16 = 1232;

    /// The query every server is asked about this name, as it goes into a UDP
    /// datagram or the body of a DoH request: one A question, recursion
    /// desired, EDNS asking for the server's NSID (RFC 5001).
    pub fn query(&self) -> Vec<u8> {
        let nsid = NSIDPayload::new(Vec::new())
            .expect("an empty NSID payload is within the option's size");
        let mut edns = Edns::new();
        edns.set_max_payload(Self::MAX_PAYLOAD)
            .options_mut()
            .insert(EdnsOption::NSID(nsid));
        let mut message =
            Message::new(QUERY_ID, MessageType::Query, OpCode::Query);
        message.metadata.recursion_desired = true;
        message
            .add_query(Query::query(self.0.clone(), RecordType::A))
            .set_edns(edns);
        message
            .to_vec()
            .expect("a one-question query with a parsed name encodes")
    }
}

impl FromStr for ProbeName {
    type Err = BadProbeName;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let name = Name::from_ascii(text).map_err(|source| BadProbeName {
            text: text.to_owned(),
            source,
        })?;
        Ok(Self(name))
    }
}

impl fmt::Display for ProbeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The names the Xray DNS of every node is asked about, written separated by
/// commas. Empty asks nothing, and no node gets an `xray dns` row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeNames(Vec<ProbeName>);

impl ProbeNames {
    pub fn iter(&self) -> std::slice::Iter<'_, ProbeName> {
        self.0.iter()
    }
}

impl<'a> IntoIterator for &'a ProbeNames {
    type Item = &'a ProbeName;
    type IntoIter = std::slice::Iter<'a, ProbeName>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl FromStr for ProbeNames {
    type Err = BadProbeName;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let names = text
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::parse)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self(names))
    }
}

/// How the UDP reply of a probe stands against its TCP reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Comparison {
    Agree,
    /// TCP gave nothing to compare with.
    Unknown(String),
    Differ(String),
}

/// One query the node sends to a plain server of its Xray DNS, once over UDP
/// and once over TCP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainProbe {
    pub server: SocketAddr,
    pub name: ProbeName,
}

impl PlainProbe {
    /// The port a server written as a bare address listens on.
    pub(super) const DNS_PORT: u16 = 53;

    /// The query as it goes into a UDP datagram.
    pub fn udp_payload(&self) -> Vec<u8> {
        self.name.query()
    }

    /// The same query framed for TCP: its length in two bytes first (RFC
    /// 1035, 4.2.2).
    pub fn tcp_payload(&self) -> Vec<u8> {
        let message = self.udp_payload();
        let length = u16::try_from(message.len())
            .expect("a one-question query is far below 64 KiB");
        length.to_be_bytes().into_iter().chain(message).collect()
    }

    pub(super) fn compare(&self, udp: &Reply, tcp: &Reply) -> Comparison {
        let Reply::Answered(over_tcp) = tcp else {
            return Comparison::Unknown(format!(
                "{self}: TCP {tcp}, nothing to compare UDP with"
            ));
        };
        match udp {
            Reply::Silent => Comparison::Differ(format!(
                "{self}: no UDP reply from the server, TCP {over_tcp}"
            )),
            Reply::Garbled(why) | Reply::Failed(why) => {
                Comparison::Differ(format!("{self}: UDP {why}, TCP {over_tcp}"))
            }
            Reply::Answered(over_udp) => over_udp
                .differs_from(over_tcp)
                .map_or(Comparison::Agree, |why| {
                    Comparison::Differ(format!("{self}: {why}"))
                }),
        }
    }
}

impl fmt::Display for PlainProbe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.server.port() == Self::DNS_PORT {
            write!(f, "{} {}", self.server.ip(), self.name)
        } else {
            write!(f, "{} {}", self.server, self.name)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Message;
    use hickory_proto::rr::rdata::opt::EdnsCode;
    use pretty_assertions::assert_eq;

    fn probe() -> PlainProbe {
        PlainProbe {
            server: "77.88.8.8:53".parse().unwrap(),
            name: "youtube.com".parse().unwrap(),
        }
    }

    #[test]
    fn a_query_asks_one_recursive_a_question_and_the_server_nsid() {
        let sut = probe();

        let payload = sut.udp_payload();

        let query = Message::from_vec(&payload).unwrap();
        let question = &query.queries[0];
        assert_eq!(query.queries.len(), 1);
        assert_eq!(question.name().to_ascii(), "youtube.com.");
        assert_eq!(question.query_type(), RecordType::A);
        assert!(query.metadata.recursion_desired);
        let edns = query.edns.unwrap();
        assert!(edns.option(EdnsCode::NSID).is_some());
    }

    #[test]
    fn a_tcp_query_is_the_udp_query_after_its_length() {
        let sut = probe();

        let framed = sut.tcp_payload();

        let udp = sut.udp_payload();
        let length = u16::try_from(udp.len()).unwrap().to_be_bytes();
        assert_eq!(framed[..2], length);
        assert_eq!(framed[2..], udp[..]);
    }

    #[test]
    fn names_are_read_from_a_comma_list_skipping_blanks() {
        let sut = " youtube.com, ,whatsapp.com,";

        let names: ProbeNames = sut.parse().unwrap();

        let shown: Vec<String> =
            names.iter().map(ToString::to_string).collect();
        assert_eq!(shown, ["youtube.com", "whatsapp.com"]);
    }

    #[test]
    fn an_empty_list_asks_nothing() {
        let names: ProbeNames = "".parse().unwrap();

        assert_eq!(names, ProbeNames::default());
    }

    #[test]
    fn a_label_longer_than_dns_allows_is_refused() {
        let sut = format!("{}.com", "a".repeat(64));

        let parsed = sut.parse::<ProbeNames>();

        assert!(parsed.is_err());
    }
}
