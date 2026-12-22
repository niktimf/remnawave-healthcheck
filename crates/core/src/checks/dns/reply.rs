use super::addresses::Addresses;
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use http::StatusCode;
use std::fmt;

/// The ID every probe goes out with and its reply must carry. Nothing rides
/// on it being random: the node's socket is connected to the server, and a
/// reply with another ID is reported rather than read.
pub(super) const QUERY_ID: u16 = 0x6863;

/// What a server said to one query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub code: ResponseCode,
    pub addresses: Addresses,
    /// The name the server signed the reply with (NSID, RFC 5001). `None`:
    /// it did not sign.
    pub nsid: Option<String>,
}

impl Answer {
    /// What sets the UDP answer apart from the TCP answer of the same server
    /// to the same query, in the order that says most about the cause.
    /// `None`: nothing does.
    pub(super) fn differs_from(&self, tcp: &Self) -> Option<String> {
        if self.nsid != tcp.nsid {
            return Some(format!(
                "UDP answered by {}, TCP by {}",
                Self::signer(self.nsid.as_deref()),
                Self::signer(tcp.nsid.as_deref())
            ));
        }
        if self.code != tcp.code {
            return Some(format!("UDP {self}, TCP {tcp}"));
        }
        let both_have_addresses =
            !self.addresses.is_empty() && !tcp.addresses.is_empty();
        if both_have_addresses
            && !self.addresses.share_a_network(&tcp.addresses)
        {
            return Some(format!(
                "UDP {self}, TCP {tcp}, in other networks; if the UDP address \
                 is Russian, the routing of this node sends the name DIRECT"
            ));
        }
        None
    }

    fn signer(nsid: Option<&str>) -> String {
        nsid.map_or_else(|| "an unsigned server".to_owned(), str::to_owned)
    }
}

impl fmt::Display for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.addresses.is_empty() {
            write!(f, "{}", self.code)
        } else {
            write!(f, "{}", self.addresses)
        }
    }
}

/// One reply as `od -An -v -tx1` printed it on the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Answered(Answer),
    /// No byte came back before the wait ran out. On UDP that includes a
    /// reply from another address than the one asked, which the connected
    /// socket drops.
    Silent,
    /// Something came back that is not the reply to this query, or the
    /// command printed no section for it.
    Garbled(String),
    /// The DoH request did not end in a DNS message: curl gave up, in its own
    /// words, or the server answered with an HTTP status other than 200.
    Failed(String),
}

impl Reply {
    const HEX_RADIX: u32 = 16;
    /// How curl starts the line it prints when it gives up.
    const CURL_ERROR: &str = "curl:";

    pub fn from_od(text: &str) -> Self {
        match Self::od_bytes(text) {
            Err(garbled) => garbled,
            Ok(bytes) if bytes.is_empty() => Self::Silent,
            Ok(bytes) => Self::from_wire(&bytes),
        }
    }

    /// One DoH section as the node printed it: curl's error line if it gave
    /// up, and through `od` the body with a newline and the three digits of
    /// the HTTP status after it (`-w '\n%{http_code}'`). The status is read
    /// because a server can answer without a body: Cloudflare redirects a
    /// wrong path with an empty `301`.
    pub fn from_doh(text: &str) -> Self {
        if let Some(error) =
            text.lines().find(|line| line.starts_with(Self::CURL_ERROR))
        {
            return Self::Failed(error.trim().to_owned());
        }
        let bytes = match Self::od_bytes(text) {
            Ok(bytes) => bytes,
            Err(garbled) => return garbled,
        };
        let Some((body, status)) = Self::split_status(&bytes) else {
            return Self::Garbled("curl printed no HTTP status".to_owned());
        };
        if status == StatusCode::OK {
            Self::from_wire(body)
        } else {
            Self::Failed(format!("HTTP {status}"))
        }
    }

    /// The bytes `od -An -v -tx1` printed; a line that is not hex makes the
    /// whole text garbled.
    fn od_bytes(text: &str) -> Result<Vec<u8>, Self> {
        text.split_whitespace()
            .map(|byte| u8::from_str_radix(byte, Self::HEX_RADIX))
            .collect::<Result<Vec<u8>, _>>()
            .map_err(|_| {
                let first = text.lines().next().unwrap_or_default();
                Self::Garbled(format!("not a reply: {first}"))
            })
    }

    /// The body and the status curl wrote after it, a newline between them.
    fn split_status(bytes: &[u8]) -> Option<(&[u8], StatusCode)> {
        let (rest, digits) = bytes.split_last_chunk::<3>()?;
        let body = rest.strip_suffix(b"\n")?;
        let status = StatusCode::from_bytes(digits).ok()?;
        Some((body, status))
    }

    fn from_wire(bytes: &[u8]) -> Self {
        let message = match Message::from_vec(bytes) {
            Ok(message) => message,
            Err(e) => return Self::Garbled(format!("not a DNS message: {e}")),
        };
        let header = &message.metadata;
        if header.id != QUERY_ID || header.message_type != MessageType::Response
        {
            return Self::Garbled(format!(
                "a message with ID {} that is not the reply",
                header.id
            ));
        }
        let addresses = message
            .answers
            .iter()
            .filter_map(|record| record.data.ip_addr())
            .collect();
        let nsid = message
            .edns
            .as_ref()
            .and_then(|edns| edns.option(EdnsCode::NSID))
            .and_then(|option| match option {
                EdnsOption::NSID(payload) => {
                    Some(String::from_utf8_lossy(payload.as_ref()).into_owned())
                }
                _ => None,
            })
            .filter(|nsid| !nsid.is_empty());
        Self::Answered(Answer {
            code: header.response_code,
            addresses,
            nsid,
        })
    }
}

impl fmt::Display for Reply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Answered(answer) => write!(f, "{answer}"),
            Self::Silent => write!(f, "no reply"),
            Self::Garbled(why) | Self::Failed(why) => write!(f, "{why}"),
        }
    }
}
