use super::cascade::CascadeName;
use super::doh::{DohProbe, DohServer};
use super::xray::{PlainProbe, ProbeNames};
use crate::model::{Node, Snapshot, parse_ip};
use crate::topology;
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::SocketAddr;

/// What a node is asked about DNS. Built from the node's profile; empty for a
/// node without one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsPlan {
    /// The hosts its cascades dial by name.
    pub cascades: Vec<CascadeName>,
    /// Every server of its Xray DNS reached over plain UDP, with every
    /// configured name.
    pub plain: Vec<PlainProbe>,
    /// Every server of its Xray DNS reached over DoH, with every configured
    /// name.
    pub doh: Vec<DohProbe>,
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
        let servers = Self::servers(&profile.config);
        let plain = servers
            .iter()
            .filter_map(Self::plain_server)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .flat_map(|server| {
                names.iter().map(move |name| PlainProbe {
                    server,
                    name: name.clone(),
                })
            })
            .collect();
        let doh = servers
            .iter()
            .filter_map(Self::doh_server)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .flat_map(|server| {
                names.iter().map(move |name| DohProbe {
                    server: server.clone(),
                    name: name.clone(),
                })
            })
            .collect();
        Self {
            cascades,
            plain,
            doh,
        }
    }

    /// The entries of the profile's `dns.servers`.
    fn servers(config: &Value) -> &[Value] {
        config
            .pointer("/dns/servers")
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice)
    }

    /// A server Xray asks over UDP: an address as a bare string, or an
    /// object's `address` and `port`. Its `https://`, `tcp://`, `localhost`
    /// and `fakedns` entries are not.
    fn plain_server(entry: &Value) -> Option<SocketAddr> {
        match entry {
            Value::String(text) => parse_ip(text)
                .map(|ip| SocketAddr::new(ip, PlainProbe::DNS_PORT)),
            Value::Object(object) => {
                let ip = parse_ip(object.get("address")?.as_str()?)?;
                let port = match object.get("port") {
                    Some(port) => u16::try_from(port.as_u64()?).ok()?,
                    None => PlainProbe::DNS_PORT,
                };
                Some(SocketAddr::new(ip, port))
            }
            _ => None,
        }
    }

    /// A server Xray asks over DoH, as a string or an object's `address`.
    /// An entry that starts like one but is not a URL is left out, like
    /// every entry this check does not ask.
    fn doh_server(entry: &Value) -> Option<DohServer> {
        let text = match entry {
            Value::String(text) => text.as_str(),
            Value::Object(object) => object.get("address")?.as_str()?,
            _ => return None,
        };
        text.parse().ok()
    }
}
