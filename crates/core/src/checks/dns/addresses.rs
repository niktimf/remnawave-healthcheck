use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;

/// The part of an address two answers are compared by: a /16 for IPv4, a
/// /32 for IPv6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Network {
    V4([u8; 2]),
    V6([u8; 4]),
}

impl Network {
    fn of(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(v4) => {
                let [a, b, _, _] = v4.octets();
                Self::V4([a, b])
            }
            IpAddr::V6(v6) => {
                let [a, b, c, d, ..] = v6.octets();
                Self::V6([a, b, c, d])
            }
        }
    }
}

/// The addresses one answer gave for a name, in order, each once.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Addresses(BTreeSet<IpAddr>);

impl Addresses {
    /// How many addresses a row names before it only counts the rest: a
    /// YouTube answer carries eight.
    const SHOWN: usize = 3;

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn contains(&self, address: &IpAddr) -> bool {
        self.0.contains(address)
    }

    /// Whether the two answers share a network. Not an address: a server
    /// rotates a CDN's addresses between queries (Yandex DNS gives `whatsapp.com`
    /// a new `57.144.x.32` each time), while a stub put in by someone on the
    /// way lives in another network.
    pub fn share_a_network(&self, other: &Self) -> bool {
        let ours = self.networks();
        other
            .networks()
            .iter()
            .any(|network| ours.contains(network))
    }

    fn networks(&self) -> BTreeSet<Network> {
        self.0.iter().map(|&address| Network::of(address)).collect()
    }
}

impl FromIterator<IpAddr> for Addresses {
    fn from_iter<I: IntoIterator<Item = IpAddr>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

impl fmt::Display for Addresses {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let shown: Vec<String> = self
            .0
            .iter()
            .take(Self::SHOWN)
            .map(ToString::to_string)
            .collect();
        let rest = self.0.len().saturating_sub(Self::SHOWN);
        if rest == 0 {
            write!(f, "{}", shown.join(", "))
        } else {
            write!(f, "{} (+{rest})", shown.join(", "))
        }
    }
}
