//! Which addresses a CDN channel's edge name resolves to. A CDN can move a
//! resource to other edges without notice, and a new edge may sit outside the
//! address lists mobile operators let through while their whitelists are on:
//! the channel then dies for those subscribers and stays green from abroad.
//! An address outside the known set is therefore a warning until the operator
//! has checked it and added it to the expectation.

use super::commas;
use crate::model::CheckResult;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{AddrParseError, IpAddr};

/// Text that leaves no host name once trimmed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("empty host name")]
pub struct EmptyName;

/// A host name as DNS compares it: lower case, without the root dot. Parsed
/// once where it enters, so a configured `Assets.Example.com.` and the name a
/// lookup reports compare equal.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EdgeName(String);

impl EdgeName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::str::FromStr for EdgeName {
    type Err = EmptyName;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let name = text.trim().trim_end_matches('.').to_ascii_lowercase();
        if name.is_empty() {
            return Err(EmptyName);
        }
        Ok(Self(name))
    }
}

impl std::fmt::Display for EdgeName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(&self.0)
    }
}

/// What the resolver said about an edge name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdgeLookup {
    /// The A and AAAA records. Never empty when built by
    /// [`EdgeLookup::from_addresses`]; an empty set is judged as `NoAddress`.
    Resolved(BTreeSet<IpAddr>),
    /// The name does not exist, or exists without an A or AAAA record.
    NoAddress,
    /// The resolver did not answer, or its answer could not be read.
    Failed(String),
}

impl EdgeLookup {
    pub fn from_addresses(addresses: BTreeSet<IpAddr>) -> Self {
        if addresses.is_empty() {
            Self::NoAddress
        } else {
            Self::Resolved(addresses)
        }
    }
}

/// Why a list of expected edge addresses was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EdgeExpectationError {
    #[error("'{0}' is not <host>=<address>|<address>")]
    NotAPair(String),
    #[error("'{entry}': '{address}' is not an IP address")]
    BadAddress {
        entry: String,
        address: String,
        #[source]
        why: AddrParseError,
    },
    /// A name with no address would warn on every run for nothing.
    #[error("'{0}': no address after '='")]
    NoAddress(String),
    /// Two lists for one name: whichever won would be a silent choice.
    #[error("host '{0}' is given more than once")]
    Repeated(EdgeName),
}

/// The addresses each edge name is known to resolve to. Written
/// `host=addr|addr,host=addr`; empty expects nothing, and then no name is
/// looked up.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExpectedEdges(BTreeMap<EdgeName, BTreeSet<IpAddr>>);

impl ExpectedEdges {
    /// The names to look up: exactly the configured ones.
    pub fn names(&self) -> impl Iterator<Item = &EdgeName> {
        self.0.keys()
    }

    /// The verdict on one name. Every resolved address must be known; a known
    /// address missing from the answer is fine, since a balancer may hand out
    /// part of its set. A name that is not configured has no known address.
    pub fn check(&self, name: &EdgeName, lookup: &EdgeLookup) -> CheckResult {
        const NO_ADDRESS: &str = "no A or AAAA record";
        let row = format!("edge {name}");
        let addresses = match lookup {
            EdgeLookup::Failed(why) => {
                return CheckResult::warn(row, format!("not resolved: {why}"));
            }
            EdgeLookup::NoAddress => return CheckResult::warn(row, NO_ADDRESS),
            EdgeLookup::Resolved(addresses) if addresses.is_empty() => {
                return CheckResult::warn(row, NO_ADDRESS);
            }
            EdgeLookup::Resolved(addresses) => addresses,
        };
        let known = self.0.get(name).cloned().unwrap_or_default();
        let new: Vec<&IpAddr> = addresses.difference(&known).collect();
        if new.is_empty() {
            return CheckResult::ok(row, commas(addresses));
        }
        let known = if known.is_empty() {
            "none".to_string()
        } else {
            commas(&known)
        };
        CheckResult::warn(row, format!("new {} (known {known})", commas(new)))
    }

    fn entry(
        entry: &str,
    ) -> Result<(EdgeName, BTreeSet<IpAddr>), EdgeExpectationError> {
        let not_a_pair = || EdgeExpectationError::NotAPair(entry.to_string());
        let (name, addresses) = entry.split_once('=').ok_or_else(not_a_pair)?;
        let name: EdgeName = name.parse().map_err(|EmptyName| not_a_pair())?;
        let addresses = addresses
            .split('|')
            .map(str::trim)
            .filter(|address| !address.is_empty())
            .map(|address| {
                address.parse::<IpAddr>().map_err(|why| {
                    EdgeExpectationError::BadAddress {
                        entry: entry.to_string(),
                        address: address.to_string(),
                        why,
                    }
                })
            })
            .collect::<Result<BTreeSet<_>, _>>()?;
        if addresses.is_empty() {
            return Err(EdgeExpectationError::NoAddress(entry.to_string()));
        }
        Ok((name, addresses))
    }
}

impl std::str::FromStr for ExpectedEdges {
    type Err = EdgeExpectationError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let expected = text
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(Self::entry)
            .try_fold(BTreeMap::new(), |mut expected, entry| {
                let (name, addresses) = entry?;
                if expected.contains_key(&name) {
                    return Err(EdgeExpectationError::Repeated(name));
                }
                expected.insert(name, addresses);
                Ok(expected)
            })?;
        Ok(Self(expected))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;
    use rstest::rstest;

    fn name(text: &str) -> EdgeName {
        text.parse().unwrap()
    }

    fn resolved(addresses: &[&str]) -> EdgeLookup {
        EdgeLookup::Resolved(
            addresses.iter().map(|a| a.parse().unwrap()).collect(),
        )
    }

    fn expected(text: &str) -> ExpectedEdges {
        text.parse().unwrap()
    }

    #[test]
    fn a_name_is_compared_in_lower_case_without_the_root_dot() {
        let sut = expected(" Assets.Example.COM. = 192.0.2.1 | 2001:db8::1 ");

        let names: Vec<&EdgeName> = sut.names().collect();

        assert_eq!(names, vec![&name("assets.example.com")]);
    }

    #[test]
    fn an_empty_setting_looks_nothing_up() {
        let sut = expected(" ");

        let names = sut.names().count();

        assert_eq!(names, 0);
    }

    #[rstest]
    #[case::no_equals("a.example.com", "is not <host>=<address>")]
    #[case::no_name("=192.0.2.1", "is not <host>=<address>")]
    #[case::not_an_address(
        "a.example.com=192.0.2.300",
        "'192.0.2.300' is not an IP address"
    )]
    #[case::no_address("a.example.com=|", "no address after '='")]
    #[case::repeated(
        "a.example.com=192.0.2.1,A.example.com=192.0.2.2",
        "host 'a.example.com' is given more than once"
    )]
    fn a_malformed_setting_is_refused_with_the_entry_named(
        #[case] text: &str,
        #[case] mentions: &str,
    ) {
        let refused = text.parse::<ExpectedEdges>().unwrap_err();

        assert!(refused.to_string().contains(mentions), "{refused}");
    }

    #[rstest]
    #[case::same_set(&["192.0.2.1", "2001:db8::1"], "192.0.2.1, 2001:db8::1")]
    #[case::part_of_the_set(&["2001:db8::1"], "2001:db8::1")]
    fn an_edge_on_known_addresses_passes_and_lists_them(
        #[case] addresses: &[&str],
        #[case] detail: &str,
    ) {
        let sut = expected("a.example.com=192.0.2.1|2001:db8::1");

        let result = sut.check(&name("a.example.com"), &resolved(addresses));

        assert_eq!(result.name, "edge a.example.com");
        assert_eq!(result.severity, Severity::Ok, "{}", result.detail);
        assert_eq!(result.detail, detail);
    }

    #[test]
    fn an_edge_moved_to_a_new_address_warns_with_new_and_known() {
        let sut = expected("a.example.com=192.0.2.1");

        let result = sut.check(
            &name("a.example.com"),
            &resolved(&["192.0.2.1", "198.51.100.7"]),
        );

        assert_eq!(result.severity, Severity::Warn);
        assert_eq!(result.detail, "new 198.51.100.7 (known 192.0.2.1)");
    }

    #[test]
    fn a_name_that_is_not_configured_has_no_known_address() {
        let sut = expected("a.example.com=192.0.2.1");

        let result =
            sut.check(&name("b.example.com"), &resolved(&["192.0.2.1"]));

        assert_eq!(result.severity, Severity::Warn);
        assert_eq!(result.detail, "new 192.0.2.1 (known none)");
    }

    #[rstest]
    #[case::no_record(EdgeLookup::NoAddress, "no A or AAAA record")]
    #[case::empty_set(resolved(&[]), "no A or AAAA record")]
    #[case::resolver_failed(
        EdgeLookup::Failed("timeout after 10s".into()),
        "not resolved: timeout after 10s"
    )]
    fn an_edge_without_addresses_in_hand_warns_rather_than_passes(
        #[case] lookup: EdgeLookup,
        #[case] detail: &str,
    ) {
        let sut = expected("a.example.com=192.0.2.1");

        let result = sut.check(&name("a.example.com"), &lookup);

        assert_eq!(result.severity, Severity::Warn);
        assert_eq!(result.detail, detail);
    }

    #[test]
    fn an_empty_answer_is_no_address() {
        let lookup = EdgeLookup::from_addresses(BTreeSet::new());

        assert_eq!(lookup, EdgeLookup::NoAddress);
    }
}
