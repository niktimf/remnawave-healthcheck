use super::addresses::Addresses;
use crate::checks::{Verdict, commas};
use crate::model::parse_ip;
use std::net::IpAddr;

/// A host a node's cascades dial by name, with the outbounds that dial it.
/// Xray resolves it with the node's own resolver when it dials, so a node
/// that cannot resolve it cannot forward through any of these outbounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CascadeName {
    pub host: String,
    pub tags: Vec<String>,
}

impl CascadeName {
    /// What `getent ahosts` printed for this host on the node, against what
    /// the runner resolved it to. `None` output: the node printed no section
    /// for the host, so the command itself did not run to it.
    pub(super) fn judge(
        &self,
        output: Option<&str>,
        runner: Option<&IpAddr>,
    ) -> Verdict {
        let host = &self.host;
        let Some(output) = output else {
            return Verdict::warn(format!(
                "{host}: the node printed nothing for it"
            ));
        };
        let on_node = Self::addresses(output);
        if on_node.is_empty() {
            return Verdict::fail(format!(
                "{host} has no address from the node's resolver, so {} cannot dial",
                commas(&self.tags)
            ));
        }
        match runner {
            Some(address) if on_node.contains(address) => {
                Verdict::ok(format!("{host} -> {on_node}"))
            }
            Some(address) => Verdict::warn(format!(
                "{host}: the node gets {on_node}, the runner {address}"
            )),
            None => Verdict::warn(format!(
                "{host}: the node gets {on_node}, the runner got no address to compare"
            )),
        }
    }

    /// The first column of `getent ahosts`, which lists every address once
    /// per socket type.
    fn addresses(output: &str) -> Addresses {
        output
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .filter_map(parse_ip)
            .collect()
    }
}
