//! What a node's resolvers say: the names its cascades dial, and the servers
//! its Xray resolves through, asked over UDP and over TCP.

mod addresses;
mod cascade;
mod facts;
mod xray;

pub use addresses::Addresses;
pub use cascade::CascadeName;
pub use facts::{DnsFacts, DnsPlan, MARK, TCP, UDP};
pub use xray::{Answer, BadProbeName, ProbeName, ProbeNames, Reply, XrayProbe};
