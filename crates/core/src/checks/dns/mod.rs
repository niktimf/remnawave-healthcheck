//! What a node's resolvers say: the names its cascades dial, and the servers
//! its Xray resolves through, plain ones asked over UDP and over TCP, DoH
//! ones asked over HTTPS.

mod addresses;
mod cascade;
mod doh;
mod facts;
mod plan;
mod reply;
mod xray;

pub use addresses::Addresses;
pub use cascade::CascadeName;
pub use doh::{BadDohServer, DohProbe, DohServer};
pub use facts::{DOH, DnsFacts, MARK, TCP, UDP};
pub use plan::DnsPlan;
pub use reply::{Answer, Reply};
pub use xray::{BadProbeName, PlainProbe, ProbeName, ProbeNames};
