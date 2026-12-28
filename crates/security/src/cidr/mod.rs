//! Canonical IPv4/IPv6 CIDR networks and longest-prefix-match (LPM) tables (`no_std` + `alloc`).

pub mod net;
pub mod table;

pub use net::{CidrError, IpNet, Ipv4Net, Ipv6Net};
pub use table::{IpPrefixTable, Ipv4PrefixTable, Ipv6PrefixTable};
