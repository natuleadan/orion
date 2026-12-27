//! Network selector tokens accepted by bind configuration.

/// `tcp` (any family).
pub const NET_TCP: &str = "tcp";
/// `tcp4` (IPv4 only).
pub const NET_TCP4: &str = "tcp4";
/// `tcp6` (IPv6 only).
pub const NET_TCP6: &str = "tcp6";
/// `udp` (any family).
pub const NET_UDP: &str = "udp";
/// `udp4` (IPv4 only).
pub const NET_UDP4: &str = "udp4";
/// `udp6` (IPv6 only).
pub const NET_UDP6: &str = "udp6";
/// `unix` (Unix-domain socket).
pub const NET_UNIX: &str = "unix";
