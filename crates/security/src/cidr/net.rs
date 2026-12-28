//! Canonical IPv4/IPv6 CIDR network types with strict host-bit validation (`no_std`).

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Error constructing or parsing a CIDR network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CidrError {
    /// Mask length exceeds `32` (IPv4) or `128` (IPv6).
    MaskOutOfRange,
    /// Strict constructor rejected non-zero host bits outside the network mask.
    HostBitsSet,
    /// Malformed CIDR string syntax (missing `/`, invalid IP, or leading zero in mask).
    InvalidSyntax,
}

impl core::fmt::Display for CidrError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::MaskOutOfRange => f.write_str("CIDR mask length out of range"),
            Self::HostBitsSet => f.write_str("CIDR address has non-zero host bits"),
            Self::InvalidSyntax => f.write_str("invalid CIDR network syntax"),
        }
    }
}

impl core::error::Error for CidrError {}

/// Canonical IPv4 CIDR network (`network` always masked to `mask_bits`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ipv4Net {
    network: u32,
    mask_bits: u8,
}

impl Ipv4Net {
    /// Creates an IPv4 CIDR, masking off any host bits.
    ///
    /// # Errors
    ///
    /// Returns [`CidrError::MaskOutOfRange`] if `mask_bits > 32`.
    pub const fn from_masked(addr: Ipv4Addr, mask_bits: u8) -> Result<Self, CidrError> {
        if mask_bits > 32 {
            return Err(CidrError::MaskOutOfRange);
        }
        let bits = u32::from_be_bytes(addr.octets());
        let mask = v4_mask(mask_bits);
        Ok(Self {
            network: bits & mask,
            mask_bits,
        })
    }

    /// Creates an IPv4 CIDR, rejecting addresses with non-zero host bits.
    ///
    /// # Errors
    ///
    /// Returns [`CidrError::MaskOutOfRange`] or [`CidrError::HostBitsSet`].
    pub const fn from_exact(addr: Ipv4Addr, mask_bits: u8) -> Result<Self, CidrError> {
        if mask_bits > 32 {
            return Err(CidrError::MaskOutOfRange);
        }
        let bits = u32::from_be_bytes(addr.octets());
        let mask = v4_mask(mask_bits);
        if (bits & !mask) != 0 {
            return Err(CidrError::HostBitsSet);
        }
        Ok(Self {
            network: bits,
            mask_bits,
        })
    }

    /// Single-host `/32` network.
    #[must_use]
    pub const fn single_host(addr: Ipv4Addr) -> Self {
        Self {
            network: u32::from_be_bytes(addr.octets()),
            mask_bits: 32,
        }
    }

    /// Default route `0.0.0.0/0`.
    #[must_use]
    pub const fn any_route() -> Self {
        Self {
            network: 0,
            mask_bits: 0,
        }
    }

    /// Parses an IPv4 CIDR string, masking host bits.
    ///
    /// # Errors
    ///
    /// Returns [`CidrError::InvalidSyntax`] or [`CidrError::MaskOutOfRange`].
    pub fn parse_masked(text: &str) -> Result<Self, CidrError> {
        let (addr_str, mask_bits) = split_cidr(text)?;
        let addr: Ipv4Addr = addr_str.parse().map_err(|_e| CidrError::InvalidSyntax)?;
        Self::from_masked(addr, mask_bits)
    }

    /// Decodes an IPv4 CIDR notation and fails when host bits are set.
    ///
    /// # Errors
    ///
    /// Returns [`CidrError::InvalidSyntax`], [`CidrError::MaskOutOfRange`], or [`CidrError::HostBitsSet`].
    pub fn parse_exact(text: &str) -> Result<Self, CidrError> {
        let (addr_str, mask_bits) = split_cidr(text)?;
        let addr: Ipv4Addr = addr_str.parse().map_err(|_e| CidrError::InvalidSyntax)?;
        Self::from_exact(addr, mask_bits)
    }

    /// Returns the masked base IPv4 address.
    #[must_use]
    pub const fn network(self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.network)
    }

    /// Returns the raw big-endian network bits.
    #[must_use]
    pub const fn network_bits(self) -> u32 {
        self.network
    }

    /// Returns the CIDR mask bit count (`0..=32`).
    #[must_use]
    pub const fn mask_bits(self) -> u8 {
        self.mask_bits
    }

    /// Returns `true` if `addr` belongs to this network.
    #[must_use]
    pub const fn contains_addr(self, addr: Ipv4Addr) -> bool {
        let bits = u32::from_be_bytes(addr.octets());
        (bits & v4_mask(self.mask_bits)) == self.network
    }

    /// Returns `true` if `other` is a subnet of (or equal to) `self`.
    #[must_use]
    pub const fn is_supernet_of(self, other: Self) -> bool {
        other.mask_bits >= self.mask_bits && (other.network & v4_mask(self.mask_bits)) == self.network
    }

    /// Reports whether `self` and `other` intersect on at least one IPv4 address.
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        let min_bits = if self.mask_bits < other.mask_bits {
            self.mask_bits
        } else {
            other.mask_bits
        };
        let mask = v4_mask(min_bits);
        (self.network & mask) == (other.network & mask)
    }
}

/// Canonical IPv6 CIDR network (`network` always masked to `mask_bits`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ipv6Net {
    network: u128,
    mask_bits: u8,
}

impl Ipv6Net {
    /// Creates an IPv6 CIDR, masking off any host bits.
    ///
    /// # Errors
    ///
    /// Returns [`CidrError::MaskOutOfRange`] if `mask_bits > 128`.
    pub const fn from_masked(addr: Ipv6Addr, mask_bits: u8) -> Result<Self, CidrError> {
        if mask_bits > 128 {
            return Err(CidrError::MaskOutOfRange);
        }
        let bits = u128::from_be_bytes(addr.octets());
        let mask = v6_mask(mask_bits);
        Ok(Self {
            network: bits & mask,
            mask_bits,
        })
    }

    /// Creates an IPv6 CIDR, rejecting addresses with non-zero host bits.
    ///
    /// # Errors
    ///
    /// Returns [`CidrError::MaskOutOfRange`] or [`CidrError::HostBitsSet`].
    pub const fn from_exact(addr: Ipv6Addr, mask_bits: u8) -> Result<Self, CidrError> {
        if mask_bits > 128 {
            return Err(CidrError::MaskOutOfRange);
        }
        let bits = u128::from_be_bytes(addr.octets());
        let mask = v6_mask(mask_bits);
        if (bits & !mask) != 0 {
            return Err(CidrError::HostBitsSet);
        }
        Ok(Self {
            network: bits,
            mask_bits,
        })
    }

    /// Single-host `/128` network.
    #[must_use]
    pub const fn single_host(addr: Ipv6Addr) -> Self {
        Self {
            network: u128::from_be_bytes(addr.octets()),
            mask_bits: 128,
        }
    }

    /// Default route `::/0`.
    #[must_use]
    pub const fn any_route() -> Self {
        Self {
            network: 0,
            mask_bits: 0,
        }
    }

    /// Decodes an IPv6 CIDR notation, clearing host bits.
    ///
    /// # Errors
    ///
    /// Returns [`CidrError::InvalidSyntax`] or [`CidrError::MaskOutOfRange`].
    pub fn parse_masked(text: &str) -> Result<Self, CidrError> {
        let (addr_str, mask_bits) = split_cidr(text)?;
        let addr: Ipv6Addr = addr_str.parse().map_err(|_e| CidrError::InvalidSyntax)?;
        Self::from_masked(addr, mask_bits)
    }

    /// Decodes an IPv6 CIDR notation and fails when host bits are set.
    ///
    /// # Errors
    ///
    /// Returns [`CidrError::InvalidSyntax`], [`CidrError::MaskOutOfRange`], or [`CidrError::HostBitsSet`].
    pub fn parse_exact(text: &str) -> Result<Self, CidrError> {
        let (addr_str, mask_bits) = split_cidr(text)?;
        let addr: Ipv6Addr = addr_str.parse().map_err(|_e| CidrError::InvalidSyntax)?;
        Self::from_exact(addr, mask_bits)
    }

    /// Returns the masked base IPv6 address.
    #[must_use]
    pub const fn network(self) -> Ipv6Addr {
        Ipv6Addr::from_bits(self.network)
    }

    /// Returns the raw big-endian network bits.
    #[must_use]
    pub const fn network_bits(self) -> u128 {
        self.network
    }

    /// Returns the CIDR mask bit count (`0..=128`).
    #[must_use]
    pub const fn mask_bits(self) -> u8 {
        self.mask_bits
    }

    /// Returns `true` if `addr` belongs to this network.
    #[must_use]
    pub const fn contains_addr(self, addr: Ipv6Addr) -> bool {
        let bits = u128::from_be_bytes(addr.octets());
        (bits & v6_mask(self.mask_bits)) == self.network
    }

    /// Returns `true` if `other` is a subnet of (or equal to) `self`.
    #[must_use]
    pub const fn is_supernet_of(self, other: Self) -> bool {
        other.mask_bits >= self.mask_bits && (other.network & v6_mask(self.mask_bits)) == self.network
    }

    /// Reports whether `self` and `other` intersect on at least one IPv6 address.
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        let min_bits = if self.mask_bits < other.mask_bits {
            self.mask_bits
        } else {
            other.mask_bits
        };
        let mask = v6_mask(min_bits);
        (self.network & mask) == (other.network & mask)
    }
}

/// Dual-stack IPv4 or IPv6 CIDR network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum IpNet {
    /// IPv4 network.
    V4(Ipv4Net),
    /// IPv6 network.
    V6(Ipv6Net),
}

impl IpNet {
    /// Decodes an IPv4 or IPv6 CIDR notation and fails when host bits are set.
    ///
    /// # Errors
    ///
    /// Returns [`CidrError`] on malformed syntax, out-of-range mask, or non-zero host bits.
    pub fn parse_exact(text: &str) -> Result<Self, CidrError> {
        if text.contains(':') {
            Ok(Self::V6(Ipv6Net::parse_exact(text)?))
        } else {
            Ok(Self::V4(Ipv4Net::parse_exact(text)?))
        }
    }

    /// Prefix width in bits (`0..=32` for v4, `0..=128` for v6).
    #[must_use]
    pub const fn mask_bits(self) -> u8 {
        match self {
            Self::V4(net) => net.mask_bits(),
            Self::V6(net) => net.mask_bits(),
        }
    }

    /// Returns `true` if `ip` belongs to this network.
    #[must_use]
    pub const fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4(net), IpAddr::V4(addr)) => net.contains_addr(addr),
            (Self::V6(net), IpAddr::V6(addr)) => net.contains_addr(addr),
            _ => false,
        }
    }
}

const fn v4_mask(mask_bits: u8) -> u32 {
    if mask_bits == 0 {
        0
    } else {
        u32::MAX << (32 - mask_bits)
    }
}

const fn v6_mask(mask_bits: u8) -> u128 {
    if mask_bits == 0 {
        0
    } else {
        u128::MAX << (128 - mask_bits)
    }
}

fn split_cidr(text: &str) -> Result<(&str, u8), CidrError> {
    let (addr, mask_str) = text.split_once('/').ok_or(CidrError::InvalidSyntax)?;
    if mask_str.is_empty() || (mask_str.len() > 1 && mask_str.starts_with('0')) {
        return Err(CidrError::InvalidSyntax);
    }
    if !mask_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CidrError::InvalidSyntax);
    }
    let mask_bits: u8 = mask_str.parse().map_err(|_e| CidrError::MaskOutOfRange)?;
    Ok((addr, mask_bits))
}
