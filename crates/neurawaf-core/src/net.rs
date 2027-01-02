use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Represents either a single IPv4/IPv6 address or a canonicalized CIDR subnet.
///
/// Single host entries (`/32` for IPv4, `/128` for IPv6) display and serialize as plain
/// IP strings (e.g. `"203.0.113.9"`) for backward compatibility, while subnets include
/// their prefix length (e.g. `"198.51.100.0/24"`, `"2001:db8::/32"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IpEntry {
    V4 { network: u32, prefix_len: u8 },
    V6 { network: u128, prefix_len: u8 },
}

impl IpEntry {
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4 {
                network: u32::from(v4),
                prefix_len: 32,
            },
            IpAddr::V6(v6) => Self::V6 {
                network: u128::from(v6),
                prefix_len: 128,
            },
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("IP or CIDR entry cannot be empty".to_string());
        }

        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_part
                .trim()
                .parse()
                .map_err(|_| format!("invalid IP address in CIDR '{trimmed}'"))?;
            let prefix_len: u8 = prefix_part
                .trim()
                .parse()
                .map_err(|_| format!("invalid CIDR prefix length in '{trimmed}'"))?;

            match ip {
                IpAddr::V4(v4) => {
                    if prefix_len > 32 {
                        return Err(format!(
                            "IPv4 CIDR prefix length must be 0..=32 in '{trimmed}'"
                        ));
                    }
                    let mask = v4_mask(prefix_len);
                    Ok(Self::V4 {
                        network: u32::from(v4) & mask,
                        prefix_len,
                    })
                }
                IpAddr::V6(v6) => {
                    if prefix_len > 128 {
                        return Err(format!(
                            "IPv6 CIDR prefix length must be 0..=128 in '{trimmed}'"
                        ));
                    }
                    let mask = v6_mask(prefix_len);
                    Ok(Self::V6 {
                        network: u128::from(v6) & mask,
                        prefix_len,
                    })
                }
            }
        } else {
            let ip: IpAddr = trimmed
                .parse()
                .map_err(|_| format!("invalid IP address or CIDR '{trimmed}'"))?;
            Ok(Self::from_ip(ip))
        }
    }

    /// Returns `true` when this entry represents a multi-address subnet rather than a single host.
    pub fn is_cidr(self) -> bool {
        match self {
            Self::V4 { prefix_len, .. } => prefix_len < 32,
            Self::V6 { prefix_len, .. } => prefix_len < 128,
        }
    }

    /// Checks whether `ip` falls within this host or CIDR network.
    pub fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V4(v4),
            ) => (u32::from(v4) & v4_mask(prefix_len)) == network,
            (
                Self::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(v6),
            ) => (u128::from(v6) & v6_mask(prefix_len)) == network,
            _ => false,
        }
    }
}

impl From<IpAddr> for IpEntry {
    fn from(ip: IpAddr) -> Self {
        Self::from_ip(ip)
    }
}

impl FromStr for IpEntry {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for IpEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::V4 {
                network,
                prefix_len,
            } => {
                let addr = Ipv4Addr::from(network);
                if prefix_len == 32 {
                    write!(f, "{addr}")
                } else {
                    write!(f, "{addr}/{prefix_len}")
                }
            }
            Self::V6 {
                network,
                prefix_len,
            } => {
                let addr = Ipv6Addr::from(network);
                if prefix_len == 128 {
                    write!(f, "{addr}")
                } else {
                    write!(f, "{addr}/{prefix_len}")
                }
            }
        }
    }
}

impl Serialize for IpEntry {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for IpEntry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

fn v4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        !0u32 << (32 - prefix_len)
    }
}

fn v6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        !0u128 << (128 - prefix_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_canonicalizes_and_matches_ipv4_and_ipv6_cidrs() {
        let v4_single = IpEntry::parse("203.0.113.9").unwrap();
        assert!(!v4_single.is_cidr());
        assert_eq!(v4_single.to_string(), "203.0.113.9");
        assert!(v4_single.contains("203.0.113.9".parse().unwrap()));
        assert!(!v4_single.contains("203.0.113.10".parse().unwrap()));

        let v4_cidr = IpEntry::parse("198.51.100.42/24").unwrap();
        assert!(v4_cidr.is_cidr());
        assert_eq!(v4_cidr.to_string(), "198.51.100.0/24");
        assert!(v4_cidr.contains("198.51.100.1".parse().unwrap()));
        assert!(v4_cidr.contains("198.51.100.255".parse().unwrap()));
        assert!(!v4_cidr.contains("198.51.101.1".parse().unwrap()));

        let v4_all = IpEntry::parse("0.0.0.0/0").unwrap();
        assert!(v4_all.contains("8.8.8.8".parse().unwrap()));

        let v6_cidr = IpEntry::parse("2001:db8:abcd::5/48").unwrap();
        assert!(v6_cidr.is_cidr());
        assert_eq!(v6_cidr.to_string(), "2001:db8:abcd::/48");
        assert!(v6_cidr.contains("2001:db8:abcd:1234::1".parse().unwrap()));
        assert!(!v6_cidr.contains("2001:db8:abce::1".parse().unwrap()));

        assert!(IpEntry::parse("198.51.100.0/33").is_err());
        assert!(IpEntry::parse("2001:db8::/129").is_err());
        assert!(IpEntry::parse("not-an-ip").is_err());
    }
}
