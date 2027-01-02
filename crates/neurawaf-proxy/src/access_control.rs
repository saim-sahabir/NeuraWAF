use std::net::IpAddr;

use dashmap::DashSet;
use neurawaf_core::net::IpEntry;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpAccessDecision {
    BlocklistDeny,
    AllowlistBypass,
    Inspect,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpListsSnapshot {
    pub blocklist: Vec<IpEntry>,
    pub allowlist: Vec<IpEntry>,
}

/// Lock-free runtime IP and CIDR subnet blocklist/allowlist manager.
///
/// Explicit blocklist entries (single IPs or CIDRs) always take precedence over allowlist entries.
#[derive(Default)]
pub struct IpAccessControl {
    blocklist: DashSet<IpEntry>,
    allowlist: DashSet<IpEntry>,
}

impl IpAccessControl {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check(&self, ip: IpAddr) -> IpAccessDecision {
        let exact = IpEntry::from_ip(ip);

        // 1. Blocklist check (exact O(1) hit first, then CIDR subnet match)
        if self.blocklist.contains(&exact)
            || self
                .blocklist
                .iter()
                .any(|entry| entry.is_cidr() && entry.contains(ip))
        {
            return IpAccessDecision::BlocklistDeny;
        }

        // 2. Allowlist check (exact O(1) hit first, then CIDR subnet match)
        if self.allowlist.contains(&exact)
            || self
                .allowlist
                .iter()
                .any(|entry| entry.is_cidr() && entry.contains(ip))
        {
            return IpAccessDecision::AllowlistBypass;
        }

        IpAccessDecision::Inspect
    }

    pub fn add_blocked(&self, entry: impl Into<IpEntry>) {
        let entry = entry.into();
        self.allowlist.remove(&entry);
        self.blocklist.insert(entry);
    }

    pub fn remove_blocked(&self, entry: impl Into<IpEntry>) -> bool {
        let entry = entry.into();
        self.blocklist.remove(&entry).is_some()
    }

    pub fn add_allowed(&self, entry: impl Into<IpEntry>) {
        let entry = entry.into();
        self.blocklist.remove(&entry);
        self.allowlist.insert(entry);
    }

    pub fn remove_allowed(&self, entry: impl Into<IpEntry>) -> bool {
        let entry = entry.into();
        self.allowlist.remove(&entry).is_some()
    }

    pub fn snapshot(&self) -> IpListsSnapshot {
        let mut blocklist: Vec<IpEntry> = self.blocklist.iter().map(|e| *e.key()).collect();
        let mut allowlist: Vec<IpEntry> = self.allowlist.iter().map(|e| *e.key()).collect();
        blocklist.sort();
        allowlist.sort();
        IpListsSnapshot {
            blocklist,
            allowlist,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn manages_blocklist_and_allowlist_exclusively() {
        let acl = IpAccessControl::new();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));

        assert_eq!(acl.check(ip), IpAccessDecision::Inspect);

        acl.add_allowed(ip);
        assert_eq!(acl.check(ip), IpAccessDecision::AllowlistBypass);

        acl.add_blocked(ip);
        assert_eq!(acl.check(ip), IpAccessDecision::BlocklistDeny);
        assert!(acl.snapshot().allowlist.is_empty());

        assert!(acl.remove_blocked(ip));
        assert_eq!(acl.check(ip), IpAccessDecision::Inspect);
    }

    #[test]
    fn matches_ipv4_and_ipv6_cidrs_with_blocklist_precedence() {
        let acl = IpAccessControl::new();
        acl.add_allowed(IpEntry::parse("10.0.0.0/8").unwrap());
        acl.add_blocked(IpEntry::parse("10.20.30.0/24").unwrap());
        acl.add_blocked(IpEntry::parse("2001:db8:dead::/48").unwrap());

        assert_eq!(
            acl.check("10.1.2.3".parse().unwrap()),
            IpAccessDecision::AllowlistBypass
        );
        // Blocklist CIDR overrides broader allowlist CIDR
        assert_eq!(
            acl.check("10.20.30.99".parse().unwrap()),
            IpAccessDecision::BlocklistDeny
        );
        assert_eq!(
            acl.check("2001:db8:dead:beef::1".parse().unwrap()),
            IpAccessDecision::BlocklistDeny
        );
        assert_eq!(
            acl.check("2001:db8:cafe::1".parse().unwrap()),
            IpAccessDecision::Inspect
        );
    }
}
