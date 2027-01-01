use std::net::IpAddr;

use dashmap::DashSet;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpAccessDecision {
    BlocklistDeny,
    AllowlistBypass,
    Inspect,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpListsSnapshot {
    pub blocklist: Vec<IpAddr>,
    pub allowlist: Vec<IpAddr>,
}

/// Lock-free runtime IP blocklist and allowlist manager.
///
/// Explicit blocklist entries take precedence over allowlist entries.
#[derive(Default)]
pub struct IpAccessControl {
    blocklist: DashSet<IpAddr>,
    allowlist: DashSet<IpAddr>,
}

impl IpAccessControl {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check(&self, ip: IpAddr) -> IpAccessDecision {
        if self.blocklist.contains(&ip) {
            IpAccessDecision::BlocklistDeny
        } else if self.allowlist.contains(&ip) {
            IpAccessDecision::AllowlistBypass
        } else {
            IpAccessDecision::Inspect
        }
    }

    pub fn add_blocked(&self, ip: IpAddr) {
        self.allowlist.remove(&ip);
        self.blocklist.insert(ip);
    }

    pub fn remove_blocked(&self, ip: IpAddr) -> bool {
        self.blocklist.remove(&ip).is_some()
    }

    pub fn add_allowed(&self, ip: IpAddr) {
        self.blocklist.remove(&ip);
        self.allowlist.insert(ip);
    }

    pub fn remove_allowed(&self, ip: IpAddr) -> bool {
        self.allowlist.remove(&ip).is_some()
    }

    pub fn snapshot(&self) -> IpListsSnapshot {
        let mut blocklist: Vec<IpAddr> = self.blocklist.iter().map(|e| *e.key()).collect();
        let mut allowlist: Vec<IpAddr> = self.allowlist.iter().map(|e| *e.key()).collect();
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
}
