use std::sync::RwLock;

use neurawaf_core::config::{normalize_host, SiteRoute};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct ResolvedRoute {
    pub site: Option<SiteRoute>,
    pub upstream_urls: Vec<String>,
    pub preserve_host: bool,
}

impl ResolvedRoute {
    pub fn site_label(&self) -> &str {
        match &self.site {
            Some(site) => &site.host,
            None => "default",
        }
    }
}

/// Thread-safe runtime virtual-host router supporting exact hosts, wildcard subdomains,
/// multi-backend upstream pools, and per-site WAF policy overrides with fallback to the default pool.
pub struct SiteRouter {
    default_upstreams: RwLock<Vec<String>>,
    sites: RwLock<Vec<SiteRoute>>,
}

impl SiteRouter {
    pub fn new(default_upstreams: Vec<String>, initial_sites: Vec<SiteRoute>) -> Self {
        let cleaned: Vec<String> = default_upstreams
            .into_iter()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty())
            .collect();
        let router = Self {
            default_upstreams: RwLock::new(cleaned),
            sites: RwLock::new(Vec::new()),
        };
        router.load_sites(initial_sites);
        router
    }

    pub fn update_default_upstreams(&self, default_upstreams: Vec<String>) {
        let cleaned: Vec<String> = default_upstreams
            .into_iter()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty())
            .collect();
        if !cleaned.is_empty() {
            if let Ok(mut guard) = self.default_upstreams.write() {
                *guard = cleaned;
            }
        }
    }

    pub fn default_upstream(&self) -> String {
        self.default_upstreams
            .read()
            .ok()
            .and_then(|g| g.first().cloned())
            .unwrap_or_default()
    }

    pub fn default_upstreams(&self) -> Vec<String> {
        self.default_upstreams
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Collects all unique configured upstream URLs across default pool and enabled virtual hosts.
    pub fn all_upstream_urls(&self) -> Vec<String> {
        let mut urls = self.default_upstreams();
        if let Ok(guard) = self.sites.read() {
            for site in guard.iter().filter(|s| s.enabled) {
                for u in site.effective_upstreams() {
                    if !urls.contains(&u) {
                        urls.push(u);
                    }
                }
            }
        }
        urls
    }

    pub fn load_sites(&self, sites: Vec<SiteRoute>) {
        let mut normalized = Vec::with_capacity(sites.len());
        for mut site in sites {
            if site.validate().is_ok() {
                normalize_site_fields(&mut site);
                normalized.push(site);
            }
        }
        if let Ok(mut guard) = self.sites.write() {
            *guard = normalized;
        }
    }

    pub fn list(&self) -> Vec<SiteRoute> {
        self.sites
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    pub fn upsert(&self, mut site: SiteRoute) -> Result<SiteRoute, String> {
        site.validate().map_err(|e| e.to_string())?;
        normalize_site_fields(&mut site);

        if let Ok(mut guard) = self.sites.write() {
            // Prevent two distinct site IDs from claiming the exact same host pattern.
            if guard
                .iter()
                .any(|existing| existing.id != site.id && existing.host == site.host)
            {
                return Err(format!(
                    "a site route for host '{}' already exists",
                    site.host
                ));
            }

            if let Some(existing) = guard.iter_mut().find(|s| s.id == site.id) {
                *existing = site.clone();
            } else {
                guard.push(site.clone());
                guard.sort_by(|a, b| a.host.cmp(&b.host));
            }
        }
        Ok(site)
    }

    pub fn set_enabled(&self, id: &str, enabled: bool) -> Result<SiteRoute, String> {
        if let Ok(mut guard) = self.sites.write() {
            if let Some(existing) = guard.iter_mut().find(|s| s.id == id) {
                existing.enabled = enabled;
                return Ok(existing.clone());
            }
        }
        Err(format!("site '{id}' not found"))
    }

    pub fn delete(&self, id: &str) -> bool {
        if let Ok(mut guard) = self.sites.write() {
            let before = guard.len();
            guard.retain(|s| s.id != id);
            return guard.len() < before;
        }
        false
    }

    /// Resolves an incoming HTTP `Host` / `:authority` header to the most specific enabled
    /// `SiteRoute` (exact match > longest wildcard suffix > default upstream pool fallback).
    pub fn resolve(&self, raw_host: Option<&str>) -> ResolvedRoute {
        let normalized = raw_host.map(normalize_host).unwrap_or_default();
        if !normalized.is_empty() {
            if let Ok(guard) = self.sites.read() {
                let best = guard
                    .iter()
                    .filter_map(|site| site.match_specificity(&normalized).map(|rank| (rank, site)))
                    .max_by_key(|(rank, _)| *rank)
                    .map(|(_, site)| site.clone());

                if let Some(site) = best {
                    let upstreams = site.effective_upstreams();
                    return ResolvedRoute {
                        upstream_urls: upstreams,
                        preserve_host: site.preserve_host,
                        site: Some(site),
                    };
                }
            }
        }

        ResolvedRoute {
            site: None,
            upstream_urls: self.default_upstreams(),
            preserve_host: false,
        }
    }
}

fn normalize_site_fields(site: &mut SiteRoute) {
    site.host = normalize_host(&site.host);
    let pool = site.effective_upstreams();
    site.upstream_urls = pool.clone();
    site.upstream_url = pool.first().cloned().unwrap_or_default();
    site.name = site.name.trim().to_string();
    if site.name.is_empty() {
        site.name = site.host.clone();
    }
    if site.id.trim().is_empty() {
        let short = &Uuid::new_v4().simple().to_string()[..8].to_ascii_uppercase();
        site.id = format!("SITE-{short}");
    } else {
        site.id = site.id.trim().to_string();
    }
}

#[cfg(test)]
mod tests {
    use neurawaf_core::config::WafMode;

    use super::*;

    fn mk_site(id: &str, host: &str, upstream: &str) -> SiteRoute {
        SiteRoute {
            id: id.to_string(),
            name: host.to_string(),
            host: host.to_string(),
            upstream_url: upstream.to_string(),
            upstream_urls: Vec::new(),
            mode: Some(WafMode::Monitor),
            block_threshold: Some(0.5),
            preserve_host: true,
            enabled: true,
        }
    }

    #[test]
    fn resolves_exact_wildcard_precedence_and_fallback() {
        let router = SiteRouter::new(
            vec!["http://127.0.0.1:3000".to_string()],
            vec![
                mk_site("SITE-WILD", "*.example.com", "http://127.0.0.1:4001"),
                mk_site(
                    "SITE-DEEP-WILD",
                    "*.api.example.com",
                    "http://127.0.0.1:4002",
                ),
                mk_site("SITE-EXACT", "v1.api.example.com", "http://127.0.0.1:4003"),
            ],
        );

        // Exact match wins over wildcards and strips :port
        let exact = router.resolve(Some("V1.API.EXAMPLE.COM:8443"));
        assert_eq!(exact.upstream_urls, vec!["http://127.0.0.1:4003"]);
        assert_eq!(exact.site_label(), "v1.api.example.com");

        // Deeper wildcard wins over broader wildcard
        let deep = router.resolve(Some("v2.api.example.com"));
        assert_eq!(deep.upstream_urls, vec!["http://127.0.0.1:4002"]);

        // Broad wildcard matches sibling subdomain
        let broad = router.resolve(Some("shop.example.com"));
        assert_eq!(broad.upstream_urls, vec!["http://127.0.0.1:4001"]);

        // Apex domain does not match *.example.com -> falls back to default
        let apex = router.resolve(Some("example.com"));
        assert_eq!(apex.upstream_urls, vec!["http://127.0.0.1:3000"]);
        assert!(apex.site.is_none());

        // Disabling exact site falls through to deeper wildcard
        router.set_enabled("SITE-EXACT", false).unwrap();
        let after_disable = router.resolve(Some("v1.api.example.com"));
        assert_eq!(after_disable.upstream_urls, vec!["http://127.0.0.1:4002"]);

        // Duplicate host rejected for different ID
        let dup = router.upsert(mk_site(
            "SITE-DUP",
            "shop.example.com",
            "http://127.0.0.1:9",
        ));
        assert!(dup.is_ok());
        let dup2 = router.upsert(mk_site(
            "SITE-DUP-2",
            "shop.example.com",
            "http://127.0.0.1:9",
        ));
        assert!(dup2.is_err());
    }
}
