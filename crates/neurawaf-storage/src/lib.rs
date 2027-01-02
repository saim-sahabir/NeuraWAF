use std::net::IpAddr;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
use neurawaf_core::config::{
    AlertFormat, AlertsConfig, ChallengeConfig, DlpConfig, PathRateLimitRule, PolicyConfig,
    SecurityHeadersConfig, SiteRoute, WafMode,
};
use neurawaf_core::events::SecurityEvent;
use neurawaf_core::models::{
    CustomRule, CustomRuleAction, Decision, RuleTarget, ThreatCategory, ThreatFinding,
};
use neurawaf_core::net::IpEntry;
use rusqlite::{params, Connection, OptionalExtension};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("storage lock poisoned")]
    LockPoisoned,
    #[error("failed to create database directory: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredIpLists {
    pub blocklist: Vec<IpEntry>,
    pub allowlist: Vec<IpEntry>,
}

/// Thread-safe SQLite persistence store for NeuraWAF runtime state and event history.
pub struct Storage {
    conn: Mutex<Connection>,
    max_events: usize,
    path_label: String,
}

impl Storage {
    pub fn open(path: impl AsRef<Path>, max_events: usize) -> Result<Self, StorageError> {
        let path_ref = path.as_ref();
        let path_str = path_ref.to_string_lossy().into_owned();
        if path_str != ":memory:" {
            if let Some(parent) = path_ref.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
        }

        let conn = if path_str == ":memory:" {
            Connection::open_in_memory()?
        } else {
            Connection::open(path_ref)?
        };

        conn.busy_timeout(Duration::from_secs(5))?;
        if path_str != ":memory:" {
            let _ = conn.pragma_update(None, "journal_mode", "WAL");
            let _ = conn.pragma_update(None, "synchronous", "NORMAL");
        }

        let storage = Self {
            conn: Mutex::new(conn),
            max_events: max_events.max(100),
            path_label: path_str,
        };
        storage.migrate()?;
        Ok(storage)
    }

    pub fn open_in_memory(max_events: usize) -> Result<Self, StorageError> {
        Self::open(":memory:", max_events)
    }

    pub fn path_label(&self) -> &str {
        &self.path_label
    }

    fn migrate(&self) -> Result<(), StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS policy (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                mode TEXT NOT NULL,
                block_threshold REAL NOT NULL,
                rule_weight REAL NOT NULL,
                ai_weight REAL NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ip_lists (
                ip TEXT PRIMARY KEY,
                list_kind TEXT NOT NULL CHECK (list_kind IN ('blocklist', 'allowlist')),
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS custom_rules (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                category TEXT NOT NULL,
                target TEXT NOT NULL,
                pattern TEXT NOT NULL,
                severity REAL NOT NULL,
                action TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS security_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                request_id TEXT NOT NULL UNIQUE,
                timestamp TEXT NOT NULL,
                client_ip TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                query TEXT,
                decision TEXT NOT NULL,
                combined_score REAL NOT NULL,
                rule_score REAL NOT NULL,
                ai_score REAL NOT NULL,
                findings_json TEXT NOT NULL,
                ai_reasoning TEXT NOT NULL,
                ai_signals_json TEXT NOT NULL,
                latency_us INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_security_events_seq
                ON security_events (seq DESC);
            CREATE INDEX IF NOT EXISTS idx_security_events_decision
                ON security_events (decision, seq DESC);

            CREATE TABLE IF NOT EXISTS alerts_config (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                enabled INTEGER NOT NULL,
                format TEXT NOT NULL,
                webhook_url TEXT,
                webhook_url_env TEXT NOT NULL,
                min_score REAL NOT NULL,
                cooldown_secs INTEGER NOT NULL,
                alert_on_rate_limit INTEGER NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sites (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                host TEXT NOT NULL,
                upstream_url TEXT NOT NULL,
                upstream_urls_json TEXT NOT NULL DEFAULT '[]',
                mode TEXT,
                block_threshold REAL,
                preserve_host INTEGER NOT NULL,
                enabled INTEGER NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS security_headers_config (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                config_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS challenge_config (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                config_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS dlp_config (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                config_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS path_rate_limits (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                path_prefix TEXT NOT NULL,
                methods_json TEXT NOT NULL,
                requests_per_window INTEGER NOT NULL,
                window_secs INTEGER NOT NULL,
                enabled INTEGER NOT NULL,
                updated_at TEXT NOT NULL
            );
            ",
        )?;
        // Backward-compatible migration for existing SQLite databases created before multi-upstream pools.
        let _ = conn.execute(
            "ALTER TABLE sites ADD COLUMN upstream_urls_json TEXT NOT NULL DEFAULT '[]'",
            [],
        );
        Ok(())
    }

    pub fn load_alerts_config(&self) -> Result<Option<AlertsConfig>, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let row = conn
            .query_row(
                "SELECT enabled, format, webhook_url, webhook_url_env, min_score, cooldown_secs, alert_on_rate_limit
                 FROM alerts_config WHERE id = 1",
                [],
                |r| {
                    let fmt_str: String = r.get(1)?;
                    let format = match fmt_str.as_str() {
                        "slack" => AlertFormat::Slack,
                        "discord" => AlertFormat::Discord,
                        _ => AlertFormat::Generic,
                    };
                    Ok(AlertsConfig {
                        enabled: r.get::<_, i64>(0)? != 0,
                        format,
                        webhook_url: r.get(2)?,
                        webhook_url_env: r.get(3)?,
                        min_score: r.get::<_, f64>(4)? as f32,
                        cooldown_secs: r.get::<_, i64>(5)?.max(0) as u64,
                        alert_on_rate_limit: r.get::<_, i64>(6)? != 0,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn save_alerts_config(&self, cfg: &AlertsConfig) -> Result<(), StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let fmt_str = match cfg.format {
            AlertFormat::Generic => "generic",
            AlertFormat::Slack => "slack",
            AlertFormat::Discord => "discord",
        };
        conn.execute(
            "INSERT INTO alerts_config (
                id, enabled, format, webhook_url, webhook_url_env, min_score,
                cooldown_secs, alert_on_rate_limit, updated_at
             ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
               enabled = excluded.enabled,
               format = excluded.format,
               webhook_url = excluded.webhook_url,
               webhook_url_env = excluded.webhook_url_env,
               min_score = excluded.min_score,
               cooldown_secs = excluded.cooldown_secs,
               alert_on_rate_limit = excluded.alert_on_rate_limit,
               updated_at = excluded.updated_at",
            params![
                if cfg.enabled { 1i64 } else { 0i64 },
                fmt_str,
                cfg.webhook_url,
                cfg.webhook_url_env,
                cfg.min_score as f64,
                cfg.cooldown_secs as i64,
                if cfg.alert_on_rate_limit { 1i64 } else { 0i64 },
                Utc::now().to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn load_policy(&self) -> Result<Option<PolicyConfig>, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let row = conn
            .query_row(
                "SELECT mode, block_threshold, rule_weight, ai_weight FROM policy WHERE id = 1",
                [],
                |r| {
                    let mode_str: String = r.get(0)?;
                    let mode = match mode_str.as_str() {
                        "monitor" => WafMode::Monitor,
                        _ => WafMode::Block,
                    };
                    Ok(PolicyConfig {
                        mode,
                        block_threshold: r.get::<_, f64>(1)? as f32,
                        rule_weight: r.get::<_, f64>(2)? as f32,
                        ai_weight: r.get::<_, f64>(3)? as f32,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn save_policy(&self, policy: &PolicyConfig) -> Result<(), StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let mode_str = match policy.mode {
            WafMode::Block => "block",
            WafMode::Monitor => "monitor",
        };
        conn.execute(
            "INSERT INTO policy (id, mode, block_threshold, rule_weight, ai_weight, updated_at)
             VALUES (1, ?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
               mode = excluded.mode,
               block_threshold = excluded.block_threshold,
               rule_weight = excluded.rule_weight,
               ai_weight = excluded.ai_weight,
               updated_at = excluded.updated_at",
            params![
                mode_str,
                policy.block_threshold as f64,
                policy.rule_weight as f64,
                policy.ai_weight as f64,
                Utc::now().to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn load_ip_lists(&self) -> Result<StoredIpLists, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let mut stmt = conn.prepare("SELECT ip, list_kind FROM ip_lists ORDER BY ip ASC")?;
        let mut blocklist = Vec::new();
        let mut allowlist = Vec::new();

        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (ip_str, kind) = row?;
            if let Ok(entry) = IpEntry::parse(&ip_str) {
                match kind.as_str() {
                    "blocklist" => blocklist.push(entry),
                    "allowlist" => allowlist.push(entry),
                    _ => {}
                }
            }
        }
        Ok(StoredIpLists {
            blocklist,
            allowlist,
        })
    }

    pub fn upsert_ip(
        &self,
        entry: impl Into<IpEntry>,
        list_kind: &str,
    ) -> Result<(), StorageError> {
        let entry = entry.into();
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO ip_lists (ip, list_kind, created_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(ip) DO UPDATE SET
               list_kind = excluded.list_kind,
               created_at = excluded.created_at",
            params![entry.to_string(), list_kind, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn delete_ip(
        &self,
        entry: impl Into<IpEntry>,
        list_kind: &str,
    ) -> Result<(), StorageError> {
        let entry = entry.into();
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        conn.execute(
            "DELETE FROM ip_lists WHERE ip = ?1 AND list_kind = ?2",
            params![entry.to_string(), list_kind],
        )?;
        Ok(())
    }

    pub fn list_custom_rules(&self) -> Result<Vec<CustomRule>, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT id, name, description, category, target, pattern, severity, action, enabled, created_at
             FROM custom_rules
             ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            let cat_str: String = r.get(3)?;
            let target_str: String = r.get(4)?;
            let action_str: String = r.get(7)?;
            let created_str: String = r.get(9)?;

            let category = serde_json::from_str::<ThreatCategory>(&format!("\"{cat_str}\""))
                .unwrap_or(ThreatCategory::CustomRule);
            let target = serde_json::from_str::<RuleTarget>(&format!("\"{target_str}\""))
                .unwrap_or(RuleTarget::Payload);
            let action = serde_json::from_str::<CustomRuleAction>(&format!("\"{action_str}\""))
                .unwrap_or(CustomRuleAction::Block);
            let created_at = DateTime::parse_from_rfc3339(&created_str)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());

            Ok(CustomRule {
                id: r.get(0)?,
                name: r.get(1)?,
                description: r.get(2)?,
                category,
                target,
                pattern: r.get(5)?,
                severity: r.get::<_, f64>(6)? as f32,
                action,
                enabled: r.get::<_, i64>(8)? != 0,
                created_at,
            })
        })?;

        let mut rules = Vec::new();
        for row in rows {
            rules.push(row?);
        }
        Ok(rules)
    }

    pub fn upsert_custom_rule(&self, rule: &CustomRule) -> Result<(), StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let cat = enum_snake_str(&rule.category)?;
        let target = enum_snake_str(&rule.target)?;
        let action = enum_snake_str(&rule.action)?;

        conn.execute(
            "INSERT INTO custom_rules (id, name, description, category, target, pattern, severity, action, enabled, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name,
               description = excluded.description,
               category = excluded.category,
               target = excluded.target,
               pattern = excluded.pattern,
               severity = excluded.severity,
               action = excluded.action,
               enabled = excluded.enabled",
            params![
                rule.id,
                rule.name,
                rule.description,
                cat,
                target,
                rule.pattern,
                rule.severity as f64,
                action,
                if rule.enabled { 1i64 } else { 0i64 },
                rule.created_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn delete_custom_rule(&self, id: &str) -> Result<bool, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let affected = conn.execute("DELETE FROM custom_rules WHERE id = ?1", params![id])?;
        Ok(affected > 0)
    }

    pub fn insert_event(&self, event: &SecurityEvent) -> Result<(), StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let decision = enum_snake_str(&event.decision)?;
        let findings_json = serde_json::to_string(&event.findings)?;
        let signals_json = serde_json::to_string(&event.ai_signals)?;

        conn.execute(
            "INSERT OR REPLACE INTO security_events (
                request_id, timestamp, client_ip, method, path, query, decision,
                combined_score, rule_score, ai_score, findings_json, ai_reasoning,
                ai_signals_json, latency_us
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                event.request_id,
                event.timestamp.to_rfc3339(),
                event.client_ip.to_string(),
                event.method,
                event.path,
                event.query,
                decision,
                event.combined_score as f64,
                event.rule_score as f64,
                event.ai_score as f64,
                findings_json,
                event.ai_reasoning,
                signals_json,
                event.latency_us as i64,
            ],
        )?;

        // Enforce retention cap periodically by trimming oldest rows beyond max_events.
        conn.execute(
            "DELETE FROM security_events
             WHERE seq NOT IN (
                 SELECT seq FROM security_events ORDER BY seq DESC LIMIT ?1
             )",
            params![self.max_events as i64],
        )?;
        Ok(())
    }

    pub fn load_recent_events(&self, limit: usize) -> Result<Vec<SecurityEvent>, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT request_id, timestamp, client_ip, method, path, query, decision,
                    combined_score, rule_score, ai_score, findings_json, ai_reasoning,
                    ai_signals_json, latency_us
             FROM security_events
             ORDER BY seq DESC
             LIMIT ?1",
        )?;

        let rows = stmt.query_map(params![limit.max(1) as i64], |r| {
            let ts_str: String = r.get(1)?;
            let ip_str: String = r.get(2)?;
            let dec_str: String = r.get(6)?;
            let findings_str: String = r.get(10)?;
            let signals_str: String = r.get(12)?;

            let timestamp = DateTime::parse_from_rfc3339(&ts_str)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            let client_ip = ip_str
                .parse::<IpAddr>()
                .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
            let decision = serde_json::from_str::<Decision>(&format!("\"{dec_str}\""))
                .unwrap_or(Decision::Allow);
            let findings: Vec<ThreatFinding> =
                serde_json::from_str(&findings_str).unwrap_or_default();
            let ai_signals: Vec<String> = serde_json::from_str(&signals_str).unwrap_or_default();

            Ok(SecurityEvent {
                request_id: r.get(0)?,
                timestamp,
                client_ip,
                method: r.get(3)?,
                path: r.get(4)?,
                query: r.get(5)?,
                decision,
                combined_score: r.get::<_, f64>(7)? as f32,
                rule_score: r.get::<_, f64>(8)? as f32,
                ai_score: r.get::<_, f64>(9)? as f32,
                findings,
                ai_reasoning: r.get(11)?,
                ai_signals,
                latency_us: r.get::<_, i64>(13)?.max(0) as u64,
            })
        })?;

        let mut events = Vec::new();
        for row in rows {
            events.push(row?);
        }
        Ok(events)
    }

    pub fn clear_events(&self) -> Result<(), StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        conn.execute("DELETE FROM security_events", [])?;
        Ok(())
    }

    pub fn list_sites(&self) -> Result<Vec<SiteRoute>, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT id, name, host, upstream_url, upstream_urls_json, mode, block_threshold, preserve_host, enabled
             FROM sites
             ORDER BY host ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let urls_json: String = r.get(4)?;
            let upstream_urls: Vec<String> = serde_json::from_str(&urls_json).unwrap_or_default();
            let mode_opt: Option<String> = r.get(5)?;
            let mode = mode_opt.and_then(|s| match s.as_str() {
                "block" => Some(WafMode::Block),
                "monitor" => Some(WafMode::Monitor),
                _ => None,
            });
            let block_threshold = r.get::<_, Option<f64>>(6)?.map(|v| v as f32);
            Ok(SiteRoute {
                id: r.get(0)?,
                name: r.get(1)?,
                host: r.get(2)?,
                upstream_url: r.get(3)?,
                upstream_urls,
                mode,
                block_threshold,
                preserve_host: r.get::<_, i64>(7)? != 0,
                enabled: r.get::<_, i64>(8)? != 0,
            })
        })?;

        let mut sites = Vec::new();
        for row in rows {
            sites.push(row?);
        }
        Ok(sites)
    }

    pub fn upsert_site(&self, site: &SiteRoute) -> Result<(), StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let mode_opt = site.mode.map(|m| match m {
            WafMode::Block => "block",
            WafMode::Monitor => "monitor",
        });
        let urls_json = serde_json::to_string(&site.upstream_urls)?;
        conn.execute(
            "INSERT INTO sites (
                id, name, host, upstream_url, upstream_urls_json, mode, block_threshold, preserve_host, enabled, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name,
               host = excluded.host,
               upstream_url = excluded.upstream_url,
               upstream_urls_json = excluded.upstream_urls_json,
               mode = excluded.mode,
               block_threshold = excluded.block_threshold,
               preserve_host = excluded.preserve_host,
               enabled = excluded.enabled,
               updated_at = excluded.updated_at",
            params![
                site.id,
                site.name,
                site.host,
                site.upstream_url,
                urls_json,
                mode_opt,
                site.block_threshold.map(f64::from),
                if site.preserve_host { 1i64 } else { 0i64 },
                if site.enabled { 1i64 } else { 0i64 },
                Utc::now().to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn delete_site(&self, id: &str) -> Result<bool, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let affected = conn.execute("DELETE FROM sites WHERE id = ?1", params![id])?;
        Ok(affected > 0)
    }

    pub fn load_security_headers_config(
        &self,
    ) -> Result<Option<SecurityHeadersConfig>, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT config_json FROM security_headers_config WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match raw {
            Some(json_str) => Ok(Some(serde_json::from_str(&json_str)?)),
            None => Ok(None),
        }
    }

    pub fn save_security_headers_config(
        &self,
        cfg: &SecurityHeadersConfig,
    ) -> Result<(), StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let json_str = serde_json::to_string(cfg)?;
        conn.execute(
            "INSERT INTO security_headers_config (id, config_json, updated_at)
             VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET
               config_json = excluded.config_json,
               updated_at = excluded.updated_at",
            params![json_str, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn load_challenge_config(&self) -> Result<Option<ChallengeConfig>, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT config_json FROM challenge_config WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match raw {
            Some(json_str) => Ok(Some(serde_json::from_str(&json_str)?)),
            None => Ok(None),
        }
    }

    pub fn save_challenge_config(&self, cfg: &ChallengeConfig) -> Result<(), StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let json_str = serde_json::to_string(cfg)?;
        conn.execute(
            "INSERT INTO challenge_config (id, config_json, updated_at)
             VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET
               config_json = excluded.config_json,
               updated_at = excluded.updated_at",
            params![json_str, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn load_dlp_config(&self) -> Result<Option<DlpConfig>, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let raw: Option<String> = conn
            .query_row("SELECT config_json FROM dlp_config WHERE id = 1", [], |r| {
                r.get(0)
            })
            .optional()?;
        match raw {
            Some(json_str) => Ok(Some(serde_json::from_str(&json_str)?)),
            None => Ok(None),
        }
    }

    pub fn save_dlp_config(&self, cfg: &DlpConfig) -> Result<(), StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let json_str = serde_json::to_string(cfg)?;
        conn.execute(
            "INSERT INTO dlp_config (id, config_json, updated_at)
             VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET
               config_json = excluded.config_json,
               updated_at = excluded.updated_at",
            params![json_str, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn list_path_rate_limits(&self) -> Result<Vec<PathRateLimitRule>, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT id, name, path_prefix, methods_json, requests_per_window, window_secs, enabled
             FROM path_rate_limits
             ORDER BY length(path_prefix) DESC, id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let methods_json: String = r.get(3)?;
            let methods: Vec<String> = serde_json::from_str(&methods_json).unwrap_or_default();
            Ok(PathRateLimitRule {
                id: r.get(0)?,
                name: r.get(1)?,
                path_prefix: r.get(2)?,
                methods,
                requests_per_window: r.get::<_, i64>(4)?.max(1) as u32,
                window_secs: r.get::<_, i64>(5)?.max(1) as u64,
                enabled: r.get::<_, i64>(6)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn upsert_path_rate_limit(&self, rule: &PathRateLimitRule) -> Result<(), StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let methods_json = serde_json::to_string(&rule.methods)?;
        conn.execute(
            "INSERT INTO path_rate_limits (
                id, name, path_prefix, methods_json, requests_per_window, window_secs, enabled, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name,
               path_prefix = excluded.path_prefix,
               methods_json = excluded.methods_json,
               requests_per_window = excluded.requests_per_window,
               window_secs = excluded.window_secs,
               enabled = excluded.enabled,
               updated_at = excluded.updated_at",
            params![
                rule.id,
                rule.name,
                rule.path_prefix,
                methods_json,
                rule.requests_per_window as i64,
                rule.window_secs as i64,
                if rule.enabled { 1i64 } else { 0i64 },
                Utc::now().to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn delete_path_rate_limit(&self, id: &str) -> Result<bool, StorageError> {
        let conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let affected = conn.execute("DELETE FROM path_rate_limits WHERE id = ?1", params![id])?;
        Ok(affected > 0)
    }
}

fn enum_snake_str<T: serde::Serialize>(val: &T) -> Result<String, StorageError> {
    let raw = serde_json::to_string(val)?;
    Ok(raw.trim_matches('"').to_string())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn persists_policy_ip_lists_custom_rules_and_events() {
        let store = Storage::open_in_memory(100).unwrap();

        // Policy
        assert!(store.load_policy().unwrap().is_none());
        let pol = PolicyConfig {
            mode: WafMode::Monitor,
            block_threshold: 0.72,
            rule_weight: 0.5,
            ai_weight: 0.5,
        };
        store.save_policy(&pol).unwrap();
        let loaded_pol = store.load_policy().unwrap().unwrap();
        assert_eq!(loaded_pol.mode, WafMode::Monitor);
        assert!((loaded_pol.block_threshold - 0.72).abs() < 0.001);

        // IP lists (single IP + CIDR subnet)
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 12));
        let cidr = IpEntry::parse("198.51.100.0/24").unwrap();
        store.upsert_ip(ip, "blocklist").unwrap();
        store.upsert_ip(cidr, "blocklist").unwrap();
        let loaded_ips = store.load_ip_lists().unwrap();
        assert!(loaded_ips.blocklist.contains(&IpEntry::from_ip(ip)));
        assert!(loaded_ips.blocklist.contains(&cidr));
        store.delete_ip(ip, "blocklist").unwrap();
        store.delete_ip(cidr, "blocklist").unwrap();
        assert!(store.load_ip_lists().unwrap().blocklist.is_empty());

        // Security response headers
        let sh = SecurityHeadersConfig {
            content_security_policy: Some("default-src 'self'".to_string()),
            ..SecurityHeadersConfig::default()
        };
        store.save_security_headers_config(&sh).unwrap();
        let loaded_sh = store.load_security_headers_config().unwrap().unwrap();
        assert_eq!(
            loaded_sh.content_security_policy.as_deref(),
            Some("default-src 'self'")
        );

        // Bot PoW challenge config
        let ch = ChallengeConfig {
            enabled: true,
            min_score: 0.40,
            difficulty_bits: 14,
            cookie_ttl_secs: 900,
        };
        store.save_challenge_config(&ch).unwrap();
        let loaded_ch = store.load_challenge_config().unwrap().unwrap();
        assert!(loaded_ch.enabled);
        assert_eq!(loaded_ch.difficulty_bits, 14);
        assert_eq!(loaded_ch.cookie_ttl_secs, 900);

        // DLP config & per-path rate limits
        let dlp = DlpConfig {
            enabled: true,
            action: neurawaf_core::config::DlpAction::Block,
            ..DlpConfig::default()
        };
        store.save_dlp_config(&dlp).unwrap();
        let loaded_dlp = store.load_dlp_config().unwrap().unwrap();
        assert!(loaded_dlp.enabled);
        assert_eq!(loaded_dlp.action, neurawaf_core::config::DlpAction::Block);

        let prl = PathRateLimitRule {
            id: "RL-LOGIN".to_string(),
            name: "Login Guard".to_string(),
            path_prefix: "/api/login".to_string(),
            methods: vec!["POST".to_string()],
            requests_per_window: 5,
            window_secs: 60,
            enabled: true,
        };
        store.upsert_path_rate_limit(&prl).unwrap();
        let loaded_prls = store.list_path_rate_limits().unwrap();
        assert_eq!(loaded_prls.len(), 1);
        assert_eq!(loaded_prls[0].path_prefix, "/api/login");
        assert!(store.delete_path_rate_limit("RL-LOGIN").unwrap());
        assert!(store.list_path_rate_limits().unwrap().is_empty());

        // Custom rules
        let rule = CustomRule {
            id: "CUSTOM-001".to_string(),
            name: "Block secret admin".to_string(),
            description: "Deny access to legacy admin path".to_string(),
            category: ThreatCategory::CustomRule,
            target: RuleTarget::Path,
            pattern: r"^/legacy-admin".to_string(),
            severity: 0.95,
            action: CustomRuleAction::Block,
            enabled: true,
            created_at: Utc::now(),
        };
        store.upsert_custom_rule(&rule).unwrap();
        let rules = store.list_custom_rules().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].name, "Block secret admin");
        assert!(store.delete_custom_rule("CUSTOM-001").unwrap());
        assert!(store.list_custom_rules().unwrap().is_empty());

        // Sites
        let site = SiteRoute {
            id: "SITE-001".to_string(),
            name: "Public API".to_string(),
            host: "api.example.com".to_string(),
            upstream_url: "http://127.0.0.1:4001".to_string(),
            upstream_urls: vec![
                "http://127.0.0.1:4001".to_string(),
                "http://127.0.0.1:4002".to_string(),
            ],
            mode: Some(WafMode::Monitor),
            block_threshold: Some(0.55),
            preserve_host: true,
            enabled: true,
        };
        store.upsert_site(&site).unwrap();
        let sites = store.list_sites().unwrap();
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].host, "api.example.com");
        assert_eq!(sites[0].upstream_urls.len(), 2);
        assert_eq!(sites[0].mode, Some(WafMode::Monitor));
        assert!((sites[0].block_threshold.unwrap() - 0.55).abs() < 0.001);
        assert!(store.delete_site("SITE-001").unwrap());
        assert!(store.list_sites().unwrap().is_empty());

        // Security events
        let ev = SecurityEvent::synthetic(
            "req-1".into(),
            ip,
            "GET".into(),
            "/test".into(),
            None,
            Decision::Block,
            "test block",
        );
        store.insert_event(&ev).unwrap();
        let events = store.load_recent_events(10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].request_id, "req-1");
        store.clear_events().unwrap();
        assert!(store.load_recent_events(10).unwrap().is_empty());
    }
}
