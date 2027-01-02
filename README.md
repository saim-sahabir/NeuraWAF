# NeuraWAF

**NeuraWAF** is an AI-driven Web Application Firewall (WAF), async HTTP reverse proxy, and embedded Web Control Panel built as a modular Rust Cargo workspace monorepo.

It combines deterministic OWASP signature matching with a pluggable AI anomaly and semantic inspection pipeline to protect web applications with low latency.

## Monorepo Architecture

```text
NeuraWAF/
├── Cargo.toml                        # Root Cargo workspace manifest & shared dependencies
├── neurawaf.example.toml             # Documented sample configuration
├── Dockerfile                        # Multi-stage production container build
├── crates/
│   ├── neurawaf-core/                # Domain models, TOML config schema, atomic metrics, event ring buffer
│   ├── neurawaf-rules/               # OWASP regex rule engine, hot-reload custom rules & multi-pass decoder
│   ├── neurawaf-ai/                  # Pluggable AiAnalyzer trait (local ML + OpenAI-compatible LLM)
│   ├── neurawaf-engine/              # Hybrid InspectionEngine fusing rule & AI scores with live policy updates
│   ├── neurawaf-storage/             # WAL-mode SQLite persistence (policy, IP lists, custom rules, event history)
│   └── neurawaf-proxy/               # Axum reverse proxy, IP rate limiter, IP ACL, AuthManager, Control Plane API & UI
└── apps/
    ├── neurawaf-cli/                 # Main `neurawaf` binary (CLI flags, env overrides, graceful shutdown)
    └── neurawaf-panel/               # Web Control Panel UI (HTML/CSS/JS embedded at `/__neurawaf/`)
```

### Request Pipeline

```text
Client Request
      │
      ▼
┌─────────────────────────────────────────┐
│             neurawaf-proxy              │
│  1. Runtime IP Blocklist / Allowlist    │
│  2. Per-IP Sliding-Window Rate Limiter  │
│  3. neurawaf-rules  (Custom + OWASP)    │
│  4. neurawaf-ai     (Local ML / LLM)    │
│  5. neurawaf-engine (Policy Fusion)     │
│  6. neurawaf-storage (SQLite Telemetry) │
└──────────────┬──────────────────────────┘
       Allow / │ \ Block (403) / Rate Limit (429)
               ▼
        Upstream Origin
```

## Key Features

- **Async Rust Reverse Proxy (`axum` + `tokio` + `reqwest`)**: High-concurrency forwarding with bounded body inspection, graceful shutdown, **Multi-Host Virtual-Host Routing** (`exact` and `*.wildcard` domains with per-site WAF mode/threshold overrides and `Preserve Host`), and **Health-Checked Multi-Upstream Load Balancing** (lock-free round-robin across backend pools, transparent automatic failover on transport errors, passive recovery cooldowns, optional active HTTP health probes, and `x-neurawaf-upstream` attribution).
- **Hybrid Detection Engine**:
  - **Deterministic, Prompt-Injection & Custom Rule Engine (`neurawaf-rules`)**: Multi-pass percent-decoding normalization + built-in OWASP signatures (SQLi, XSS, Path Traversal, Command Injection, SSRF, scanners) + **OWASP LLM01 Prompt-Injection Guardrails** (`PROMPT-001`/`PROMPT-002` blocking jailbreaks, system-prompt extraction, and role-delimiter injection) + **hot-reloaded Custom WAF Rules** (`Block`, `Score`, and `Allow` exception actions with size-capped regex validation).
  - **Next-Gen AI Analyzer (`neurawaf-ai`)**:
    - `local_statistical` (default): Zero-dependency, sub-millisecond statistical/lexical anomaly scorer (Shannon entropy, metacharacter density, encoding obfuscation ratios, lexical & prompt-injection exploit signals).
    - **Behavioral Bot Profiling**: Lock-free per-IP rolling memory tracking endpoint scan breadth, burst cadence, headless/automation User-Agents, and exponentially-decayed cross-request offense reputation.
    - **Adaptive Traffic Baselines**: Per-endpoint Welford streaming mean/variance models (auto-normalizing numeric/UUID/hex path IDs to `:id`) trained exclusively on clean low-risk traffic to flag payload-size and entropy Z-score spikes without baseline poisoning.
    - `openai_compatible`: Hybrid two-stage inspector that escalates borderline/suspicious traffic to any OpenAI-compatible Chat Completions endpoint (OpenAI, Ollama, vLLM, LiteLLM) with timeout protection and automatic fallback.
- **SQLite Persistence (`neurawaf-storage`)**: Embedded WAL-mode SQLite (`rusqlite` bundled, zero external DB server) persists runtime policies, IP blocklist/allowlist entries, custom rules, virtual-host site routes, and security events across restarts (`--db-path` or `--no-storage`).
- **Embedded Web Control Panel (`apps/neurawaf-panel`)**: Served directly at `/__neurawaf/` with zero external runtime dependencies and a **Real-Time Server-Sent Events (SSE) Telemetry Stream** (`/__neurawaf/api/events/stream`) that pushes every security event instantaneously to the browser:
  - **Sign-In & Session Management**: Built-in administrator login screen backed by `HttpOnly; SameSite=Strict` session cookies, brute-force rate limiting, and one-click sign-out.
  - **Overview**: Live KPIs (updated instantaneously via SSE), threat category breakdown bars, active protection profile, and recent traffic table with slide-over event inspection drawer.
  - **Live Events**: Real-time streaming, filterable & searchable request telemetry log with matched OWASP/custom rules, AI signals, CSV/JSON audit exports, and one-click client IP blocking.
  - **Custom Rules**: Create, toggle, and delete hot-reloaded regex rules (`Block`, `Score`, `Allow` exception) persisted immediately to SQLite.
  - **AI Defense**: Live view of behavioral IP risk profiles (with one-click reset or block), learned endpoint baselines (active vs learning), and AI defense capability status.
  - **Sites & Upstreams**: Manage multi-host virtual-host routes (`api.example.com`, `*.staging.example.com`) with multi-backend round-robin pools, per-site policy overrides, and a live **Upstream Backend Health Pool** monitor table persisted to SQLite.
  - **Policy & Access**: Live runtime tuning of enforcement mode (`block` / `monitor`), block threshold, rule/AI fusion weights, security response headers, PoW bot challenge, webhook alerts, and IP/CIDR blocklist/allowlist management with zero restarts.
  - **Threat Playground**: Interactive dry-run request workbench (isolated from live behavioral/baseline memory) with OWASP, obfuscation, and LLM Prompt Injection presets plus optional Host override testing.
- **Edge Hardening (CIDR Subnets, Anti-Spoofing & Security Headers)**:
  - **IPv4/IPv6 CIDR Access Control**: Blocklist and allowlist support both single IPs and CIDR subnets (`198.51.100.0/24`, `2001:db8::/32`) with blocklist precedence and SQLite persistence.
  - **Trusted Proxy Validation (`server.trusted_proxies`)**: Prevents `X-Forwarded-For` IP spoofing by only trusting forwarded chains from configured proxy CIDRs using right-to-left hop resolution.
  - **Automatic Security Response Headers**: Live-configurable `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `HSTS`, `Content-Security-Policy`, and `Permissions-Policy`, plus automatic stripping of upstream `Server` and `X-Powered-By` headers.
  - **Interactive SHA-256 Proof-of-Work Bot Challenge**: Stateless HMAC-signed browser verification page using WebCrypto `SHA-256` for suspicious AI/behavioral traffic (without bypassing deterministic OWASP block rules), issuing IP-bound `HttpOnly` clearance cookies.
  - **Outbound Response DLP (Data Leak Prevention)**: Inspects text/JSON/HTML upstream responses for accidental leaks of Luhn-validated credit cards, cloud/API secrets & JWTs (AWS, GitHub, OpenAI/Stripe, Slack), PEM private keys, US SSNs, and stack traces/SQL errors with `Redact` (in-place masking), `Block` (502), or `Monitor` actions.
  - **Audit Report Exports & Pre-Built Grafana Dashboard**: One-click CSV (formula-injection safe) and JSON security event exports plus a pre-provisioned Grafana dashboard in `docker-compose.yml`.
- **Control Plane Authentication (Secure by Default)**:
  - Protects `/__neurawaf/metrics` and all `/__neurawaf/api/*` endpoints using constant-time credential verification (`subtle`).
  - Supports **Session Cookies** (UI login), **Bearer API Tokens** (`NEURAWAF_API_TOKEN` for automation/CI), and **HTTP Basic Auth**.
  - Generates a one-time CSPRNG bootstrap password at startup if `NEURAWAF_ADMIN_PASSWORD` is unset.
- **Global & Per-Path Sliding-Window Rate Limiter**: Lock-free concurrent rate limiting (`dashmap`) supporting both global per-IP limits and hot-reloaded per-path / per-method rules (longest `path_prefix` match wins, persisted in SQLite) returning `429 Too Many Requests` with `Retry-After` and `x-neurawaf-ratelimit-rule`.

## Control Plane Endpoints

| Endpoint | Method(s) | Auth | Description |
| --- | --- | --- | --- |
| `/__neurawaf/` | `GET` | Public shell | Embedded Web Control Panel UI (renders Sign-In when unauthenticated) |
| `/__neurawaf/health` | `GET` | Public | Liveness probe (`status`, `version`, `auth_enabled`, `storage_enabled`) |
| `/__neurawaf/challenge/verify` | `POST` | Public | Verify SHA-256 Proof-of-Work solution and issue IP-bound clearance cookie |
| `/__neurawaf/api/auth/status` | `GET` | Public | Check auth enforcement and current session state |
| `/__neurawaf/api/auth/login` | `POST` | Public (rate limited) | Authenticate with username/password and set `HttpOnly` session cookie |
| `/__neurawaf/api/auth/logout` | `POST` | Public | Revoke active session token and clear cookie |
| `/__neurawaf/metrics` | `GET` | Protected | Real-time JSON counters, average latency, and category breakdown |
| `/__neurawaf/prometheus` | `GET` | Protected | Prometheus text exposition format (`0.0.4`) for Grafana / Prometheus |
| `/__neurawaf/api/overview` | `GET` | Protected | Consolidated snapshot for the Web Control Panel |
| `/__neurawaf/api/reload` | `POST` | Protected | Zero-downtime hot-reload of bound TOML config file (same engine as `SIGHUP`) |
| `/__neurawaf/api/events` | `GET`, `DELETE` | Protected | Query or clear recent security events (`?limit=50&decision=block`) |
| `/__neurawaf/api/events/stream` | `GET` | Protected | Real-time Server-Sent Events (`text/event-stream`) security telemetry feed |
| `/__neurawaf/api/events/export` | `GET` | Protected | Download audit report (`?format=csv\|json&limit=1000&decision=block`) |
| `/__neurawaf/api/upstreams` | `GET` | Protected | Inspect upstream backend pool health, latency, request/error counts |
| `/__neurawaf/api/rules` | `GET`, `POST` | Protected | List built-in/custom rules or create a new custom regex rule |
| `/__neurawaf/api/rules/{id}` | `PATCH`, `DELETE` | Protected | Toggle enabled state or delete a custom rule live |
| `/__neurawaf/api/sites` | `GET`, `POST` | Protected | List or create/update multi-host virtual-host site routes & backend pools |
| `/__neurawaf/api/sites/{id}` | `PATCH`, `DELETE` | Protected | Toggle enabled state or delete a virtual-host site route live |
| `/__neurawaf/api/ai-intel` | `GET` | Protected | Inspect behavioral IP risk profiles and learned endpoint baselines |
| `/__neurawaf/api/ai-intel/ip/{ip}` | `DELETE` | Protected | Reset behavioral risk memory for a specific client IP |
| `/__neurawaf/api/policy` | `GET`, `PUT` | Protected | Inspect or update enforcement mode, threshold, and weights live |
| `/__neurawaf/api/security-headers` | `GET`, `PUT` | Protected | Inspect or update automatic Security Response Headers live |
| `/__neurawaf/api/challenge` | `GET`, `PUT` | Protected | Inspect or update SHA-256 Proof-of-Work bot challenge settings live |
| `/__neurawaf/api/dlp` | `GET`, `PUT` | Protected | Inspect or update Outbound Response DLP detectors and action (`redact` / `block` / `monitor`) |
| `/__neurawaf/api/rate-limits` | `GET`, `POST` | Protected | List or create/update hot-reloaded per-path / per-method rate-limit rules |
| `/__neurawaf/api/rate-limits/{id}` | `PATCH`, `DELETE` | Protected | Toggle enabled state or delete a per-path rate-limit rule live |
| `/__neurawaf/api/alerts` | `GET`, `PUT` | Protected | Inspect or update webhook alerting (Slack, Discord, Generic JSON) |
| `/__neurawaf/api/alerts/test` | `POST` | Protected | Send a synchronous test webhook alert to verify delivery |
| `/__neurawaf/api/ip-lists` | `GET`, `POST`, `DELETE` | Protected | Manage runtime IP and CIDR blocklist/allowlist entries |
| `/__neurawaf/api/inspect` | `POST` | Protected | Dry-run payload inspection through the live hybrid engine |

## Production Operations

### Zero-Downtime Config Hot-Reload (`SIGHUP` & Control Plane API)

When started with `--config <path>`, NeuraWAF reloads policies, DLP settings, bot challenges, security headers, trusted proxies, virtual-host routes, default upstream pools, and per-path rate-limit rules with zero dropped connections. Invalid TOML edits are safely rejected while keeping the previous live configuration intact:

```bash
# Send SIGHUP on Linux/macOS
kill -HUP $(pidof neurawaf)

# Or trigger remotely via Control Plane API
curl -X POST -H "Authorization: Bearer $NEURAWAF_API_TOKEN" http://127.0.0.1:8080/__neurawaf/api/reload
```

### Kubernetes Helm Chart (`deploy/helm/neurawaf`)

```bash
helm upgrade --install neurawaf ./deploy/helm/neurawaf \
  --namespace security --create-namespace \
  --set config.upstreamUrl="http://my-app.default.svc.cluster.local:80" \
  --set secrets.adminPassword="change-me" \
  --set secrets.apiToken="my-prometheus-token"
```

Includes non-root `securityContext` (`readOnlyRootFilesystem: true`), `/__neurawaf/health` liveness/readiness probes, ConfigMap checksum rolling reloads, optional SQLite PVC, native TLS Secret mounts, HPA, and Prometheus Operator `ServiceMonitor`.

### Native HTTPS / TLS Termination (`rustls`)

```bash
NEURAWAF_ADMIN_PASSWORD="change-me" \
cargo run -p neurawaf-cli -- \
  --listen 0.0.0.0:8443 \
  --upstream http://127.0.0.1:3000 \
  --tls-cert /etc/neurawaf/certs/fullchain.pem \
  --tls-key /etc/neurawaf/certs/privkey.pem
```

Supports HTTP/1.1 + HTTP/2 ALPN and automatically enables `Secure` session cookies.

### Webhook Alerting (Slack, Discord, Generic JSON)

Pass `--webhook-url` / `NEURAWAF_WEBHOOK_URL` and `--webhook-format slack|discord|generic`, or configure & test live from **Policy & Access → Webhook Alerting** in the Web Control Panel.

### Docker Compose Stack (NeuraWAF + SQLite + Prometheus + Grafana)

```bash
cp deploy/.env.example .env
docker compose up -d --build
```

- Web Control Panel: `http://127.0.0.1:8080/__neurawaf/`
- Grafana (pre-provisioned **NeuraWAF — AI Security & Edge Telemetry** dashboard): `http://127.0.0.1:3001`
- Prometheus UI (scraping `/__neurawaf/prometheus` with Bearer token): `http://127.0.0.1:9090`

### Multi-Arch Releases (`.github/workflows/release.yml`)

Pushing a semver tag (`git tag v0.1.0 && git push origin v0.1.0`) automatically builds and publishes:
- Static release tarballs + `SHA256SUMS.txt` for `linux-x86_64` and `linux-aarch64`
- Packaged Helm chart (`.tgz`)
- Multi-arch OCI container images (`linux/amd64`, `linux/arm64`) on `ghcr.io/saim-sahabir/neurawaf`

## Quick Start

### Prerequisites

- Rust 1.80+ (`rustup`, `cargo`)

### Run Locally

```bash
# Copy and customize configuration
cp neurawaf.example.toml neurawaf.toml

# Run with an admin password (and optional static Bearer API token)
NEURAWAF_ADMIN_PASSWORD="change-me" \
NEURAWAF_API_TOKEN="my-automation-token" \
cargo run -p neurawaf-cli -- --config neurawaf.toml

# Or override flags directly (if --admin-password is omitted, a bootstrap password is logged once)
cargo run -p neurawaf-cli -- \
  --listen 127.0.0.1:8080 \
  --upstream http://127.0.0.1:3000 \
  --mode block \
  --admin-password "change-me"
```

Open the Web Control Panel at `http://127.0.0.1:8080/__neurawaf/` and sign in.

### Automation Examples (Bearer Token & Basic Auth)

```bash
# Query metrics using a static Bearer API token
curl -H "Authorization: Bearer my-automation-token" http://127.0.0.1:8080/__neurawaf/metrics

# Query overview using HTTP Basic auth
curl -u admin:change-me http://127.0.0.1:8080/__neurawaf/api/overview
```

### Optional: Enable Hybrid LLM Analysis

Update `[ai]` in `neurawaf.toml`:

```toml
[ai]
provider = "openai_compatible"
escalation_threshold = 0.25
timeout_ms = 2500
endpoint = "http://127.0.0.1:11434/v1/chat/completions"
model = "llama3.2"
api_key_env = "NEURAWAF_AI_API_KEY"
```

## Development & Testing

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets
```

## License

MIT
