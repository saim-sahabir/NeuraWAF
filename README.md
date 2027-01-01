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
│   ├── neurawaf-rules/               # OWASP regex rule engine & multi-pass payload decoder
│   ├── neurawaf-ai/                  # Pluggable AiAnalyzer trait (local ML + OpenAI-compatible LLM)
│   ├── neurawaf-engine/              # Hybrid InspectionEngine fusing rule & AI scores with live policy updates
│   └── neurawaf-proxy/               # Axum reverse proxy, IP rate limiter, IP ACL, Control Plane API & embedded UI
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
│  3. neurawaf-rules  (OWASP + Decoding)  │
│  4. neurawaf-ai     (Local ML / LLM)    │
│  5. neurawaf-engine (Policy Fusion)     │
└──────────────┬──────────────────────────┘
       Allow / │ \ Block (403) / Rate Limit (429)
               ▼
        Upstream Origin
```

## Key Features

- **Async Rust Reverse Proxy (`axum` + `tokio` + `reqwest`)**: High-concurrency forwarding with bounded body inspection and graceful shutdown.
- **Hybrid Detection Engine**:
  - **Deterministic Rule Engine (`neurawaf-rules`)**: Multi-pass percent-decoding normalization + compiled regex signatures covering SQLi, XSS, Path Traversal, Command Injection, SSRF, and vulnerability scanners.
  - **Pluggable AI Analyzer (`neurawaf-ai`)**:
    - `local_statistical` (default): Zero-dependency, sub-millisecond statistical/lexical anomaly scorer (Shannon entropy, metacharacter density, encoding obfuscation ratios, lexical exploit signals).
    - `openai_compatible`: Hybrid two-stage inspector that escalates borderline/suspicious traffic to any OpenAI-compatible Chat Completions endpoint (OpenAI, Ollama, vLLM, LiteLLM) with timeout protection and automatic fallback.
- **Embedded Web Control Panel (`apps/neurawaf-panel`)**: Served directly at `/__neurawaf/` with zero external runtime dependencies:
  - **Overview**: Live KPIs, threat category breakdown bars, active protection profile, and recent traffic table with slide-over event inspection drawer.
  - **Live Events**: Filterable & searchable request telemetry log with matched OWASP rules, AI signals, and one-click client IP blocking.
  - **Policy & Access**: Live runtime tuning of enforcement mode (`block` / `monitor`), block threshold, rule/AI fusion weights, and IP blocklist/allowlist management with zero restarts.
  - **Threat Playground**: Interactive dry-run request workbench with built-in OWASP/obfuscation presets to test the live engine safely.
- **Per-IP Sliding-Window Rate Limiter**: Lock-free concurrent rate limiting (`dashmap`) returning `429 Too Many Requests` with `Retry-After`.

## Control Plane Endpoints

| Endpoint | Method(s) | Description |
| --- | --- | --- |
| `/__neurawaf/` | `GET` | Embedded Web Control Panel UI |
| `/__neurawaf/health` | `GET` | Service health, active enforcement mode, and AI analyzer |
| `/__neurawaf/metrics` | `GET` | Real-time counters, average latency, and category breakdown |
| `/__neurawaf/api/overview` | `GET` | Consolidated snapshot for the Web Control Panel |
| `/__neurawaf/api/events` | `GET`, `DELETE` | Query or clear recent security events (`?limit=50&decision=block`) |
| `/__neurawaf/api/policy` | `GET`, `PUT` | Inspect or update enforcement mode, threshold, and weights live |
| `/__neurawaf/api/ip-lists` | `GET`, `POST`, `DELETE` | Manage runtime IP blocklist and allowlist |
| `/__neurawaf/api/inspect` | `POST` | Dry-run payload inspection through the live hybrid engine |

## Quick Start

### Prerequisites

- Rust 1.80+ (`rustup`, `cargo`)

### Run Locally

```bash
# Copy and customize configuration
cp neurawaf.example.toml neurawaf.toml

# Run the CLI from the workspace
cargo run -p neurawaf-cli -- --config neurawaf.toml

# Or override flags directly
cargo run -p neurawaf-cli -- --listen 127.0.0.1:8080 --upstream http://127.0.0.1:3000 --mode block
```

Open the Web Control Panel at `http://127.0.0.1:8080/__neurawaf/`.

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
