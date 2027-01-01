# NeuraWAF

**NeuraWAF** is an AI-driven Web Application Firewall (WAF) and async HTTP reverse proxy built as a modular Rust Cargo workspace monorepo.

It combines deterministic OWASP signature matching with a pluggable AI anomaly and semantic inspection pipeline to protect web applications with low latency.

## Monorepo Architecture

```text
NeuraWAF/
├── Cargo.toml                        # Root Cargo workspace manifest & shared dependencies
├── neurawaf.example.toml             # Documented sample configuration
├── Dockerfile                        # Multi-stage production container build
├── crates/
│   ├── neurawaf-core/                # Domain models, TOML config schema, atomic metrics
│   ├── neurawaf-rules/               # OWASP regex rule engine & multi-pass payload decoder
│   ├── neurawaf-ai/                  # Pluggable AiAnalyzer trait (local ML + OpenAI-compatible LLM)
│   ├── neurawaf-engine/              # Hybrid InspectionEngine fusing rule & AI scores
│   └── neurawaf-proxy/               # Axum reverse proxy, IP rate limiter, control plane API & tests
└── apps/
    └── neurawaf-cli/                 # Main `neurawaf` binary (CLI flags, env overrides, graceful shutdown)
```

### Request Pipeline

```text
Client Request
      │
      ▼
┌─────────────────────────────────────────┐
│             neurawaf-proxy              │
│  1. Per-IP Sliding-Window Rate Limiter  │
│  2. neurawaf-rules  (OWASP + Decoding)  │
│  3. neurawaf-ai     (Local ML / LLM)    │
│  4. neurawaf-engine (Policy Fusion)     │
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
- **Enforcement Modes**: Run in `block` mode (`403 Forbidden` + `X-NeuraWAF-Request-Id`) or `monitor` mode (shadow-log detections without blocking traffic).
- **Per-IP Sliding-Window Rate Limiter**: Lock-free concurrent rate limiting (`dashmap`) returning `429 Too Many Requests` with `Retry-After`.
- **Control Plane Endpoints**:
  - `GET /__neurawaf/health` — Live service health, enforcement mode, and active AI analyzer.
  - `GET /__neurawaf/metrics` — Real-time request counters, average inspection latency, and threat breakdown by category.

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

### Verify Health & Metrics

```bash
curl http://127.0.0.1:8080/__neurawaf/health
curl http://127.0.0.1:8080/__neurawaf/metrics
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
