FROM rust:1.85-slim AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates
COPY apps ./apps

RUN cargo build --release --package neurawaf-cli --locked 2>/dev/null \
    || cargo build --release --package neurawaf-cli

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 neurawaf \
    && mkdir -p /var/lib/neurawaf /etc/neurawaf/certs \
    && chown -R neurawaf:neurawaf /var/lib/neurawaf /etc/neurawaf

COPY --from=builder /app/target/release/neurawaf /usr/local/bin/neurawaf
COPY neurawaf.example.toml /etc/neurawaf/neurawaf.toml

USER neurawaf
EXPOSE 8080 8443

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -fsSk http://127.0.0.1:8080/__neurawaf/health || curl -fsSk https://127.0.0.1:8443/__neurawaf/health || exit 1

ENTRYPOINT ["/usr/local/bin/neurawaf"]
CMD ["--config", "/etc/neurawaf/neurawaf.toml", "--db-path", "/var/lib/neurawaf/neurawaf.db"]
