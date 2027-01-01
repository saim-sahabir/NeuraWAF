FROM rust:1.85-slim AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates
COPY apps ./apps

RUN cargo build --release --package neurawaf-cli --locked 2>/dev/null \
    || cargo build --release --package neurawaf-cli

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 neurawaf

COPY --from=builder /app/target/release/neurawaf /usr/local/bin/neurawaf
COPY neurawaf.example.toml /etc/neurawaf/neurawaf.toml

USER neurawaf
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/neurawaf"]
CMD ["--config", "/etc/neurawaf/neurawaf.toml"]
