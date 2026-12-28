# Multi-stage hardened container image for ECHO v2.2 node (`echo-server`)
# Supports SQLite WAL, MariaDB + Redis high-load tier, and `--public-rendezvous` stateless mode.

FROM rust:1.85-bookworm AS builder
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config libssl-dev perl make gcc \
    && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml clippy.toml ./
COPY Cargo.lock* ./
COPY crates/ ./crates/
RUN cargo build --release -p echo-server --features store-sqlite,store-mariadb-redis

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 echo \
    && useradd --system --uid 10001 --gid echo --home-dir /var/lib/echo --shell /usr/sbin/nologin echo \
    && mkdir -p /var/lib/echo /etc/echo \
    && chown -R echo:echo /var/lib/echo \
    && chmod 700 /var/lib/echo
COPY --from=builder /src/target/release/echo-server /usr/local/bin/echo-server
USER echo
WORKDIR /var/lib/echo
EXPOSE 7443/tcp
EXPOSE 7443/udp
ENTRYPOINT ["/usr/local/bin/echo-server"]
CMD ["--bind", "0.0.0.0:7443", "--db", "/var/lib/echo/echo-server.db"]
