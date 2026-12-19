# Multi-stage reproducible build for `souk-core` (Rust + Verus single-binary Enclave Host).
FROM rust:1.88-slim-bookworm AS builder
WORKDIR /build
COPY connector /build/connector
COPY souk-core /build/souk-core
WORKDIR /build/souk-core
RUN rustup target add wasm32-unknown-unknown \
    && cargo build --manifest-path guests/bonus-loo/Cargo.toml --target wasm32-unknown-unknown --release \
    && cargo build --release --bin souk-core

FROM debian:bookworm-slim
RUN useradd -u 10001 -m -s /usr/sbin/nologin souk \
    && install -d -m 0700 -o 10001 -g 10001 /var/lib/souk
COPY --from=builder /build/souk-core/target/release/souk-core /usr/local/bin/souk-core
COPY --from=builder /build/connector /souk/connector
ENV SOUK_CORE_BIND=0.0.0.0:8769 \
    SOUK_CORE_DB=/var/lib/souk/core.sqlite3 \
    SOUK_CONNECTOR_DIR=/souk/connector
USER 10001:10001
EXPOSE 8769
ENTRYPOINT ["/usr/local/bin/souk-core"]
