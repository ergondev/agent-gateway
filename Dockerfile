# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# Pinned to the linux/amd64 manifest digest (Docker Hub returns 404 when pulling the index digest directly for rust:1.100.1-bookworm).
FROM rust:1.100.1-bookworm@sha256:0a933300da219c824fb1c34a4ffef9a6579eaab7ddbf175c3f8db68ddab345c6 AS builder

WORKDIR /app/server
COPY server/ .

RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,target=/app/server/target,sharing=locked \
    cargo build --release --locked --bin gateway-server --bin agent-gateway-migrate && \
    install -D -m 0755 target/release/gateway-server /out/gateway-server && \
    install -D -m 0755 target/release/agent-gateway-migrate /out/agent-gateway-migrate

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime

RUN groupadd --system --gid 65532 nonroot && \
    useradd --system --uid 65532 --gid 65532 --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin nonroot

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /out/gateway-server /usr/local/bin/gateway-server
COPY --from=builder /out/agent-gateway-migrate /usr/local/bin/agent-gateway-migrate

USER 65532:65532

ENV GATEWAY_BIND_ADDR=0.0.0.0:8080

EXPOSE 8080
STOPSIGNAL SIGTERM

ENTRYPOINT ["/usr/local/bin/gateway-server"]
