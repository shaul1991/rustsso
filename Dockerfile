# syntax=docker/dockerfile:1
# rustsso: multi-stage build for linux/arm64 (primary) and linux/amd64.
#
#   deploy/build-arm64.sh                      # tagged linux/arm64 image, optional tar export
#   docker buildx build --platform linux/arm64,linux/amd64 -t rustsso .
#
# The image carries the binary and the guardrail policies, nothing else: no configuration,
# no key and no connection string. A deployment mounts its configuration and secrets
# directories and sets DATABASE_URL, RUSTSSO_REALM_ADMIN_DATABASE_URL, RUSTSSO_CONFIG_DIR,
# RUSTSSO_SECRETS_DIR and RUSTSSO_BASE_URL at run time; `serve` refuses to start without them.

FROM rust:1.99-slim-bookworm AS builder
# aws-lc-sys compiles C and assembly.
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential cmake \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY migrations ./migrations
COPY policies ./policies
# Only the binary and the .rego files leave this stage, whatever else the context held.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/build/target,sharing=locked \
    cargo build --release --locked --bin rustsso \
    && install -D -m 0555 target/release/rustsso /out/usr/local/bin/rustsso \
    && install -d /out/usr/local/share/rustsso/policies \
    && install -m 0444 policies/*.rego /out/usr/local/share/rustsso/policies/ \
    && chmod -R a+rX,a-w /out/usr/local/share/rustsso

# Same Debian release as the builder, so the glibc the binary was linked against is the one
# it runs on. TLS is aws-lc, linked statically: no libssl.
FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 rustsso \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent \
        --shell /usr/sbin/nologin rustsso
COPY --from=builder /out/usr/local/bin/rustsso /usr/local/bin/rustsso
COPY --from=builder /out/usr/local/share/rustsso/policies /usr/local/share/rustsso/policies
# Health probe without curl: `rustsso-probe [path]` exits 0 if the listener answers 200.
COPY --chmod=0555 <<'EOF' /usr/local/bin/rustsso-probe
#!/bin/bash
exec 3<>/dev/tcp/127.0.0.1/8080 || exit 1
printf 'GET %s HTTP/1.0\r\nHost: localhost\r\n\r\n' "${1:-/healthz}" >&3
read -r _ status _ <&3
[ "$status" = 200 ]
EOF
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
    CMD ["/usr/local/bin/rustsso-probe", "/healthz"]
ENTRYPOINT ["/usr/local/bin/rustsso"]
CMD ["serve"]
# Last, so that a new revision rebuilds no layer.
ARG REVISION=unknown
LABEL org.opencontainers.image.title="rustsso" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.revision="${REVISION}"
