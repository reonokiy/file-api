# syntax=docker/dockerfile:1.7

FROM node:22-bookworm-slim AS ui-builder
WORKDIR /src/admin-ui
RUN npm install -g pnpm@12.6.0
COPY admin-ui/package.json admin-ui/pnpm-lock.yaml admin-ui/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY admin-ui/ ./
RUN pnpm build

FROM rust:1.97-bookworm AS rust-builder
WORKDIR /src
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake \
    && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY migrations ./migrations
COPY --from=ui-builder /src/admin-ui/dist ./admin-ui/dist
RUN cargo build --release --package server --features embed-ui

FROM debian:bookworm-slim AS runtime
LABEL org.opencontainers.image.source="https://github.com/reonokiy/file-api" \
      org.opencontainers.image.description="B2-backed stateless VFS file API with directory ACLs, OIDC auth, foyer cache, and embedded shadcn/ui console" \
      org.opencontainers.image.licenses="Apache-2.0 OR MIT"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 fileapi \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin fileapi \
    && mkdir -p /var/lib/file-api/cache /tmp/file-api-cache \
    && chown -R fileapi:fileapi /var/lib/file-api /tmp/file-api-cache

COPY --from=rust-builder /src/target/release/server /usr/local/bin/file-api-server
COPY migrations /app/migrations

USER 10001:10001
WORKDIR /app
ENV API_ADDR=0.0.0.0:8080 \
    DOWNLOAD_ADDR=0.0.0.0:8081 \
    INTERNAL_API_ADDR=0.0.0.0:8082 \
    CACHE_DIR=/tmp/file-api-cache \
    CACHE_DISK_BYTES=0 \
    CACHE_DIRECT_IO=false

EXPOSE 8080 8081 8082
ENTRYPOINT ["/usr/local/bin/file-api-server"]
CMD ["serve"]
