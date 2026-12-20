<img src="assets/icon.svg" width="64" height="64" alt="">

# file-api

Stateless, Backblaze B2-backed Virtual Filesystem (VFS) API written in Rust (`axum` + Apache OpenDAL + `foyer` cache + PostgreSQL 17) with directory-based ACLs, OIDC-only authentication, and an embedded React 19 + `shadcn/ui` console.

## Features

- **Single-bucket Virtual Filesystem**: Exposes one physical S3/B2 bucket as POSIX-like paths (`/`, `/users/{handle}`, `/shared`, `/public`, `/internal`), with `/me` alias resolution, `mkdir -p`, metadata-only DB `move`, atomic overwrite, and recursive delete.
- **Directory-based ACLs**: Longest-prefix-match rules (`user` overrides `role`, DB overrides built-in defaults) with parent traversal filtering and user-owned API keys whose permissions and `allowed_prefixes` intersect their owner's effective access.
- **Unified Dual-Zone API Ports**: External (`:8080`) and internal (`:8082`) listeners mount the exact same full API and embedded UI — only anonymous permissions differ:
  - **Authenticated** (both ports): `admin` has `write` everywhere; `member` defaults to `write` on `/users/{handle}` and `read` on `/shared`, `/public`, `/internal`.
  - **External anonymous (`:8080`)**: Single-file read/stat/download-url under `/public/...` only; listing (`/v1/fs/list`) and `/internal` return `401`, directory probing under `/public` returns `404`.
  - **Internal anonymous (`:8082`)**: Adds anonymous listing and reads under `/internal` (`GET /v1/fs/list?path=/` exposes only `internal`); all other paths and writes return `401`.
  - **Isolated signed download listener (`:8081`)**: Serves only `/health/live` and HMAC-signed `GET/HEAD /c/{node_id}` with strict XSS protections (`nosniff`, sandbox CSP, forced `attachment` for active MIME types such as SVG/HTML).
- **Tiered Upload & Download**: Native Presigned `PUT` (`<= 64 MiB`), optional 1-step `PUT /v1/fs/content` (`<= 10 MiB`), `foyer` small-file cache (`<= 4 MiB`), and direct Presigned `GET` for large files.
- **OIDC-only Auth & Multi-Replica Statelessness**: PKCE (`S256`) + JWKS verification + anti-email-hijack + PG advisory locks for concurrent startup seeding and JIT user provisioning. Replicas share only **PostgreSQL** and **Backblaze B2** (no Redis required).

## Container Image

```bash
docker pull ghcr.io/reonokiy/file-api:latest
```

The image runs as UID/GID `10001` (`fileapi`) with the compiled `admin-ui` embedded and exposes:

- `8080` — External control-plane API & embedded UI (`API_ADDR`)
- `8081` — Isolated signed download listener (`DOWNLOAD_ADDR`)
- `8082` — Internal control-plane API & embedded UI (`INTERNAL_API_ADDR`; set empty/`none`/`off`/`disabled` to disable)

## Quick Start

### Production (`docker run`)

```bash
docker run -d --name file-api \
  -p 8080:8080 -p 8081:8081 -p 8082:8082 \
  -e DATABASE_URL="postgres://user:pass@postgres:5432/fileapi" \
  -e PUBLIC_API_BASE_URL="https://files.example.com" \
  -e PUBLIC_ADMIN_BASE_URL="https://files.example.com" \
  -e PUBLIC_DOWNLOAD_BASE_URL="https://dl.example.com" \
  -e INTERNAL_API_BASE_URL="http://files.internal:8082" \
  -e INTERNAL_ADMIN_BASE_URL="http://files.internal:8082" \
  -e INTERNAL_DOWNLOAD_BASE_URL="http://dl.internal:8081" \
  -e API_KEY_PEPPER="<32+ random bytes>" \
  -e SESSION_PEPPER="<32+ random bytes>" \
  -e DOWNLOAD_SIGNING_SECRET="<32+ random bytes>" \
  -e COOKIE_SECURE="true" \
  -e OIDC_ISSUER_URL="https://idp.example.com" \
  -e OIDC_CLIENT_ID="file-api" \
  -e OIDC_CLIENT_SECRET="<oidc-client-secret>" \
  -e OIDC_ADMIN_EMAILS="admin@example.com" \
  -e S3_INTERNAL_ENDPOINT="https://s3.us-west-004.backblazeb2.com" \
  -e S3_PUBLIC_ENDPOINT="https://s3.us-west-004.backblazeb2.com" \
  -e S3_REGION="us-west-004" \
  -e S3_ACCESS_KEY_ID="<b2-key-id>" \
  -e S3_SECRET_ACCESS_KEY="<b2-app-key>" \
  -e S3_FORCE_PATH_STYLE="false" \
  -e S3_BUCKET="<b2-bucket-name>" \
  ghcr.io/reonokiy/file-api:latest
```

### Local Development (`docker compose`)

```bash
cp .env.example .env
docker compose up --build
```

Services: Postgres 17 (`:5432`), RustFS (`:9000` / `:9001`), API (`:8080` / `:8081` / `:8082`), and Vite Admin UI (`:5173`).

## Key Environment Variables

See [`.env.example`](.env.example) for the complete list and defaults.

| Variable | Description |
| --- | --- |
| `DATABASE_URL` | PostgreSQL connection URL (required) |
| `S3_INTERNAL_ENDPOINT` / `S3_PUBLIC_ENDPOINT` | Backblaze B2 or S3-compatible endpoint |
| `S3_REGION` / `S3_BUCKET` / `S3_ACCESS_KEY_ID` / `S3_SECRET_ACCESS_KEY` | Single physical bucket credentials |
| `S3_FORCE_PATH_STYLE` | `false` for B2 virtual-host style, `true` for RustFS |
| `API_KEY_PEPPER` / `SESSION_PEPPER` / `DOWNLOAD_SIGNING_SECRET` | Replace dev defaults with 32+ random bytes in production |
| `OIDC_ISSUER_URL` / `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | OIDC provider configuration (PKCE `S256`) |
| `OIDC_ADMIN_EMAILS` / `OIDC_ALLOWED_DOMAINS` / `OIDC_ALLOW_ANY_USER` | Access policy and admin bootstrapping |
| `CACHE_DIR` / `CACHE_DISK_BYTES` | Defaults to `/tmp/file-api-cache` and `0` (memory-only, safe for stateless multi-replica pods) |
| `PUBLIC_CACHE_MAX_AGE_SECS` | `Cache-Control` max-age for anonymous `/public` downloads (default `300`) |

## License

Dual-licensed under Apache-2.0 OR MIT.
