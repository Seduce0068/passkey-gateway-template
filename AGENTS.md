# AGENTS.md

## Scope and Sanitization Boundary

- This repository is a **public, sanitized template** for a passkey authentication gateway
  (Cloudflare Tunnel + Pocket ID + oauth2-proxy + Caddy + Cloudflare Workers MCP relays).
- **Never** commit real domains, Cloudflare Tunnel IDs, IP addresses, or live secrets.
  Use `example.invalid` for hostnames and `REPLACE_` placeholders in `*.env.example` files.
- Secret generation and staging setup must remain fail-closed: keep `0600` permissions on
  generated secrets and never overwrite existing keys or databases silently.

## Repository Layout

- `trial/`: Production-like Caddy (`Caddyfile.gate`), Compose, and oauth2-proxy templates.
- `caddy/`, `login-entry/`, `register/`, `pocket-id/`, `oauth2-proxy/`: Auth front-end and IdP configs.
- `workers/`: Cloudflare Workers templates (`mcp-gateway`, `memory-mcp`, `muse-relay`) and auth tests.
- `scripts/`: Environment generation (`gen-staging-env.sh`, `staging_env.*`), stack launcher
  (`start-gate-stack.*`), and regression tests (`test_staging_env.*`).
- `docs/`: Token and cookie architecture decision records (ADRs).
- `.github/workflows/`: CI (`ci.yml`) and Betterleaks commit scanner (`secret-scan.yml`).

## Verification

Run the same checks enforced by `.github/workflows/ci.yml`:

```bash
# Bash syntax
for f in $(git ls-files '*.sh'); do bash -n "$f"; done

# Credential helper tests
python3 scripts/test_staging_env.py

# Worker auth regression tests
node --test \
  workers/memory-mcp/worker.auth.test.js \
  workers/muse-relay/worker.auth.test.js \
  workers/mcp-gateway/worker.auth.test.js \
  workers/mcp-gateway/worker.env-parse.test.js

# Markdown lint (.markdownlint.jsonc, max 120 chars for prose)
npx --yes markdownlint-cli@0.49.1 -c .markdownlint.jsonc --dot README.md AGENTS.md docs/
```
