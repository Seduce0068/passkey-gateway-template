#!/bin/bash
# memory-gw（Gemini 用 OAuth 中継）をデプロイする。
set -euo pipefail

script_dir="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=scripts/deploy-common.sh
. "${script_dir}/deploy-common.sh"

cf_load_creds
src="${script_dir}/../workers/mcp-gateway/worker.js"
gw_env="$HOME/.config/cloudflare/memory-gw.env"
mem_env="$HOME/.config/cloudflare/memory-mcp.env"

set -a
# shellcheck source=/dev/null
. "$mem_env"
set +a
[ -n "${MEMORY_TOKEN:-}" ] || { echo "MEMORY_TOKEN missing" >&2; exit 1; }

(umask 077 && touch "$gw_env")
chmod 600 "$gw_env"
orig_allowed_redirect_origins="${ALLOWED_REDIRECT_ORIGINS:-}"
orig_allow_empty_redirect_origins="${ALLOW_EMPTY_REDIRECT_ORIGINS:-}"
if [ -r "$gw_env" ]; then
	set -a
	# shellcheck source=/dev/null
	. "$gw_env"
	set +a
fi
[ -z "$orig_allowed_redirect_origins" ] || ALLOWED_REDIRECT_ORIGINS="$orig_allowed_redirect_origins"
[ -z "$orig_allow_empty_redirect_origins" ] || ALLOW_EMPTY_REDIRECT_ORIGINS="$orig_allow_empty_redirect_origins"
if [ -z "${APPROVAL_CODE:-}" ]; then
	APPROVAL_CODE=$(openssl rand -hex 6)
	printf 'APPROVAL_CODE=%s\n' "$APPROVAL_CODE" >>"$gw_env"
fi
if [ -z "${TOKEN_SECRET:-}" ]; then
	TOKEN_SECRET=$(openssl rand -hex 32)
	printf 'TOKEN_SECRET=%s\n' "$TOKEN_SECRET" >>"$gw_env"
fi
chmod 600 "$gw_env"

tools=$(jq -cn '["create_entities","create_relations","add_observations",
  "delete_entities","delete_observations","delete_relations",
  "read_graph","search_nodes","open_nodes"]')
headers=$(cf_build_headers_json "Authorization" "Bearer ${MEMORY_TOKEN}")

cf_deploy_mcp_gateway \
	"memory-gw" \
	"memory-gw.example.invalid" \
	"example.invalid" \
	"$src" \
	"https://memory-mcp.example.invalid/mcp" \
	"$headers" \
	"$tools" \
	"$gw_env" \
	"$APPROVAL_CODE" \
	"$TOKEN_SECRET" \
	"${CLI_TOKEN:-}" \
	"${M2M_CLIENT_JWKS:-}" \
	"${TOKEN_VERSION:-}" \
	"${ALLOWED_REDIRECT_ORIGINS:-}" \
	"${ALLOW_EMPTY_REDIRECT_ORIGINS:-0}" \
	"${UPSTREAM_SERVICE_NAME:-}" \
	"${UPSTREAM_SERVICE_ENV:-production}"
