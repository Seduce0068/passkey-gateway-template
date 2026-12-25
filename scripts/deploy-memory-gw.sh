#!/bin/bash
# memory-gw（Gemini 用 OAuth 中継）をデプロイする。
set -euo pipefail

key=$(tr -d '\r\n' < "$HOME/.config/cloudflare/api-token")
acct=$(tr -d '\r\n' < "$HOME/.config/cloudflare/account-id")
[ -n "$key" ] || { echo "cloudflare api-token missing" >&2; exit 1; }
[ -n "$acct" ] || { echo "cloudflare account-id missing" >&2; exit 1; }
base="https://api.cloudflare.com/client/v4/accounts/${acct}"
worker="memory-gw"
domain="memory-gw.example.invalid"
zone="example.invalid"
src="$(cd "$(dirname "$0")/.." && pwd)/workers/mcp-gateway/worker.js"
gw_env="$HOME/.config/cloudflare/memory-gw.env"
mem_env="$HOME/.config/cloudflare/memory-mcp.env"

set -a
# shellcheck source=/dev/null
. "$mem_env"
set +a
[ -n "${MEMORY_TOKEN:-}" ] || { echo "MEMORY_TOKEN missing" >&2; exit 1; }

(umask 077 && touch "$gw_env")
chmod 600 "$gw_env"
if [ -r "$gw_env" ]; then
	set -a
	# shellcheck source=/dev/null
	. "$gw_env"
	set +a
fi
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
headers=$(jq -cn --arg t "$MEMORY_TOKEN" '{Authorization:("Bearer "+$t)}')

meta=""
curl_cfg=""
cleanup() {
	rm -f "${meta:-}" "${curl_cfg:-}"
}
trap cleanup EXIT

curl_cfg=$(umask 077 && mktemp)
printf 'header = "Authorization: Bearer %s"\n' "$key" >"$curl_cfg"
chmod 600 "$curl_cfg"

zid=$(curl -fsS -K "$curl_cfg" "https://api.cloudflare.com/client/v4/zones?name=${zone}" | jq -r '.result[0].id // empty')
[ -n "$zid" ] || { echo "zone id unavailable" >&2; exit 1; }

meta=$(umask 077 && mktemp)
jq -n --arg url "https://memory-mcp.example.invalid/mcp" --arg hd "$headers" --arg tl "$tools" \
	--arg ac "$APPROVAL_CODE" --arg ts "$TOKEN_SECRET" \
	'{main_module:"worker.js", compatibility_date:"2026-11-01",
	  observability:{enabled:true, head_sampling_rate:1},
	  bindings:[
		{type:"durable_object_namespace", name:"RATE_LIMITER", class_name:"RateLimiter"},
		{type:"plain_text", name:"UPSTREAM_URL", text:$url},
		{type:"secret_text", name:"UPSTREAM_HEADERS", text:$hd},
		{type:"plain_text", name:"ALLOWED_TOOLS", text:$tl},
		{type:"secret_text", name:"APPROVAL_CODE", text:$ac},
		{type:"secret_text", name:"TOKEN_SECRET", text:$ts}]}' >"$meta"
chmod 600 "$meta"

echo "== deploy $worker"
deploy_resp=$(curl -sS -K "$curl_cfg" -X PUT "${base}/workers/scripts/${worker}" \
	-F "metadata=@${meta};type=application/json" \
	-F "worker.js=@${src};filename=worker.js;type=application/javascript+module")
printf '%s\n' "$deploy_resp" | jq -c '{success, errors}'
printf '%s\n' "$deploy_resp" | jq -e '.success == true' >/dev/null
rm -f "$meta"
meta=""

echo "== custom domain"
domain_resp=$(curl -sS -K "$curl_cfg" -X PUT "${base}/workers/domains" \
	-H 'Content-Type: application/json' \
	--data "$(jq -n --arg z "$zid" --arg h "$domain" --arg s "$worker" \
		'{zone_id:$z, hostname:$h, service:$s, environment:"production"}')")
printf '%s\n' "$domain_resp" | jq -c '{success, errors, hostname: .result.hostname}'
printf '%s\n' "$domain_resp" | jq -e '.success == true' >/dev/null
