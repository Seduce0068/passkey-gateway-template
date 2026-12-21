#!/bin/bash
# memory-mcp をデプロイする（memory-mcp.example.invalid）。
set -euo pipefail

key=$(tr -d '\r\n' < "$HOME/.config/cloudflare/api-token")
acct=$(tr -d '\r\n' < "$HOME/.config/cloudflare/account-id")
[ -n "$key" ] || { echo "cloudflare api-token missing" >&2; exit 1; }
[ -n "$acct" ] || { echo "cloudflare account-id missing" >&2; exit 1; }
base="https://api.cloudflare.com/client/v4/accounts/${acct}"
worker="memory-mcp"
domain="memory-mcp.example.invalid"
zone="example.invalid"
src="$(cd "$(dirname "$0")/.." && pwd)/workers/memory-mcp/worker.js"
env_file="$HOME/.config/cloudflare/memory-mcp.env"

(umask 077 && touch "$env_file")
chmod 600 "$env_file"
if [ -r "$env_file" ]; then
	set -a
	# shellcheck source=/dev/null
	. "$env_file"
	set +a
fi
if [ -z "${MEMORY_TOKEN:-}" ]; then
	MEMORY_TOKEN=$(openssl rand -hex 32)
	printf 'MEMORY_TOKEN=%s\n' "$MEMORY_TOKEN" >>"$env_file"
fi
chmod 600 "$env_file"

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
jq -n --arg t "$MEMORY_TOKEN" \
	'{main_module:"worker.js", compatibility_date:"2026-11-01",
	  observability:{enabled:true, head_sampling_rate:1},
	  bindings:[
		{type:"durable_object_namespace", name:"MEMORY", class_name:"MemoryStore"},
		{type:"durable_object_namespace", name:"RATE_LIMITER", class_name:"RateLimiter"},
		{type:"secret_text", name:"MEMORY_TOKEN", text:$t}]}' >"$meta"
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
