#!/bin/bash
# memory-mcp をデプロイする（memory-mcp.example.invalid）。
set -uo pipefail

key=$(tr -d '\n' < "$HOME/.config/cloudflare/api-token")
acct=$(tr -d '\n' < "$HOME/.config/cloudflare/account-id")
base="https://api.cloudflare.com/client/v4/accounts/${acct}"
worker="memory-mcp"
domain="memory-mcp.example.invalid"
zone="example.invalid"
src="$(cd "$(dirname "$0")/.." && pwd)/workers/memory-mcp/worker.js"
env_file="$HOME/.config/cloudflare/memory-mcp.env"

(umask 077 && touch "$env_file")
chmod 600 "$env_file"
if [ -r "$env_file" ]; then set -a; . "$env_file"; set +a; fi
if [ -z "${MEMORY_TOKEN:-}" ]; then
	MEMORY_TOKEN=$(openssl rand -hex 32)
	printf 'MEMORY_TOKEN=%s\n' "$MEMORY_TOKEN" >>"$env_file"
fi
chmod 600 "$env_file"

zid=$(curl -sS -H "Authorization: Bearer $key" "https://api.cloudflare.com/client/v4/zones?name=${zone}" | jq -r '.result[0].id // empty')
[ -n "$zid" ] || { echo "zone id unavailable" >&2; exit 1; }

meta=$(umask 077 && mktemp)
trap 'rm -f "$meta"' EXIT
jq -n --arg t "$MEMORY_TOKEN" \
	'{main_module:"worker.js", compatibility_date:"2026-11-01",
	  observability:{enabled:true, head_sampling_rate:1},
	  bindings:[
		{type:"durable_object_namespace", name:"MEMORY", class_name:"MemoryStore"},
		{type:"durable_object_namespace", name:"RATE_LIMITER", class_name:"RateLimiter"},
		{type:"secret_text", name:"MEMORY_TOKEN", text:$t}]}' >"$meta"
chmod 600 "$meta"

echo "== deploy $worker"
curl -sS -X PUT "${base}/workers/scripts/${worker}" \
	-H "Authorization: Bearer $key" \
	-F "metadata=@${meta};type=application/json" \
	-F "worker.js=@${src};filename=worker.js;type=application/javascript+module" |
	jq -c '{success, errors}'
rm -f "$meta"

echo "== custom domain"
curl -sS -X PUT "${base}/workers/domains" \
	-H "Authorization: Bearer $key" -H 'Content-Type: application/json' \
	--data "$(jq -n --arg z "$zid" --arg h "$domain" --arg s "$worker" \
		'{zone_id:$z, hostname:$h, service:$s, environment:"production"}')" |
	jq -c '{success, errors, hostname: .result.hostname}'
