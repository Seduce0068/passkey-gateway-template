#!/bin/bash
# memory-mcp をデプロイする（memory-mcp.example.invalid）。
set -euo pipefail

script_dir="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=scripts/deploy-common.sh
. "${script_dir}/deploy-common.sh"

cf_load_creds
worker="memory-mcp"
domain="memory-mcp.example.invalid"
zone="example.invalid"
src="${script_dir}/../workers/memory-mcp/worker.js"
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

CF_META_FILE=""
CF_CURL_CFG=""
trap cf_cleanup_tmp EXIT
cf_init_curl_cfg

zid=$(curl -q -fsS -K "$CF_CURL_CFG" "https://api.cloudflare.com/client/v4/zones?name=${zone}" | jq -r '.result[0].id // empty')
[ -n "$zid" ] || { echo "zone id unavailable" >&2; exit 1; }

CF_META_FILE=$(umask 077 && mktemp)
chmod 600 "$CF_META_FILE"
printf '%s\0' "$MEMORY_TOKEN" |
	jq -Rs '
		split("\u0000")[:-1] as $v
		| {main_module:"worker.js", compatibility_date:"2026-11-01",
		   observability:{enabled:true, head_sampling_rate:1},
		   bindings:[
			{type:"durable_object_namespace", name:"MEMORY", class_name:"MemoryStore"},
			{type:"durable_object_namespace", name:"RATE_LIMITER", class_name:"RateLimiter"},
			{type:"secret_text", name:"MEMORY_TOKEN", text:$v[0]}]}
	' >"$CF_META_FILE"

echo "== deploy $worker"
deploy_resp=$(curl -q -sS -K "$CF_CURL_CFG" -X PUT "${CF_API_BASE}/workers/scripts/${worker}" \
	-F "metadata=@${CF_META_FILE};type=application/json" \
	-F "worker.js=@${src};filename=worker.js;type=application/javascript+module")
printf '%s\n' "$deploy_resp" | jq -c '{success, errors}'
printf '%s\n' "$deploy_resp" | jq -e '.success == true' >/dev/null
rm -f "$CF_META_FILE"
CF_META_FILE=""

echo "== custom domain"
domain_resp=$(curl -q -sS -K "$CF_CURL_CFG" -X PUT "${CF_API_BASE}/workers/domains" \
	-H 'Content-Type: application/json' \
	--data "$(jq -n --arg z "$zid" --arg h "$domain" --arg s "$worker" \
		'{zone_id:$z, hostname:$h, service:$s, environment:"production"}')")
printf '%s\n' "$domain_resp" | jq -c '{success, errors, hostname: .result.hostname}'
printf '%s\n' "$domain_resp" | jq -e '.success == true' >/dev/null
