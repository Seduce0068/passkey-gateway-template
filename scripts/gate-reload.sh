#!/usr/bin/env bash
# 入口 Caddy / ゲート Caddy の設定を「コンテナを作り直さずに」反映する。
#
# 背景: 2026-12-02 22:39 JST、Caddyfile 変更を compose up -d で反映した際に
# コンテナが数秒停止し、cloudflared が 127.0.0.1:14445 へ接続できず Cloudflare 502 になった。
# Caddy の admin unix socket + reload なら、待受を維持したまま設定だけを差し替えられる。
#
# 使い方:
#   scripts/gate-reload.sh          # 入口 Caddy のみ
#   scripts/gate-reload.sh --all    # 入口 + ゲート Caddy
#   scripts/gate-reload.sh --check  # 検証だけ（reload しない）
#
# 終了コード: 0 成功 / 1 検証・reload・疎通の失敗 / 3 admin socket 未提供（再起動が必要）
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mode=login
case "${1:-}" in
	"") mode=login ;;
	--all) mode=all ;;
	--check) mode=check ;;
	*)
		echo "usage: $0 [--all|--check]" >&2
		exit 2
		;;
esac

socket=/tmp/caddy-admin.sock
fail=0
say() { printf '%-12s %s\n' "$1" "$2"; }

compose_login=(docker compose -p dsh-passkey-login --project-directory "$root/login-entry" -f "$root/login-entry/compose.login.yaml")
compose_gate=(docker compose -p dsh-passkey-trial --project-directory "$root/trial" -f "$root/trial/compose.trial.yaml" -f "$root/trial/compose.trial.override.yaml")

# 稼働中のコンテナ ID を compose + サービス名から引く（停止中なら空）
container_id() {
	local svc="$1"
	shift
	"${@}" ps -q --status running "$svc" 2>/dev/null | head -n1
}

validate() { docker exec "$1" caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>&1; }

# admin socket が無い＝admin off で起動している。reload は不可能なので再起動が要る。
has_admin() { docker exec "$1" test -S "$socket" >/dev/null 2>&1; }

reload_one() {
	local label="$1" cid="$2" health="$3"
	if [ -z "$cid" ]; then
		say "$label" "SKIP (not running)"
		return 0
	fi
	if ! validate "$cid"; then
		say "$label" "FAIL (Caddyfile invalid)"
		return 1
	fi
	if ! has_admin "$cid"; then
		say "$label" "NEEDS RESTART (admin socket missing)"
		return 3
	fi
	if [ "$mode" = check ]; then
		say "$label" "OK (valid, reloadable)"
		return 0
	fi
	if ! docker exec "$cid" caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile --address "unix/$socket" >/dev/null 2>&1; then
		say "$label" "FAIL (reload rejected)"
		return 1
	fi
	# reload 直後の反映確認（最大 5 秒）
	local i code
	for i in 1 2 3 4 5; do
		code=$(curl -q --noproxy '*' -s -o /dev/null -w '%{http_code}' --max-time 2 "$health" 2>/dev/null || true)
		[ "$code" = 200 ] && {
			say "$label" "OK (reloaded, $health 200)"
			return 0
		}
		sleep 1
	done
	say "$label" "FAIL (health ${code:-000} after reload)"
	return 1
}

record_fail() {
	local rc="$1"
	if [ "$rc" -eq 1 ] || [ "$fail" -eq 0 ]; then
		fail="$rc"
	fi
}

login_id=$(container_id caddy-login "${compose_login[@]}")
reload_one "entry caddy" "$login_id" "http://127.0.0.1:14490/__health" || record_fail $?

if [ "$mode" = all ] || [ "$mode" = check ]; then
	gate_id=$(container_id caddy "${compose_gate[@]}")
	reload_one "gate caddy" "$gate_id" "http://127.0.0.1:14491/__health" || record_fail $?
fi

if [ "$fail" -eq 3 ]; then
	say "result" "restart required (compose up -d) to enable the admin socket"
	exit 3
fi
[ "$fail" -eq 0 ] && say "result" "OK"
exit "$fail"
