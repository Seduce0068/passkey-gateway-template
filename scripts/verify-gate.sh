#!/usr/bin/env bash
# ゲートの回帰検証（loopback のみ・副作用なし）
set -uo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
[ -r "$root/site.env" ] && . "$root/site.env"
P="${PUBLIC_HOST:-app.example.invalid}"; I="${ID_HOST:-id.example.invalid}"; C="${CODE_HOST:-code.example.invalid}"
fail=0
ok()  { printf '  OK   %s\n' "$1"; }
ng()  { printf '  NG   %s\n' "$1"; fail=1; }

code() { curl -q --noproxy '*' -s -o /dev/null -w '%{http_code}' --max-time 4 "$@" 2>/dev/null; }
loc()  { curl -q --noproxy '*' -s -D- -o /dev/null --max-time 4 "$@" 2>/dev/null | grep -i '^location:' | tr -d '\r' | cut -d' ' -f2; }

echo "== ホスト検査（4 入口）"
for pair in "18889 $P" "14443 $I" "14445 $P" "14446 $C"; do
	read -r port _host <<<"$pair"
	c=$(code -H "Host: attacker.invalid" "http://127.0.0.1:$port/")
	if [ "$c" = 400 ]; then ok ":${port} 不正ホスト=400"; else ng ":${port} 不正ホスト=${c}"; fi
done

echo "== 認証リダイレクト"
l=$(loc -H "Host: $P" "http://127.0.0.1:14445/")
case "$l" in */oauth2/sign_in*) ok "未認証 → sign_in";; *) ng "未認証 → ${l:-none}";; esac
l=$(loc -H "Host: $P" "http://127.0.0.1:14445/deep/path")
case "$l" in *"rd=https://$P/deep/path"*) ok "ディープリンク保持";; *) ng "ディープリンク先=${l:-none}";; esac

echo "== 未認証許可パス"
for u in /sw.js /manifest.webmanifest /icon-192.png /icon-maskable-512.png /apple-touch-icon.png /pwa/icon-512.png; do
	c=$(code "https://$P$u")
	if [ "$c" = 200 ]; then ok "$u=200"; else ng "$u=$c (期待 200)"; fi
done
for u in /api/status /sessions /pwa/x.json /_assets/app.js; do
	c=$(code "https://$P$u")
	if [ "$c" = 302 ]; then ok "$u=302（要認証）"; else ng "$u=$c (期待 302)"; fi
done

echo "== ログアウト"
c=$(code -H "Host: $P" -H 'Sec-Fetch-Site: cross-site' -H 'Sec-Fetch-Dest: image' http://127.0.0.1:14445/logout)
if [ "$c" = 403 ]; then ok "画像経由の /logout=403"; else ng "画像経由の /logout=${c}"; fi
c=$(code -H "Host: $P" -H 'Sec-Fetch-Site: cross-site' -H 'Sec-Fetch-Dest: document' http://127.0.0.1:14445/logout)
if [ "$c" = 302 ]; then ok "リンク経由の /logout=302"; else ng "リンク経由の /logout=${c}"; fi
c=$(code -H "Host: $P" http://127.0.0.1:14445/logged-out)
if [ "$c" = 200 ]; then ok "/logged-out=200"; else ng "/logged-out=${c}"; fi

echo "== ログアウト（code ホスト）"
c=$(code -H "Host: $C" -H 'Sec-Fetch-Site: cross-site' -H 'Sec-Fetch-Dest: image' http://127.0.0.1:14446/logout)
if [ "$c" = 403 ]; then ok "code 画像経由=403"; else ng "code 画像経由=${c}"; fi
c=$(code -H "Host: $C" http://127.0.0.1:14446/logged-out)
if [ "$c" = 200 ]; then ok "code /logged-out=200"; else ng "code /logged-out=${c}"; fi
l=$(loc -H "Host: $C" "http://127.0.0.1:14446/auth/connect/dummy")
case "$l" in *"rd=https://$C/auth/connect/dummy"*) ok "code ペアリングパス保持";; *) ng "code パス先=${l:-none}";; esac

echo "== セキュリティヘッダ"
h=$(curl -q --noproxy '*' -s -D- -o /dev/null --max-time 4 -H "Host: $P" -H 'Host: attacker.invalid' http://127.0.0.1:14445/ 2>/dev/null)
if grep -qi 'x-content-type-options: nosniff' <<<"$h"; then ok "400 に nosniff"; else ng "400 に nosniff なし"; fi
if grep -qi 'strict-transport-security' <<<"$h"; then ok "400 に HSTS"; else ng "400 に HSTS なし"; fi

echo "== 公開エンドポイント"
for hp in "$P 302" "$I 200" "$C 302"; do
	read -r host expect <<<"$hp"
	c=$(code "https://$host/")
	if [ "$c" = "$expect" ]; then ok "$host=$c"; else ng "$host=$c (期待 $expect)"; fi
done

[ "$fail" -eq 0 ] && echo "== RESULT: PASS ==" || echo "== RESULT: FAIL =="
exit "$fail"
