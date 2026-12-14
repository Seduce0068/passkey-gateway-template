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
	set -- $pair
	c=$(code -H "Host: attacker.invalid" "http://127.0.0.1:$1/")
	[ "$c" = 400 ] && ok ":${1} 不正ホスト=400" || ng ":${1} 不正ホスト=${c}"
done

echo "== 認証リダイレクト"
l=$(loc -H "Host: $P" "http://127.0.0.1:14445/")
case "$l" in */oauth2/sign_in*) ok "未認証 → sign_in";; *) ng "未認証 → ${l:-none}";; esac
l=$(loc -H "Host: $P" "http://127.0.0.1:14445/deep/path")
case "$l" in *"rd=https://$P/deep/path"*) ok "ディープリンク保持";; *) ng "ディープリンク先=${l:-none}";; esac

echo "== 未認証許可パス"
for u in /sw.js /manifest.webmanifest /icon-192.png /icon-maskable-512.png /apple-touch-icon.png /pwa/icon-512.png; do
	c=$(code "https://$P$u")
	[ "$c" = 200 ] && ok "$u=200" || ng "$u=$c (期待 200)"
done
for u in /api/status /sessions /pwa/x.json /_assets/app.js; do
	c=$(code "https://$P$u")
	[ "$c" = 302 ] && ok "$u=302（要認証）" || ng "$u=$c (期待 302)"
done

echo "== ログアウト"
c=$(code -H "Host: $P" -H 'Sec-Fetch-Site: cross-site' -H 'Sec-Fetch-Dest: image' http://127.0.0.1:14445/logout)
[ "$c" = 403 ] && ok "画像経由の /logout=403" || ng "画像経由の /logout=${c}"
c=$(code -H "Host: $P" -H 'Sec-Fetch-Site: cross-site' -H 'Sec-Fetch-Dest: document' http://127.0.0.1:14445/logout)
[ "$c" = 302 ] && ok "リンク経由の /logout=302" || ng "リンク経由の /logout=${c}"
c=$(code -H "Host: $P" http://127.0.0.1:14445/logged-out)
[ "$c" = 200 ] && ok "/logged-out=200" || ng "/logged-out=${c}"

echo "== ログアウト（code ホスト）"
c=$(code -H "Host: $C" -H 'Sec-Fetch-Site: cross-site' -H 'Sec-Fetch-Dest: image' http://127.0.0.1:14446/logout)
[ "$c" = 403 ] && ok "code 画像経由=403" || ng "code 画像経由=${c}"
c=$(code -H "Host: $C" http://127.0.0.1:14446/logged-out)
[ "$c" = 200 ] && ok "code /logged-out=200" || ng "code /logged-out=${c}"
l=$(loc -H "Host: $C" "http://127.0.0.1:14446/auth/connect/dummy")
case "$l" in *"rd=https://$C/auth/connect/dummy"*) ok "code ペアリングパス保持";; *) ng "code パス先=${l:-none}";; esac

echo "== セキュリティヘッダ"
h=$(curl -q --noproxy '*' -s -D- -o /dev/null --max-time 4 -H "Host: $P" -H 'Host: attacker.invalid' http://127.0.0.1:14445/ 2>/dev/null)
echo "$h" | grep -qi 'x-content-type-options: nosniff' && ok "400 に nosniff" || ng "400 に nosniff なし"
echo "$h" | grep -qi 'strict-transport-security' && ok "400 に HSTS" || ng "400 に HSTS なし"

echo "== 公開エンドポイント"
for hp in "$P 302" "$I 200" "$C 302"; do
	set -- $hp
	c=$(code "https://$1/")
	[ "$c" = "$2" ] && ok "$1=$c" || ng "$1=$c (期待 $2)"
done

[ "$fail" -eq 0 ] && echo "== RESULT: PASS ==" || echo "== RESULT: FAIL =="
exit "$fail"
