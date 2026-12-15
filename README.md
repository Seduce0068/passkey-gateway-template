# passkey-gateway-template

Cloudflare Tunnel + Pocket ID + oauth2-proxy + Caddy によるパスキー認証ゲートウェイの汎用テンプレートです。

## 構成

- `trial/`: 本番相当の Caddy (`Caddyfile.gate`) + Compose + oauth2-proxy テンプレート
- `caddy/`: リバースプロキシ設定テンプレート
- `login-entry/` / `register/` / `pocket-id/` / `oauth2-proxy/`: 認証フロント・IdP 構成例
- `workers/`: Cloudflare Workers 向け MCP ゲートウェイ／リレーテンプレート
- `scripts/`: 環境生成・リロード・疎通検証スクリプト
- `docs/`: トークン・Cookie 設計 ADR

## 使い方

1. `site.env.example`・`pocket-id/pocket-id.env.example`・`oauth2-proxy/oauth2-proxy.env.example` をコピーし、
   自身のドメイン（`example.invalid` 箇所）と環境変数を設定します。
2. `site.env` を複製した後、`trial/.env` と `register/.env` へのシンボリックリンクを作成します。
   `PC_BRIDGE_TOKEN_FILE` のファイルは 0600 で用意してください（`/jobs` の認証に使います）。
   起動に必要な生成ファイル（`register/pocket-id.env`、`trial/oauth2-proxy/oauth2-proxy.env`、`trial/caddy/caddy.env`（`caddy.env.in` から生成）、`trial/caddy/dsh-token.txt`、`allowed-users*.txt`）は `scripts/gen-staging-env.sh` の生成後に 0600 で配置してください。
3. 各 Worker のシークレット・Cloudflare Tunnel ID は環境変数または Wrangler Secrets 経由で注入してください。

## ライセンス

[AGPL-3.0-or-later](./LICENSE)
