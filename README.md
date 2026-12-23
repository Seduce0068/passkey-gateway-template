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

1. 秘密情報は `scripts/gen-staging-env.sh` で生成します（プレースホルダ検証つき。生成済みの鍵・DB はリセットしません）。
   - **staging 用（`staging_env.py`）**: `pocket-id/pocket-id.env` と `oauth2-proxy/oauth2-proxy.env` に生成されます。
   - **trial / register Compose 起動用**: `register/compose.register.yaml` は `register/pocket-id.env`、
     `trial/compose.trial.yaml` は `trial/oauth2-proxy/oauth2-proxy.env` を参照します。
     各 `*.env.example` から配置するか、対応パスにコピーして `REPLACE_` プレースホルダが残らないことを確認してください。
2. `site.env.example` を `site.env` へ複製し、自身のドメイン（`example.invalid` 箇所）を設定します。
   その後 `trial/.env` と `register/.env` へのシンボリックリンクを作成し、
   `PC_BRIDGE_TOKEN_FILE` を含む生成済み秘密ファイルは 0600 で配置してください。
3. 起動は `scripts/start-gate-stack.sh` が公式手順です（`trial/compose.trial.yaml` と
   `trial/compose.trial.override.yaml` の両方を適用します）。基本 compose だけでは各サービスが
   別コンテナ内の loopback で待受するため Caddy から到達できません。
4. 各 Worker のシークレット・Cloudflare Tunnel ID は環境変数または Wrangler Secrets 経由で注入してください。

## staging スタック（ローカル検証）

`compose.staging.yaml` はホストのブラウザから操作するローカル検証用スタックです。
ホストへは loopback のみを公開します（`127.0.0.1:18080` が Caddy 入口、`127.0.0.1:14111` が Pocket ID）。

1. `scripts/gen-staging-env.sh` で `pocket-id/pocket-id.env` と `oauth2-proxy/oauth2-proxy.env` を生成します。
2. `mkdir -p data/pocket-id` の後、`docker compose -f compose.staging.yaml up -d` で起動します。
3. ブラウザで `http://localhost:18080/` を開きます（`localhost` 以外の Host 名は Caddy が 400 で拒否します）。

## ライセンス

[AGPL-3.0-or-later](./LICENSE)
