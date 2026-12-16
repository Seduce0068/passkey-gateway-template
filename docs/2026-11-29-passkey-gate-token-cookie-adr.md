---
type: ADR
title: "Passkey gate: DSH launch token persistence, /gate-done endpoint, and cookie SameSite asymmetry"
description: "R2-H で確定した Caddy/compose 変更の背景と設計決定（トークン永続化、/gate-done 正式化、Cookie SameSite 非対称）"
tags:
  - dsh
  - passkey
  - caddy
  - adr
  - security
generated:
  by: r2-h-caddy
  at: "2026-11-29T14:58:00+09:00"
status: proposed
---

## Context

`:8445` の agentrouter ゲートは、DSH 起動トークンを
`/etc/caddy/dsh-token.txt` から読み込み、最初の `/` ナビゲーションにだけ
注入する。認証後は `/gate-done` へ 303 し、トークン無しで DSH の
index HTML を返す。PWA cold launch では cross-site ナビゲーションになるため、
oauth2-proxy agent の Cookie は `SameSite=None; Secure` が必要になる。

## Decision 1: DSH 起動トークンの永続化と権限

- 平文トークンをファイルに永続化する場合、ファイル権限は `0600` とする。
- 当該ファイル（例: `trial/caddy/dsh-token.txt`）は `.gitignore` に追加し、
  リポジトリへコミットしない。
- 実ファイルの `chmod 0600` は親（systemd/運用手順）が実施する。
  本 ADR では docs のみ更新する。
- `dsh-token-export.service`（systemd）は担当外。Caddy 側では
  トークンが空のときに注入しない安全化を提案する:
  - トークンファイルが空または読めない場合は `rewrite ?token=...` を
    実行しない。
  - その場合は DSH が 401 を返し、oauth2-proxy の未認証リダイレクトへ
    合流させる（fail-closed）。
  - Caddy の条件付き matcher で `{file./etc/caddy/dsh-token.txt}` が
    空文字でないことを確認してから注入する実装を検討する。

## Decision 2: /gate-done を正式エンドポイントとして扱う

- 現状 `/gate-done` は Caddy が `/` に rewrite して DSH へ渡す
  合成パスである。
- DSH 側に同名ルートが追加された場合の衝突を避けるため、Caddy は
  リクエストに内部ヘッダ `X-DSH-Gate-Endpoint: gate-done` を付与する。
- 将来 DSH が正式エンドポイント（例: `/internal/gate-done`）を
  提供する場合、Caddy は rewrite 先をそのパスに切り替える。
- 外部に公開するパスは当面 `/gate-done` のまま維持し、後方互換を保つ。

## Decision 3: Sec-Fetch-Site 上書きの限定

- `Sec-Fetch-Site: same-origin` の上書きは、PWA cold launch の初回
  ナビゲーションに限定する:
  - `@publicPwa`（静的アセット）
  - `@native_passkey`（path `/` の初回トークン注入）
- `@gate-done` と汎用 `handle` では上書きを削除し、ブラウザが送る
  本来の `Sec-Fetch-Site` を DSH に渡す。

## Decision 4: @publicPwa を厳密な静的アセットパスに限定

- `/pwa/*` のような広い glob は使わず、拡張子を列挙した
  静的アセットパス（png/jpg/jpeg/webp/svg/ico/gif/css/js/json/woff/woff2/ttf/otf）
  のみを forward_auth バイパス対象とする。

## Decision 5: oauth2-proxy agent のログ無効化

- `oauth2-proxy-agent` の `--request-logging` / `--auth-logging` を
  `false` とし、本番でのログ出力を無効化する。
- 他の oauth2-proxy インスタンスは既に無効。

## Decision 6: Cookie SameSite の非対称

- agentrouter ゲート（`:8445`）の oauth2-proxy Cookie は
  `--cookie-samesite=none`（PWA cross-site cold launch に必要）。
- pocket-id（`:8443`）および web/opencode ゲートは `lax`。
- この非対称は意図的であり、PWA の cross-site ナビゲーションを
  サポートするため。`Secure` と `HttpOnly` は全インスタンスで有効。

## Consequences

- Caddyfile.staging の Sec-Fetch-Site 上書きは 2 箇所に削減。
- compose.trial.yaml の agent ログは無効化。
- トークンファイルの権限と gitignore は運用側で担保する。

## 追記（2026-12-16）: 現行実装との差異

本 ADR の Decision 1（空トークン時に注入しないガード）、Decision 3（Sec-Fetch-Site 上書きの限定）、
Decision 5（agent の auth-logging）、Decision 6（SameSite=None の範囲）は、現行の Caddyfile / compose
の実装と一部異なります。現行の正は各設定ファイルであり、本 ADR は履歴として残します。
空トークン時のガード実装と SameSite 置換範囲の Cookie 名限定は今後の課題です。
