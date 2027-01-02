---
type: ADR
title: "Durable Object tenant isolation for memory-mcp (tenant_id / project_id)"
description: "エンタープライズ複数テナント・複数プロジェクト運用に向けた MemoryStore / RateLimiter Durable Object の分離設計（キー形式・認証紐付け・後方互換・段階導入）"
tags:
  - adr
  - cloudflare-workers
  - durable-objects
  - multi-tenant
  - security
  - memory-mcp
generated:
  by: gemini
  at: "2027-01-03T01:31:00+09:00"
status: proposed
---

## Context

`workers/memory-mcp/worker.js` は現在、単一のグローバル `env.MEMORY_TOKEN` による Bearer 認証と、
固定名の Durable Object `env.MEMORY.idFromName("graph")` を用いて知識グラフを永続化している。
また `RateLimiter` のキーは `authfail:ip:<ip>` / `authed:ip:<ip>`（`CF-Connecting-IP` 欠落時は
`authfail:no-ip` / `authed:no-ip`）で構成されている。

この構成は個人・単一チーム向けテンプレートとしては単純かつ安全だが、エンタープライズで複数組織・
複数プロジェクトが同一 Worker を共用する場合、次のリスクが生じる。

- すべての呼び出し元が単一の `graph` 名前空間を共有し、テナント間のデータ分離境界が存在しない。
- 単一トークンの漏洩・誤配布が全プロジェクトの知識グラフへ波及する（blast radius が最大）。
- 1 テナントの過剰リクエストが同一 IP 経由の他テナントのレート制限バケットを消費する。

なお、`memory-mcp-template` と `passkey-gateway-template` では、対応するファイル同士
（両リポジトリの `workers/memory-mcp/worker.js` 同士、および `workers/mcp-gateway/worker.js` 同士）が
バイト一致しており、設計は両リポジトリで整合させる必要がある。

## Decision 1: Durable Object 名前空間のスコープ形式

`MemoryStore` Durable Object の名前は、検証済みの `tenant_id` と `project_id` から一意に決定する。

- 論理キー形式: `graph:t:<tenant_id>:p:<project_id>`
- 識別子の許容文字: `^(?!.*\.\.)[a-z0-9][a-z0-9._-]{0,63}$`（最大 64 文字。
  大文字・空白・`:`・`/`・連続ドット `..` を拒否し、区切り文字衝突とパストラバーサル風入力を防止する。
  実装では regex に加えて `!id.includes("..")` 相当の明示チェックを併用してもよい）
- `tenant_id` / `project_id` のいずれかが未設定または形式不正の場合は、既定値へフォールバックせず
  fail-closed（`401` または `403`）で拒否する。
- DO 内部のストレージキーは `"graph"` を維持する。物理的な分離は DO インスタンス境界で担保する。

## Decision 2: 認証コンテキストとの暗号学的紐付け（ヘッダなりすまし禁止）

クライアントが任意に付与した `X-Tenant-Id` / `X-Project-Id` ヘッダや JSON-RPC 引数を、
そのまま DO のキーへ連結することを**禁止**する。

テナント・プロジェクトの決定は、次のいずれかの検証済み認証コンテキストからのみ行う。

1. **トークン束縛マップ方式（初期フェーズ推奨）**:
   Secret または KV/環境変数で管理するトークン定義から、`timingSafeEqualStr` による定数時間比較で
   `{ tenant_id, project_id, scopes }` を解決する。
2. **ゲートウェイ署名 / OIDC クレーム方式（将来拡張）**:
   `mcp-gateway` または信頼済み IdP（Pocket ID 等）が署名した JWT / 内部ヘッダから
   `tenant_id` / `project_id` を抽出し、署名検証・有効期限・`aud`/`iss` を検証する。

クライアントが補助ヘッダや引数で `tenant_id` / `project_id` を併送した場合、認証コンテキストと
不一致であれば即座に `403 Forbidden` を返す。

## Decision 3: 単一テナント後方互換と移行モード

既存の個人・単一チーム利用者への破壊的変更を避けるため、明示的なモード設定を導入する。

- 環境変数 `TENANT_ISOLATION_MODE`:
  - `"strict"`（既定値・エンタープライズ標準）: 検証済み `tenant_id` / `project_id` が必須。
    欠落・不正・不一致はすべて fail-closed で拒否する。
  - `"legacy-single"`（明示オプトイン互換）: 既存の `env.MEMORY_TOKEN` と
    `idFromName("graph")` を使用する。`strict` モードとの混在運用は禁止する。
- 既存デプロイを移行する期間のみ、運用者が明示的に `TENANT_ISOLATION_MODE="legacy-single"` を
  設定できるものとする。未設定時は fail-closed の `"strict"` として扱う。
- 既存 `"graph"` から `graph:t:<tenant_id>:p:<project_id>` への移行は自動コピーせず、
  明示的なワンショット移行手順（エクスポート → 対象 DO へインポート → 件数照合）を用意する。

## Decision 4: RateLimiter と監査ログの分離

- 認証済みレート制限キー:
  - テナント単位バケット: `authed:t:<tenant_id>:p:<project_id>`
  - 必要に応じて IP 併用: `authed:t:<tenant_id>:p:<project_id>:ip:<ip>`
    （`CF-Connecting-IP` 欠落時は `:no-ip` を付与する）
- 未認証失敗レート制限キー:
  - 認証前には信頼できる `tenant_id` が存在しないため、従来どおり `authfail:ip:<ip>`
    （`CF-Connecting-IP` 欠落時は `authfail:no-ip`）を維持する。
- 拒否ログ・監査ログ（`logReject`）:
  - `reason`、`has_ip`、`tenant_id`、`project_id`（検証済みの場合のみ）を構造化 JSON で記録する。
  - Bearer トークン平文や未検証の任意ヘッダ値はログ出力しない。

## Decision 5: 検証テスト要件

実装 PR では、`workers/memory-mcp/worker.auth.test.js` に少なくとも次の回帰テストを追加する。

- 異なる `tenant_id` または `project_id` のトークンで `create_entities` / `read_graph` しても
  相互に参照・上書きできないこと。
- クライアントが別テナントの `X-Tenant-Id` / `X-Project-Id` を偽装して送った場合、
  `403` で拒否され別 DO が呼ばれないこと。
- 不正文字（`:`・`/`・`..`・大文字・64 文字超／65 文字以上）を含む識別子が fail-closed で拒否されること。
- `TENANT_ISOLATION_MODE` 未設定時は `"strict"` として動作し、`legacy-single` を明示した場合のみ
  既存の `MEMORY_TOKEN` + `idFromName("graph")` テストがすべて通過すること。
- 1 テナントの認証済みレート制限超過が他テナントの呼び出しに影響しないこと。
- `CF-Connecting-IP` 欠落時の `authfail:no-ip` / `:no-ip` バケット分離が維持されること。

## Consequences

### Positive

- Durable Object のインスタンス境界により、テナント間・プロジェクト間のデータ漏洩を構造的に防止できる。
- トークン漏洩時の影響範囲（blast radius）を単一テナント・プロジェクトに局所化できる。
- `legacy-single` 明示オプトインにより、既存の個人・単一チーム向けテンプレート利用を壊さずに移行できる。

### Trade-offs / Risks

- トークン管理（発行・ローテーション・失効）の運用複雑度が上がる。
- DO インスタンス数が増えるため、利用テナント数に応じた Cloudflare 課金と監視項目の確認が必要になる。
- 既存 `graph` データの移行時は、短時間の書き込み凍結または整合性確認手順が求められる。

## Non-goals

- 本 ADR は設計決定のみを対象とし、`workers/memory-mcp/worker.js` のコード変更は含まない。
- テナント別課金・メータリング実装、およびセルフサービス管理 UI は本 ADR の対象外とする。

## Rollout Plan

1. 本 ADR を `memory-mcp-template` および `passkey-gateway-template` に追加し、レビュー・承認を得る。
2. `memory-mcp-template` で `strict` / `legacy-single` 実装と回帰テスト PR を作成し、検証・マージする。
3. 同一実装を `passkey-gateway-template` へ同期し、`worker.js` のバイト一致を維持する。
4. エンタープライズ利用時は `TENANT_ISOLATION_MODE="strict"` とトークン束縛設定を必須化する。
