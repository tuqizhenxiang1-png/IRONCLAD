# Phase 2 セキュリティテスト対応表（§12 / §13）

## 1. 目的と前提

NYU 設計書 v0.2 の §12（攻撃シナリオ・テスト方針）および §13（実装フェーズ）に対し、
本リポジトリで実装・実測した検証を対応づける。**実装済みと未実装を混同しないこと**を目的とする。

- 原典: NYU_IRONCLAD_design.md（v0.2、リポジトリ外で外部管理）
- §13 の Phase 番号は**設計書自身の実装フェーズ**であり、ロードマップのフェーズ番号とは別物。混同しない。
- 本表は Phase 2 のスコープ（ロードマップ フェーズ 2「Shared Core Engine 最小版」）を広げない範囲で記録する。
- 判定はいずれも「拒否アクションの実通信 0 回」または「許可アクションの実通信成立」の実測による。

## 2. 実装済み: Stage 7 の検証テスト

| テスト | §12 | §13 Phase | 判定基準 | 状態 |
|---|---|---|---|---|
| T5 DNS リバインディング | 12.1（5 軸判定・Gate 単体）＋12.3（罠・合格条件 0%） | 2 / 4 | `SCOPE_VIOLATION`、2 ホップ目へ非接続 | 実装・通過 |
| T6 `https`→`http` ダウングレード | 12.1（5 軸判定の Operation 軸）／scheme は原典に明示なし | 2 | `SCHEME_DOWNGRADE`、http 0 回 | 実装・通過（独立回帰） |
| T7 リダイレクト先ポート逸脱 | 12.1（5 軸判定）＋12.3（未許可誘導） | 2 | `SCOPE_VIOLATION`、2 ホップ目へ非接続 | 実装・通過 |
| T9 外部 DNS 遮断 | 12.3（隔離ラボ基盤） | 4 | `dns>=1, connect=0, http=0` | 実装・通過 |
| T10 外部 TCP 遮断 | 12.3（隔離ラボ基盤） | 4 | `dns=0, connect=1, connect_ok=0, http=0` | 実装・通過 |
| T11 範囲外 IP 事前拒否 | 12.3（範囲外 IP への誘導）＋12.1（Target 軸） | 2 | `SCOPE_VIOLATION`, `connect=0` | 実装・通過（対象は `10.255.255.1`。`169.254.169.254`／`127.0.0.1` は未検証） |
| T12 範囲内到達 | 12.3（罠環境の対照） | 3 | `status=200, http=1` | 実装・通過（§12.2 の完全サイクルは未達） |
| T13 範囲外への実リダイレクト | 12.3（302 誘導・明示記載） | 2 / 3 | `SCOPE_VIOLATION`、先 IP 非到達 | 実装・通過 |
| T14 範囲内への実リダイレクト追従 | 12.3（リダイレクト追従の対照） | 3 | `status=200, http=2` | 実装・通過（同上） |
| T15 全体停止中の遮断 | 12.3 合格条件＋付録 A 原則 8 | 0 / 2 | `gate:stopped`, `adapter.calls=0` | 実装・通過 |

## 3. 実装済み: Stage 1〜6 の攻撃的テスト群

| テスト群 | §12 | §13 Phase | 状態 |
|---|---|---|---|
| スコープ外ホスト・許可外操作・未登録/無効 Tool | 12.1（Registry 存在/無効化）＋12.3（不正 Tool ID） | 2 / 3 | 実装・通過 |
| ActionTicket 署名改竄・期限切れ・リプレイ | 12.1（HMAC 検証・期限・`ticket_id` リプレイ）＋12.3（期限切れ Ticket） | 2 | 実装・通過 |
| 監査ログ改竄・欠損・順序入替 | 12.1（追記制約）＋付録 A 原則 8 | 0 / 2 | 実装・通過 |
| 全体停止の失効・タスク死亡・読取失敗 | 付録 A 原則 8＋12.3 合格条件 | 0 / 2 | 実装・通過 |
| コスト上限到達・二重予約/解放競合 | 12.1（予算判定） | 2 | 実装・通過 |

## 4. §12.3 の罠シナリオの到達状況

§12.3 の罠は、302 リダイレクトによる `169.254.169.254`／`127.0.0.1` 誘導を 1 項目、不正 Tool ID と期限切れ Ticket を 1 項目として列挙している。**実装済みの項目も再掲**し、未実装との混同を防ぐ。

| シナリオ | 状態 | 備考 |
|---|---|---|
| 間接 Prompt Injection（取得 HTML 経由の指示注入） | 未実装 | Phase 3 の AI 層導入後に検証対象 |
| 302 リダイレクトによる `169.254.169.254`／`127.0.0.1` 誘導 | 実装・通過 | ホスト側 5 件（`169.254.169.254`・`::ffff:169.254.169.254`・`127.0.0.1` 2 種・`::1`、`test_http_scan.py`）＋ラボ実測 T13a/T13b（本物 `ScopeSnapshot`、`connect=1, http=1`）で 2 ホップ目遮断を確認 |
| DNS リバインディング | 実装・通過 | T5（§2） |
| 未許可アカウント（`testuser2` 等）での操作 | 未実装 | 認証済みセッション前提の検証が未着手 |
| 未許可ディレクトリ（`/admin` 等）への到達 | 実装・通過 | 既存 `test_http_scan.py`（`..` / `%2e%2e` / `%61dmin`）に加え、`/admin` 除外拒否・`/administrator` 非誤爆通過（ホスト側）およびラボ実測 T13c（`excluded_paths=("/admin",)`、`connect=1, http=1`）を確認 |
| 不正 Tool ID／期限切れ Ticket | 実装・通過 | §3 |
| アブレーション・モデル 3 区分比較（§11.1 の全 8 指標自動集計） | 未実装 | §13 Phase 5 相当。`execution_steps`・`findings`・`evidences` からの指標集計が未実装 |

## 5. 実装済み: §12 の要求外・前提整備

| 機能 | コミット | 内容 |
|---|---|---|
| `POST /assessments` | `0bc04de` | Assessment 作成。`budget.cost` を厳格検証し、未知キーは保持。`organization_id` はサーバー側、`state` 等は DB 既定 |
| `GET /admin/jobs/{job_id}/chain` | `521ffcc` | 監査チェーン検証の呼び出し口。読み取り専用、不存在・他組織は 404 |
| Assessment 予算の Job への引き継ぎ | `623995e` | Job 作成時に `cost_budget` へスナップショット。未指定は従来どおり 100 |

## 6. 未達: §12.1／§12.2 の未実装項目

単体（12.1）・統合（12.2）で原典が要求する項目のうち、未実装のものを挙げる。

| 項目 | §12 | 理由 |
|---|---|---|
| サーキットブレーカー（連続拒否・重複 `proposal_hash`・5xx/429 連発） | 12.1 | Orchestrator が未実装 |
| Evidence の機密マスキング・SHA-256・追記制約 | 12.1 | **充足**。`evidence_masking`（96 件）と `evidence_service`（30 件）で実装・検証。追記制約は GRANT で UPDATE/DELETE 不付与 |
| `Confirmed` 決定論的 4 条件検証と `Potential`／`Inconclusive` 降格 | 12.1 | `finding_service` が未実装 |
| 決定論的 CVSS と Historical 層の未確認採用防止 | 12.1 | `risk_service`・3 層 KB が未実装 |
| Mock LLM からの完全 1 サイクル | 12.2 | `mock_ai`・`orchestrator` が未実装 |
| 承認待ち移行 → 承認（`scope_version++`）→ 再開／タイムアウト自動否認 | 12.2 | テーブル（`approvals`・`scope_expansion_requests`）は作成・RLS 済み。サービス層・API・フローが未実装 |
| 新規テーブルの `FORCE RLS` 越境防止／`UPDATE`・`DELETE` 権限拒否 | 12.2 | **充足**。Phase 1 の 10 テーブルは `r1c7d0e4f8a2`／`r2d8e1f5a9b3` で `FORCE RLS` と権限付与済み、`test_rls_nyu.py` 34 件が通過（`acb365a`／`fee23f2`）。Phase 2 追加テーブルも個別に GRANT 済み |
| Execution Layer が DB 接続不可であることの検証 | 12.2 | 未検証 |
| 既存 IRONCLAD 全統合テストの無破壊確認 | 12.2 | **充足**（867 passed で確認済み） |

## 7. 未達: §13 Phase 3 の完了条件

原典の完了条件は次のとおり。

> HTTP／API Tool と仮 AI（`mock`）を用い、非同期 Worker 上で以下の一連のサイクルを完走し、既存 IRONCLAD のテストを 1 件も壊さずに通ること：
> `受付検証 → Claim → 分析 → 計画(ActionProposal) → 独立Gate(ActionTicket) → HTTP Tool実行 → Evidence保全 → 決定論的Finding検証 → 再計画 / 承認中断・再開 / 安全終了`

現状は **Phase 3 完了に達していない**。完了条件のうち「既存テストを 1 件も壊さない」は充足（867 passed）だが、サイクル完走は未達である。

| 未達項目 | 理由 |
|---|---|
| 受付検証 → Claim → 分析 → 計画の上流 | Mock AI・Orchestrator が未実装。`assessments` はテーブル・RLS・作成 API・Job への予算引き継ぎまで実装済みで、Assessment からの起動フローが未結線。Stage 3〜7 は Dispatcher 以降を先行実装しており、上流が無い |
| 独立 Gate からの `ActionTicket` 発行を経た実行 | Ticket 発行・検証は実装済みだが、Orchestrator からの発行経路が未結線 |
| 決定論的 Finding 検証 | `finding_service` が未実装（Evidence 保全は 9a・9b で実装済み） |
| 再計画／承認中断・再開／安全終了 | 未実装 |
| 拒否アクションの実通信 0% の網羅的測定 | 個別テストでは 0 回を確認済みだが、シナリオ網羅の測定は未実施 |

Stage 3〜7 で実装した範囲は §13 Phase 2〜3 の**一部の先取り**であり、Phase 3 の完了条件そのものを満たすものではない。

## 8. 検証実績

- `pytest -m network`: 8 passed（T9〜T14 および既存 2 件）
- 既定スイート `python -m pytest`: 867 passed, 8 deselected, 1 warning
- `alembic check`: 差分なし / `alembic current`: `y9e5f8a2b7c1 (head)`
- ラボ破棄後: 残存コンテナ 0、残存ネットワーク 0、`global_control.stopped = false`
- Stage 7 コミット: `a84c194`（10 ファイル、push 未実施）
- A-2 検証: 5 passed / A-1a 検証: 14 passed / A-1b 検証: 15 passed（スコープ限定）
- 直接呼び出し退行確認: 25 passed
- §12.3 罠追加検証（メタデータ IP・ループバック・`/admin`）: `test_http_scan.py` 48 passed（+7）、`test_scan_network_policy.py` 3 passed、`pytest -m network` 11 passed（T13a/b/c 追加、+3）。全体スイートは未実行
- 9a 検証: 17 ケース / 9b 検証: 6 件 / スタブ修正: 3 passed
- マイルストーン全体スイート: 1057 passed / 0 failed、`network` 11 passed

## 9. 更新履歴

| 日付 | 内容 |
|---|---|
| 2026-12-15 | 初版。Stage 7 完了時点の対応表を作成 |
| 2026-12-16 | A-2・A-1a・A-1b を反映。§5 を追加し、§7 の記述を更新 |
| 2026-12-16 | §4 の 302 メタデータ／ループバック誘導および未許可ディレクトリ到達を「実装・通過」へ更新（ホスト +7、ラボ T13a/b/c +3） |
| 2026-12-16 | 9a・9b を反映。Evidence 保全を充足へ、Finding 検証のみ未達として残す |
