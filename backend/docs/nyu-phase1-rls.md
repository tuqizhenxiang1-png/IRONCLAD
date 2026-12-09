# NYU Phase 1 の RLS と権限

- 対象: Phase 1（リビジョン `r1c7d0e4f8a2` / `r2d8e1f5a9b3`）
- 状態表記は「確認済み」「未確認」の 2 語のみ

## 1. 方針

組織境界は RLS に一本化する。`app_web` は自組織のみ、`app_worker` は付与済みテーブルについて
行の絞り込みなし、`app_readonly` は新規テーブルでは**未付与**（利用先と資格情報保持者が
未確認のため保留）。DELETE は全テーブル不付与。

`execution_steps` の `app_worker` は**列単位** `UPDATE (state)` のみ。テーブル単位 UPDATE は与えない。

## 2. 付与（22 件）

| # | テーブル | ロール | 権限 |
|---|---|---|---|
| G-01 | tool_registry | app_web | SELECT |
| G-02 | tool_registry | app_worker | SELECT |
| G-03 | assessments | app_web | SELECT |
| G-04 | assessments | app_web | INSERT |
| G-05 | assessments | app_web | UPDATE |
| G-06 | scope_expansion_requests | app_web | SELECT |
| G-07 | scope_expansion_requests | app_web | INSERT |
| G-08 | approvals | app_web | SELECT |
| G-09 | approvals | app_web | INSERT |
| G-10 | execution_steps | app_web | SELECT |
| G-11 | execution_steps | app_web | INSERT |
| G-12 | execution_steps | app_worker | SELECT |
| G-13 | execution_steps (state) | app_worker | UPDATE |
| G-14 | evidences | app_web | SELECT |
| G-15 | evidences | app_web | INSERT |
| G-16 | evidences | app_worker | SELECT |
| G-17 | findings | app_web | SELECT |
| G-18 | findings | app_web | INSERT |
| G-19 | finding_evidences | app_web | SELECT |
| G-20 | finding_evidences | app_web | INSERT |
| G-21 | kb_records | app_web | SELECT |
| G-22 | discovered_assets | app_web | SELECT |

## 3. ポリシー（23 本）

| テーブル | 本数 | 内容 |
|---|---|---|
| tool_registry | 2 | web/worker とも `FOR SELECT USING (true)` |
| assessments | 3 | web の SELECT/INSERT/UPDATE。`USING`/`WITH CHECK` とも組織一致 |
| scope_expansion_requests | 2 | web の SELECT/INSERT。assessment 経由 EXISTS |
| approvals | 2 | web の SELECT/INSERT。request→assessment 経由 EXISTS |
| execution_steps | 4 | web の SELECT/INSERT（EXISTS）、worker の SELECT（true）と UPDATE（true/true） |
| evidences | 3 | web の SELECT/INSERT（EXISTS）、worker の SELECT（true） |
| findings | 2 | web の SELECT/INSERT（EXISTS） |
| finding_evidences | 2 | web の SELECT（finding 経由 EXISTS）、INSERT は finding と evidence の**双方**の EXISTS |
| kb_records | 2 | `layer = 'reference'` は全組織可視（`USING (layer = 'reference')`）、他層は assessment 経由 EXISTS |
| discovered_assets | 1 | web の SELECT（EXISTS） |

`finding_evidences` の INSERT だけ双方を見るのは、FK 検査が RLS をバイパスするため、
自組織の finding と他組織の evidence の組が通ってしまうのを防ぐため。

## 4. 記録（実測）

- 実施日: 2026-12-09
- 対象 DB: Supabase 開発環境（`mcvuoopgjtqswmxlgitd`）、リビジョン `r2d8e1f5a9b3 (head)`
- 状態: **確認済み**

### 4.1 テーブル単位 GRANT（`information_schema.role_table_grants`、21 行）

列単位の G-13（`execution_steps.state` の `UPDATE`）は 4.2 に現れる。合計 21 + 1 = 22 件で G-01〜G-22 と一致。

```text
table_name|grantee|privilege_type
approvals|app_web|INSERT
approvals|app_web|SELECT
assessments|app_web|INSERT
assessments|app_web|SELECT
assessments|app_web|UPDATE
discovered_assets|app_web|SELECT
evidences|app_web|INSERT
evidences|app_web|SELECT
evidences|app_worker|SELECT
execution_steps|app_web|INSERT
execution_steps|app_web|SELECT
execution_steps|app_worker|SELECT
finding_evidences|app_web|INSERT
finding_evidences|app_web|SELECT
findings|app_web|INSERT
findings|app_web|SELECT
kb_records|app_web|SELECT
scope_expansion_requests|app_web|INSERT
scope_expansion_requests|app_web|SELECT
tool_registry|app_web|SELECT
tool_registry|app_worker|SELECT
(21 rows)
```

### 4.2 列単位 UPDATE GRANT（`information_schema.role_column_grants`、`privilege_type='UPDATE'`、1 行）

※ `privilege_type` を絞らない場合はテーブル単位の `SELECT`/`INSERT` が全 17 列へ展開され 52 行となる。

```text
table_name|grantee|column_name|privilege_type
execution_steps|app_worker|state|UPDATE
(1 row)
```

### 4.3 ポリシー総数（`pg_policies`）

```text
count
23
(1 row)
```

### 4.4 `execution_steps` の UPDATE 権限検証（E-6）

```text
table_level|state_col
f|t
(1 row)
```

- `has_table_privilege('app_worker','execution_steps','UPDATE')` = `false`
- `has_column_privilege('app_worker','execution_steps','state','UPDATE')` = `true`
- 他列（`ticket_id`, `started_at`, `finished_at`, `result_summary`, `error_code`, `updated_at`, `assessment_id`, `tool_id`, `tier`, `scope_version`, `step_index`, `proposal_hash`, `tool_input`, `created_at`, `id`）はすべて `false`（`tests/test_rls_nyu.py::test_app_worker_has_no_table_level_update` にて確認済み）

## 5. 未付与・後続で検討

- `app_readonly`: 新規10テーブルすべて未付与。利用先と `readonly_db_url` の保持者を確認後に追加。
- `app_worker`: `assessments` の SELECT/INSERT/UPDATE、`evidences` の INSERT、
  `execution_steps` の `ticket_id`/`started_at`/`finished_at`/`result_summary`/`error_code`/`updated_at`、
  `kb_records` の SELECT。
- `app_web`: `kb_records` の INSERT と `reference` の UPDATE、`discovered_assets` の INSERT。
- 全テーブルの DELETE（本番 purge 整備時）。
- `tool_registry` の INSERT/UPDATE（マイグレーションのみ）。

## 6. downgrade の前提

`r1c7d0e4f8a2` の downgrade は `scan_job_events` の新4値の行が 0 件であることを前提とする。
存在すると旧 CHECK の復元で失敗し、トランザクションごとロールバックする。行は削除しない。
