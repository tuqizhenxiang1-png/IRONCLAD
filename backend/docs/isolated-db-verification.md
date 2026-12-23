# 隔離 PostgreSQL 17 での検証手順

- 最終更新日: 2026-12-23
- 対象環境: ローカル Docker（隔離・Windows / PowerShell）
- 対象読者: 実装・検証担当
- 関連ファイル: `backend/app/core/config.py`, `backend/alembic/env.py`, `backend/scripts/db_target.py`, `backend/tests/conftest.py`, `backend/tests/test_migrations.py`
- 関連手順: ネットワーク検証は [network-tests.md](network-tests.md)、dev DB の接続確認・バックアップは [db-environments.md](db-environments.md) を参照

dev DB を汚さずに Migration と DB 統合テストを検証する手順。dev へ適用する前の最終確認は必ずこの手順を経る。

## 1. 前提

- Docker Desktop が起動していること。
- dev DB のバックアップは別途取得済みであること（本手順では dev DB に触れない）。
- `backend/.env` に `IRONCLAD_ORGANIZATION_ID`（有効な UUID）と `NYU_TICKET_HMAC_KEY` が設定されていること。
- 隔離 DB には `compose.test.yaml`（ネットワーク検証用）ではなく、単体の `postgres:17` コンテナを使用する。

## 2. 起動

既存コンテナや前回データが残っていると旧スキーマで no-op 通過するため、毎回破棄してから起動する。

```powershell
docker rm -f ironclad-pg17-test 2>$null
docker run -d --name ironclad-pg17-test `
  -e POSTGRES_PASSWORD=postgres `
  -e POSTGRES_DB=ironclad_test `
  -p 55432:5432 `
  postgres:17

# 起動待ち確認（accepting connections が出るまで）
docker exec ironclad-pg17-test pg_isready -U postgres -d ironclad_test
```

## 3. ロール作成

全 Migration の適用と RLS 下の統合テストに必要な **6 ロール**を作成する。

- `app_web` / `app_worker` / `app_readonly`：`LOGIN`・非スーパーユーザー・`NOBYPASSRLS`（パスワード付き）
- `anon` / `authenticated`：`NOLOGIN`
- `service_role`：`NOLOGIN BYPASSRLS`

```powershell
@'
CREATE ROLE app_web LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'web';
CREATE ROLE app_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'worker';
CREATE ROLE app_readonly LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'readonly';
CREATE ROLE anon NOLOGIN;
CREATE ROLE authenticated NOLOGIN;
CREATE ROLE service_role NOLOGIN BYPASSRLS;
'@ | docker exec -i ironclad-pg17-test psql -v ON_ERROR_STOP=1 -U postgres -d ironclad_test
```

- `e5c9a3d1b7f4_add_quarantine_rls.py` は `app_web` / `app_worker` / `app_readonly` を `IF NOT EXISTS` で作成するため、パスワード付きで事前作成しておくと `alembic upgrade head` がそのまま通る。
- `supabase_admin` は全 Migration・全テストから参照されていないため、隔離 PG17 では作成不要。

## 4. 環境変数（最重要）

ロール別 DSN の上書き漏れは、設定状態に応じて **2 通りの事故**を引き起こす。

1. **`backend/.env` に 3 つのロール URL が定義されている場合**：シェルで上書きしないと `pydantic-settings` が `.env` の値（**dev Supabase 向け DSN**）をそのまま読む。`IRONCLAD_DB_SSL_REQUIRED=false` との不整合で失敗するか、dev DB を汚す危険がある。
2. **3 変数が未定義または空の場合**：`app/core/config.py` の `web_db_url` / `worker_db_url` / `readonly_db_url` が `supabase_db_url`（隔離 DB の `postgres` superuser）へフォールバックし、**RLS が無効化されたままテストが PASS する**。

どちらも防ぐため、テスト実行シェルでは必ず以下の **6 変数すべて**を設定する。

```powershell
Set-Location D:\IRONCLAD\backend

$env:IRONCLAD_SUPABASE_DB_URL="postgresql+asyncpg://postgres:postgres@localhost:55432/ironclad_test"
$env:IRONCLAD_WEB_DATABASE_URL="postgresql+asyncpg://app_web:web@localhost:55432/ironclad_test"
$env:IRONCLAD_WORKER_DATABASE_URL="postgresql+asyncpg://app_worker:worker@localhost:55432/ironclad_test"
$env:IRONCLAD_READONLY_DATABASE_URL="postgresql+asyncpg://app_readonly:readonly@localhost:55432/ironclad_test"
$env:IRONCLAD_DB_SSL_REQUIRED="false"
$env:IRONCLAD_DB_LABEL="dev"
```

## 5. 接続の実測

Migration・テストを実行する前に、4 接続および `create_app`（`TestClient` と同一経路）の接続先とロール属性を実測する。

```powershell
.\.venv\Scripts\python.exe -c "import asyncio
from sqlalchemy import text
from app.core.config import Settings, get_settings
from app.core.database import create_migration_engine
from app.main import create_app

SQL = text('''
    SELECT current_user, session_user, current_database(),
           (SELECT rolsuper FROM pg_roles WHERE rolname = current_user),
           (SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user)
''')

async def main():
    s = get_settings()
    for name, url in (
        ('web', s.web_db_url),
        ('worker', s.worker_db_url),
        ('readonly', s.readonly_db_url),
        ('owner', s.supabase_db_url),
    ):
        e = create_migration_engine(s, url=url)
        async with e.connect() as c:
            print(name, (await c.execute(SQL)).one())
        await e.dispose()

    app = create_app(Settings(log_level='CRITICAL'))
    async with app.state.db.session() as sess:
        print('app.state.db', (await sess.execute(SQL)).one())
        await sess.rollback()
    await app.state.db.close()

asyncio.run(main())"
```

確認基準（1 つでも違えば中断する）：

- `web` / `app.state.db`：`('app_web', 'app_web', 'ironclad_test', False, False)`
- `worker`：`('app_worker', 'app_worker', 'ironclad_test', False, False)`
- `readonly`：`('app_readonly', 'app_readonly', 'ironclad_test', False, False)`
- `owner`：`('postgres', 'postgres', 'ironclad_test', True, True)`

`web` / `worker` / `readonly` のいずれかが `postgres` のままなら RLS は効いていない。`current_database()` が `ironclad_test` でなければ隔離 DB に向いていない。

## 6. Migration と検証

```powershell
# Migration 全適用とモデル差分ゼロ確認
.\.venv\Scripts\alembic.exe upgrade head
.\.venv\Scripts\alembic.exe current
.\.venv\Scripts\alembic.exe check

# 対象統合テストの実行（例）
.\.venv\Scripts\python.exe -m pytest -q tests/test_reevaluation_api.py
.\.venv\Scripts\python.exe -m pytest -q tests/test_reevaluation_worker.py
```

テスト実行後、`postgres` 接続（RLS で絞られないオーナー権限）で残骸がすべて 0 件であることを確認する。

```powershell
docker exec ironclad-pg17-test psql -U postgres -d ironclad_test -t -A -c "
SELECT tbl, cnt FROM (
  SELECT 'assessments' AS tbl, count(*) AS cnt FROM assessments UNION ALL
  SELECT 'scan_jobs', count(*) FROM scan_jobs UNION ALL
  SELECT 'execution_steps', count(*) FROM execution_steps UNION ALL
  SELECT 'analysis_reevaluations', count(*) FROM analysis_reevaluations UNION ALL
  SELECT 'evidences', count(*) FROM evidences UNION ALL
  SELECT 'findings', count(*) FROM findings UNION ALL
  SELECT 'finding_evidences', count(*) FROM finding_evidences UNION ALL
  SELECT 'scan_job_events', count(*) FROM scan_job_events
) t ORDER BY tbl;"
```

## 7. `test_migrations.py` は別シェルで実行する

`IRONCLAD_DB_SSL_REQUIRED="false"` を継承したまま実行すると、`test_migration_engine_keeps_ssl_and_cache_disabled` が失敗する。隔離用の環境変数を設定していない**新しいシェル**で実行する。

```powershell
Set-Location D:\IRONCLAD\backend
.\.venv\Scripts\python.exe -m pytest -q tests/test_migrations.py
```

## 8. 後片付け

隔離検証（および必要に応じた dev 疎通確認）の完了後、コンテナを破棄して残存 0 件を確認する。

```powershell
docker rm -f ironclad-pg17-test
docker ps -a
```

同一シェルを引き続き dev 作業に使う場合は、設定した環境変数を消去してから接続先を再確認する。

```powershell
Remove-Item Env:IRONCLAD_SUPABASE_DB_URL, Env:IRONCLAD_WEB_DATABASE_URL, Env:IRONCLAD_WORKER_DATABASE_URL, Env:IRONCLAD_READONLY_DATABASE_URL, Env:IRONCLAD_DB_SSL_REQUIRED -ErrorAction SilentlyContinue
$env:IRONCLAD_DB_LABEL="dev"

Set-Location D:\IRONCLAD\backend
.\.venv\Scripts\python.exe scripts\db_target.py --expect dev
```

## 9. 注意

- dev DB へは Migration 適用も SELECT も、バックアップ取得と `scripts/db_target.py --expect dev` による接続先確認なしでは行わない。
- 隔離環境でテストが失敗しても、原因未解決のまま dev DB へ切り替えて再実行しない。
- テスト後の残骸は `assessments` を含めて 0 件であることを `postgres` 接続で確認する。
