# DB 接続運用

- 最終更新日: 2026-12-07
- 対象環境: Phase 0 開発環境
- 対象読者: リポジトリの作業者本人

目的は 2 つ。接続先の取り違えを防ぐこと、唯一の DB を壊す事故を防ぐこと。

設計書は外部管理のため、本書は接続運用に限った手順と記録だけを持つ。設計判断は設計書を参照する。

---

## 1. 適用範囲

開発環境のみを対象とする。本番環境は未構築で、§9 は雛形である。

状態表記は「確認済み」「未確認」「未実施」の 3 語だけを使う。

---

## 2. 現行の構成

| 項目 | 値 | 状態 |
|---|---|---|
| 環境数 | 1（開発のみ。本番は未作成） | 確認済み |
| プロバイダ | Supabase | 確認済み |
| プロジェクト ref | `mcvuoopgjtqswmxlgitd` | 確認済み |
| リージョン | ap-northeast-1 | 確認済み |
| 接続経路 | Supavisor プーラー。6543（transaction）/ 5432（session） | 確認済み |
| alembic head | `n7d1b4e9a3c6` | 確認済み |
| ロール | `app_web` / `app_worker` / `app_readonly`（いずれも LOGIN） | 確認済み |
| `app_migrator` | 未作成 | 確認済み |
| プラン | Free | 確認済み |
| 自動バックアップ | なし（画面表示「バックアップなし」） | 確認済み |
| データ件数 | 3 ジョブ / 14 イベント / 2 隔離 | 確認済み（2026-12-07 時点の参考値） |
| データ内容 | `t*.example.com` 系のテスト痕跡のみ | 確認済み（同時点） |

§2 の件数と内容は**変動する**。バックアップのたびに更新せず、参考値として固定する。実際の件数はその都度 SQL で確認する。

RLS は `scan_jobs` / `scan_job_events` / `scan_host_quarantines` の 3 表で FORCE が有効。`postgres` は RLS をバイパスするため、RLS の実効性は integration テストの `SET ROLE` でのみ検証される。件数確認を `app_web` や `app_worker` で行うと、RLS で絞られて実際より少なく出る。**件数確認は `postgres` で行う。**

---

## 3. 環境の区別

- 現在、`dev` 以外の環境は存在しない
- 将来 `prod` を作る場合も、同じプロジェクトを使い回さず別プロジェクトにする
- プロジェクト名は自由入力であり、環境の数を表さない
- 画面に `PRODUCTION` などの表示があっても、別環境があるとは限らない。確認は §4 の手順で行う

---

## 4. 接続先の確認手順

DB を触る前に必ず行う。1 つでも期待と違えば中断する。

1. 実行する

   ```powershell
   cd D:\IRONCLAD\backend
   python scripts\db_target.py --expect dev
   ```

   **判定**: 終了コード `0`。`1` ならラベル不一致で中断する。

2. 出力の `label` を読む

   **期待値**: `dev`

3. 出力の `source` を読む

   **期待値**: `.env または既定`。`環境変数` なら、そのシェルで `IRONCLAD_SUPABASE_DB_URL` が設定されている。意図した上書きか確認し、不要なら `Remove-Item Env:IRONCLAD_SUPABASE_DB_URL` して 1 からやり直す。

   **要確認**: `source` の表示は「`.env` に値がある」と「どこにも無く既定に落ちた」を区別しない。どちらも `.env または既定` と出る。区別が必要になったら `db_target.py` の改修が要る。

4. 出力の `username` / `host` / `port` を読む

   **期待値**: `postgres.mcvuoopgjtqswmxlgitd` / `aws-1-ap-northeast-1.pooler.supabase.com` / `6543`

5. 出力の `web DSN` / `worker DSN` を読む

   **期待値**: いずれもユーザー名の後半が `mcvuoopgjtqswmxlgitd`、ホストが同じプーラー

   ここが `dev` 以外の ref なら、ラベルだけ合っていて実際の接続先が違う。中断する。

6. `alembic current` を実行する

   **期待値**: `n7d1b4e9a3c6 (head)`

7. SQL でサーバー側を確認する

   ```sql
   select current_database(), current_user, inet_server_addr(), inet_server_port();
   ```

   **期待値**: `postgres` / `postgres` / Supabase 側の実 IP / `5432`

   `inet_server_addr()` はホスト名ではなく実 IP を返す。ホスト名の書き間違いをここで検出できる。

`current_user` が `app_*` の場合は RLS が効く側である。migration は `postgres` で行う。

---

## 5. 取り違え防止の仕組み

| 仕組み | 場所 | 効果 |
|---|---|---|
| ラベル | 環境変数 `IRONCLAD_DB_LABEL` | `dev` / `prod` の明示 |
| 接続先表示 | `scripts/db_target.py` | パスワードを出さずに接続先を可視化 |
| 上書き警告 | `scripts/db_target.py` | 環境変数が `.env` を上回っている場合に警告行を出す |
| テストガード | `tests/conftest.py` の `run_pg` | `dev` 以外では integration テストを実行しない |

`IRONCLAD_DB_LABEL` の既定は `dev`。本番で設定し忘れても `dev` のまま起動する。起動時にラベルと接続先を突き合わせる検査は未実装（§10）。

---

## 6. バックアップ

スキーマを触る前に必ず取得する。プーラーの **6543 では失敗しがち**なので 5432 を使う。

1. 保存先を確認する

   ```powershell
   Test-Path D:\IRONCLAD-backups
   ```

   **判定**: `True`。`False` なら `New-Item -ItemType Directory -Force D:\IRONCLAD-backups` で作る。

2. 接続先を確認する

   ```powershell
   python scripts\db_target.py --expect dev
   ```

   **判定**: 終了コード `0`、§4 の 2〜5 が期待どおり。

3. パスワードを環境変数に入れる（表示しない）

   ```powershell
   $dsn = ([regex]::Match((Get-Content .env -Raw), '(?m)^IRONCLAD_SUPABASE_DB_URL=(.+)$')).Groups[1].Value.Trim()
   $u = [uri]($dsn -replace '^postgresql\+asyncpg://', 'postgresql://')
   $env:PGPASSWORD = [uri]::UnescapeDataString($u.UserInfo.Split(':',2)[1])
   "PGPASSWORD 設定済み: " + ($env:PGPASSWORD.Length -gt 0)
   ```

   **判定**: `True`。このウィンドウを閉じるまで有効。

4. ダンプを取得する

   ```powershell
   $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
   $out = "D:\IRONCLAD-backups\ironclad-dev-$stamp.dump"
   & "C:\Program Files\PostgreSQL\17\bin\pg_dump.exe" -h aws-1-ap-northeast-1.pooler.supabase.com -p 5432 -U "postgres.mcvuoopgjtqswmxlgitd" -d postgres -Fc --no-owner --no-privileges --schema=public -f $out
   "exit=$LASTEXITCODE"
   ```

   **判定**: `exit=0`

   `-Fc` は圧縮カスタム形式。`--no-owner --no-privileges` は所有者と権限の文を入れない（ロールは migration が作るため）。`--schema=public` で Supabase 標準スキーマを除外する。

5. ファイルを確認する

   ```powershell
   Get-Item $out | Select-Object FullName, Length, LastWriteTime
   ```

   **判定**: `Length` が 0 より大きい。数 KB〜数百 KB が正常。

6. 中身の目録を確認する

   ```powershell
   & "C:\Program Files\PostgreSQL\17\bin\pg_restore.exe" -l $out | Select-String "TABLE DATA"
   ```

   **判定**: `alembic_version` / `scan_jobs` / `scan_job_events` / `scan_host_quarantines` の 4 行。`input file does not appear to be a valid archive` なら手順 4 からやり直す。

7. ハッシュを控える

   ```powershell
   Get-FileHash $out -Algorithm SHA256 | Select-Object -ExpandProperty Hash
   ```

   **判定**: 64 桁の値が出る。§8 に記録する。

8. パスワードを片付ける

   ```powershell
   Remove-Item Env:PGPASSWORD
   "PGPASSWORD 解除: " + (-not (Test-Path Env:PGPASSWORD))
   ```

   **判定**: `True`

**保持は 3 本**。古いものから削除する。ファイルはリポジトリの外に置き、VCS に入れない。

ダンプにロールのパスワードは含まれない（ロールはクラスタ側の情報でダンプ対象外）。テスト用ホスト名しか入らないため、保管してよい。

---

## 7. リストア手順

### 7.1 訓練（ローカル PostgreSQL へ。Supabase を触らない）

**`dropdb --if-exists` は安全装置にならない。** 存在しない DB のエラーを抑えるだけで、**別名の DB を消しても気づけない**。消す前に対象名と接続先を必ず読む。

1. ローカルサーバーの起動を確認する

   ```powershell
   Get-Service postgresql-x64-17 | Select-Object Status
   ```

   **判定**: `Running`。止まっていれば `Start-Service postgresql-x64-17`。

2. ローカル接続先を確認する

   ```powershell
   $sec = Read-Host "ローカル postgres のパスワード" -AsSecureString
   $env:PGPASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
   & "C:\Program Files\PostgreSQL\17\bin\psql.exe" -h localhost -p 5432 -U postgres -d postgres -c "select current_database(), current_user, inet_server_addr(), inet_server_port();"
   ```

   **判定**: `postgres` / `postgres` / `::1` または `127.0.0.1` / `5432`

   ここが Supabase の IP なら、`-h` の指定が誤っている。中断する。

3. 消す対象を確認する

   ```powershell
   & "C:\Program Files\PostgreSQL\17\bin\psql.exe" -h localhost -p 5432 -U postgres -d postgres -c "select datname from pg_database where datname = 'ironclad_restore_test';"
   ```

   **判定**: 0 行なら新規作成、1 行なら既存。**1 行でも、これから消すのが `ironclad_restore_test` であることを目で確認する。**

4. 既存があれば消す

   ```powershell
   & "C:\Program Files\PostgreSQL\17\bin\dropdb.exe" -h localhost -p 5432 -U postgres ironclad_restore_test
   ```

   **判定**: `exit=0`。3 で 0 行だった場合は `database does not exist` で `exit=1` になるが、続行してよい。

5. 空 DB を作る

   ```powershell
   & "C:\Program Files\PostgreSQL\17\bin\createdb.exe" -h localhost -p 5432 -U postgres ironclad_restore_test
   ```

   **判定**: `exit=0`

6. 戻す

   ```powershell
   & "C:\Program Files\PostgreSQL\17\bin\pg_restore.exe" -h localhost -p 5432 -U postgres -d ironclad_restore_test --no-owner --no-privileges D:\IRONCLAD-backups\<ファイル名>.dump
   ```

   **判定**: `exit=0`、または `exit=1` でも `errors ignored on restore` のみで、内訳が §7.2 の想定範囲（`CREATE SCHEMA public` 1 件、`CREATE POLICY` 11 件）に収まっていること。それ以外のエラーは中断。

7. 件数とリビジョンを検算する

   ```powershell
   & "C:\Program Files\PostgreSQL\17\bin\psql.exe" -h localhost -p 5432 -U postgres -d ironclad_restore_test -c "select (select count(*) from scan_jobs) as jobs, (select count(*) from scan_job_events) as events, (select count(*) from scan_host_quarantines) as quarantines, (select version_num from alembic_version) as revision;"
   ```

   **判定**: ダンプ取得時の件数と一致し、`revision` が `n7d1b4e9a3c6`

8. ビューを検算する

   ```powershell
   & "C:\Program Files\PostgreSQL\17\bin\psql.exe" -h localhost -p 5432 -U postgres -d ironclad_restore_test -c "select count(*) from v_host_quarantine_public;"
   ```

   **判定**: 隔離件数と一致

9. 片付ける前に、もう一度対象を確認する

   ```powershell
   & "C:\Program Files\PostgreSQL\17\bin\psql.exe" -h localhost -p 5432 -U postgres -d postgres -c "select current_database();"
   ```

   **判定**: `postgres`。ここで `ironclad_restore_test` を消す。

10. 片付ける

    ```powershell
    & "C:\Program Files\PostgreSQL\17\bin\dropdb.exe" -h localhost -p 5432 -U postgres ironclad_restore_test
    "exit=$LASTEXITCODE"
    ```

    **判定**: `exit=0`

11. パスワードを片付ける

    ```powershell
    Remove-Item Env:PGPASSWORD
    "PGPASSWORD 解除: " + (-not (Test-Path Env:PGPASSWORD))
    ```

    **判定**: `True`

### 7.2 実リストア（開発 DB へ戻す場合）

**ロールを先に作る。** ダンプには `CREATE POLICY ... TO app_web` などが含まれるため、ロールが無いと 11 件のエラーになる。これは 2026-12-07 の訓練で確認された知見である。

1. §4 の手順で接続先が開発 DB であることを確認する
2. 訓練と同様にバックアップを取得する（戻す前の状態を残す）
3. `CREATE ROLE app_web / app_worker / app_readonly LOGIN` を先に実行する（既存なら何もしない）
4. §7.1 の 6〜8 と同じ手順で戻し、件数とリビジョンを検算する
5. パスワードは migration に含まれないため、必要なら `ALTER ROLE` で再設定する
6. `python scripts\db_target.py --expect dev` で接続先を再確認する

---

## 8. 記録

### 8.1 バックアップ

| 取得日時 | ファイル | サイズ (bytes) | SHA-256 | 取得者 |
|---|---|---|---|---|
| 2026-12-07 23:26 | `ironclad-dev-20261207-232605.dump` | 23,436 | `F48B4E2AAA075CE68EFF809BE2B5383D442AE7CDED02C61B67CD0015DEFFFA94` | ローカル |
| 2026-12-09 16:47 | `ironclad-dev-20261209-164718.dump` | 26,907 | `2DC44C00867FEC45E4829228598E633D444323E46F91840E624C9150C809DA90` | ローカル |

### 8.2 リストア訓練

| 実施日 | 戻し先 | 結果 | 無視エラー | 検算 |
|---|---|---|---|---|
| 2026-12-07 | ローカル PostgreSQL 17 | 成功 | 12（`CREATE SCHEMA public` 1 件 / `CREATE POLICY` 11 件。いずれも想定範囲） | jobs=3 events=14 quarantines=2 revision=n7d1b4e9a3c6 ビュー=2（元 DB と一致） |

次回実施: 未実施。スキーマ変更の前に実施する。

---

## 9. 本番環境の手順（雛形）

本番は未構築。以下は雛形であり、確定した手順ではない。

| # | 手順 | 状態 |
|---|---|---|
| 1 | 別プロジェクトを作成する | 未確定 |
| 2 | リージョンを決める | 未確定 |
| 3 | 全 11 本を `postgres` で一括適用する。`e5c9a3d1b7f4` がロールを作るため、`app_migrator` を先に作ると順序が逆になる | 未確定 |
| 4 | 3 ロールに `ALTER ROLE ... PASSWORD` を実行する | 未確定 |
| 5 | `app_migrator` を作るか決める | 未確定 |
| 6 | `IRONCLAD_DB_LABEL=prod` と prod 用 DSN を Render に設定する | 未確定（Render 未構築） |
| 7 | `python scripts\db_target.py --expect prod` で確認する | 未確定 |
| 8 | 本番のバックアップ手段を決める | 未確定（Free は自動バックアップなし） |

---

## 10. 既知の制約・未確認

| 項目 | 状態 |
|---|---|
| 起動時のラベル突き合わせ検査 | 未実装 |
| ローカル `postgres` の既定パスワードが `postgres` | 確認済み・変更未実施（`localhost` 限定） |
| 本番のバックアップ手段 | 未確定 |
| `app_worker` の `DELETE` 権限 | 確認済み（migration `o8e2c5f9b4d7` で付与。他ロールは不可） |
| `queued` 滞留の回収経路なし | 確認済み |
| Render サービス | 未構築 |
| `pg_default_acl` 24 行（`anon` / `authenticated` / `service_role` 向け）のロール別内訳 | 未確認 |
| `service_role` の `BYPASSRLS` 属性 | 未確認 |
| Phase 1 の RLS・権限の棚卸し | 確認済み（`docs/nyu-phase1-rls.md`） |
| Supabase Free の自動停止 | 一般的な挙動として認識。実測は未確認 |
| `db_target.py` の `source` が `.env` と既定を区別しない | 確認済み（§4 手順 3） |

---

## 11. 変更履歴

- 2026-12-07: 新規。接続先確認、バックアップ、リストア訓練の手順と記録を追加
