# ロードマップ フェーズ1 隔離ラボ

- 最終更新日: 2026-12-09
- 対象環境: ローカル開発環境（Windows / Docker Desktop）
- 対象読者: リポジトリの作業者本人
- 基準: NYU 開発ロードマップ フェーズ1
- 関連手順: `pytest -m network` の実行前提と手順は [network-tests.md](network-tests.md) を参照

目的は、外部に影響を与えずに診断を反復できる隔離ラボを持つこと。ラボ内へは到達でき、
外部へは出られない状態を、毎回コマンドで確認する。

ホスト公開は relay（Compose サービス名 `proxy`、`nginx:1.31-alpine`）の 2 ポートに限定する。`api` と `juice-shop` は
`lab` にのみ接続してホストポートを持たない。`internal: true` のネットワークでは Engine が
ホストバインドを作らないため（Engine 29.8.2 で実測）、relay が `lab` と `ingress` に
二重接続して公開面だけを担う。

**番号の出自**: フェーズ番号はロードマップの番号。NYU 設計書の Phase とは別系統。

**必須完了条件**（ロードマップ由来）: 1 コマンドで起動・破棄でき、外部遮断の確認が通ること。
API から標的への疎通は、ロードマップに明記が無いため**必須条件に含めない**（§7 に参考記録）。

## 1. 前提

- Docker Desktop が起動していること
- ホストの 3000 と 8000 が空いていること
- 初回は `bkimminich/juice-shop:v20.5.0`（約 119 MB）を取得する
- 初回は `nginx:1.31-alpine` を取得する
- プロジェクト名は `backend`。実コンテナ名は `backend-api-1` 等になるため、
  以降のコマンドは `docker compose` 経由で指定し、コンテナ名を固定しない

> 注: `NYU_TICKET_HMAC_KEY` は本記録の後に Phase 2 Stage 2 で追加されたものであり、Phase 1 時点の `.env` には存在しない。

## 2. 起動

```powershell
cd D:\IRONCLAD\backend
docker compose config
docker compose pull juice-shop
docker compose pull proxy
docker compose up -d
docker compose ps
```

`ps` で `api`、`juice-shop`、`proxy` が running になること。`api` のコードを更新した場合や
初回ビルドを明示する場合は `docker compose up -d --build` を使う。Juice Shop は起動に時間が
かかるため、`/health` と 3000 番が応答するまで最大 60 秒待つ。

## 3. ネットワーク構成と公開ポート

| ホスト | relay | 転送先 | 用途 |
|---|---|---|---|
| `127.0.0.1:8000` | `proxy:8000` | `api:8000` | API（`/health` 含む） |
| `127.0.0.1:3000` | `proxy:3000` | `juice-shop:3000` | Juice Shop |

`api` と `juice-shop` は `lab` のみに接続し、ホストポートを持たない（`ps` の Ports 列は
`8000/tcp` / `3000/tcp` とバインドなしで表示される）。relay（`proxy`）は `lab`（`priority: 100`）と
`ingress` に接続し、公開ポートは relay のみが持つ。リバースプロキシ設定は
`backend/lab/nginx.conf` に置き、コンテナ内の `/etc/nginx/nginx.conf` へ読み取り専用でマウントする。

## 4. ネットワークの確認

```powershell
docker compose ps --format "table {{.Service}}`t{{.Ports}}"
docker network inspect backend_lab --format '{{.Internal}}'
```

`Internal` が `true`、かつ `proxy` のみが `127.0.0.1:8000->8000/tcp` と
`127.0.0.1:3000->3000/tcp` を持ち、`api` / `juice-shop` はバインドなしであること。
ネットワーク名の `backend_` はプロジェクト名由来。

## 5. 遮断と到達の確認

ホストからの到達（relay 経由）:

```powershell
docker compose port proxy 8000
docker compose port proxy 3000
curl.exe -sS -o NUL -w "api_health=%{http_code}\n" http://127.0.0.1:8000/health
curl.exe -sS http://127.0.0.1:8000/health
curl.exe -sS -o NUL -w "juice_shop=%{http_code}\n" http://127.0.0.1:3000/
```

`docker compose port` が 2 件返り、DB 未接続の現行構成では `api_health=503` かつ
本文に `"api":"ok"` を含むこと、`juice_shop=200` であること。DB 接続後はヘルスチェック
仕様に合わせて期待値を見直す（DB 未接続時に 503 となる理由は §6）。

ラボ内到達（コンテナ間）:

```powershell
docker compose exec -T api python -c "import httpx; print(httpx.get('http://juice-shop:3000', timeout=20).status_code)"
```

200 であること。

外部遮断は 2 段で確認し、**失敗の種類**を記録する。

```powershell
docker compose exec -T api python -c "import socket; print(socket.getaddrinfo('example.com', 443)[0][4])"
docker compose exec -T api python -c "import socket; socket.create_connection(('1.1.1.1', 443), timeout=8); print('connected')"
```

1 段目が名前解決（DNS）、2 段目が TCP 接続。それぞれ例外型を記録する。
期待は `gaierror`（Errno -3 系）と `OSError`（Errno 101）。成功してしまう場合は
遮断が成立していない。

## 6. `/health` が 503 になる理由

DB 未接続のため `/health` は `degraded` を返し、HTTP は 503 になる。本文は
`{"status":"degraded","services":{"api":"ok","database":"unavailable"},...}` で、
プロセス自体の生存は `services.api=ok` で確認できる。503 は異常ではなく、この構成の
仕様どおりの応答である。

DB 未接続の現行構成に限り、relay（`proxy`）越しに監視する場合は 503（かつ本文に
`"api":"ok"` を含むこと）を正常として扱う。DB 接続後はヘルスチェック仕様に合わせて
監視条件を見直す（DB 接続時の HTTP ステータスコードは本手順書では未確認のため断定しない）。

## 7. API からの疎通（参考・必須条件外）

`POST /jobs` は DB 接続を要する。ラボ用の `scope` は `allow_private=true` と
`allowed_cidrs` にラボ網（`172.16.0.0/12`）を含める必要がある。

## 8. 停止・破棄

```powershell
docker compose down
docker compose ps -a
docker network ls --filter label=com.docker.compose.project=backend
```

`ps -a` が空で、プロジェクト `backend` のネットワーク（`backend_lab` / `backend_ingress`）が
残らないこと（`COMPOSE_PROJECT_NAME` を変更した場合はその値に読み替える）。
`nginx:1.31-alpine` イメージは残る（削除対象外）。

## 9. 実施結果

2026-12-09 実施。

| 項目 | 結果 | 備考 |
|---|---|---|
| 起動（`ps`） | 3 サービス running | `api` / `juice-shop` / `proxy` |
| `Internal` | `true` | 遮断維持 |
| `docker compose port proxy` | 2 件（8000 / 3000） | 空でないこと |
| ホストからの `/health` | 503 | `services.api=ok`、`database=unavailable` |
| ホストからの 3000 番 | 200 | |
| ラボ内到達（`api`→`juice-shop`） | 200 | コンテナ間 HTTP 疎通（§5） |
| API からの疎通（`POST /jobs`） | 未実施 | 参考（§7、DB 未設定のため案 C 構成では未実施） |
| 外部遮断・DNS | `gaierror` Errno -3 | `Temporary failure in name resolution` |
| 外部遮断・TCP | `OSError` Errno 101 | `Network is unreachable` |
| 停止（`ps -a` 空） | 残存 0 | コンテナ・ネットワークとも残存なし |
| `pytest` | 757 passed, 2 deselected, 1 warning | 基準差分 0 |

## 10. 未確認・制約・判断事項

- DVWA は未追加（別作業）
- `lab`（`internal: true`）のみに接続するコンテナ（`api` / `juice-shop`）から外部への送信は
  失敗する。将来クラウド LLM を `api` 等のラボ内コンテナから呼ぶ場合は、プロキシ・別ネットワーク
  併用・`internal` 解除のいずれかが必要
- `POST /jobs` は DB 未設定のため、コンテナ単体では完走しない

**要件整理（実装変更なし）**: relay（`proxy`）は `ingress` を持つため外部到達可能だが、
**現時点では relay の egress は Phase 1 の遮断要件に含めない**（遮断対象は `lab` のみの
`api` / `juice-shop` とする）。今後 `ingress` にサービスを追加する際、または relay 経由の
外部通信を制限する必要が生じた際に再評価する。

**保留中の別変更**: `resolver 127.0.0.11` と変数 `proxy_pass` による再解決。`api` を
再作成すると relay が旧 IP を保持して 502 になるため、単独変更・単独検証で扱う。
