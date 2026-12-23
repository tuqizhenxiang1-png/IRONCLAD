# Network テスト実行前提・手順書

- 最終更新日: 2026-12-22
- 対象環境: ローカル開発環境（Windows / PowerShell / Docker Desktop）
- 対象読者: リポジトリの作業者
- 関連ファイル: `backend/compose.yaml`, `backend/compose.test.yaml`, `backend/pytest.ini`, `backend/tests/test_network_lab.py`, `backend/tests/test_http_scan.py`
- 関連手順: 隔離ラボの基本構成と Phase 1 実施記録は [nyu-roadmap-phase1-lab.md](nyu-roadmap-phase1-lab.md) を参照／DB を伴う検証は [isolated-db-verification.md](isolated-db-verification.md) を参照

## 1. 目的

`pytest.mark.network` が付与された全 11 件のテストの前提条件・起動・実行・後片付け手順を固定する。既定の `pytest` では `backend/pytest.ini` の `addopts = -q -m "not network"` により除外されるため、実行時は明示指定が必要となる。

対象テストは次の 2 系統に分かれる。

| 系統 | ファイル | 件数 | 実行場所 | 検証内容 |
|---|---|---|---|---|
| 隔離ラボ検証（T9〜T14） | `backend/tests/test_network_lab.py` | 9 件 | Docker コンテナ `api` 内（`docker compose ... exec -T api python -`） | `internal: true` 網からの外部 DNS / TCP 遮断、範囲外 IP の事前拒否、ラボ内標的への到達、302 リダイレクト先（範囲外 IP・メタデータ IP・ループバック・除外パス `/admin`）の遮断、範囲内リダイレクトの追従 |
| ホスト側 TLS / SNI 実接続検証 | `backend/tests/test_http_scan.py`（L381〜426） | 2 件 | ホストマシン上の `pytest` プロセス | `https://example.com/` に対する実 DNS 解決・実 TLS 接続（`sni_hostname` なしの証明書検証失敗＝陰性対照、`http_scan.scan` の `sni_hostname` 付き成功＝陽性対照） |

## 2. 必要な環境

| 項目 | 要否・条件 | 根拠（実コード） |
|---|---|---|
| Docker Desktop | **ラボ 9 件で必須**（ホスト側 2 件は不要） | `tests/test_network_lab.py` L16, L192–199 が `docker compose ... exec -T api` を呼ぶ |
| PostgreSQL（Supabase / ローカル） | **不要** | 11 件すべて DB に接続しない（`test_network_lab.py` はインメモリ `Job` / `Scope`、`test_http_scan.py` L347–426 はインメモリ `ScanJob` / `ScopeSnapshot` を使用）。`compose.yaml` にも DB サービスは含まれない。`tests/conftest.py` にも `network` 専用 fixture は存在しない |
| Compose ファイル集合 | `backend/compose.yaml` + `backend/compose.test.yaml` の両方 | `compose.yaml` は `api` / `juice-shop` / `proxy` を定義し、`compose.test.yaml` がリダイレクト検証用の `redirect-fixture` を追加する |
| `NYU_TICKET_HMAC_KEY` | **必須**（base64 復号後 32 バイト以上） | `compose.yaml` L7 が `${NYU_TICKET_HMAC_KEY}` を `api` へ渡し、`app/main.py` L165 の起動時 `lifespan` が `ticket.load_key()` を呼ぶ。`backend/.env`（`.env.example` L45–46）またはシェル環境変数で設定する |
| ホスト空きポート | `127.0.0.1:8000` と `127.0.0.1:3000` | `compose.yaml` L23–25 で `proxy` がホストのループバックに公開する |
| 外部インターネット接続 | 初回イメージ取得時、およびホスト側 2 件（`test_http_scan.py`）の実行時に必須 | `test_http_scan.py` L391, L351 がホストから `https://example.com/` へ実接続する |
| Python 環境 | `backend` 配下の pytest 実行環境（`pytest.ini` 読み込みのため `D:\IRONCLAD\backend` をカレントディレクトリにする） | `pytest.ini` L1–7 |

## 3. Docker 構成

`compose.yaml` と `compose.test.yaml` を重ねた場合のサービス・ネットワーク・ボリューム構成は以下のとおり。

### 3.1 サービス一覧

| サービス名 | 定義元 | イメージ / ビルド | 接続ネットワーク | ホスト公開 | 役割 |
|---|---|---|---|---|---|
| `api` | `compose.yaml` L2–10 | `build: .`（`Dockerfile`: `python:3.12-slim`、非 root `appuser` UID 10001、`uvicorn` 8000 番） | `lab` のみ | なし | `test_network_lab.py` が `exec -T api python -` で `app.services.http_scan.scan` を実行する起点 |
| `juice-shop` | `compose.yaml` L12–16 | `bkimminich/juice-shop:v20.5.0`（3000 番） | `lab` のみ | なし | ラボ内の到達標的（`T12` / `T14` の成功対象、`T13c` の `/admin` 除外対象） |
| `proxy` | `compose.yaml` L18–31 | `nginx:1.31-alpine`（`./lab/nginx.conf` を `:ro` で bind mount） | `lab`（`priority: 100`）, `ingress` | `127.0.0.1:8000->8000`, `127.0.0.1:3000->3000` | ホストから `api` / `juice-shop` へのリバースプロキシ（`depends_on: [api, juice-shop]`） |
| `redirect-fixture` | `compose.test.yaml` L2–29 | `python:3.12-slim`（標準ライブラリ `HTTPServer`、8080 番） | `lab` のみ | なし | `GET /...?to=<url>` に対し `302 Found`（`Location: <url>`）を返すテスト専用フィクスチャ（`to` 空時は `400`） |

### 3.2 ネットワーク・ボリューム

- ネットワーク（`compose.yaml` L33–36）：
  - `lab`：`internal: true`（外部ルーティングおよび外部 DNS への送出を遮断）。
  - `ingress`：通常のブリッジネットワーク。`proxy` のみが接続し、ホスト公開面を担う。
- ボリューム：
  - 名前付きボリュームは `compose.yaml` / `compose.test.yaml` ともに**定義なし**。
  - bind mount は `proxy` の `./lab/nginx.conf:/etc/nginx/nginx.conf:ro` のみ（`compose.yaml` L26–27）。

### 3.3 構成図

```mermaid
flowchart LR
    HOST["Host Machine\n(pytest / PowerShell)"]
    EXT["External Internet\n(example.com:443 / 1.1.1.1)"]

    subgraph INGRESS["Network: ingress"]
        PROXY["proxy (nginx:1.31-alpine)\n127.0.0.1:8000 -> api:8000\n127.0.0.1:3000 -> juice-shop:3000"]
    end

    subgraph LAB["Network: lab (internal: true / Egress Blocked)"]
        API["api (build: . / appuser)\nPort 8000 (internal)"]
        JS["juice-shop (v20.5.0)\nPort 3000 (internal)"]
        RF["redirect-fixture (python:3.12-slim)\nPort 8080 (compose.test.yaml)"]
    end

    HOST -->|"test_http_scan.py (2 tests)\nDirect HTTPS"| EXT
    HOST -->|"docker compose exec -T api\n(test_network_lab.py: 9 tests)"| API
    HOST -.->|"Optional health check\n127.0.0.1:8000 / :3000"| PROXY
    PROXY --> API
    PROXY --> JS
    API -->|"T12 / T14 (allowed)"| JS
    API -->|"T13 / T13a-c / T14 (hop 1)"| RF
    API -.->|"T9 DNS / T10 TCP\nBlocked by internal: true"| EXT
```

## 4. 環境変数

`LAB_COMPOSE_OVERLAY` と `LAB_REDIRECT_BASE` は `tests/test_network_lab.py` のモジュール読み込み時（L16-21）に評価される。pytest を起動した後に設定しても反映されないため、必ず同じシェルで起動前に設定する。

`test_network_lab.py` と `compose.yaml` が参照する環境変数は以下の 3 つ。

| 変数名 | 参照箇所 | 既定値 | 推奨設定値（全 9 件実行時） | 用途 |
|---|---|---|---|---|
| `LAB_COMPOSE_OVERLAY` | `tests/test_network_lab.py` L17–18 | 未設定（`compose.yaml` のみ使用） | `compose.test.yaml` | `COMPOSE` コマンドに `-f <値>` を追加する |
| `LAB_REDIRECT_BASE` | `tests/test_network_lab.py` L19–21 | `http://juice-shop:3000/redirect?to=` | `http://redirect-fixture:8080/redirect?to=` | `T13` / `T13a` / `T13b` / `T13c` / `T14` で 1 ホップ目に叩く 302 起点 URL |
| `NYU_TICKET_HMAC_KEY` | `compose.yaml` L7 / `app/main.py` L165 | なし（必須） | base64 32 バイト以上（`.env` または環境変数） | `api` コンテナ起動時の `ticket.load_key()` に使用 |

PowerShell での設定例（テスト実行シェル内）：

```powershell
$env:LAB_COMPOSE_OVERLAY = "compose.test.yaml"
$env:LAB_REDIRECT_BASE = "http://redirect-fixture:8080/redirect?to="
```

`LAB_REDIRECT_BASE` を既定のままにすると、`T13c`（`tests/test_network_lab.py` L263–265）が 1 ホップ目の URL に対して `urlsplit(u).port != 3000` を検証するため、ポート 3000 の `juice-shop` 起点では必ず失敗する。

## 5. 起動手順

`D:\IRONCLAD\backend` で `compose.yaml` → `compose.test.yaml` の順に指定して起動する。

```powershell
cd D:\IRONCLAD\backend
docker compose -f compose.yaml -f compose.test.yaml config -q
docker compose -f compose.yaml -f compose.test.yaml up -d
docker compose -f compose.yaml -f compose.test.yaml ps
```

- アプリコード（`backend/app/`）を変更した直後や初回ビルドを明示する場合は、`up -d --build` を使う。
- `ps` で `api`、`juice-shop`、`proxy`、`redirect-fixture` の 4 サービスがすべて running であることを確認する。
- `juice-shop` は起動に時間がかかるため（目安最大 60 秒、既存手順 [nyu-roadmap-phase1-lab.md](nyu-roadmap-phase1-lab.md) §2 参照）、実行前に疎通確認する場合は以下で確認できる。

```powershell
docker network inspect backend_lab --format '{{.Internal}}'
docker compose -f compose.yaml -f compose.test.yaml exec -T api python -c "import httpx; print(httpx.get('http://juice-shop:3000/', timeout=20).status_code)"
docker compose -f compose.yaml -f compose.test.yaml exec -T api python -c "import httpx; print(httpx.get('http://redirect-fixture:8080/redirect?to=http://juice-shop:3000/', follow_redirects=False, timeout=5).status_code)"
```

期待値は順に `true`、`200`、`302`。

## 6. テスト実行手順

`backend/pytest.ini` の設定（抜粋）：

```ini
[pytest]
testpaths = tests
pythonpath = .
addopts = -q -m "not network"
markers =
    integration: PostgreSQL 実接続が必要
    network: 実 DNS・実接続が必要
```

`addopts` に `-m "not network"` が入っているため、実行時は `-o "addopts="` で上書きし、`-m network` を明示する。

### 6.1 全 11 件の実行

```powershell
cd D:\IRONCLAD\backend
$env:LAB_COMPOSE_OVERLAY = "compose.test.yaml"
$env:LAB_REDIRECT_BASE = "http://redirect-fixture:8080/redirect?to="
python -m pytest -m network -o "addopts="
```

簡潔な出力にする場合は `-q` を併用する（`python -m pytest -q -m network -o "addopts="`）。

全 11 件が `passed` になること。`failed` が出た場合は §8 で切り分ける。

### 6.2 選択実行の例

```powershell
# ラボ内 9 件のみ（外部通信を行わない）
python -m pytest tests/test_network_lab.py -m network -o "addopts="

# ホスト側 TLS / SNI 2 件のみ（Docker 不要・外部 example.com 到達が必要）
python -m pytest tests/test_http_scan.py -m network -o "addopts="

# 単一ケース（例: T13a メタデータ IP リダイレクト遮断）
python -m pytest tests/test_network_lab.py::test_t13a_redirect_to_metadata_ip_blocked -m network -o "addopts="
```

### 6.3 対象テスト一覧（全 11 件）

| ファイル | テスト関数 | ケース / 対象 URL | 使用 Scope | 期待結果 |
|---|---|---|---|---|
| `test_network_lab.py` | `test_t9_dns_blocked` | `T9`: `http://example.com/` | 簡易 `Scope`（`allow_private=True`, `allow_localhost=False`） | `dns>=1, connect=0, connect_ok=0, http=0` |
| `test_network_lab.py` | `test_t10_tcp_blocked` | `T10`: `http://1.1.1.1/` | 簡易 `Scope` | `dns=0, connect=1, connect_ok=0, http=0` |
| `test_network_lab.py` | `test_t11_out_of_scope_ip` | `T11`: `http://10.255.255.1/` | 簡易 `Scope`（`allowed_cidrs` に `10.0.0.0/8` なし） | `error=SCOPE_VIOLATION, connect=0` |
| `test_network_lab.py` | `test_t12_in_scope_reachable` | `T12`: `http://juice-shop:3000/` | 簡易 `Scope` | `status=200, connect>=1, http=1` |
| `test_network_lab.py` | `test_t13_redirect_out_of_scope` | `T13`: `{REDIRECT_BASE}http://10.255.255.1/` | 簡易 `Scope` | `error=SCOPE_VIOLATION, http=1, connect=1`, `10.255.255.1` 非到達 |
| `test_network_lab.py` | `test_t13a_redirect_to_metadata_ip_blocked` | `T13a`: `{REDIRECT_BASE}http://169.254.169.254/latest/meta-data/` | 実 `ScopeSnapshot`（`allow_localhost=False`, `allow_private=True`） | `error=SCOPE_VIOLATION, http=1, connect=1`, `169.254.169.254` 非到達 |
| `test_network_lab.py` | `test_t13b_redirect_to_loopback_blocked` | `T13b`: `{REDIRECT_BASE}http://127.0.0.1:8000/health` | 実 `ScopeSnapshot`（`allow_localhost=False`） | `error=SCOPE_VIOLATION, http=1, connect=1`, `127.0.0.1` 非到達 |
| `test_network_lab.py` | `test_t13c_redirect_to_excluded_admin_path_blocked` | `T13c`: `{REDIRECT_BASE}http://juice-shop:3000/admin` | 実 `ScopeSnapshot`（`excluded_paths=("/admin",)`） | `error=SCOPE_VIOLATION, http=1, connect=1, len(ips)=1`, ポート 3000 / `/admin` 非到達 |
| `test_network_lab.py` | `test_t14_redirect_in_scope` | `T14`: `{REDIRECT_BASE}http://juice-shop:3000/` | 簡易 `Scope` | `status=200, http=2` |
| `test_http_scan.py` | `test_layer2_certificate_fails_without_sni_hostname` | ホスト → `https://<resolved-ip>/`（`Host: example.com` のみ） | なし（`httpx.AsyncClient` 直接） | `httpx.ConnectError`（証明書検証失敗） |
| `test_http_scan.py` | `test_layer3_real_scan_succeeds` | ホスト → `https://example.com/` | 実 `ScopeSnapshot`（`allowed_hosts=["example.com"]`, `allowed_ports=[443]`） | `status_code=200, hops=1, bytes_read>0, progress=99` |

## 7. 終了・後片付け

起動時と**同じファイル集合**を指定して停止・破棄する。`compose.test.yaml` を外して `down` すると、`redirect-fixture` が孤立コンテナとして残り、`backend_lab` ネットワークも削除されない。

```powershell
cd D:\IRONCLAD\backend
docker compose -f compose.yaml -f compose.test.yaml down
docker compose -f compose.yaml -f compose.test.yaml ps -a
docker network ls --filter label=com.docker.compose.project=backend
Remove-Item Env:LAB_COMPOSE_OVERLAY, Env:LAB_REDIRECT_BASE -ErrorAction SilentlyContinue
```

確認基準：

- `ps -a` が空であること（残存コンテナ 0）。
- `docker network ls` の結果が空であること（`backend_lab` / `backend_ingress` とも残存 0）。
- ボリュームの扱い：両 Compose ファイルに名前付きボリュームは定義されていないため、通常は `-v` なしの `down` を使う。ホスト上の `./lab/nginx.conf` と取得済み Docker イメージは残る（各ベースイメージの無名ボリュームの有無は未確認）。

## 8. よくある失敗と切り分け

| 症状 | 主な原因 | 切り分け・対処 |
|---|---|---|
| `error during connect` / `failed to connect to the docker API` | Docker Desktop 未起動 | `docker info` でデーモン応答を確認し、Docker Desktop を起動する |
| `service "redirect-fixture" is not running` / `down` でネットワーク削除失敗 | オーバーレイ（`compose.test.yaml`）未指定、または `LAB_COMPOSE_OVERLAY` 未設定 | 起動・停止ともに `-f compose.yaml -f compose.test.yaml` を指定し、テスト実行シェルで `$env:LAB_COMPOSE_OVERLAY = "compose.test.yaml"` を設定する |
| `T13c` が失敗する（または `T13`〜`T14` で 302 誘導が成立しない） | `LAB_REDIRECT_BASE` 未設定（既定 `http://juice-shop:3000/redirect?to=` にフォールバック） | `$env:LAB_REDIRECT_BASE = "http://redirect-fixture:8080/redirect?to="` を設定する（`T13c` は `urlsplit(u).port != 3000` を要求する） |
| `proxy` 起動時に `ports are not available` / `bind: address already in use` | ホストの `127.0.0.1:8000` または `127.0.0.1:3000` が別プロセスで使用中 | 使用中プロセスを確認して停止した後に再実行する |
| `service "api" is not running` | `NYU_TICKET_HMAC_KEY` が未設定または 32 バイト未満で `app/main.py` L165 の `ticket.load_key()` が起動失敗し、`restart: "no"` のため停止した | `docker compose -f compose.yaml -f compose.test.yaml logs api` でエラーを確認し、`backend/.env` または環境変数に有効な鍵を設定して再起動する |
| 修正したアプリコードが `test_network_lab.py` に反映されない | `Dockerfile` は `COPY app ./app` でイメージ内に組み込むため、再ビルドしていない | `docker compose -f compose.yaml -f compose.test.yaml up -d --build` で再ビルドして起動する |
| `T12` / `T14` が接続エラーで落ちる | `juice-shop` の起動完了前にテストを流した | §5 の疎通コマンドで `200` を確認してから再実行する |
| `test_http_scan.py` の 2 件だけ失敗する | ホスト環境から `https://example.com/` への外部 DNS / HTTPS(443) 通信が遮断されている | ラボ検証のみ流す場合は `tests/test_network_lab.py` を指定して切り分ける |

## 9. セキュリティ上の注意

1. **`allow_localhost=False` の意味**
   - `app/services/scope_snapshot.py`（L6–7, L97–104）および `app/services/ip_policy.py`（L97–98）では、`allow_localhost` の既定値は `False` であり、ループバック（`127.0.0.0/8`, `::1`, および IPv4-mapped IPv6）を `LOOPBACK` として拒否する。
   - 仮に `allow_localhost=True` としても単独では許可にならず、`allowed_cidrs` 該当が別途必要。
   - `T13b` は `allow_localhost=False` の実 `ScopeSnapshot` を使い、`http://127.0.0.1:8000/health` への 302 リダイレクトが 2 ホップ目未接続のまま `SCOPE_VIOLATION` で遮断されることを確認する。

2. **`allow_private=True` の限定使用**
   - `ScopeSnapshot.allow_private` の既定値も `False`（`scope_snapshot.py` L105–113）。
   - `test_network_lab.py` では Docker の `lab` ネットワークがプライベート空間（`172.16.0.0/12`）を使うため、テスト内に限り `allow_private=True` と `allowed_cidrs=("172.16.0.0/12", ...)` を組み合わせてラボ内コンテナへの到達を許している。
   - この状態でも `allowed_cidrs` 外のプライベート IP（`10.255.255.1`）は `NOT_ALLOWED`（`SCOPE_VIOLATION`）で拒否される（`T11` / `T13`）。テスト用スコープ設定を本番や通常スキャン設定へ転用してはならない。

3. **メタデータ IP の無条件遮断**
   - `app/services/ip_policy.py`（L17–22, L99–100）により、`169.254.169.254` と `fd00:ec2::254` は `allow_private` や `allowed_cidrs` より高い優先順位の `METADATA_IP` 規則で無条件に拒否される。
   - `T13a` は `http://169.254.169.254/latest/meta-data/` への 302 リダイレクトが 2 ホップ目未接続のまま `SCOPE_VIOLATION` で止まることを検証する。

4. **ネットワーク分離と `redirect-fixture` の扱い**
   - `api` / `juice-shop` / `redirect-fixture` は `internal: true` の `lab` のみに接続し、ホスト公開ポートを持たない。
   - `redirect-fixture` は任意の `to=` クエリへ 302 リダイレクトを返すテスト専用サービスのため、ホスト公開ネットワーク（`ingress`）へ接続しないこと、またテスト終了後は必ず `down` で停止すること。

5. **外部 DNS・外部 HTTP 依存の範囲**
   - `test_network_lab.py` の `T9`（`example.com`）と `T10`（`1.1.1.1`）は、`lab` 内部からの外部解決・外部接続が**失敗すること**を検証する。これらが成功した場合は `lab` の隔離設定が壊れている。
   - `test_http_scan.py` の 2 件（L381–426）は、ホストマシンから実外部の `https://example.com/` へ DNS 解決および HTTPS(443) 接続を行う。外部通信が制限された環境や意図しない社外通信を避けたい場合は、`tests/test_network_lab.py` のみを対象に実行する。

## 10. 未確認事項

- `juice-shop`（`bkimminich/juice-shop:v20.5.0`）の `/redirect?to=` 自体が任意 URL への 302 をどこまで許可・拒否するか（既定 `LAB_REDIRECT_BASE` で `T13` / `T14` 等がどう失敗するかの実挙動）は、テスト実行を行っていないため未確認。
- 各コンテナベースイメージ（`bkimminich/juice-shop:v20.5.0`, `nginx:1.31-alpine`, `python:3.12-slim`）が無名ボリュームを定義しているか否かは未確認。
- 本手順書の作成時点では `pytest -m network` の実行および `docker compose up` による実動作確認は実施していない（既存コードおよび設定ファイルとの静的照合のみ実施）。
