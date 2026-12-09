# ロードマップ フェーズ0 完了記録

- 最終更新日: 2026-12-09
- 対象環境: ローカル開発環境（Windows / Docker Desktop）
- 対象読者: リポジトリの作業者本人
- 基準: NYU 開発ロードマップ フェーズ0

目的は、フェーズ0の必須完了条件を満たしたことを、後から検証できる形で残すこと。

**番号の出自**: 本記録のフェーズ番号は NYU 開発ロードマップの番号。NYU 設計書 §13 の
Phase 1 / Phase 2 とは別系統であり、`nyu-phase1-rls.md` もロードマップのフェーズ1ではない。

## 1. 必須完了条件と判定

| # | 完了条件 | 判定 |
|---|---|---|
| 1 | Docker コンテナを起動・停止できる | 合格 |
| 2 | Python から HTTP リクエストを送信できる | 合格 |

判定は 2026-12-09 に実施した検証（§3）に基づく。再実行はしていない。

## 2. 検証環境

- リポジトリ: `D:\IRONCLAD`（HEAD `f41dfdb`）
- Docker: Docker Desktop、`docker info` 疎通確認済み（`ServerVersion=29.8.2`）
- Docker Compose: v5.6.0（`docker compose config` exit 0）
- ポート 8000: 検証開始時に Listen なし

## 3. 検証結果

### 3.1 ビルド

`docker build -t ironclad-api:phase0 .` → 終了コード 0。`pip install` と `useradd` を含め全ステップ正常終了。

### 3.2 起動

`docker compose up -d` → `docker compose ps` が `Up 4 seconds`（`0.0.0.0:8000->8000/tcp`）。

起動ログの要点:

- `application_startup environment=local version=0.1.0`
- `organization_id_not_configured rls_will_reject_app_web`（WARNING・想定内）
- `database_unavailable_at_startup`（WARNING・想定内）
- `Application startup complete.`

### 3.3 HTTP

`httpx` で `http://127.0.0.1:8000/health` へ送信。

- ステータス: **503**
- 本文の要点: `"status":"degraded"` / `"services":{"api":"ok","database":"unavailable"}` / `"environment":"local"`
- `services.api`: **`"ok"`**

503 は DB 未設定による設計どおりの応答で、API 自体が応答していることを `services.api` で確認した。

### 3.4 停止

`docker compose down` → 終了コード 0。停止後の `docker compose ps` は空（コンテナ・ネットワークとも削除）。

## 4. 回帰

`python -m pytest`（`D:\IRONCLAD\backend`）→ 終了コード 0、`757 passed, 2 deselected, 1 warning`。

実装前の基準値 `757 passed, 2 deselected` との差は **0**。

## 5. 作成したファイル

- `backend/Dockerfile`
- `backend/.dockerignore`
- `backend/compose.yaml`

3 ファイルとも提示内容どおりで、既存ファイルの変更はない。記録時点ではいずれも未コミット。

## 6. 変更していないもの

- `HEAD` は `f41dfdb` のまま。commit / push は未実施
- `backend/docs/nyu-phase1-rls.md` の既存未コミット変更は保持
- `C:\Users\tuqiz\IRONCLAD` は不触

## 7. 未確認事項

- `pytest` の `1 warning` の内容は**未確認**。件数は基準値と同一のため合否には影響しない
- イメージ `ironclad-api:phase0` はローカルに残存。削除は**未実施**

## 8. 準備事項（未着手）

ロードマップのフェーズ0には、完了条件とは別に次の準備・判断事項がある。いずれも**未実施**。

| # | 項目 | 状態 |
|---|---|---|
| P1 | 使う LLM の決定 | 未実施 |
| P2 | 利用規約の確認（学習利用・保持期間・商用可否） | 未実施 |
| P3 | API キー管理方法の決定 | 未実施 |
| P4 | 月額上限の設定 | 未実施 |
| P5 | `.env.example` へのキー枠追加 | 未実施 |

## 9. 次のフェーズ

フェーズ1（隔離ラボ環境）は**未着手**。着手時は `compose.yaml` に `networks` と `internal: true` を追加し、脆弱アプリと遮断確認テストを足す。今回の単一サービス構成を拡張前の基準点とする。

## 10. 再現手順

```powershell
cd D:\IRONCLAD\backend
docker build -t ironclad-api:phase0 .
docker compose up -d
docker compose ps
docker compose logs --tail 50
python -c "import httpx; r=httpx.get('http://127.0.0.1:8000/health', timeout=5); print(r.status_code); print(r.text); print(r.json()['services']['api'])"
docker compose down
docker compose ps
python -m pytest
```
