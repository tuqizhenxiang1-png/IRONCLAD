# ロードマップ フェーズ2 設計メモ

- 基準: NYU 開発ロードマップ フェーズ2（PDF p.2）
- 番号の出自: ロードマップのフェーズ番号。設計書 §13 とは別系統

## 非対象

- evidence サービス、scheme のスコープ軸、承認フロー、LLM 接続

## コスト上限（暫定）

- `budget["cost"]` が JSON number のときだけ採用する。bool は拒否。
- 欠落・非数値・NaN・Infinity は既定値 **100** を使う。
- 既定値と単位（抽象コスト単位）は**暫定**。ロードマップ p.6 §4 により
  数値はフェーズ7の計測で確定する。
- 丸めは ROUND_HALF_UP、負値は 0、上限は 2,147,483,647 でクランプし、
  クランプした事実を保持する。
- `scan_jobs.cost_budget` は暫定 **100**。`Assessment.budget.cost` の `create_job`
  取り込みは未実装であり、Assessment 単位の予算制御は未完成。

## 判定

- 3 値: `allowed` / `approval_required` / `rejected`
- 判定順は固定。停止 → 未登録 Tool → 無効 Tool → 操作種別 → メソッド → スコープ軸
- 語彙は当面 `http_fetch` のみ。Tool Registry の `tool_id` と一致させる。

## ActionTicket と実行ゲート（Stage 2〜3）

- 起動には環境変数 `NYU_TICKET_HMAC_KEY`（base64 復号後 32 バイト以上）が必須。
- ゲート拒否時の `scan_jobs.error_code` は当面 `SCANNER_ERROR` を使い、理由を
  `error_message`（`gate:<reason>`）と `gate_rejected` イベントに残す。
  専用の `GATE_REJECTED` 列挙値追加は後続課題とする。
- ゲート通過・commit 後の「接続直前停止」で拒否された場合、チケット消費記録
  （`ticket_consumptions`）と `scan_jobs.step_count` は消費済みのまま残る。
- 監査イベントのハッシュ鎖は Stage 4 で導入する（Stage 3 時点では未付与）。
- `ticket_consumptions` の保持期間および HMAC 鍵のローテーションは後続課題とする。
