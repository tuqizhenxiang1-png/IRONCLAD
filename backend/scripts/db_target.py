"""接続先の確認。パスワードは出力しない。

`--expect` と実際のラベルが違えば終了コード 1。
環境変数が `.env` を上書きしている場合も警告する。
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

_BACKEND_ROOT = str(Path(__file__).resolve().parents[1])
if _BACKEND_ROOT not in sys.path:
    sys.path.insert(0, _BACKEND_ROOT)

from app.core.config import get_settings

ENV_KEY = "IRONCLAD_SUPABASE_DB_URL"


def masked(dsn: str) -> dict[str, str]:
    """DSN から秘匿でない部分だけを取り出す。"""
    parsed = urlsplit(dsn.replace("postgresql+asyncpg://", "postgresql://", 1))
    return {
        "scheme": parsed.scheme or "(なし)",
        "username": parsed.username or "(なし)",
        "host": parsed.hostname or "(なし)",
        "port": str(parsed.port) if parsed.port else "(なし)",
        "database": parsed.path.lstrip("/") or "(なし)",
        "password": "あり" if parsed.password else "なし",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="接続先の確認（パスワード非表示）")
    parser.add_argument("--expect", choices=("dev", "prod"))
    args = parser.parse_args(argv)

    settings = get_settings()
    overridden = bool(os.environ.get(ENV_KEY))

    print(f"label    : {settings.db_label}")
    print(f"source   : {'環境変数' if overridden else '.env または既定'}")
    for key, value in masked(settings.supabase_db_url).items():
        print(f"{key:9}: {value}")
    for name, dsn in (
        ("web", settings.web_database_url),
        ("worker", settings.worker_database_url),
    ):
        if dsn.strip():
            role = masked(dsn)
            print(f"{name} DSN : {role['username']} @ {role['host']}:{role['port']}")
        else:
            print(f"{name} DSN : 未設定（共通にフォールバック）")

    if overridden:
        print("注意: 環境変数が .env を上書きしています")

    if args.expect and settings.db_label != args.expect:
        print(f"不一致: 期待 {args.expect} / 実際 {settings.db_label}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
