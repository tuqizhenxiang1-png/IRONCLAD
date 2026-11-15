"""モデル登録用パッケージ。

新しいモデルを追加したら、このモジュールで import して
`Base.metadata` に登録する。Alembic の autogenerate は
ここに登録されたモデルだけを認識する。
"""

from __future__ import annotations

from app.models.base import Base

__all__ = ["Base"]

# 業務モデルは次フェーズで追加する。追加時はここで import する。
# 例: from app.models.scan_job import ScanJob  # noqa: F401