"""モデル登録用パッケージ。

新しいモデルを追加したら、このモジュールで import して
`Base.metadata` に登録する。Alembic の autogenerate は
ここに登録されたモデルだけを認識する。
"""

from __future__ import annotations

from app.models.base import Base
from app.models.scan_host_quarantine import ScanHostQuarantine
from app.models.scan_job import ScanJob, ScanJobEvent

__all__ = ["Base", "ScanHostQuarantine", "ScanJob", "ScanJobEvent"]