"""ログ設定。

- 出力先は標準出力（Render のログ収集と相性が良い）
- request_id は ContextVar から取得し、リクエスト単位で追跡できるようにする
"""

from __future__ import annotations

import logging
import sys

from app.core.config import Settings
from app.core.request_id import get_request_id

_LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(request_id)s | %(name)s | %(message)s"
_DATE_FORMAT = "%Y-%m-%dT%H:%M:%S%z"
_HANDLER_MARKER = "_ironclad_handler"


class RequestIdFilter(logging.Filter):
    """レコードに request_id を付与する。明示指定がなければコンテキスト値を使う。"""

    def filter(self, record: logging.LogRecord) -> bool:
        if not getattr(record, "request_id", None):
            record.request_id = get_request_id()
        return True


def configure_logging(settings: Settings) -> None:
    """ルートロガーを構成する。多重呼び出し時は自前ハンドラを張り替える。"""
    level = logging.getLevelName(settings.log_level)

    root = logging.getLogger()
    root.setLevel(level)
    for existing in list(root.handlers):
        if getattr(existing, _HANDLER_MARKER, False):
            root.removeHandler(existing)

    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(level)
    handler.setFormatter(logging.Formatter(_LOG_FORMAT, datefmt=_DATE_FORMAT))
    handler.addFilter(RequestIdFilter())
    setattr(handler, _HANDLER_MARKER, True)

    root.addHandler(handler)

    # uvicorn 側のハンドラを外し、自前のフォーマッタへ一本化する。
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uvicorn_logger = logging.getLogger(name)
        uvicorn_logger.handlers.clear()
        uvicorn_logger.propagate = True