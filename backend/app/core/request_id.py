"""Request ID の検証・生成と、コンテキストへの紐付け。

クライアント由来の値は信用せず、常にこのモジュールを経由させる。
"""

from __future__ import annotations

import re
import uuid
from contextvars import ContextVar, Token
from typing import Final

MIN_LENGTH: Final[int] = 8
MAX_LENGTH: Final[int] = 128
REQUEST_ID_HEADER: Final[str] = "X-Request-ID"

_FALLBACK: Final[str] = "-"
_DISALLOWED_CHARS: Final[re.Pattern[str]] = re.compile(r"[^A-Za-z0-9._-]")

_request_id: ContextVar[str] = ContextVar("request_id", default=_FALLBACK)


def is_valid_request_id(value: str) -> bool:
    """長さと文字種の両方を満たすか判定する。"""
    if not MIN_LENGTH <= len(value) <= MAX_LENGTH:
        return False
    return _DISALLOWED_CHARS.search(value) is None


def generate_request_id() -> str:
    """サーバー側で生成する安全な識別子。"""
    return uuid.uuid4().hex


def sanitize_request_id(value: str | None) -> str:
    """安全な request_id を返す。欠落・不正時はサーバー生成の UUID にフォールバックする。"""
    if value is None:
        return generate_request_id()
    candidate = value.strip()
    return candidate if is_valid_request_id(candidate) else generate_request_id()


def get_request_id() -> str:
    """現在のコンテキストに紐付く request_id。未設定時はプレースホルダ。"""
    return _request_id.get()


def bind_request_id(value: str) -> Token[str]:
    """request_id を現在のコンテキストへ設定し、リセット用トークンを返す。"""
    return _request_id.set(value)


def reset_request_id(token: Token[str]) -> None:
    """トークンを使って元の状態へ戻す。"""
    _request_id.reset(token)