"""API 層の明示的なエラー。

HTTPException の detail は応答に出ないため、コードを明示するために使う。
"""

from __future__ import annotations


class ApiError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        super().__init__(code)
        self.status_code = status_code
        self.code = code
