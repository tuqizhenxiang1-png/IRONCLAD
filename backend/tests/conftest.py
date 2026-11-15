"""テスト共通フィクスチャ。実 DB に依存させないためのフェイクを提供する。"""

from __future__ import annotations

import pytest


class FakeDatabase:
    """`Database` の最小互換フェイク。"""

    def __init__(self, *, ok: bool = True) -> None:
        self.ok = ok
        self.connect_calls = 0
        self.ping_calls = 0
        self.close_calls = 0

    async def connect(self) -> bool:
        self.connect_calls += 1
        return self.ok

    async def ping(self) -> bool:
        self.ping_calls += 1
        return self.ok

    async def close(self) -> None:
        self.close_calls += 1


@pytest.fixture()
def fake_db_ok() -> FakeDatabase:
    return FakeDatabase(ok=True)


@pytest.fixture()
def fake_db_down() -> FakeDatabase:
    return FakeDatabase(ok=False)