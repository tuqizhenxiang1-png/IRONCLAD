"""`scripts/db_target.py` の表示と判定。実 DB は不要。"""

from __future__ import annotations

import pytest

from scripts.db_target import masked


def test_masked_hides_password() -> None:
    info = masked(
        "postgresql+asyncpg://postgres.ref:secret@host.example:6543/postgres"
    )

    assert info["password"] == "あり"
    assert info["username"] == "postgres.ref"
    assert info["host"] == "host.example"
    assert "secret" not in "".join(info.values())


def test_masked_handles_empty_dsn() -> None:
    info = masked("")

    assert info["host"] == "(なし)"
    assert info["password"] == "なし"


def test_masked_hides_password_for_role_dsn() -> None:
    info = masked("postgresql+asyncpg://app_worker.ref:secret@host.example:5432/postgres")

    assert info["username"] == "app_worker.ref"
    assert "secret" not in "".join(info.values())
