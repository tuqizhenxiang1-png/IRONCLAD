"""initial_schema

Revision ID: 4f3c1a9b7d2e
Revises:
Create Date: 2026-11-15

空の初期リビジョン。業務テーブルは次フェーズで追加する。
既存 DB に手を入れないため upgrade / downgrade とも no-op。
"""

from __future__ import annotations

from typing import Sequence, Union

revision: str = "4f3c1a9b7d2e"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass