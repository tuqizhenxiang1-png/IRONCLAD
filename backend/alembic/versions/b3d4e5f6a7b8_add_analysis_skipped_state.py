"""add skipped state to execution_steps.analysis_state

Revision ID: b3d4e5f6a7b8
Revises: a2c3d4e5f6b7
Create Date: 2026-12-22

execution_steps.analysis_state の CHECK 制約に 'skipped' を末尾追加する。

注意（downgrade）:
  旧 4 値 CHECK（pending / running / done / failed）へ戻す前に、
  analysis_state = 'skipped' の既存行を 'failed' へ変換する（D-2）。
  変換時は analysis_finished_at を変更せず、updated_at のみ now() に更新する。
"""

from __future__ import annotations

from typing import Union

from alembic import op

revision: str = "b3d4e5f6a7b8"
down_revision: Union[str, None] = "a2c3d4e5f6b7"
branch_labels: Union[str, tuple[str, ...], None] = None
depends_on: Union[str, tuple[str, ...], None] = None

_OLD_CHECK = "analysis_state IN ('pending','running','done','failed')"
_NEW_CHECK = "analysis_state IN ('pending','running','done','failed','skipped')"


def upgrade() -> None:
    op.drop_constraint(
        op.f("ck_execution_steps_analysis_state"),
        "execution_steps",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_execution_steps_analysis_state"),
        "execution_steps",
        _NEW_CHECK,
    )


def downgrade() -> None:
    op.execute(
        "UPDATE execution_steps "
        "SET analysis_state = 'failed', updated_at = now() "
        "WHERE analysis_state = 'skipped'"
    )
    op.drop_constraint(
        op.f("ck_execution_steps_analysis_state"),
        "execution_steps",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_execution_steps_analysis_state"),
        "execution_steps",
        _OLD_CHECK,
    )
