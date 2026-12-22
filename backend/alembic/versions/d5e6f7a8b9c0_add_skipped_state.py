"""add skipped state to analysis_reevaluations.state

Revision ID: d5e6f7a8b9c0
Revises: c4e5f6a7b8c9
Create Date: 2026-12-22

analysis_reevaluations.state の CHECK 制約に 'skipped' を追加する。

`skipped` は決定論的失敗（SCOPE_SNAPSHOT_INVALID 等）の終端マーカー。
試行を消費せず（attempts 据え置き）、active 部分 UNIQUE の対象外となる。
downgrade では active スロットを再占有させないため、`skipped` 行を
`failed` + `attempts = 3` へ写像してから旧 5 値 CHECK 制約へ戻す。
"""

from __future__ import annotations

from typing import Union

from alembic import op

revision: str = "d5e6f7a8b9c0"
down_revision: Union[str, None] = "c4e5f6a7b8c9"
branch_labels: Union[str, tuple[str, ...], None] = None
depends_on: Union[str, tuple[str, ...], None] = None

_OLD_CHECK = "state IN ('pending','running','completed','failed','cancelled')"
_NEW_CHECK = "state IN ('pending','running','completed','failed','cancelled','skipped')"


def upgrade() -> None:
    op.drop_constraint(
        op.f("ck_analysis_reevaluations_state"),
        "analysis_reevaluations",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_analysis_reevaluations_state"),
        "analysis_reevaluations",
        _NEW_CHECK,
    )


def downgrade() -> None:
    op.execute(
        "UPDATE analysis_reevaluations SET state = 'failed', attempts = 3 "
        "WHERE state = 'skipped'"
    )
    op.drop_constraint(
        op.f("ck_analysis_reevaluations_state"),
        "analysis_reevaluations",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_analysis_reevaluations_state"),
        "analysis_reevaluations",
        _OLD_CHECK,
    )
