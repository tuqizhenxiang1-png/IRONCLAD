"""add total_timeout_ms to scope limits

Revision ID: q1a4e7b2d9f3
Revises: p9f3d6a1c8e2
"""

from __future__ import annotations

from typing import Sequence, Union

from alembic import op

revision: str = "q1a4e7b2d9f3"
down_revision: Union[str, None] = "p9f3d6a1c8e2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

DEFAULT_TOTAL_TIMEOUT_MS: int = 600_000

BACKFILL_SQL: str = f"""
UPDATE scan_jobs
   SET scope = jsonb_set(
           scope,
           '{{limits,total_timeout_ms}}',
           to_jsonb({DEFAULT_TOTAL_TIMEOUT_MS}),
           true
       )
 WHERE scope #> '{{limits,total_timeout_ms}}' IS NULL
"""

REMOVE_SQL: str = """
UPDATE scan_jobs
   SET scope = scope #- '{limits,total_timeout_ms}'
 WHERE scope #> '{limits,total_timeout_ms}' IS NOT NULL
"""


def upgrade() -> None:
    op.execute(BACKFILL_SQL)


def downgrade() -> None:
    op.execute(REMOVE_SQL)
