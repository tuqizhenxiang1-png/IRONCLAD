"""fix_event_status_pair_check

Revision ID: a1c2e3f4b5d6
Revises: 8b7d41c2e9a3
Create Date: 2026-11-15

job_created は from_status=NULL / to_status='queued' のため、
等値比較では表現できない。初期イベントと進捗イベントの双方を許す式へ張り替える。
"""

from __future__ import annotations

from typing import Sequence, Union

from alembic import op

revision: str = "a1c2e3f4b5d6"
down_revision: Union[str, None] = "8b7d41c2e9a3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_OLD = "(from_status IS NULL) = (to_status IS NULL)"
_NEW = "from_status IS NULL OR to_status IS NOT NULL"


def upgrade() -> None:
    op.drop_constraint(
        op.f("ck_scan_job_events_status_pair"), "scan_job_events", type_="check"
    )
    op.create_check_constraint(op.f("ck_scan_job_events_status_pair"), "scan_job_events", _NEW)


def downgrade() -> None:
    op.drop_constraint(
        op.f("ck_scan_job_events_status_pair"), "scan_job_events", type_="check"
    )
    op.create_check_constraint(op.f("ck_scan_job_events_status_pair"), "scan_job_events", _OLD)