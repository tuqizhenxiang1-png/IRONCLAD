"""grant worker event insert for release

Revision ID: g9c4e7a2d815
Revises: f7a2c6e8d931

解除 CLI は app_worker で動く。監査イベントの INSERT と、イベントに記録する
fence の参照（JOIN 用の id を含む）だけを追加する。scan_job_events は RLS 無効の
ためポリシーは不要。
"""

from __future__ import annotations

from alembic import op

revision = "g9c4e7a2d815"
down_revision = "f7a2c6e8d931"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("GRANT INSERT ON scan_job_events TO app_worker")
    op.execute("GRANT SELECT (id, occurred_at) ON scan_job_events TO app_worker")
    op.execute("GRANT SELECT (id, fence) ON scan_jobs TO app_worker")


def downgrade() -> None:
    op.execute("REVOKE SELECT (id, fence) ON scan_jobs FROM app_worker")
    op.execute("REVOKE SELECT (id, occurred_at) ON scan_job_events FROM app_worker")
    op.execute("REVOKE INSERT ON scan_job_events FROM app_worker")
