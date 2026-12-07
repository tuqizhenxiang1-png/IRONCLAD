"""grant worker delete on job tables

Revision ID: o8e2c5f9b4d7
Revises: n7d1b4e9a3c6

purge を app_worker で実行できるようにする。DELETE の WHERE は job_id を参照するため、
scan_job_events.job_id の列 SELECT も併せて付与する。
scan_host_quarantines の SELECT / DELETE（e5c9a3d1b7f4 / f7a2c6e8d931）および
scan_jobs の SELECT（j3f7d0a5e9c4）は既存 migration で付与済みのため、ここでは触れない。

RLS は既存の *_worker_all ポリシー（FOR ALL）および p_quarantine_worker_delete が
DELETE を覆う。
"""

from __future__ import annotations

from alembic import op

revision = "o8e2c5f9b4d7"
down_revision = "n7d1b4e9a3c6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("GRANT SELECT (job_id) ON scan_job_events TO app_worker")
    op.execute("GRANT DELETE ON scan_job_events TO app_worker")
    op.execute("GRANT DELETE ON scan_jobs TO app_worker")


def downgrade() -> None:
    op.execute("REVOKE DELETE ON scan_jobs FROM app_worker")
    op.execute("REVOKE DELETE ON scan_job_events FROM app_worker")
    op.execute("REVOKE SELECT (job_id) ON scan_job_events FROM app_worker")
