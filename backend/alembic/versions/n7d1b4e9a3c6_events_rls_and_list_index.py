"""add events rls and job list index

Revision ID: n7d1b4e9a3c6
Revises: m6c0a3d8f2b9

イベントを app_web に公開するため RLS を有効化する。可視範囲は
「自組織のジョブに属するイベント」に限定する。app_worker は書き込み主体
なので WITH CHECK 付きの FOR ALL、app_web にも自組織ジョブへの INSERT
ポリシーを付与する。一覧は組織 + 作成日時 + ID の複合で引く。
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "n7d1b4e9a3c6"
down_revision = "m6c0a3d8f2b9"
branch_labels = None
depends_on = None

_EVENT_VISIBLE = (
    "EXISTS (SELECT 1 FROM scan_jobs j WHERE j.id = job_id "
    "AND j.organization_id = "
    "nullif(current_setting('app.current_org', true), '')::uuid)"
)


def upgrade() -> None:
    op.execute("GRANT SELECT ON scan_job_events TO app_web")

    op.execute("ALTER TABLE scan_job_events ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE scan_job_events FORCE ROW LEVEL SECURITY")

    op.execute(
        "CREATE POLICY p_scan_job_events_worker_all ON scan_job_events "
        "FOR ALL TO app_worker USING (true) WITH CHECK (true)"
    )
    op.execute(
        f"CREATE POLICY p_scan_job_events_web_read ON scan_job_events "
        f"FOR SELECT TO app_web USING ({_EVENT_VISIBLE})"
    )
    op.execute(
        f"CREATE POLICY p_scan_job_events_web_insert ON scan_job_events "
        f"FOR INSERT TO app_web WITH CHECK ({_EVENT_VISIBLE})"
    )

    op.drop_index("ix_scan_jobs_org_created", table_name="scan_jobs")
    op.create_index(
        "ix_scan_jobs_org_created",
        "scan_jobs",
        ["organization_id", "created_at", "id"],
    )


def downgrade() -> None:
    op.drop_index("ix_scan_jobs_org_created", table_name="scan_jobs")
    op.create_index(
        "ix_scan_jobs_org_created",
        "scan_jobs",
        ["organization_id", sa.text("created_at DESC")],
    )

    op.execute("DROP POLICY p_scan_job_events_web_insert ON scan_job_events")
    op.execute("DROP POLICY p_scan_job_events_web_read ON scan_job_events")
    op.execute("DROP POLICY p_scan_job_events_worker_all ON scan_job_events")

    op.execute("ALTER TABLE scan_job_events NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE scan_job_events DISABLE ROW LEVEL SECURITY")

    op.execute("REVOKE SELECT ON scan_job_events FROM app_web")
    # テーブル REVOKE は列 GRANT も落とすため復元する
    op.execute("GRANT SELECT (id, occurred_at) ON scan_job_events TO app_web")
