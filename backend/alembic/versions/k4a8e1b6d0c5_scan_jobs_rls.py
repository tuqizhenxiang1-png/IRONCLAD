"""add scan_jobs rls and app_web write grants

Revision ID: k4a8e1b6d0c5
Revises: j3f7d0a5e9c4

組織境界は RLS に一本化する。app_web の列単位 SELECT はテーブル単位へ広げ、
ポリシーで組織一致を強制する。app_worker は全件、app_readonly は運用参照で全件。

`app.current_org` は未設定だと空文字になるため nullif で NULL に寄せる。
"""

from __future__ import annotations

from alembic import op

revision = "k4a8e1b6d0c5"
down_revision = "j3f7d0a5e9c4"
branch_labels = None
depends_on = None

_ORG_MATCH = (
    "organization_id = nullif(current_setting('app.current_org', true), '')::uuid"
)


def upgrade() -> None:
    op.execute("GRANT SELECT, INSERT ON scan_jobs TO app_web")
    op.execute("GRANT INSERT ON scan_job_events TO app_web")
    op.execute("GRANT SELECT (id, occurred_at) ON scan_job_events TO app_web")

    op.execute("ALTER TABLE scan_jobs ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE scan_jobs FORCE ROW LEVEL SECURITY")

    op.execute(
        "CREATE POLICY p_scan_jobs_worker_all ON scan_jobs "
        "FOR ALL TO app_worker USING (true) WITH CHECK (true)"
    )
    op.execute(
        f"CREATE POLICY p_scan_jobs_web_read ON scan_jobs "
        f"FOR SELECT TO app_web USING ({_ORG_MATCH})"
    )
    op.execute(
        f"CREATE POLICY p_scan_jobs_web_insert ON scan_jobs "
        f"FOR INSERT TO app_web WITH CHECK ({_ORG_MATCH})"
    )
    op.execute(
        "CREATE POLICY p_scan_jobs_readonly_read ON scan_jobs "
        "FOR SELECT TO app_readonly USING (true)"
    )


def downgrade() -> None:
    for policy in (
        "p_scan_jobs_readonly_read",
        "p_scan_jobs_web_insert",
        "p_scan_jobs_web_read",
        "p_scan_jobs_worker_all",
    ):
        op.execute(f"DROP POLICY {policy} ON scan_jobs")

    op.execute("ALTER TABLE scan_jobs NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE scan_jobs DISABLE ROW LEVEL SECURITY")

    op.execute("REVOKE SELECT (id, occurred_at) ON scan_job_events FROM app_web")
    op.execute("REVOKE INSERT ON scan_job_events FROM app_web")
    op.execute("REVOKE INSERT ON scan_jobs FROM app_web")
    op.execute("REVOKE SELECT ON scan_jobs FROM app_web")
    # テーブル REVOKE は列 GRANT も落とすため復元する
    op.execute(
        "GRANT SELECT (organization_id, target_host) ON scan_jobs TO app_web"
    )
