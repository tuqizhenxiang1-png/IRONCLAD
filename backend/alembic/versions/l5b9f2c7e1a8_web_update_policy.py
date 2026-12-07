"""allow app_web to update scan_jobs

Revision ID: l5b9f2c7e1a8
Revises: k4a8e1b6d0c5

キャンセル要求は状態を書き換えるため UPDATE 権限と UPDATE ポリシーが要る。
組織境界は SELECT / INSERT と同じ条件で担保する。
"""

from __future__ import annotations

from alembic import op

revision = "l5b9f2c7e1a8"
down_revision = "k4a8e1b6d0c5"
branch_labels = None
depends_on = None

_ORG_MATCH = (
    "organization_id = nullif(current_setting('app.current_org', true), '')::uuid"
)


def upgrade() -> None:
    op.execute("GRANT UPDATE ON scan_jobs TO app_web")
    op.execute(
        f"CREATE POLICY p_scan_jobs_web_update ON scan_jobs "
        f"FOR UPDATE TO app_web USING ({_ORG_MATCH}) WITH CHECK ({_ORG_MATCH})"
    )


def downgrade() -> None:
    op.execute("DROP POLICY p_scan_jobs_web_update ON scan_jobs")
    op.execute("REVOKE UPDATE ON scan_jobs FROM app_web")
