"""execution_step capability: scan_jobs.granted_capability・execution_steps.achieved_capability・worker 権限。

p_execution_steps_worker_insert は WITH CHECK (true) であり、組織境界は RLS 単独では
保証しない。境界は assessment_id の FK と app_web 側 RLS が担う。
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "c4e1a7b93d20"
down_revision = "b8c3d0f6e2a5"
branch_labels = None
depends_on = None

# state 列の UPDATE 権限は r2d8e1f5a9b3 で付与済みのため、ここでは新規 10 列のみ扱う。
_NEW_WORKER_UPDATE_COLUMNS = (
    "updated_at, started_at, finished_at, ticket_id, "
    "result_summary, error_code, gate_decision, execution_status, "
    "gate_reason, achieved_capability"
)


def upgrade() -> None:
    op.add_column(
        "scan_jobs",
        sa.Column(
            "granted_capability",
            sa.Text(),
            nullable=False,
            server_default=sa.text("'none'"),
        ),
    )
    op.create_check_constraint(
        op.f("ck_scan_jobs_granted_capability"),
        "scan_jobs",
        "granted_capability IN ('none','passive','active')",
    )
    op.add_column(
        "execution_steps",
        sa.Column("achieved_capability", sa.Text(), nullable=True),
    )
    op.create_check_constraint(
        op.f("ck_execution_steps_achieved_capability"),
        "execution_steps",
        "achieved_capability IN ('none','passive','active')",
    )

    op.execute("GRANT INSERT ON execution_steps TO app_worker")
    op.execute(
        f"GRANT UPDATE ({_NEW_WORKER_UPDATE_COLUMNS}) "
        "ON execution_steps TO app_worker"
    )
    op.execute(
        """
        CREATE POLICY p_execution_steps_worker_insert ON execution_steps
        FOR INSERT TO app_worker
        WITH CHECK (true)
        """
    )


def downgrade() -> None:
    op.execute(
        "DROP POLICY IF EXISTS p_execution_steps_worker_insert ON execution_steps"
    )
    op.execute("REVOKE INSERT ON execution_steps FROM app_worker")
    op.execute(
        f"REVOKE UPDATE ({_NEW_WORKER_UPDATE_COLUMNS}) "
        "ON execution_steps FROM app_worker"
    )
    op.drop_constraint(
        op.f("ck_execution_steps_achieved_capability"),
        "execution_steps",
        type_="check",
    )
    op.drop_column("execution_steps", "achieved_capability")
    op.drop_constraint(
        op.f("ck_scan_jobs_granted_capability"),
        "scan_jobs",
        type_="check",
    )
    op.drop_column("scan_jobs", "granted_capability")
