"""approval gate & requeue: awaiting_approval / APPROVAL_DENIED / requeued_at / app_web UPDATE。"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "d5f2b8c04e31"
down_revision = "c4e1a7b93d20"
branch_labels = None
depends_on = None

_STATUS_OLD = (
    "status IN ('queued','validating','running','cancelling',"
    "'cancelled','completed','partial','failed')"
)
_STATUS_NEW = (
    "status IN ('queued','validating','running','awaiting_approval','cancelling',"
    "'cancelled','completed','partial','failed')"
)

_ERROR_OLD = (
    "error_code IN ('VALIDATION_FAILED','TARGET_UNREACHABLE','TIMEOUT',"
    "'SCANNER_ERROR','LEASE_EXPIRED','CANCEL_UNCONFIRMED','USER_CANCELLED',"
    "'INTERNAL','STALE_QUEUED','COST_OVERAGE','SCOPE_VIOLATION','SCHEME_DOWNGRADE')"
)
_ERROR_NEW = (
    "error_code IN ('VALIDATION_FAILED','TARGET_UNREACHABLE','TIMEOUT',"
    "'SCANNER_ERROR','LEASE_EXPIRED','CANCEL_UNCONFIRMED','USER_CANCELLED',"
    "'INTERNAL','STALE_QUEUED','COST_OVERAGE','SCOPE_VIOLATION','SCHEME_DOWNGRADE',"
    "'APPROVAL_DENIED')"
)

_WEB_STEP_UPDATE_COLS = "state, gate_decision, gate_reason, finished_at, updated_at"

_WEB_ORG_EXISTS = (
    "EXISTS ("
    "SELECT 1 FROM assessments a "
    "WHERE a.id = execution_steps.assessment_id "
    "AND a.organization_id = NULLIF(current_setting('app.current_org', true), '')::uuid"
    ")"
)


def upgrade() -> None:
    op.add_column(
        "scan_jobs",
        sa.Column("requeued_at", sa.DateTime(timezone=True), nullable=True),
    )

    op.drop_constraint(
        op.f("ck_scan_jobs_scan_job_status"),
        "scan_jobs",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_scan_jobs_scan_job_status"),
        "scan_jobs",
        _STATUS_NEW,
    )

    op.drop_constraint(
        op.f("ck_scan_jobs_scan_error_code"),
        "scan_jobs",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_scan_jobs_scan_error_code"),
        "scan_jobs",
        _ERROR_NEW,
    )

    op.execute(
        f"GRANT UPDATE ({_WEB_STEP_UPDATE_COLS}) ON execution_steps TO app_web"
    )
    op.execute(
        f"CREATE POLICY p_execution_steps_web_update ON execution_steps "
        f"FOR UPDATE TO app_web USING ({_WEB_ORG_EXISTS}) WITH CHECK ({_WEB_ORG_EXISTS})"
    )


def downgrade() -> None:
    op.execute(
        "DROP POLICY IF EXISTS p_execution_steps_web_update ON execution_steps"
    )
    op.execute(
        f"REVOKE UPDATE ({_WEB_STEP_UPDATE_COLS}) ON execution_steps FROM app_web"
    )

    op.drop_constraint(
        op.f("ck_scan_jobs_scan_error_code"),
        "scan_jobs",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_scan_jobs_scan_error_code"),
        "scan_jobs",
        _ERROR_OLD,
    )

    op.drop_constraint(
        op.f("ck_scan_jobs_scan_job_status"),
        "scan_jobs",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_scan_jobs_scan_job_status"),
        "scan_jobs",
        _STATUS_OLD,
    )

    op.drop_column("scan_jobs", "requeued_at")
