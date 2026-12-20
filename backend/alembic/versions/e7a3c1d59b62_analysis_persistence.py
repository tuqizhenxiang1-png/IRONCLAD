"""analysis persistence: analysis_* columns, findings dedup keys, analysis_failed event."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "e7a3c1d59b62"
down_revision = "d5f2b8c04e31"
branch_labels = None
depends_on = None

_EVENT_TYPES_24 = (
    "job_created,validation_started,validation_passed,validation_failed,scan_started,"
    "progress_updated,stage_changed,cancellation_requested,scan_cancelled,scan_completed,"
    "scan_partial,scan_failed,lease_acquired,lease_renewed,lease_expired,"
    "lease_invalidated,host_quarantined,host_quarantine_released,gate_rejected,"
    "approval_requested,approval_decided,circuit_breaker_tripped,evidence_recorded,"
    "finding_evaluated"
)
_EVENT_TYPES_25 = _EVENT_TYPES_24 + ",analysis_failed"

_ANALYSIS_UPDATE_COLUMNS = (
    "analysis_state, analysis_attempts, analysis_attempt_id, "
    "analysis_started_at, analysis_finished_at"
)

_PENDING_PREDICATE = "analysis_state IN ('pending','running')"
_DEDUP_PREDICATE = "execution_step_id IS NOT NULL AND cwe_id IS NOT NULL"


def _check(values: str) -> str:
    quoted = ",".join(f"'{v}'" for v in values.split(","))
    return f"event_type IN ({quoted})"


def upgrade() -> None:
    op.add_column("execution_steps", sa.Column("analysis_state", sa.Text(), nullable=True))
    op.create_check_constraint(
        op.f("ck_execution_steps_analysis_state"),
        "execution_steps",
        "analysis_state IN ('pending','running','done','failed')",
    )
    op.add_column(
        "execution_steps",
        sa.Column(
            "analysis_attempts",
            sa.SmallInteger(),
            nullable=False,
            server_default=sa.text("0"),
        ),
    )
    op.create_check_constraint(
        op.f("ck_execution_steps_analysis_attempts"),
        "execution_steps",
        "analysis_attempts >= 0 AND analysis_attempts <= 3",
    )
    op.add_column(
        "execution_steps", sa.Column("analysis_attempt_id", sa.Uuid(), nullable=True)
    )
    op.add_column(
        "execution_steps",
        sa.Column("analysis_started_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "execution_steps",
        sa.Column("analysis_finished_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_execution_steps_analysis_pending",
        "execution_steps",
        ["analysis_state", "analysis_started_at"],
        postgresql_where=sa.text(_PENDING_PREDICATE),
    )

    op.add_column("findings", sa.Column("execution_step_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        op.f("fk_findings_execution_step_id_execution_steps"),
        "findings",
        "execution_steps",
        ["execution_step_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.add_column("findings", sa.Column("cwe_id", sa.Text(), nullable=True))
    op.create_index(
        "uq_findings_step_cwe",
        "findings",
        ["execution_step_id", "cwe_id"],
        unique=True,
        postgresql_where=sa.text(_DEDUP_PREDICATE),
    )

    op.drop_constraint(
        op.f("ck_scan_job_events_scan_event_type"), "scan_job_events", type_="check"
    )
    op.create_check_constraint(
        op.f("ck_scan_job_events_scan_event_type"),
        "scan_job_events",
        _check(_EVENT_TYPES_25),
    )

    op.execute(
        f"GRANT UPDATE ({_ANALYSIS_UPDATE_COLUMNS}) ON execution_steps TO app_worker"
    )


def downgrade() -> None:
    op.execute(
        f"REVOKE UPDATE ({_ANALYSIS_UPDATE_COLUMNS}) ON execution_steps FROM app_worker"
    )
    op.drop_constraint(
        op.f("ck_scan_job_events_scan_event_type"), "scan_job_events", type_="check"
    )
    op.create_check_constraint(
        op.f("ck_scan_job_events_scan_event_type"),
        "scan_job_events",
        _check(_EVENT_TYPES_24),
    )
    op.drop_index("uq_findings_step_cwe", table_name="findings")
    op.drop_column("findings", "cwe_id")
    op.drop_constraint(
        op.f("fk_findings_execution_step_id_execution_steps"),
        "findings",
        type_="foreignkey",
    )
    op.drop_column("findings", "execution_step_id")
    op.drop_index("ix_execution_steps_analysis_pending", table_name="execution_steps")
    op.drop_column("execution_steps", "analysis_finished_at")
    op.drop_column("execution_steps", "analysis_started_at")
    op.drop_column("execution_steps", "analysis_attempt_id")
    op.drop_constraint(
        op.f("ck_execution_steps_analysis_attempts"), "execution_steps", type_="check"
    )
    op.drop_column("execution_steps", "analysis_attempts")
    op.drop_constraint(
        op.f("ck_execution_steps_analysis_state"), "execution_steps", type_="check"
    )
    op.drop_column("execution_steps", "analysis_state")
