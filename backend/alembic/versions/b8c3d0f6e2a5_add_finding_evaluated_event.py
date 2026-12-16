"""add finding_evaluated event type to scan_job_events

Revision ID: b8c3d0f6e2a5
Revises: a7b2c9e5d1f4

GRANT と p_findings_worker_insert は Stage 10a (a7b2c9e5d1f4) で適用済み。
本 migration は ck_scan_job_events_scan_event_type の 23 → 24 値拡張のみを行う。
"""

from __future__ import annotations

from alembic import op

revision = "b8c3d0f6e2a5"
down_revision = "a7b2c9e5d1f4"
branch_labels = None
depends_on = None

_EVENT_TYPES_23 = (
    "job_created",
    "validation_started",
    "validation_passed",
    "validation_failed",
    "scan_started",
    "progress_updated",
    "stage_changed",
    "cancellation_requested",
    "scan_cancelled",
    "scan_completed",
    "scan_partial",
    "scan_failed",
    "lease_acquired",
    "lease_renewed",
    "lease_expired",
    "lease_invalidated",
    "host_quarantined",
    "host_quarantine_released",
    "gate_rejected",
    "approval_requested",
    "approval_decided",
    "circuit_breaker_tripped",
    "evidence_recorded",
)

_EVENT_TYPES_24 = (*_EVENT_TYPES_23, "finding_evaluated")


def _check(values: tuple[str, ...]) -> str:
    joined = ",".join(f"'{value}'" for value in values)
    return f"event_type IN ({joined})"


def upgrade() -> None:
    op.drop_constraint(
        op.f("ck_scan_job_events_scan_event_type"),
        "scan_job_events",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_scan_job_events_scan_event_type"),
        "scan_job_events",
        _check(_EVENT_TYPES_24),
    )


def downgrade() -> None:
    op.drop_constraint(
        op.f("ck_scan_job_events_scan_event_type"),
        "scan_job_events",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_scan_job_events_scan_event_type"),
        "scan_job_events",
        _check(_EVENT_TYPES_23),
    )
