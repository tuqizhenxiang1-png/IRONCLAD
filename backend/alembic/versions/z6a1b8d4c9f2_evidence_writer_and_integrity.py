"""evidences の writer 権限・integrity_meta・evidence_recorded イベント種別。"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "z6a1b8d4c9f2"
down_revision = "y9e5f8a2b7c1"
branch_labels = None
depends_on = None

_OLD_EVENT_TYPES = (
    "event_type IN ('job_created','validation_started','validation_passed',"
    "'validation_failed','scan_started','progress_updated','stage_changed',"
    "'cancellation_requested','scan_cancelled','scan_completed','scan_partial',"
    "'scan_failed','lease_acquired','lease_renewed','lease_expired',"
    "'lease_invalidated','host_quarantined','host_quarantine_released',"
    "'gate_rejected','approval_requested','approval_decided',"
    "'circuit_breaker_tripped')"
)

_NEW_EVENT_TYPES = (
    "event_type IN ('job_created','validation_started','validation_passed',"
    "'validation_failed','scan_started','progress_updated','stage_changed',"
    "'cancellation_requested','scan_cancelled','scan_completed','scan_partial',"
    "'scan_failed','lease_acquired','lease_renewed','lease_expired',"
    "'lease_invalidated','host_quarantined','host_quarantine_released',"
    "'gate_rejected','approval_requested','approval_decided',"
    "'circuit_breaker_tripped','evidence_recorded')"
)


def upgrade() -> None:
    op.add_column(
        "evidences",
        sa.Column(
            "integrity_meta",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
    )
    op.execute("GRANT INSERT ON evidences TO app_worker")
    op.execute(
        "CREATE POLICY p_evidences_worker_insert ON evidences "
        "FOR INSERT TO app_worker WITH CHECK (true)"
    )
    op.drop_constraint(
        op.f("ck_scan_job_events_scan_event_type"),
        "scan_job_events",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_scan_job_events_scan_event_type"),
        "scan_job_events",
        _NEW_EVENT_TYPES,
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
        _OLD_EVENT_TYPES,
    )
    op.execute("DROP POLICY p_evidences_worker_insert ON evidences")
    op.execute("REVOKE INSERT ON evidences FROM app_worker")
    op.drop_column("evidences", "integrity_meta")
