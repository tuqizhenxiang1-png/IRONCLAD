"""add reach counters and partial status

Revision ID: d3b8f2c4a1e7
Revises: a1c2e3f4b5d6
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "d3b8f2c4a1e7"
down_revision = "a1c2e3f4b5d6"
branch_labels = None
depends_on = None

_OLD_STATUS = (
    "'queued','validating','running','cancelling','cancelled','completed','failed'"
)
_NEW_STATUS = (
    "'queued','validating','running','cancelling','cancelled','completed','partial','failed'"
)
_OLD_EVENT = (
    "'job_created','validation_started','validation_passed','validation_failed',"
    "'scan_started','progress_updated','stage_changed','cancellation_requested',"
    "'scan_cancelled','scan_completed','scan_failed','lease_acquired','lease_renewed',"
    "'lease_expired','lease_invalidated','host_quarantined','host_quarantine_released'"
)
_NEW_EVENT = _OLD_EVENT.replace("'scan_completed',", "'scan_completed','scan_partial',")

_STATUS_CHECK = "ck_scan_jobs_scan_job_status"
_EVENT_CHECK = "ck_scan_job_events_scan_event_type"


def upgrade() -> None:
    for name in ("planned_url_count", "processed_url_count", "unreached_url_count"):
        op.add_column(
            "scan_jobs",
            sa.Column(name, sa.Integer(), nullable=False, server_default=sa.text("0")),
        )
    op.create_check_constraint(
        op.f("ck_scan_jobs_processed_within_planned"),
        "scan_jobs",
        "processed_url_count <= planned_url_count",
    )
    op.create_check_constraint(
        op.f("ck_scan_jobs_unreached_within_processed"),
        "scan_jobs",
        "unreached_url_count <= processed_url_count",
    )
    op.drop_constraint(op.f(_STATUS_CHECK), "scan_jobs", type_="check")
    op.create_check_constraint(
        op.f(_STATUS_CHECK), "scan_jobs", f"status IN ({_NEW_STATUS})"
    )
    op.drop_constraint(op.f(_EVENT_CHECK), "scan_job_events", type_="check")
    op.create_check_constraint(
        op.f(_EVENT_CHECK), "scan_job_events", f"event_type IN ({_NEW_EVENT})"
    )


def downgrade() -> None:
    op.drop_constraint(op.f(_EVENT_CHECK), "scan_job_events", type_="check")
    op.create_check_constraint(
        op.f(_EVENT_CHECK), "scan_job_events", f"event_type IN ({_OLD_EVENT})"
    )
    op.drop_constraint(op.f(_STATUS_CHECK), "scan_jobs", type_="check")
    op.create_check_constraint(
        op.f(_STATUS_CHECK), "scan_jobs", f"status IN ({_OLD_STATUS})"
    )
    op.drop_constraint(
        op.f("ck_scan_jobs_unreached_within_processed"), "scan_jobs", type_="check"
    )
    op.drop_constraint(
        op.f("ck_scan_jobs_processed_within_planned"), "scan_jobs", type_="check"
    )
    for name in ("unreached_url_count", "processed_url_count", "planned_url_count"):
        op.drop_column("scan_jobs", name)
