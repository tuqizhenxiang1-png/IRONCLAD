"""create_scan_job_tables

Revision ID: 8b7d41c2e9a3
Revises: 4f3c1a9b7d2e
Create Date: 2026-11-15

scan_jobs / scan_job_events / scan_host_quarantines を作成する。
既存テーブルには触れない。
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "8b7d41c2e9a3"
down_revision: Union[str, None] = "4f3c1a9b7d2e"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "scan_jobs",
        sa.Column(
            "id",
            sa.Uuid(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("owner_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("organization_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("target_url", sa.Text(), nullable=False),
        sa.Column("target_host", sa.Text(), nullable=False),
        sa.Column("target_port", sa.Integer(), nullable=True),
        sa.Column("scan_profile", sa.Text(), nullable=False),
        sa.Column(
            "scanner_type", sa.Text(), server_default=sa.text("'builtin'"), nullable=False
        ),
        sa.Column("scanner_version", sa.Text(), nullable=True),
        sa.Column(
            "status",
            sa.String(length=20),
            server_default=sa.text("'queued'"),
            nullable=False,
        ),
        sa.Column(
            "progress", sa.SmallInteger(), server_default=sa.text("0"), nullable=False
        ),
        sa.Column("current_stage", sa.Text(), nullable=True),
        sa.Column("request_id", sa.String(length=128), nullable=True),
        sa.Column("error_code", sa.String(length=64), nullable=True),
        sa.Column("error_message", sa.String(length=500), nullable=True),
        sa.Column("scope", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "scope_version", sa.SmallInteger(), server_default=sa.text("1"), nullable=False
        ),
        sa.Column("fence", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("lease_owner", sa.Text(), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "row_version", sa.Integer(), server_default=sa.text("0"), nullable=False
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancel_requested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("duration_ms", sa.BigInteger(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scan_jobs")),
        sa.CheckConstraint(
            "status IN ('queued','validating','running','cancelling',"
            "'cancelled','completed','failed')",
            name=op.f("ck_scan_jobs_scan_job_status"),
        ),
        sa.CheckConstraint("progress BETWEEN 0 AND 100", name=op.f("ck_scan_jobs_progress_range")),
        sa.CheckConstraint("fence >= 0", name=op.f("ck_scan_jobs_fence_non_negative")),
        sa.CheckConstraint(
            "scanner_type IN ('builtin')", name=op.f("ck_scan_jobs_scanner_type")
        ),
        sa.CheckConstraint(
            "scan_profile IN ('light','standard','deep')", name=op.f("ck_scan_jobs_scan_profile")
        ),
        sa.CheckConstraint(
            "char_length(error_code) <= 64", name=op.f("ck_scan_jobs_error_code_length")
        ),
        sa.CheckConstraint(
            "char_length(error_message) <= 500",
            name=op.f("ck_scan_jobs_error_message_length"),
        ),
        sa.CheckConstraint(
            "error_code IN ('VALIDATION_FAILED','TARGET_UNREACHABLE','TIMEOUT',"
            "'SCANNER_ERROR','LEASE_EXPIRED','CANCEL_UNCONFIRMED','INTERNAL')",
            name=op.f("ck_scan_jobs_scan_error_code"),
        ),
        sa.CheckConstraint(
            "target_port BETWEEN 1 AND 65535", name=op.f("ck_scan_jobs_target_port_range")
        ),
        sa.CheckConstraint(
            "target_url ~ '^https?://'", name=op.f("ck_scan_jobs_target_url_scheme")
        ),
        sa.CheckConstraint(
            "target_host <> '' AND target_host = lower(target_host)",
            name=op.f("ck_scan_jobs_target_host_normalized"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(scope) = 'object'", name=op.f("ck_scan_jobs_scope_is_object")
        ),
        sa.CheckConstraint("scope_version >= 1", name=op.f("ck_scan_jobs_scope_version_positive")),
        sa.CheckConstraint(
            "(lease_owner IS NULL) = (lease_expires_at IS NULL)",
            name=op.f("ck_scan_jobs_lease_nullity"),
        ),
        sa.CheckConstraint(
            "duration_ms IS NULL OR duration_ms >= 0",
            name=op.f("ck_scan_jobs_duration_non_negative"),
        ),
        sa.CheckConstraint(
            "finished_at IS NULL OR started_at IS NULL OR finished_at >= started_at",
            name=op.f("ck_scan_jobs_finished_after_started"),
        ),
    )

    op.create_index(
        "ix_scan_jobs_claimable",
        "scan_jobs",
        ["created_at"],
        unique=False,
        postgresql_where=sa.text("status = 'queued' AND lease_owner IS NULL"),
    )
    op.create_index(
        "ix_scan_jobs_lease_expired",
        "scan_jobs",
        ["lease_expires_at"],
        unique=False,
        postgresql_where=sa.text(
            "lease_expires_at IS NOT NULL AND status IN ('validating','running','cancelling')"
        ),
    )
    op.create_index(
        "ix_scan_jobs_owner_created",
        "scan_jobs",
        ["owner_id", sa.text("created_at DESC")],
        unique=False,
    )
    op.create_index(
        "ix_scan_jobs_org_created",
        "scan_jobs",
        ["organization_id", sa.text("created_at DESC")],
        unique=False,
    )
    op.create_index(
        "ix_scan_jobs_target_host",
        "scan_jobs",
        ["target_host", sa.text("created_at DESC")],
        unique=False,
    )

    op.create_table(
        "scan_job_events",
        sa.Column(
            "id",
            sa.Uuid(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("job_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("event_type", sa.String(length=32), nullable=False),
        sa.Column("from_status", sa.String(length=20), nullable=True),
        sa.Column("to_status", sa.String(length=20), nullable=True),
        sa.Column(
            "actor", sa.String(length=16), server_default=sa.text("'system'"), nullable=False
        ),
        sa.Column("fence", sa.Integer(), nullable=False),
        sa.Column("request_id", sa.String(length=128), nullable=True),
        sa.Column(
            "metadata",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scan_job_events")),
        sa.ForeignKeyConstraint(
            ["job_id"],
            ["scan_jobs.id"],
            name=op.f("fk_scan_job_events_job_id_scan_jobs"),
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "event_type IN ('job_created','validation_started','validation_passed',"
            "'validation_failed','scan_started','progress_updated','stage_changed',"
            "'cancellation_requested','scan_cancelled','scan_completed','scan_failed',"
            "'lease_acquired','lease_renewed','lease_expired','lease_invalidated',"
            "'host_quarantined','host_quarantine_released')",
            name=op.f("ck_scan_job_events_scan_event_type"),
        ),
        sa.CheckConstraint(
            "actor IN ('system','worker','user','admin','operator')",
            name=op.f("ck_scan_job_events_scan_job_actor"),
        ),
        sa.CheckConstraint(
            "(from_status IS NULL) = (to_status IS NULL)",
            name=op.f("ck_scan_job_events_status_pair"),
        ),
        sa.CheckConstraint("fence >= 0", name=op.f("ck_scan_job_events_fence_non_negative")),
        sa.CheckConstraint(
            "char_length(request_id) <= 128",
            name=op.f("ck_scan_job_events_request_id_length"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(metadata) = 'object'",
            name=op.f("ck_scan_job_events_metadata_is_object"),
        ),
    )

    op.create_index(
        "ix_scan_job_events_job_time",
        "scan_job_events",
        ["job_id", sa.text("occurred_at DESC")],
        unique=False,
    )
    op.create_index(
        "ix_scan_job_events_occurred", "scan_job_events", ["occurred_at"], unique=False
    )

    op.create_table(
        "scan_host_quarantines",
        sa.Column("target_host", sa.Text(), nullable=False),
        sa.Column("job_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("reason", sa.String(length=32), nullable=False),
        sa.Column(
            "quarantined_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("target_host", name=op.f("pk_scan_host_quarantines")),
        sa.ForeignKeyConstraint(
            ["job_id"],
            ["scan_jobs.id"],
            name=op.f("fk_scan_host_quarantines_job_id_scan_jobs"),
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "reason IN ('LEASE_EXPIRED','CANCEL_UNCONFIRMED')",
            name=op.f("ck_scan_host_quarantines_scan_quarantine_reason"),
        ),
        sa.CheckConstraint(
            "expires_at IS NULL OR expires_at > quarantined_at",
            name=op.f("ck_scan_host_quarantines_expires_after"),
        ),
        sa.CheckConstraint(
            "target_host <> '' AND target_host = lower(target_host)",
            name=op.f("ck_scan_host_quarantines_target_host_normalized"),
        ),
    )

    op.create_index(
        "ix_scan_host_quarantines_expires",
        "scan_host_quarantines",
        ["expires_at"],
        unique=False,
        postgresql_where=sa.text("expires_at IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_scan_host_quarantines_expires", table_name="scan_host_quarantines")
    op.drop_table("scan_host_quarantines")

    op.drop_index("ix_scan_job_events_occurred", table_name="scan_job_events")
    op.drop_index("ix_scan_job_events_job_time", table_name="scan_job_events")
    op.drop_table("scan_job_events")

    op.drop_index("ix_scan_jobs_target_host", table_name="scan_jobs")
    op.drop_index("ix_scan_jobs_org_created", table_name="scan_jobs")
    op.drop_index("ix_scan_jobs_owner_created", table_name="scan_jobs")
    op.drop_index("ix_scan_jobs_lease_expired", table_name="scan_jobs")
    op.drop_index("ix_scan_jobs_claimable", table_name="scan_jobs")
    op.drop_table("scan_jobs")