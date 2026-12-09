"""create phase 1 nyu tables and extend scan_jobs

Revision ID: r1c7d0e4f8a2
Revises: q1a4e7b2d9f3
Create Date: 2026-12-09

Phase 1（NYU）の新規 10 テーブルを作成し、scan_jobs.assessment_id の追加と
scan_job_events の event_type CHECK 拡張（18 値 -> 22 値）を行う。

注意（downgrade）:
  scan_job_events に新規 4 イベント値（gate_rejected / approval_requested /
  approval_decided / circuit_breaker_tripped）の行が存在する場合、旧 18 値
  CHECK の復元は PostgreSQL の制約検証エラーによりロールバックされる。
  監査イベントの保全のため、downgrade() 内でデータ削除や書き換えは行わない。
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "r1c7d0e4f8a2"
down_revision: Union[str, None] = "q1a4e7b2d9f3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_EVENT_TYPES_OLD = (
    "event_type IN ('job_created','validation_started','validation_passed',"
    "'validation_failed','scan_started','progress_updated','stage_changed',"
    "'cancellation_requested','scan_cancelled','scan_completed','scan_partial',"
    "'scan_failed','lease_acquired','lease_renewed','lease_expired',"
    "'lease_invalidated','host_quarantined','host_quarantine_released')"
)

_EVENT_TYPES_NEW = (
    "event_type IN ('job_created','validation_started','validation_passed',"
    "'validation_failed','scan_started','progress_updated','stage_changed',"
    "'cancellation_requested','scan_cancelled','scan_completed','scan_partial',"
    "'scan_failed','lease_acquired','lease_renewed','lease_expired',"
    "'lease_invalidated','host_quarantined','host_quarantine_released',"
    "'gate_rejected','approval_requested','approval_decided',"
    "'circuit_breaker_tripped')"
)


def upgrade() -> None:
    # 1. tool_registry
    op.create_table(
        "tool_registry",
        sa.Column("tool_id", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("version", sa.Text(), nullable=False),
        sa.Column("operation_tier", sa.SmallInteger(), nullable=False),
        sa.Column(
            "input_schema", postgresql.JSONB(astext_type=sa.Text()), nullable=False
        ),
        sa.Column(
            "output_schema", postgresql.JSONB(astext_type=sa.Text()), nullable=False
        ),
        sa.Column("timeout_ms", sa.Integer(), nullable=False),
        sa.Column("retry_max", sa.SmallInteger(), nullable=False),
        sa.Column("idempotent", sa.Boolean(), nullable=False),
        sa.Column(
            "resource_limits", postgresql.JSONB(astext_type=sa.Text()), nullable=False
        ),
        sa.Column("risk_notes", sa.Text(), nullable=True),
        sa.Column(
            "llm_visible",
            sa.Boolean(),
            server_default=sa.text("true"),
            nullable=False,
        ),
        sa.Column(
            "enabled",
            sa.Boolean(),
            server_default=sa.text("true"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("tool_id", name=op.f("pk_tool_registry")),
        sa.CheckConstraint(
            "operation_tier BETWEEN 0 AND 4",
            name=op.f("ck_tool_registry_operation_tier"),
        ),
        sa.CheckConstraint("timeout_ms > 0", name=op.f("ck_tool_registry_timeout_ms")),
        sa.CheckConstraint("retry_max >= 0", name=op.f("ck_tool_registry_retry_max")),
    )

    # 2. assessments
    op.create_table(
        "assessments",
        sa.Column(
            "id",
            sa.Uuid(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("owner_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("target_url", sa.Text(), nullable=False),
        sa.Column("mode", sa.String(length=16), nullable=False),
        sa.Column("autonomy_level", sa.String(length=8), nullable=False),
        sa.Column(
            "state",
            sa.String(length=32),
            server_default=sa.text("'draft'"),
            nullable=False,
        ),
        sa.Column("scope", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "scope_version",
            sa.Integer(),
            server_default=sa.text("1"),
            nullable=False,
        ),
        sa.Column("plan", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("budget", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "approval_summary",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "unverified_if_denied",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_assessments")),
        sa.CheckConstraint(
            "state IN ('draft','scoping','planning','running',"
            "'awaiting_approval','completed','failed')",
            name=op.f("ck_assessments_state"),
        ),
        sa.CheckConstraint(
            "mode IN ('monitor','validate','attack')",
            name=op.f("ck_assessments_mode"),
        ),
        sa.CheckConstraint(
            "autonomy_level IN ('Lv0','Lv1','Lv2','Lv3')",
            name=op.f("ck_assessments_autonomy_level"),
        ),
        sa.CheckConstraint(
            "scope_version >= 1", name=op.f("ck_assessments_scope_version")
        ),
    )
    op.create_index(
        op.f("ix_assessments_org_state"),
        "assessments",
        ["organization_id", "state"],
        unique=False,
    )
    op.create_index(
        op.f("ix_assessments_owner_created"),
        "assessments",
        ["owner_id", sa.text("created_at DESC")],
        unique=False,
    )

    # 3. scope_expansion_requests
    op.create_table(
        "scope_expansion_requests",
        sa.Column(
            "id",
            sa.Uuid(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("assessment_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("requested_by", sa.String(length=16), nullable=False),
        sa.Column(
            "proposed_scope", postgresql.JSONB(astext_type=sa.Text()), nullable=False
        ),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("scope_version_from", sa.Integer(), nullable=False),
        sa.Column("scope_version_to", sa.Integer(), nullable=False),
        sa.Column(
            "state",
            sa.String(length=16),
            server_default=sa.text("'pending'"),
            nullable=False,
        ),
        sa.Column("decided_by", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decision_note", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scope_expansion_requests")),
        sa.ForeignKeyConstraint(
            ["assessment_id"],
            ["assessments.id"],
            name=op.f("fk_scope_expansion_requests_assessment_id_assessments"),
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "requested_by IN ('llm','user')",
            name=op.f("ck_scope_expansion_requests_requested_by"),
        ),
        sa.CheckConstraint(
            "state IN ('pending','approved','rejected','expired')",
            name=op.f("ck_scope_expansion_requests_state"),
        ),
        sa.CheckConstraint(
            "(state = 'pending' AND decided_by IS NULL AND decided_at IS NULL) "
            "OR (state <> 'pending' AND decided_by IS NOT NULL AND decided_at IS NOT NULL)",
            name=op.f("ck_scope_expansion_requests_decided_pair"),
        ),
    )
    op.create_index(
        op.f("ix_scope_expansion_requests_assessment_state"),
        "scope_expansion_requests",
        ["assessment_id", "state"],
        unique=False,
    )

    # 4. approvals
    op.create_table(
        "approvals",
        sa.Column(
            "id",
            sa.Uuid(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("request_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("approver_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("decision", sa.String(length=16), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_approvals")),
        sa.ForeignKeyConstraint(
            ["request_id"],
            ["scope_expansion_requests.id"],
            name=op.f("fk_approvals_request_id_scope_expansion_requests"),
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "decision IN ('approved','rejected')",
            name=op.f("ck_approvals_decision"),
        ),
    )
    op.create_index(
        op.f("ix_approvals_request_decided"),
        "approvals",
        ["request_id", "decided_at"],
        unique=False,
    )

    # 5. execution_steps
    op.create_table(
        "execution_steps",
        sa.Column(
            "id",
            sa.Uuid(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("assessment_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_job_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("step_index", sa.Integer(), nullable=False),
        sa.Column("tool_id", sa.Text(), nullable=False),
        sa.Column("proposal_hash", sa.Text(), nullable=False),
        sa.Column(
            "tool_input", postgresql.JSONB(astext_type=sa.Text()), nullable=False
        ),
        sa.Column("tier", sa.SmallInteger(), nullable=False),
        sa.Column("scope_version", sa.Integer(), nullable=False),
        sa.Column(
            "state",
            sa.String(length=32),
            server_default=sa.text("'pending'"),
            nullable=False,
        ),
        sa.Column("ticket_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column(
            "result_summary", postgresql.JSONB(astext_type=sa.Text()), nullable=True
        ),
        sa.Column("error_code", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_execution_steps")),
        sa.ForeignKeyConstraint(
            ["assessment_id"],
            ["assessments.id"],
            name=op.f("fk_execution_steps_assessment_id_assessments"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["scan_job_id"],
            ["scan_jobs.id"],
            name=op.f("fk_execution_steps_scan_job_id_scan_jobs"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tool_id"],
            ["tool_registry.tool_id"],
            name=op.f("fk_execution_steps_tool_id_tool_registry"),
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("ticket_id", name=op.f("uq_execution_steps_ticket_id")),
        sa.CheckConstraint(
            "step_index >= 1", name=op.f("ck_execution_steps_step_index")
        ),
        sa.CheckConstraint(
            "tier BETWEEN 0 AND 4", name=op.f("ck_execution_steps_tier")
        ),
        sa.CheckConstraint(
            "state IN ('pending','awaiting_approval','running','succeeded',"
            "'failed','skipped','rejected')",
            name=op.f("ck_execution_steps_state"),
        ),
    )
    op.create_index(
        op.f("ix_execution_steps_assessment_state"),
        "execution_steps",
        ["assessment_id", "state"],
        unique=False,
    )
    op.create_index(
        op.f("ix_execution_steps_scan_job"),
        "execution_steps",
        ["scan_job_id"],
        unique=False,
    )

    # 6. evidences
    op.create_table(
        "evidences",
        sa.Column(
            "id",
            sa.Uuid(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("assessment_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("execution_step_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("scan_job_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column(
            "masked_content", postgresql.JSONB(astext_type=sa.Text()), nullable=False
        ),
        sa.Column("content_sha256", sa.CHAR(length=64), nullable=False),
        sa.Column("storage_ref", sa.Text(), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_evidences")),
        sa.ForeignKeyConstraint(
            ["assessment_id"],
            ["assessments.id"],
            name=op.f("fk_evidences_assessment_id_assessments"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["execution_step_id"],
            ["execution_steps.id"],
            name=op.f("fk_evidences_execution_step_id_execution_steps"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["scan_job_id"],
            ["scan_jobs.id"],
            name=op.f("fk_evidences_scan_job_id_scan_jobs"),
            ondelete="RESTRICT",
        ),
    )
    op.create_index(
        op.f("ix_evidences_assessment_kind"),
        "evidences",
        ["assessment_id", "kind"],
        unique=False,
    )

    # 7. findings
    op.create_table(
        "findings",
        sa.Column(
            "id",
            sa.Uuid(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("assessment_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("verdict", sa.String(length=16), nullable=False),
        sa.Column(
            "reference_ids",
            postgresql.ARRAY(sa.Text()),
            server_default=sa.text("'{}'::text[]"),
            nullable=False,
        ),
        sa.Column(
            "confidence", postgresql.JSONB(astext_type=sa.Text()), nullable=False
        ),
        sa.Column("cvss", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "environmental_risk",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "state",
            sa.String(length=16),
            server_default=sa.text("'open'"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_findings")),
        sa.ForeignKeyConstraint(
            ["assessment_id"],
            ["assessments.id"],
            name=op.f("fk_findings_assessment_id_assessments"),
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "verdict IN ('confirmed','potential','inconclusive')",
            name=op.f("ck_findings_verdict"),
        ),
        sa.CheckConstraint(
            "state IN ('open','resolved','accepted')",
            name=op.f("ck_findings_state"),
        ),
    )
    op.create_index(
        op.f("ix_findings_assessment_verdict"),
        "findings",
        ["assessment_id", "verdict"],
        unique=False,
    )

    # 8. finding_evidences
    op.create_table(
        "finding_evidences",
        sa.Column("finding_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("evidence_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("role", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint(
            "finding_id", "evidence_id", name=op.f("pk_finding_evidences")
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["findings.id"],
            name=op.f("fk_finding_evidences_finding_id_findings"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["evidence_id"],
            ["evidences.id"],
            name=op.f("fk_finding_evidences_evidence_id_evidences"),
            ondelete="RESTRICT",
        ),
    )
    op.create_index(
        op.f("ix_finding_evidences_evidence"),
        "finding_evidences",
        ["evidence_id"],
        unique=False,
    )

    # 9. kb_records
    op.create_table(
        "kb_records",
        sa.Column(
            "id",
            sa.Uuid(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("layer", sa.String(length=32), nullable=False),
        sa.Column("assessment_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("target", sa.Text(), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("payload", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_version", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_kb_records")),
        sa.ForeignKeyConstraint(
            ["assessment_id"],
            ["assessments.id"],
            name=op.f("fk_kb_records_assessment_id_assessments"),
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "layer IN ('reference','current_assessment','historical')",
            name=op.f("ck_kb_records_layer"),
        ),
        sa.CheckConstraint(
            "(layer = 'reference' AND assessment_id IS NULL) "
            "OR (layer <> 'reference' AND assessment_id IS NOT NULL)",
            name=op.f("ck_kb_records_layer_assessment_pair"),
        ),
    )
    op.create_index(
        op.f("ix_kb_records_layer_target"),
        "kb_records",
        ["layer", "target"],
        unique=False,
    )
    op.create_index(
        op.f("ix_kb_records_assessment_layer"),
        "kb_records",
        ["assessment_id", "layer"],
        unique=False,
    )
    op.create_index(
        op.f("uq_kb_reference_source_target"),
        "kb_records",
        ["source", "target"],
        unique=True,
        postgresql_where=sa.text("layer = 'reference'"),
    )

    # 10. discovered_assets
    op.create_table(
        "discovered_assets",
        sa.Column(
            "id",
            sa.Uuid(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("assessment_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("host", sa.Text(), nullable=False),
        sa.Column("scheme", sa.Text(), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column(
            "state",
            sa.String(length=16),
            server_default=sa.text("'unknown'"),
            nullable=False,
        ),
        sa.Column("discovered_by", sa.Text(), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_discovered_assets")),
        sa.ForeignKeyConstraint(
            ["assessment_id"],
            ["assessments.id"],
            name=op.f("fk_discovered_assets_assessment_id_assessments"),
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint(
            "assessment_id",
            "host",
            "scheme",
            "port",
            name=op.f("uq_discovered_assets_target"),
        ),
        sa.CheckConstraint(
            "state IN ('in_scope','out_of_scope','unknown')",
            name=op.f("ck_discovered_assets_state"),
        ),
    )
    op.create_index(
        op.f("ix_discovered_assets_assessment_state"),
        "discovered_assets",
        ["assessment_id", "state"],
        unique=False,
    )

    # 11. scan_jobs.assessment_id
    op.add_column(
        "scan_jobs",
        sa.Column("assessment_id", sa.Uuid(as_uuid=True), nullable=True),
    )
    op.create_foreign_key(
        op.f("fk_scan_jobs_assessment_id_assessments"),
        "scan_jobs",
        "assessments",
        ["assessment_id"],
        ["id"],
        ondelete="RESTRICT",
    )

    # 12. scan_job_events: event_type CHECK を 18 値 -> 22 値へ差し替え
    op.drop_constraint(
        op.f("ck_scan_job_events_scan_event_type"),
        "scan_job_events",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_scan_job_events_scan_event_type"),
        "scan_job_events",
        _EVENT_TYPES_NEW,
    )


def downgrade() -> None:
    # 12. scan_job_events: CHECK を旧 18 値へ復元
    # 新イベント値を含む行が存在する場合、データ削除・書き換えは行わず
    # PostgreSQL の制約検証エラーによりロールバックして停止させる。
    op.drop_constraint(
        op.f("ck_scan_job_events_scan_event_type"),
        "scan_job_events",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_scan_job_events_scan_event_type"),
        "scan_job_events",
        _EVENT_TYPES_OLD,
    )

    # 11. scan_jobs.assessment_id
    op.drop_constraint(
        op.f("fk_scan_jobs_assessment_id_assessments"),
        "scan_jobs",
        type_="foreignkey",
    )
    op.drop_column("scan_jobs", "assessment_id")

    # 10. discovered_assets
    op.drop_index(
        op.f("ix_discovered_assets_assessment_state"), table_name="discovered_assets"
    )
    op.drop_table("discovered_assets")

    # 9. kb_records
    op.drop_index(op.f("uq_kb_reference_source_target"), table_name="kb_records")
    op.drop_index(op.f("ix_kb_records_assessment_layer"), table_name="kb_records")
    op.drop_index(op.f("ix_kb_records_layer_target"), table_name="kb_records")
    op.drop_table("kb_records")

    # 8. finding_evidences
    op.drop_index(
        op.f("ix_finding_evidences_evidence"), table_name="finding_evidences"
    )
    op.drop_table("finding_evidences")

    # 7. findings
    op.drop_index(op.f("ix_findings_assessment_verdict"), table_name="findings")
    op.drop_table("findings")

    # 6. evidences
    op.drop_index(op.f("ix_evidences_assessment_kind"), table_name="evidences")
    op.drop_table("evidences")

    # 5. execution_steps
    op.drop_index(op.f("ix_execution_steps_scan_job"), table_name="execution_steps")
    op.drop_index(
        op.f("ix_execution_steps_assessment_state"), table_name="execution_steps"
    )
    op.drop_table("execution_steps")

    # 4. approvals
    op.drop_index(op.f("ix_approvals_request_decided"), table_name="approvals")
    op.drop_table("approvals")

    # 3. scope_expansion_requests
    op.drop_index(
        op.f("ix_scope_expansion_requests_assessment_state"),
        table_name="scope_expansion_requests",
    )
    op.drop_table("scope_expansion_requests")

    # 2. assessments
    op.drop_index(op.f("ix_assessments_owner_created"), table_name="assessments")
    op.drop_index(op.f("ix_assessments_org_state"), table_name="assessments")
    op.drop_table("assessments")

    # 1. tool_registry
    op.drop_table("tool_registry")
