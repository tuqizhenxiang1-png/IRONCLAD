"""分析再評価要求。skipped 終端ステップの既存 Evidence を新しい凍結 Scope で再分析する。"""

from __future__ import annotations

import uuid
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    CHAR,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    PrimaryKeyConstraint,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    desc,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base

MAX_REEVALUATION_SEQ = 10
MAX_REEVALUATION_ATTEMPTS = 3

_ACTIVE_PREDICATE = (
    "state IN ('pending', 'running') OR (state = 'failed' AND attempts < 3)"
)


class ReevaluationState(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    SKIPPED = "skipped"


class AnalysisReevaluation(Base):
    """分析再評価要求本体。

    `requested_scope_snapshot` は解析専用。Dispatcher の実行許可判定に使わない。
    `reevaluation_seq` と `requested_scope_hash` を再評価世代・同一性の正とし、
    `requested_scope_version` は要求時点の参考監査列として扱う。
    `execution_steps.scan_job_id IS NULL` の行は複合 FK の対象とならず再評価対象外。
    `skipped` は `SCOPE_SNAPSHOT_INVALID` 専用の終端で、`attempts` 据え置き・
    `attempt_id = NULL`・active スロット非占有とする。
    """

    __tablename__ = "analysis_reevaluations"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        nullable=False,
        server_default=text("gen_random_uuid()"),
    )
    assessment_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    execution_step_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), nullable=False
    )
    scan_job_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        nullable=False,
        doc="対象 ExecutionStep が属するスキャンジョブ ID。scan_job_id IS NULL の ExecutionStep は再評価対象外。",
    )
    reevaluation_seq: Mapped[int] = mapped_column(Integer, nullable=False)
    state: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'pending'")
    )
    requested_by: Mapped[str] = mapped_column(Text, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    request_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    source_scope_version: Mapped[int] = mapped_column(Integer, nullable=False)
    source_scope_snapshot: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB,
        nullable=True,
        doc="要求時点の execution_steps.scope_snapshot 原文コピー。",
    )
    requested_scope_version: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
        doc="参考列: 要求時点の scan_jobs.scope_version。不変条件には使わない。",
    )
    requested_scope_origin: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        doc="再評価 Scope の出処（job_scope / api_explicit）。",
    )
    requested_scope_snapshot: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        doc="再評価で使う検証・凍結済み ScopeSnapshot。解析専用。Dispatcher の実行許可判定に使わない。",
    )
    requested_scope_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    attempts: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, server_default=text("0")
    )
    attempt_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), nullable=True
    )
    started_at: Mapped[Any | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    finished_at: Mapped[Any | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    error_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    cancelled_by: Mapped[str | None] = mapped_column(Text, nullable=True)
    cancelled_at: Mapped[Any | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    cancel_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[Any] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    updated_at: Mapped[Any] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )

    __table_args__ = (
        PrimaryKeyConstraint("id", name="pk_analysis_reevaluations"),
        ForeignKeyConstraint(
            ["execution_step_id", "assessment_id", "scan_job_id"],
            [
                "execution_steps.id",
                "execution_steps.assessment_id",
                "execution_steps.scan_job_id",
            ],
            name="fk_analysis_reevaluations_step_assessment_job",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "id",
            "execution_step_id",
            "assessment_id",
            name="uq_analysis_reevaluations_id_step_assessment",
        ),
        CheckConstraint(
            "state IN ('pending','running','completed','failed','cancelled','skipped')",
            name="state",
        ),
        CheckConstraint(
            "reevaluation_seq >= 1 AND reevaluation_seq <= 10",
            name="seq",
        ),
        CheckConstraint(
            "attempts >= 0 AND attempts <= 3",
            name="attempts",
        ),
        CheckConstraint(
            "length(btrim(reason)) > 0",
            name="reason",
        ),
        CheckConstraint(
            "requested_scope_hash ~ '^[0-9a-f]{64}$'",
            name="scope_hash",
        ),
        CheckConstraint(
            "source_scope_version >= 1",
            name="source_scope_version",
        ),
        CheckConstraint(
            "requested_scope_version IS NULL OR requested_scope_version >= 1",
            name="requested_scope_version",
        ),
        CheckConstraint(
            "requested_scope_origin IN ('job_scope','api_explicit')",
            name="requested_scope_origin",
        ),
        CheckConstraint(
            "jsonb_typeof(requested_scope_snapshot) = 'object'",
            name="requested_scope_object",
        ),
        CheckConstraint(
            "source_scope_snapshot IS NULL "
            "OR jsonb_typeof(source_scope_snapshot) = 'object'",
            name="source_scope_object",
        ),
        CheckConstraint(
            "error_reason IS NULL OR "
            "error_reason IN ('ANALYSIS_ERROR','INVALID_OUTPUT','TIMEOUT',"
            "'SCOPE_VERSION_MISMATCH','SCOPE_SNAPSHOT_INVALID',"
            "'STALE_ATTEMPT_EXHAUSTED')",
            name="error_reason",
        ),
        CheckConstraint(
            "(state = 'cancelled' AND cancelled_at IS NOT NULL "
            "AND cancelled_by IS NOT NULL) "
            "OR (state <> 'cancelled' AND cancelled_at IS NULL "
            "AND cancelled_by IS NULL)",
            name="cancel_pair",
        ),
        Index(
            "uq_analysis_reevaluations_step_seq",
            "execution_step_id",
            "reevaluation_seq",
            unique=True,
        ),
        Index(
            "uq_analysis_reevaluations_active_step",
            "execution_step_id",
            unique=True,
            postgresql_where=text(_ACTIVE_PREDICATE),
        ),
        Index(
            "ix_analysis_reevaluations_claim_queue",
            "state",
            "started_at",
            postgresql_where=text(_ACTIVE_PREDICATE),
        ),
        Index(
            "ix_analysis_reevaluations_assessment_created",
            "assessment_id",
            desc("created_at"),
        ),
    )
