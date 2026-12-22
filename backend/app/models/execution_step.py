"""実行ステップ。アセスメント内の個別ツール実行単位と状態を保持する。"""

from __future__ import annotations

import uuid
from enum import StrEnum
from typing import Any, Final

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    PrimaryKeyConstraint,
    SmallInteger,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


def _values(enum_cls: type[StrEnum]) -> list[str]:
    """Enum を値で永続化するための callable。"""
    return [member.value for member in enum_cls]


class ExecutionStepState(StrEnum):
    PENDING = "pending"
    AWAITING_APPROVAL = "awaiting_approval"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    SKIPPED = "skipped"
    REJECTED = "rejected"


EXECUTION_STEP_STATE_ENUM: Final[Enum] = Enum(
    ExecutionStepState,
    native_enum=False,
    create_constraint=False,
    length=32,
    name="execution_step_state",
    values_callable=_values,
)


class ExecutionStep(Base):
    """アセスメント内のツール実行ステップ。"""

    __tablename__ = "execution_steps"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        nullable=False,
        server_default=text("gen_random_uuid()"),
    )
    assessment_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "assessments.id",
            ondelete="RESTRICT",
            name="fk_execution_steps_assessment_id_assessments",
        ),
        nullable=False,
    )
    scan_job_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "scan_jobs.id",
            ondelete="RESTRICT",
            name="fk_execution_steps_scan_job_id_scan_jobs",
        ),
        nullable=True,
        doc="紐づくスキャンジョブ ID。scan_job_id IS NULL の ExecutionStep は分析再評価（analysis_reevaluations）の対象外。",
    )
    step_index: Mapped[int] = mapped_column(Integer, nullable=False)
    tool_id: Mapped[str] = mapped_column(
        Text,
        ForeignKey(
            "tool_registry.tool_id",
            ondelete="RESTRICT",
            name="fk_execution_steps_tool_id_tool_registry",
        ),
        nullable=False,
    )
    proposal_hash: Mapped[str] = mapped_column(Text, nullable=False)
    tool_input: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    tier: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    scope_version: Mapped[int] = mapped_column(Integer, nullable=False)
    scope_snapshot: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB,
        nullable=True,
        doc="作成時点の Scope の凍結コピー。Recovery の解析専用で、実行許可判定には使わない。",
    )
    state: Mapped[str] = mapped_column(
        EXECUTION_STEP_STATE_ENUM, nullable=False, server_default=text("'pending'")
    )
    ticket_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    result_summary: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    error_code: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[Any] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    updated_at: Mapped[Any] = mapped_column(DateTime(timezone=True), nullable=False)
    started_at: Mapped[Any | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[Any | None] = mapped_column(DateTime(timezone=True), nullable=True)
    gate_decision: Mapped[str | None] = mapped_column(Text, nullable=True)
    execution_status: Mapped[str | None] = mapped_column(Text, nullable=True)
    gate_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    tool_version: Mapped[str | None] = mapped_column(Text, nullable=True)
    achieved_capability: Mapped[str | None] = mapped_column(Text, nullable=True)
    analysis_state: Mapped[str | None] = mapped_column(Text, nullable=True)
    analysis_attempts: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, server_default=text("0")
    )
    analysis_attempt_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), nullable=True
    )
    analysis_started_at: Mapped[Any | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    analysis_finished_at: Mapped[Any | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        PrimaryKeyConstraint("id", name="pk_execution_steps"),
        UniqueConstraint("ticket_id", name="uq_execution_steps_ticket_id"),
        UniqueConstraint(
            "id",
            "assessment_id",
            "scan_job_id",
            name="uq_execution_steps_id_assessment_job",
        ),
        CheckConstraint("step_index >= 1", name="step_index"),
        CheckConstraint("tier BETWEEN 0 AND 4", name="tier"),
        CheckConstraint(
            "state IN ('pending','awaiting_approval','running','succeeded',"
            "'failed','skipped','rejected')",
            name="state",
        ),
        CheckConstraint(
            "gate_decision IN ('allowed','approval_required','rejected')",
            name="gate_decision",
        ),
        CheckConstraint(
            "execution_status IN ('success','partial','timeout','cancelled','error')",
            name="execution_status",
        ),
        CheckConstraint(
            "achieved_capability IN ('none','passive','active')",
            name="achieved_capability",
        ),
        CheckConstraint(
            "analysis_state IN ('pending','running','done','failed','skipped')",
            name="analysis_state",
        ),
        CheckConstraint(
            "analysis_attempts >= 0 AND analysis_attempts <= 3",
            name="analysis_attempts",
        ),
        Index("ix_execution_steps_assessment_state", "assessment_id", "state"),
        Index("ix_execution_steps_scan_job", "scan_job_id"),
        Index(
            "ix_execution_steps_analysis_pending",
            "analysis_state",
            "analysis_started_at",
            postgresql_where=text("analysis_state IN ('pending','running')"),
        ),
    )
