"""診断結果（Finding）。アセスメントで検出された脆弱性・所見を保持する。"""

from __future__ import annotations

import uuid
from enum import StrEnum
from typing import Any, Final

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    PrimaryKeyConstraint,
    Text,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


def _values(enum_cls: type[StrEnum]) -> list[str]:
    """Enum を値で永続化するための callable。"""
    return [member.value for member in enum_cls]


class FindingVerdict(StrEnum):
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    INCONCLUSIVE = "inconclusive"


class FindingState(StrEnum):
    OPEN = "open"
    RESOLVED = "resolved"
    ACCEPTED = "accepted"


FINDING_VERDICT_ENUM: Final[Enum] = Enum(
    FindingVerdict,
    native_enum=False,
    create_constraint=False,
    length=16,
    name="finding_verdict",
    values_callable=_values,
)

FINDING_STATE_ENUM: Final[Enum] = Enum(
    FindingState,
    native_enum=False,
    create_constraint=False,
    length=16,
    name="finding_state",
    values_callable=_values,
)


class Finding(Base):
    """診断結果（Finding）本体。

    ``cwe_id`` はステップ単位の重複排除・照合キー、``reference_ids`` は表示用参照 ID 配列として役割を分離する。
    """

    __tablename__ = "findings"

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
            name="fk_findings_assessment_id_assessments",
        ),
        nullable=False,
    )
    execution_step_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "execution_steps.id",
            ondelete="RESTRICT",
            name="fk_findings_execution_step_id_execution_steps",
        ),
        nullable=True,
    )
    analysis_reevaluation_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        nullable=True,
    )
    cwe_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    verdict: Mapped[str] = mapped_column(FINDING_VERDICT_ENUM, nullable=False)
    reference_ids: Mapped[list[str]] = mapped_column(
        ARRAY(Text), nullable=False, server_default=text("'{}'::text[]")
    )
    confidence: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    cvss: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    environmental_risk: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    state: Mapped[str] = mapped_column(
        FINDING_STATE_ENUM, nullable=False, server_default=text("'open'")
    )
    created_at: Mapped[Any] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    updated_at: Mapped[Any] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        PrimaryKeyConstraint("id", name="pk_findings"),
        ForeignKeyConstraint(
            ["analysis_reevaluation_id", "execution_step_id", "assessment_id"],
            [
                "analysis_reevaluations.id",
                "analysis_reevaluations.execution_step_id",
                "analysis_reevaluations.assessment_id",
            ],
            name="fk_findings_reevaluation_step_assessment",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "analysis_reevaluation_id IS NULL "
            "OR (execution_step_id IS NOT NULL AND assessment_id IS NOT NULL)",
            name="reevaluation_requires_step",
        ),
        CheckConstraint(
            "verdict IN ('confirmed','potential','inconclusive')",
            name="verdict",
        ),
        CheckConstraint(
            "state IN ('open','resolved','accepted')",
            name="state",
        ),
        Index("ix_findings_assessment_verdict", "assessment_id", "verdict"),
        Index(
            "uq_findings_step_cwe",
            "execution_step_id",
            "cwe_id",
            unique=True,
            postgresql_where=text(
                "execution_step_id IS NOT NULL AND cwe_id IS NOT NULL "
                "AND analysis_reevaluation_id IS NULL"
            ),
        ),
        Index(
            "uq_findings_reeval_cwe",
            "analysis_reevaluation_id",
            "cwe_id",
            unique=True,
            postgresql_where=text(
                "analysis_reevaluation_id IS NOT NULL AND cwe_id IS NOT NULL"
            ),
        ),
    )
