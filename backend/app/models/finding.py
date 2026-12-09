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
    """診断結果（Finding）本体。"""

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
        CheckConstraint(
            "verdict IN ('confirmed','potential','inconclusive')",
            name="verdict",
        ),
        CheckConstraint(
            "state IN ('open','resolved','accepted')",
            name="state",
        ),
        Index("ix_findings_assessment_verdict", "assessment_id", "verdict"),
    )
