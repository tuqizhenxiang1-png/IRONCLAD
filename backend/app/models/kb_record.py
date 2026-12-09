"""ナレッジベース記録。参照知識・現行アセスメント知見・過去履歴を層別に保持する。"""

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
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


def _values(enum_cls: type[StrEnum]) -> list[str]:
    """Enum を値で永続化するための callable。"""
    return [member.value for member in enum_cls]


class KbLayer(StrEnum):
    REFERENCE = "reference"
    CURRENT_ASSESSMENT = "current_assessment"
    HISTORICAL = "historical"


KB_LAYER_ENUM: Final[Enum] = Enum(
    KbLayer,
    native_enum=False,
    create_constraint=False,
    length=32,
    name="kb_layer",
    values_callable=_values,
)


class KbRecord(Base):
    """ナレッジベース記録本体。"""

    __tablename__ = "kb_records"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        nullable=False,
        server_default=text("gen_random_uuid()"),
    )
    layer: Mapped[str] = mapped_column(KB_LAYER_ENUM, nullable=False)
    assessment_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "assessments.id",
            ondelete="CASCADE",
            name="fk_kb_records_assessment_id_assessments",
        ),
        nullable=True,
    )
    source: Mapped[str] = mapped_column(Text, nullable=False)
    target: Mapped[str] = mapped_column(Text, nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    observed_at: Mapped[Any] = mapped_column(DateTime(timezone=True), nullable=False)
    collected_at: Mapped[Any] = mapped_column(DateTime(timezone=True), nullable=False)
    source_version: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[Any] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )

    __table_args__ = (
        PrimaryKeyConstraint("id", name="pk_kb_records"),
        CheckConstraint(
            "layer IN ('reference','current_assessment','historical')",
            name="layer",
        ),
        CheckConstraint(
            "(layer = 'reference' AND assessment_id IS NULL) "
            "OR (layer <> 'reference' AND assessment_id IS NOT NULL)",
            name="layer_assessment_pair",
        ),
        Index("ix_kb_records_layer_target", "layer", "target"),
        Index("ix_kb_records_assessment_layer", "assessment_id", "layer"),
        Index(
            "uq_kb_reference_source_target",
            "source",
            "target",
            unique=True,
            postgresql_where=text("layer = 'reference'"),
        ),
    )
