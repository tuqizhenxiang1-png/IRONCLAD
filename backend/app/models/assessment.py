"""診断アセスメント。診断全体のスコープ・自律度・状態を保持する。"""

from __future__ import annotations

import uuid
from enum import StrEnum
from typing import Any, Final

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Enum,
    Index,
    Integer,
    PrimaryKeyConstraint,
    Text,
    Uuid,
    desc,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


def _values(enum_cls: type[StrEnum]) -> list[str]:
    """Enum を値で永続化するための callable。"""
    return [member.value for member in enum_cls]


class AssessmentState(StrEnum):
    DRAFT = "draft"
    SCOPING = "scoping"
    PLANNING = "planning"
    RUNNING = "running"
    AWAITING_APPROVAL = "awaiting_approval"
    COMPLETED = "completed"
    FAILED = "failed"


class AssessmentMode(StrEnum):
    MONITOR = "monitor"
    VALIDATE = "validate"
    ATTACK = "attack"


class AutonomyLevel(StrEnum):
    LV0 = "Lv0"
    LV1 = "Lv1"
    LV2 = "Lv2"
    LV3 = "Lv3"


ASSESSMENT_STATE_ENUM: Final[Enum] = Enum(
    AssessmentState,
    native_enum=False,
    create_constraint=False,
    length=32,
    name="assessment_state",
    values_callable=_values,
)

ASSESSMENT_MODE_ENUM: Final[Enum] = Enum(
    AssessmentMode,
    native_enum=False,
    create_constraint=False,
    length=16,
    name="assessment_mode",
    values_callable=_values,
)

AUTONOMY_LEVEL_ENUM: Final[Enum] = Enum(
    AutonomyLevel,
    native_enum=False,
    create_constraint=False,
    length=8,
    name="autonomy_level",
    values_callable=_values,
)


class Assessment(Base):
    """診断アセスメント本体。"""

    __tablename__ = "assessments"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        nullable=False,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    owner_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    target_url: Mapped[str] = mapped_column(Text, nullable=False)
    mode: Mapped[str] = mapped_column(ASSESSMENT_MODE_ENUM, nullable=False)
    autonomy_level: Mapped[str] = mapped_column(AUTONOMY_LEVEL_ENUM, nullable=False)
    state: Mapped[str] = mapped_column(
        ASSESSMENT_STATE_ENUM, nullable=False, server_default=text("'draft'")
    )
    scope: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    scope_version: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("1")
    )
    plan: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    budget: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    approval_summary: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    unverified_if_denied: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    created_at: Mapped[Any] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    updated_at: Mapped[Any] = mapped_column(DateTime(timezone=True), nullable=False)
    finished_at: Mapped[Any | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        PrimaryKeyConstraint("id", name="pk_assessments"),
        CheckConstraint(
            "state IN ('draft','scoping','planning','running',"
            "'awaiting_approval','completed','failed')",
            name="state",
        ),
        CheckConstraint(
            "mode IN ('monitor','validate','attack')",
            name="mode",
        ),
        CheckConstraint(
            "autonomy_level IN ('Lv0','Lv1','Lv2','Lv3')",
            name="autonomy_level",
        ),
        CheckConstraint("scope_version >= 1", name="scope_version"),
        Index("ix_assessments_org_state", "organization_id", "state"),
        Index("ix_assessments_owner_created", "owner_id", desc("created_at")),
    )
