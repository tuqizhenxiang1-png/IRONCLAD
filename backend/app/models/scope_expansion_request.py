"""スコープ拡張申請。アセスメント実行中のスコープ変更要求と決定を保持する。"""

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


class RequestedBy(StrEnum):
    LLM = "llm"
    USER = "user"


class ExpansionState(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"


REQUESTED_BY_ENUM: Final[Enum] = Enum(
    RequestedBy,
    native_enum=False,
    create_constraint=False,
    length=16,
    name="requested_by",
    values_callable=_values,
)

EXPANSION_STATE_ENUM: Final[Enum] = Enum(
    ExpansionState,
    native_enum=False,
    create_constraint=False,
    length=16,
    name="expansion_state",
    values_callable=_values,
)


class ScopeExpansionRequest(Base):
    """スコープ拡張申請本体。"""

    __tablename__ = "scope_expansion_requests"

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
            name="fk_scope_expansion_requests_assessment_id_assessments",
        ),
        nullable=False,
    )
    requested_by: Mapped[str] = mapped_column(REQUESTED_BY_ENUM, nullable=False)
    proposed_scope: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    scope_version_from: Mapped[int] = mapped_column(Integer, nullable=False)
    scope_version_to: Mapped[int] = mapped_column(Integer, nullable=False)
    state: Mapped[str] = mapped_column(
        EXPANSION_STATE_ENUM, nullable=False, server_default=text("'pending'")
    )
    decided_by: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    decided_at: Mapped[Any | None] = mapped_column(DateTime(timezone=True), nullable=True)
    decision_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[Any] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )

    __table_args__ = (
        PrimaryKeyConstraint("id", name="pk_scope_expansion_requests"),
        CheckConstraint("requested_by IN ('llm','user')", name="requested_by"),
        CheckConstraint(
            "state IN ('pending','approved','rejected','expired')",
            name="state",
        ),
        CheckConstraint(
            "(state = 'pending' AND decided_by IS NULL AND decided_at IS NULL) "
            "OR (state <> 'pending' AND decided_by IS NOT NULL AND decided_at IS NOT NULL)",
            name="decided_pair",
        ),
        Index(
            "ix_scope_expansion_requests_assessment_state",
            "assessment_id",
            "state",
        ),
    )
