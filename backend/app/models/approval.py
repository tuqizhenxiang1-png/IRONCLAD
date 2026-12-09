"""承認履歴。スコープ拡張申請に対する承認・却下の記録を保持する。"""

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
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


def _values(enum_cls: type[StrEnum]) -> list[str]:
    """Enum を値で永続化するための callable。"""
    return [member.value for member in enum_cls]


class ApprovalDecision(StrEnum):
    APPROVED = "approved"
    REJECTED = "rejected"


APPROVAL_DECISION_ENUM: Final[Enum] = Enum(
    ApprovalDecision,
    native_enum=False,
    create_constraint=False,
    length=16,
    name="approval_decision",
    values_callable=_values,
)


class Approval(Base):
    """スコープ拡張申請の承認・却下記録。"""

    __tablename__ = "approvals"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        nullable=False,
        server_default=text("gen_random_uuid()"),
    )
    request_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "scope_expansion_requests.id",
            ondelete="RESTRICT",
            name="fk_approvals_request_id_scope_expansion_requests",
        ),
        nullable=False,
    )
    approver_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    decision: Mapped[str] = mapped_column(APPROVAL_DECISION_ENUM, nullable=False)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    decided_at: Mapped[Any] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[Any] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )

    __table_args__ = (
        PrimaryKeyConstraint("id", name="pk_approvals"),
        CheckConstraint(
            "decision IN ('approved','rejected')", name="decision"
        ),
        Index("ix_approvals_request_decided", "request_id", "decided_at"),
    )
