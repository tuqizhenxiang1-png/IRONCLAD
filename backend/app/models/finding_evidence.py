"""Finding と Evidence の関連付けテーブル。"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Index,
    PrimaryKeyConstraint,
    Text,
    Uuid,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class FindingEvidence(Base):
    """Finding と Evidence の多対多関連。"""

    __tablename__ = "finding_evidences"

    finding_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "findings.id",
            ondelete="CASCADE",
            name="fk_finding_evidences_finding_id_findings",
        ),
        nullable=False,
    )
    evidence_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "evidences.id",
            ondelete="RESTRICT",
            name="fk_finding_evidences_evidence_id_evidences",
        ),
        nullable=False,
    )
    role: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[Any] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )

    __table_args__ = (
        PrimaryKeyConstraint("finding_id", "evidence_id", name="pk_finding_evidences"),
        Index("ix_finding_evidences_evidence", "evidence_id"),
    )
