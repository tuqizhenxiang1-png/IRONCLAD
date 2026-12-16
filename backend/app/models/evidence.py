"""証跡。診断ステップやスキャンジョブから得られたマスク済み証跡を保持する。"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import (
    CHAR,
    DateTime,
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


class Evidence(Base):
    """診断証跡本体。"""

    __tablename__ = "evidences"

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
            name="fk_evidences_assessment_id_assessments",
        ),
        nullable=False,
    )
    execution_step_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "execution_steps.id",
            ondelete="RESTRICT",
            name="fk_evidences_execution_step_id_execution_steps",
        ),
        nullable=True,
    )
    scan_job_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "scan_jobs.id",
            ondelete="RESTRICT",
            name="fk_evidences_scan_job_id_scan_jobs",
        ),
        nullable=True,
    )
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(Text, nullable=False)
    masked_content: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    content_sha256: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    storage_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    observed_at: Mapped[Any] = mapped_column(DateTime(timezone=True), nullable=False)
    integrity_meta: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[Any] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )

    __table_args__ = (
        PrimaryKeyConstraint("id", name="pk_evidences"),
        Index("ix_evidences_assessment_kind", "assessment_id", "kind"),
    )
