"""Ticket の消費記録。主キーが単回使用の証明になる。"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import DateTime, ForeignKey, Index, PrimaryKeyConstraint, Uuid, text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class TicketConsumption(Base):
    __tablename__ = "ticket_consumptions"

    ticket_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    job_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "scan_jobs.id",
            ondelete="RESTRICT",
            name="fk_ticket_consumptions_job_id_scan_jobs",
        ),
        nullable=False,
    )
    consumed_at: Mapped[Any] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )

    __table_args__ = (
        PrimaryKeyConstraint("ticket_id", name="pk_ticket_consumptions"),
        Index("ix_ticket_consumptions_job", "job_id"),
    )
