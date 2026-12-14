"""全体停止スイッチ（単一行）と操作監査。"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Index,
    PrimaryKeyConstraint,
    SmallInteger,
    Text,
    Uuid,
    desc,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class GlobalControl(Base):
    __tablename__ = "global_control"

    id: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, server_default=text("1")
    )
    stopped: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    stopped_at: Mapped[Any | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    stopped_by: Mapped[str | None] = mapped_column(Text, nullable=True)
    heartbeat_at: Mapped[Any] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    updated_at: Mapped[Any] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )

    __table_args__ = (
        PrimaryKeyConstraint("id", name="pk_global_control"),
        CheckConstraint("id = 1", name="singleton"),
    )


class GlobalControlEvent(Base):
    __tablename__ = "global_control_events"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), nullable=False, server_default=text("gen_random_uuid()")
    )
    request_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    action: Mapped[str] = mapped_column(Text, nullable=False)
    result: Mapped[str] = mapped_column(Text, nullable=False)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    operator_id: Mapped[str] = mapped_column(Text, nullable=False)
    occurred_at: Mapped[Any] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )

    __table_args__ = (
        PrimaryKeyConstraint("id", name="pk_global_control_events"),
        CheckConstraint("action IN ('stop','resume')", name="action"),
        CheckConstraint("result IN ('ok','failed')", name="result"),
        Index("ix_global_control_events_time", desc("occurred_at")),
    )
