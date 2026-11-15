"""失効・停止未確認ホストの隔離。

行の存在がそのまま「同一ホストへの新規ジョブ拒否」を意味する。
解除は人手（CLI）で行う。`expires_at` は将来の自動解除用。
"""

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
    return [member.value for member in enum_cls]


class QuarantineReason(StrEnum):
    LEASE_EXPIRED = "LEASE_EXPIRED"
    CANCEL_UNCONFIRMED = "CANCEL_UNCONFIRMED"


REASON_ENUM: Final[Enum] = Enum(
    QuarantineReason,
    native_enum=False,
    create_constraint=False,
    length=32,
    name="scan_quarantine_reason",
    values_callable=_values,
)


class ScanHostQuarantine(Base):
    """隔離中のホスト。`target_host` が主キー。"""

    __tablename__ = "scan_host_quarantines"

    target_host: Mapped[str] = mapped_column(Text, nullable=False)
    job_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "scan_jobs.id",
            ondelete="RESTRICT",
            name="fk_scan_host_quarantines_job_id_scan_jobs",
        ),
        nullable=False,
    )
    reason: Mapped[str] = mapped_column(REASON_ENUM, nullable=False)
    quarantined_at: Mapped[Any] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    expires_at: Mapped[Any | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        PrimaryKeyConstraint("target_host", name="pk_scan_host_quarantines"),
        CheckConstraint(
            "reason IN ('LEASE_EXPIRED','CANCEL_UNCONFIRMED')",
            name="scan_quarantine_reason",
        ),
        CheckConstraint(
            "expires_at IS NULL OR expires_at > quarantined_at", name="expires_after"
        ),
        CheckConstraint(
            "target_host <> '' AND target_host = lower(target_host)",
            name="target_host_normalized",
        ),
        Index(
            "ix_scan_host_quarantines_expires",
            "expires_at",
            postgresql_where=text("expires_at IS NOT NULL"),
        ),
    )