"""発見資産。アセスメント中に発見されたホスト・エンドポイントとスコープ状態を保持する。"""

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
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


def _values(enum_cls: type[StrEnum]) -> list[str]:
    """Enum を値で永続化するための callable。"""
    return [member.value for member in enum_cls]


class AssetState(StrEnum):
    IN_SCOPE = "in_scope"
    OUT_OF_SCOPE = "out_of_scope"
    UNKNOWN = "unknown"


ASSET_STATE_ENUM: Final[Enum] = Enum(
    AssetState,
    native_enum=False,
    create_constraint=False,
    length=16,
    name="asset_state",
    values_callable=_values,
)


class DiscoveredAsset(Base):
    """発見資産本体。"""

    __tablename__ = "discovered_assets"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        nullable=False,
        server_default=text("gen_random_uuid()"),
    )
    assessment_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "assessments.id",
            ondelete="CASCADE",
            name="fk_discovered_assets_assessment_id_assessments",
        ),
        nullable=False,
    )
    host: Mapped[str] = mapped_column(Text, nullable=False)
    scheme: Mapped[str] = mapped_column(Text, nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    state: Mapped[str] = mapped_column(
        ASSET_STATE_ENUM, nullable=False, server_default=text("'unknown'")
    )
    discovered_by: Mapped[str] = mapped_column(Text, nullable=False)
    first_seen_at: Mapped[Any] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[Any] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[Any] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )

    __table_args__ = (
        PrimaryKeyConstraint("id", name="pk_discovered_assets"),
        UniqueConstraint(
            "assessment_id",
            "host",
            "scheme",
            "port",
            name="uq_discovered_assets_target",
        ),
        CheckConstraint(
            "state IN ('in_scope','out_of_scope','unknown')",
            name="state",
        ),
        Index("ix_discovered_assets_assessment_state", "assessment_id", "state"),
    )
