"""ツールレジストリ。実行可能な診断ツールの定義と制約を保持する。"""

from __future__ import annotations

from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Integer,
    PrimaryKeyConstraint,
    SmallInteger,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class ToolRegistry(Base):
    """登録済み診断ツール定義。"""

    __tablename__ = "tool_registry"

    tool_id: Mapped[str] = mapped_column(Text, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    version: Mapped[str] = mapped_column(Text, nullable=False)
    operation_tier: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    input_schema: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    output_schema: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    timeout_ms: Mapped[int] = mapped_column(Integer, nullable=False)
    retry_max: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    idempotent: Mapped[bool] = mapped_column(Boolean, nullable=False)
    resource_limits: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    risk_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    llm_visible: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("true")
    )
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("true")
    )
    cost_upper_bound: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    required_validation_capability: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'none'")
    )
    created_at: Mapped[Any] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )

    __table_args__ = (
        PrimaryKeyConstraint("tool_id", name="pk_tool_registry"),
        CheckConstraint(
            "operation_tier BETWEEN 0 AND 4", name="operation_tier"
        ),
        CheckConstraint("timeout_ms > 0", name="timeout_ms"),
        CheckConstraint("retry_max >= 0", name="retry_max"),
        CheckConstraint("cost_upper_bound >= 0", name="cost_upper_bound"),
        CheckConstraint(
            "required_validation_capability IN ('none','passive','active')",
            name="required_validation_capability",
        ),
    )
