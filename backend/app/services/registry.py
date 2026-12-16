"""Tool Registry の読み取りアクセサ（読み取り専用）。"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.tool_registry import ToolRegistry


@dataclass(frozen=True, slots=True)
class ToolSpec:
    tool_id: str
    operation_tier: int
    timeout_ms: int
    enabled: bool
    cost_upper_bound: int = 0
    version: str = ""
    required_validation_capability: str = "none"


async def get_tool(session: AsyncSession, tool_id: str) -> ToolSpec | None:
    row = (
        await session.execute(
            select(
                ToolRegistry.tool_id,
                ToolRegistry.operation_tier,
                ToolRegistry.timeout_ms,
                ToolRegistry.enabled,
                ToolRegistry.cost_upper_bound,
                ToolRegistry.version,
                ToolRegistry.required_validation_capability,
            ).where(ToolRegistry.tool_id == tool_id)
        )
    ).first()
    if row is None:
        return None
    return ToolSpec(
        tool_id=row[0],
        operation_tier=row[1],
        timeout_ms=row[2],
        enabled=row[3],
        cost_upper_bound=row[4],
        version=row[5],
        required_validation_capability=row[6],
    )
