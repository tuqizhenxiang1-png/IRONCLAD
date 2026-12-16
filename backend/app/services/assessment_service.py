"""Assessment の作成と budget 検証。HTTP に依存しない。"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from sqlalchemy import func
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.assessment import Assessment

COST_KEY = "cost"
COST_MAX = 2_147_483_647


class InvalidBudget(ValueError):
    """budget の内容が不正。HTTP ステータスは呼び出し側が決める。"""


def validate_budget(budget: dict[str, Any]) -> int:
    """budget から cost を取り出して検証し、正規化した整数を返す。

    cost 以外のキーは検証も変換もしない。
    """
    if COST_KEY not in budget:
        raise InvalidBudget("cost is required")
    raw = budget[COST_KEY]
    # bool は int のサブクラスなので必ず先に除外する
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise InvalidBudget("cost must be an integer")
    if raw < 0:
        raise InvalidBudget("cost must be >= 0")
    if raw > COST_MAX:
        raise InvalidBudget("cost must be <= 2147483647")
    return raw


async def create_assessment(
    session: AsyncSession,
    *,
    organization_id: UUID,
    owner_id: UUID,
    target_url: str,
    mode: str,
    autonomy_level: str,
    scope: dict[str, Any],
    budget: dict[str, Any],
    commit: bool = True,
) -> Assessment:
    """Assessment を 1 行作成する。

    organization_id は RLS の WITH CHECK と一致させる必要がある。
    updated_at は DB 既定が無いためここで設定する。
    """
    cost = validate_budget(budget)
    assessment = Assessment(
        organization_id=organization_id,
        owner_id=owner_id,
        target_url=target_url,
        mode=mode,
        autonomy_level=autonomy_level,
        scope=scope,
        budget={**budget, COST_KEY: cost},
        updated_at=func.now(),
    )
    session.add(assessment)
    await session.flush()
    # id・state・created_at はサーバー既定のため、トランザクション内（RLS 有効中）で
    # 読み直す（commit 後の参照は expire_on_commit=False 前提）。
    await session.refresh(assessment)
    if commit:
        await session.commit()
    return assessment
