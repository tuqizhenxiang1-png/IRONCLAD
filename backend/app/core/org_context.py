"""RLS の組織コンテキスト。

`set_config(..., true)` はトランザクションローカルなので、commit すると消える。
リクエスト内で新しいトランザクションを開始する箇所では、その都度これを呼ぶこと。
"""

from __future__ import annotations

import uuid

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

_SET_ORG_SQL = text("SELECT set_config('app.current_org', :org, true)")


async def set_org_context(
    session: AsyncSession, organization_id: uuid.UUID | None
) -> None:
    """組織コンテキストを設定する。未設定なら何もしない。"""
    if organization_id is None:
        return
    await session.execute(_SET_ORG_SQL, {"org": str(organization_id)})
