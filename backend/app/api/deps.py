"""API 層の依存関係。"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import Database
from app.core.org_context import set_org_context


def get_database(request: Request) -> Database:
    """DB の有効性だけを確認して返す。接続はまだ張らない。"""
    database = getattr(request.app.state, "db", None)
    if database is None or not database.enabled:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="database is not configured",
        )
    return database


def get_organization_id(request: Request) -> uuid.UUID | None:
    return request.app.state.settings.organization_id


async def get_session(
    database: Database = Depends(get_database),
    organization_id: uuid.UUID | None = Depends(get_organization_id),
) -> AsyncIterator[AsyncSession]:
    """リクエスト単位のセッション。組織コンテキストを適用してから渡す。"""
    session = database.session()
    try:
        await set_org_context(session, organization_id)
        yield session
    finally:
        await session.close()
