"""ヘルスチェックエンドポイント。

API 自体の状態と DB の状態を分離して返す。
DB 障害時は 503 を返しつつ、API 自体は ok のままとする。
内部例外・接続文字列・ホスト名・パスワードは一切含めない。
"""

from __future__ import annotations

import time
from typing import Final

from fastapi import APIRouter, Request, Response
from pydantic import BaseModel

router = APIRouter(tags=["health"])

_STARTED_AT: Final[float] = time.monotonic()

_STATUS_OK: Final[int] = 200
_STATUS_SERVICE_UNAVAILABLE: Final[int] = 503

_SERVICE_OK: Final[str] = "ok"
_SERVICE_UNAVAILABLE: Final[str] = "unavailable"
_OVERALL_DEGRADED: Final[str] = "degraded"


class ServicesStatus(BaseModel):
    """サービスごとの状態。"""

    api: str
    database: str


class HealthResponse(BaseModel):
    """ヘルスチェックのレスポンススキーマ。"""

    status: str
    services: ServicesStatus
    service: str
    version: str
    environment: str
    uptime_seconds: float


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Health probe",
    description="API と DB の状態を返す。DB 異常時は 503。",
    responses={503: {"description": "データベースに到達できない"}},
)
async def health(request: Request, response: Response) -> HealthResponse:
    settings = request.app.state.settings
    database = getattr(request.app.state, "db", None)

    database_ok = False
    if database is not None:
        try:
            database_ok = await database.ping()
        except Exception:
            database_ok = False

    response.status_code = _STATUS_OK if database_ok else _STATUS_SERVICE_UNAVAILABLE

    return HealthResponse(
        status=_SERVICE_OK if database_ok else _OVERALL_DEGRADED,
        services=ServicesStatus(
            api=_SERVICE_OK,
            database=_SERVICE_OK if database_ok else _SERVICE_UNAVAILABLE,
        ),
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.environment,
        uptime_seconds=round(time.monotonic() - _STARTED_AT, 3),
    )