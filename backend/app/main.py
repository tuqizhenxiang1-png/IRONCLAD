"""FastAPI アプリケーションの生成と結線。

責務は「アプリの組み立て」のみ。ビジネスロジックは routes 以下へ置く。
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from http import HTTPStatus
from typing import Any, Final

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.datastructures import Headers, MutableHeaders
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.api.errors import ApiError
from app.api.routes import (
    admin_audit,
    admin_control,
    assessments,
    health,
    jobs,
    reevaluations,
)
from app.core.config import Settings, get_settings
from app.core.database import Database
from app.core.logging import configure_logging
from app.core.request_id import (
    REQUEST_ID_HEADER,
    bind_request_id,
    get_request_id,
    reset_request_id,
    sanitize_request_id,
)
from app.services import ticket

logger = logging.getLogger(__name__)

# ステータスコードは int リテラルで持つ。
# HTTPStatus のメンバー名は Python のバージョンで追加・改称されるため。
_STATUS_BAD_REQUEST: Final[int] = 400
_STATUS_UNAUTHORIZED: Final[int] = 401
_STATUS_FORBIDDEN: Final[int] = 403
_STATUS_NOT_FOUND: Final[int] = 404
_STATUS_METHOD_NOT_ALLOWED: Final[int] = 405
_STATUS_CONFLICT: Final[int] = 409
_STATUS_PAYLOAD_TOO_LARGE: Final[int] = 413
_STATUS_UNSUPPORTED_MEDIA_TYPE: Final[int] = 415
_STATUS_UNPROCESSABLE_ENTITY: Final[int] = 422
_STATUS_TOO_MANY_REQUESTS: Final[int] = 429
_STATUS_INTERNAL_SERVER_ERROR: Final[int] = 500
_STATUS_BAD_GATEWAY: Final[int] = 502
_STATUS_SERVICE_UNAVAILABLE: Final[int] = 503
_STATUS_GATEWAY_TIMEOUT: Final[int] = 504

_ERROR_CODES: Final[dict[int, str]] = {
    _STATUS_BAD_REQUEST: "bad_request",
    _STATUS_UNAUTHORIZED: "unauthorized",
    _STATUS_FORBIDDEN: "forbidden",
    _STATUS_NOT_FOUND: "not_found",
    _STATUS_METHOD_NOT_ALLOWED: "method_not_allowed",
    _STATUS_CONFLICT: "conflict",
    _STATUS_PAYLOAD_TOO_LARGE: "payload_too_large",
    _STATUS_UNSUPPORTED_MEDIA_TYPE: "unsupported_media_type",
    _STATUS_UNPROCESSABLE_ENTITY: "validation_error",
    _STATUS_TOO_MANY_REQUESTS: "too_many_requests",
    _STATUS_INTERNAL_SERVER_ERROR: "internal_server_error",
    _STATUS_BAD_GATEWAY: "bad_gateway",
    _STATUS_SERVICE_UNAVAILABLE: "service_unavailable",
    _STATUS_GATEWAY_TIMEOUT: "gateway_timeout",
}

# detail をそのまま返さず、コードごとの固定文言を公開する。
_PUBLIC_MESSAGES: Final[dict[int, str]] = {
    _STATUS_BAD_REQUEST: "Bad request.",
    _STATUS_UNAUTHORIZED: "Unauthorized.",
    _STATUS_FORBIDDEN: "Forbidden.",
    _STATUS_NOT_FOUND: "Resource not found.",
    _STATUS_METHOD_NOT_ALLOWED: "Method not allowed.",
    _STATUS_CONFLICT: "Conflict.",
    _STATUS_PAYLOAD_TOO_LARGE: "Payload too large.",
    _STATUS_UNSUPPORTED_MEDIA_TYPE: "Unsupported media type.",
    _STATUS_UNPROCESSABLE_ENTITY: "Request validation failed.",
    _STATUS_TOO_MANY_REQUESTS: "Too many requests.",
    _STATUS_INTERNAL_SERVER_ERROR: "Internal server error.",
    _STATUS_BAD_GATEWAY: "Bad gateway.",
    _STATUS_SERVICE_UNAVAILABLE: "Service unavailable.",
    _STATUS_GATEWAY_TIMEOUT: "Gateway timeout.",
}

_GENERIC_CLIENT_ERROR: Final[str] = "Request failed."
_GENERIC_SERVER_ERROR: Final[str] = "Internal server error."


def _error_code(status_code: int) -> str:
    return _ERROR_CODES.get(status_code, "http_error")


def _public_message(status_code: int) -> str:
    """ステータスコードに対応する安全な公開文言。未知のコードでも例外にしない。"""
    registered = _PUBLIC_MESSAGES.get(status_code)
    if registered is not None:
        return registered
    try:
        return f"{HTTPStatus(status_code).phrase}."
    except ValueError:
        return _GENERIC_SERVER_ERROR if status_code >= 500 else _GENERIC_CLIENT_ERROR


def _error_body(code: str, message: str, request_id: str) -> dict[str, object]:
    return {"error": {"code": code, "message": message}, "request_id": request_id}


class RequestIdMiddleware:
    """request_id の検証・伝播・リセットを担う純 ASGI ミドルウェア。

    BaseHTTPMiddleware と異なり、レスポンス送信が完了するまでコンテキストを保持する。
    これにより uvicorn のアクセスログにも request_id が載る。
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = sanitize_request_id(Headers(scope=scope).get(REQUEST_ID_HEADER))
        scope.setdefault("state", {})["request_id"] = request_id

        response_started = False

        async def send_with_request_id(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
                MutableHeaders(scope=message)[REQUEST_ID_HEADER] = request_id
            await send(message)

        token = bind_request_id(request_id)
        try:
            await self.app(scope, receive, send_with_request_id)
        except Exception:
            # 想定外の例外は詳細をログに残し、レスポンスには一般的な文言のみ返す。
            logger.exception("unhandled_exception path=%s", scope.get("path"))
            if response_started:
                raise
            response = JSONResponse(
                status_code=_STATUS_INTERNAL_SERVER_ERROR,
                content=_error_body(
                    "internal_server_error",
                    _GENERIC_SERVER_ERROR,
                    request_id,
                ),
            )
            await response(scope, receive, send_with_request_id)
        finally:
            # 送信完了後にリセットし、別リクエストへ値を漏らさない。
            reset_request_id(token)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings: Settings = app.state.settings
    ticket.load_key()
    logger.info(
        "application_startup environment=%s version=%s",
        settings.environment,
        settings.app_version,
    )
    if not settings.organization_configured:
        logger.warning("organization_id_not_configured rls_will_reject_app_web")

    database: Database | None = getattr(app.state, "db", None)
    if database is not None:
        try:
            ready = await database.connect()
        except Exception:
            logger.warning("database_startup_check_failed")
            ready = False
        if ready:
            logger.info("database_ready")
        else:
            logger.warning("database_unavailable_at_startup")

    try:
        yield
    finally:
        if database is not None:
            try:
                await database.close()
            except Exception:
                logger.warning("database_close_failed")
            logger.info("database_pool_closed")
        logger.info("application_shutdown")


def create_app(settings: Settings | None = None) -> FastAPI:
    """アプリケーションを組み立てて返す。テストからは設定を注入できる。"""
    settings = settings or get_settings()
    configure_logging(settings)

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        debug=settings.debug,
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.docs_enabled else None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.db = Database(settings, url=settings.web_db_url)

    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST"],
            allow_headers=[REQUEST_ID_HEADER, "Content-Type"],
            expose_headers=[REQUEST_ID_HEADER],
        )

    # CORS より外側に置き、CORS が生成したレスポンスにもヘッダーを付ける。
    app.add_middleware(RequestIdMiddleware)

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(
        request: Request,
        exc: StarletteHTTPException,
    ) -> JSONResponse:
        # detail は公開せず、ステータスコードのみから文言を決定する。
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_body(
                _error_code(exc.status_code),
                _public_message(exc.status_code),
                get_request_id(),
            ),
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        details = [
            {"location": ".".join(str(part) for part in error["loc"]), "message": error["msg"]}
            for error in exc.errors()
        ]
        body = _error_body(
            "validation_error",
            _PUBLIC_MESSAGES[_STATUS_UNPROCESSABLE_ENTITY],
            get_request_id(),
        )
        body["error"] = {**body["error"], "details": details}  # type: ignore[dict-item]
        return JSONResponse(status_code=_STATUS_UNPROCESSABLE_ENTITY, content=body)

    @app.exception_handler(ApiError)
    async def api_error_handler(request: Request, exc: ApiError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_body(
                exc.code, _public_message(exc.status_code), get_request_id()
            ),
        )

    app.include_router(health.router)
    app.include_router(jobs.router)
    app.include_router(admin_control.router)
    app.include_router(admin_audit.router)
    app.include_router(assessments.router)
    app.include_router(reevaluations.router)
    return app


app = create_app()