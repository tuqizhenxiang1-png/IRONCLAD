"""T15: 全体停止中の Dispatcher 実行がアダプタ到達前に遮断され通信 0 回であること。"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.database import create_migration_engine
from app.execution.dispatcher import Dispatcher
from app.services import stop_control
from app.services.http_scan import ScanFailure
from app.services.scope_snapshot import ScopeLimits, ScopeSnapshot
from tests.conftest import create_queued_job, new_host, purge_host, run_pg


@dataclass
class CountingAdapter:
    calls: int = 0

    async def __call__(
        self, job: Any, scope: Any, update: Any, cancel: Any
    ) -> Any:
        self.calls += 1
        raise AssertionError("adapter must not be reached")


async def _noop(progress: int, stage: str) -> None:
    return None


def _scope(host: str) -> ScopeSnapshot:
    return ScopeSnapshot(
        allowed_hosts=(host,),
        allowed_cidrs=("0.0.0.0/0", "::/0"),
        allowed_ports=(80, 443, 3000),
        allowed_paths=("/",),
        excluded_hosts=(),
        excluded_cidrs=(),
        excluded_paths=(),
        allow_redirects=True,
        max_redirects=3,
        allowed_methods=("GET", "HEAD"),
        allowed_operations=("http_fetch",),
        allow_localhost=True,
        limits=ScopeLimits(
            max_requests=100,
            max_depth=3,
            request_timeout_ms=10_000,
            total_timeout_ms=600_000,
            max_response_bytes=1_000_000,
        ),
    )


@pytest.mark.integration
def test_stopped_yields_zero_comms() -> None:
    async def run() -> None:
        engine = create_migration_engine(get_settings())
        host = new_host()
        stop_req = uuid.uuid4()
        resume_req = uuid.uuid4()
        adapter = CountingAdapter()
        try:
            async with AsyncSession(engine, expire_on_commit=False) as s:
                job = await create_queued_job(s, host=host)
                await s.commit()
                await stop_control.stop(s, operator_id="t7", request_id=stop_req)

            d = Dispatcher(engine, adapter=adapter)
            with pytest.raises(ScanFailure) as exc:
                await d.run(job, _scope(host), _noop, asyncio.Event())

            assert exc.value.code == "SCANNER_ERROR"
            assert "gate:stopped" in str(exc.value)
            assert adapter.calls == 0
        finally:
            async with AsyncSession(engine) as s:
                await stop_control.resume(s, operator_id="t7", request_id=resume_req)
                await s.execute(
                    text(
                        "UPDATE global_control SET heartbeat_at = now() WHERE id = 1"
                    )
                )
                await s.execute(
                    text(
                        "DELETE FROM global_control_events "
                        "WHERE request_id IN (:r1, :r2)"
                    ),
                    {"r1": stop_req, "r2": resume_req},
                )
                await s.commit()
                await purge_host(s, host)
            await engine.dispose()

    run_pg(run)
