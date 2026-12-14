"""キャンセル競合のユニットテスト（DB 不要）。

heartbeat 間隔内に DB 側が `cancelling` へ遷移した状況で、Worker が
状態遷移・進捗更新・完了処理を行っても `SCANNER_ERROR` に誤変換せず、
既存の状態遷移規則どおりに収束することを検証する。
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass, field
from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest

from app.models.scan_job import ScanJob
from app.services import http_scan as scan_module
from app.services.errors import InvalidTransitionError
from app.services.http_scan import ScanFailure, ScanOutcome
from app.services.scan_job_service import TRANSITIONS
from app.services.scope_snapshot import ScopeLimits, ScopeSnapshot
from app.worker import worker as worker_module
from app.worker.worker import Worker

WORKER = "worker-1"
HOST = "a.example.com"
MOCK_IP = "93.184.216.34"


def _scope_dict() -> dict[str, Any]:
    return ScopeSnapshot(
        allowed_hosts=[HOST],
        allowed_cidrs=["0.0.0.0/0"],
        allowed_ports=[80, 443],
        allowed_paths=["/"],
        excluded_hosts=[],
        excluded_cidrs=[],
        excluded_paths=[],
        allow_redirects=False,
        max_redirects=0,
        allowed_methods=["GET"],
        limits=ScopeLimits(
            max_requests=5,
            max_depth=1,
            request_timeout_ms=5000,
            total_timeout_ms=600_000,
            max_response_bytes=100_000,
        ),
    ).to_json_dict()


@dataclass
class _FakeJobStore:
    job: ScanJob
    status: str = "validating"
    fence: int = 1
    lease_owner: str | None = WORKER
    progress: int = 0
    error_code: str | None = None
    planned_url_count: int = 0
    processed_url_count: int = 0
    unreached_url_count: int = 0
    transitions: list[tuple[str, str, str | None, str | None]] = field(
        default_factory=list
    )

    def request_cancel(self) -> None:
        assert self.status in ("validating", "running")
        self.status = "cancelling"


class _FakeResult:
    def __init__(self, row: tuple[Any, ...] | None) -> None:
        self._row = row

    def first(self) -> tuple[Any, ...] | None:
        return self._row


class _FakeSession:
    def __init__(self, store: _FakeJobStore) -> None:
        self._store = store

    async def __aenter__(self) -> _FakeSession:
        return self

    async def __aexit__(self, *args: object) -> None:
        return None

    async def execute(self, stmt: Any) -> _FakeResult:
        cols = [col.key for col in stmt.selected_columns]
        if cols == ["status"]:
            return _FakeResult((self._store.status,))
        if cols == ["status", "fence", "lease_owner"]:
            return _FakeResult(
                (self._store.status, self._store.fence, self._store.lease_owner)
            )
        raise AssertionError(f"unexpected select columns: {cols}")

    async def commit(self) -> None:
        return None

    async def rollback(self) -> None:
        return None


def _install_store(
    monkeypatch: pytest.MonkeyPatch,
) -> _FakeJobStore:
    job = ScanJob(
        id=uuid.uuid4(),
        target_url=f"https://{HOST}/",
        target_host=HOST,
        target_port=None,
        scan_profile="light",
        scope=_scope_dict(),
        status="validating",
        progress=0,
        fence=1,
    )
    store = _FakeJobStore(job=job)

    async def fake_claim(session: Any, *, worker_id: str) -> ScanJob:
        assert worker_id == WORKER
        return job

    async def fake_transition(
        session: Any,
        *,
        job_id: uuid.UUID,
        expected_status: str,
        new_status: str,
        actor: str,
        expected_fence: int,
        event_type: str | None = None,
        lease_owner: str | None = None,
        progress: int | None = None,
        error_code: str | None = None,
        error_message: str | None = None,
        metadata: dict[str, Any] | None = None,
        planned_url_count: int | None = None,
        processed_url_count: int | None = None,
        unreached_url_count: int | None = None,
        commit: bool | None = None,
    ) -> ScanJob:
        assert job_id == job.id
        key = (expected_status, new_status)
        if key not in TRANSITIONS:
            raise InvalidTransitionError(f"{expected_status} -> {new_status}")
        if store.status != expected_status:
            raise InvalidTransitionError(
                f"expected {expected_status}, current {store.status}"
            )
        assert expected_fence == store.fence
        assert lease_owner == store.lease_owner
        store.status = new_status
        store.error_code = error_code
        if progress is not None:
            store.progress = progress
        if planned_url_count is not None:
            store.planned_url_count = planned_url_count
            store.processed_url_count = processed_url_count or 0
            store.unreached_url_count = unreached_url_count or 0
        if new_status in ("cancelled", "completed", "partial", "failed"):
            store.fence += 1
            store.lease_owner = None
        store.transitions.append((expected_status, new_status, event_type, error_code))
        return job

    async def fake_update_progress(
        session: Any,
        *,
        job_id: uuid.UUID,
        expected_fence: int,
        lease_owner: str,
        progress: int,
        stage: str | None = None,
    ) -> ScanJob:
        assert job_id == job.id
        if store.status != "running":
            raise InvalidTransitionError(f"expected running, current {store.status}")
        assert expected_fence == store.fence
        assert lease_owner == store.lease_owner
        store.progress = progress
        return job

    monkeypatch.setattr(
        worker_module, "AsyncSession", lambda *args, **kwargs: _FakeSession(store)
    )
    monkeypatch.setattr(worker_module, "claim_next_job", fake_claim)
    monkeypatch.setattr(worker_module, "transition_job", fake_transition)
    monkeypatch.setattr(worker_module, "update_progress", fake_update_progress)
    return store


async def _public_resolver(host: str, port: int) -> list[str]:
    return [MOCK_IP]


def test_cancel_during_validating_transition_folds_to_cancelled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = _install_store(monkeypatch)
    scanner_called = False

    async def resolver(host: str, port: int) -> list[str]:
        store.request_cancel()
        return [MOCK_IP]

    async def scanner(job, scope, update, cancel) -> ScanOutcome:
        nonlocal scanner_called
        scanner_called = True
        return ScanOutcome(200, 1, 10, 1, job.target_url, 99)

    worker = Worker(
        MagicMock(),
        worker_id=WORKER,
        scanner=scanner,
        resolver=resolver,
        heartbeat_seconds=40.0,
    )
    assert asyncio.run(worker.run_once()) is True

    assert scanner_called is False
    assert store.status == "cancelled"
    assert store.error_code == "USER_CANCELLED"
    assert (
        store.planned_url_count,
        store.processed_url_count,
        store.unreached_url_count,
    ) == (1, 0, 0)
    assert store.transitions == [
        ("cancelling", "cancelled", "scan_cancelled", "USER_CANCELLED")
    ]


def test_cancel_during_validating_failure_folds_to_cancelled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = _install_store(monkeypatch)

    async def resolver(host: str, port: int) -> list[str]:
        store.request_cancel()
        return ["169.254.169.254"]

    worker = Worker(
        MagicMock(),
        worker_id=WORKER,
        resolver=resolver,
        heartbeat_seconds=40.0,
    )
    assert asyncio.run(worker.run_once()) is True

    assert store.status == "cancelled"
    assert store.error_code == "USER_CANCELLED"
    assert (
        store.planned_url_count,
        store.processed_url_count,
        store.unreached_url_count,
    ) == (1, 0, 0)


def test_cancel_before_progress_update_stops_scan_and_cancels(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = _install_store(monkeypatch)
    cancel_seen_after_update = False

    async def scanner(job, scope, update, cancel) -> ScanOutcome:
        nonlocal cancel_seen_after_update
        store.request_cancel()
        await update(50, "fetch")
        cancel_seen_after_update = cancel.is_set()
        return ScanOutcome(None, 0, 0, 1, job.target_url, 0)

    worker = Worker(
        MagicMock(),
        worker_id=WORKER,
        scanner=scanner,
        resolver=_public_resolver,
        heartbeat_seconds=40.0,
    )
    assert asyncio.run(worker.run_once()) is True

    assert cancel_seen_after_update is True
    assert store.status == "cancelled"
    assert store.error_code == "USER_CANCELLED"
    assert store.transitions[-1] == (
        "cancelling",
        "cancelled",
        "scan_cancelled",
        "USER_CANCELLED",
    )


def test_cancel_before_http_scan_connect_update_sends_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = _install_store(monkeypatch)
    sent: list[str] = []

    async def scan_resolver(host: str, port: int) -> list[str]:
        store.request_cancel()
        return [MOCK_IP]

    monkeypatch.setattr(scan_module, "resolve_addresses", scan_resolver)

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(200, content=b"ok")

    async def scanner(job, scope, update, cancel) -> ScanOutcome:
        return await scan_module.scan(
            job, scope, update, cancel, transport=httpx.MockTransport(handler)
        )

    worker = Worker(
        MagicMock(),
        worker_id=WORKER,
        scanner=scanner,
        resolver=_public_resolver,
        heartbeat_seconds=40.0,
    )
    assert asyncio.run(worker.run_once()) is True

    assert sent == []
    assert store.status == "cancelled"
    assert store.error_code == "USER_CANCELLED"
    assert (
        store.planned_url_count,
        store.processed_url_count,
        store.unreached_url_count,
    ) == (1, 0, 0)


def test_cancel_racing_with_completion_completes_cleanly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = _install_store(monkeypatch)

    async def scanner(job, scope, update, cancel) -> ScanOutcome:
        await update(50, "fetch")
        store.request_cancel()
        return ScanOutcome(200, 1, 128, 5, job.target_url, 99)

    worker = Worker(
        MagicMock(),
        worker_id=WORKER,
        scanner=scanner,
        resolver=_public_resolver,
        heartbeat_seconds=40.0,
    )
    assert asyncio.run(worker.run_once()) is True

    assert store.status == "completed"
    assert store.progress == 100
    assert store.error_code is None
    assert (
        store.planned_url_count,
        store.processed_url_count,
        store.unreached_url_count,
    ) == (1, 1, 0)
    assert store.transitions[-1] == ("cancelling", "completed", "scan_completed", None)


def test_terminal_cancelled_job_is_not_overwritten_on_completion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = _install_store(monkeypatch)

    async def scanner(job, scope, update, cancel) -> ScanOutcome:
        store.status = "cancelled"
        store.error_code = "USER_CANCELLED"
        store.fence += 1
        store.lease_owner = None
        return ScanOutcome(200, 1, 128, 5, job.target_url, 99)

    worker = Worker(
        MagicMock(),
        worker_id=WORKER,
        scanner=scanner,
        resolver=_public_resolver,
        heartbeat_seconds=40.0,
    )
    assert asyncio.run(worker.run_once()) is True

    assert store.status == "cancelled"
    assert store.error_code == "USER_CANCELLED"


def test_normal_scan_failure_still_records_failed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = _install_store(monkeypatch)

    async def scanner(job, scope, update, cancel) -> ScanOutcome:
        raise ScanFailure("TARGET_UNREACHABLE")

    worker = Worker(
        MagicMock(),
        worker_id=WORKER,
        scanner=scanner,
        resolver=_public_resolver,
        heartbeat_seconds=40.0,
    )
    assert asyncio.run(worker.run_once()) is True

    assert store.status == "failed"
    assert store.error_code == "TARGET_UNREACHABLE"
    assert (
        store.planned_url_count,
        store.processed_url_count,
        store.unreached_url_count,
    ) == (1, 1, 1)


def test_unexpected_scanner_exception_still_records_scanner_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = _install_store(monkeypatch)

    async def scanner(job, scope, update, cancel) -> ScanOutcome:
        raise RuntimeError("boom")

    worker = Worker(
        MagicMock(),
        worker_id=WORKER,
        scanner=scanner,
        resolver=_public_resolver,
        heartbeat_seconds=40.0,
    )
    assert asyncio.run(worker.run_once()) is True

    assert store.status == "failed"
    assert store.error_code == "SCANNER_ERROR"
