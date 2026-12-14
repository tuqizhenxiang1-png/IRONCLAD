"""transition_job() の終端カウント・進捗計算ユニットテスト（DB 不要）。

新しいカウント値が渡されたときはその値で完了／部分完了条件と進捗を評価し、
省略されたときは既存の DB 列参照 SQL を維持することを検証する。
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import pytest
from sqlalchemy.dialects import postgresql

from app.models.scan_job import ScanJob
from app.services import scan_job_service
from app.services.errors import InvalidTransitionError
from app.services.scan_job_service import transition_job

WORKER = "worker-1"


class _FakeResult:
    rowcount = 1


class _RecordingSession:
    def __init__(self, job_id: uuid.UUID) -> None:
        self._job_id = job_id
        self.executed: list[tuple[str, dict[str, Any]]] = []
        self.added: list[Any] = []

    def in_transaction(self) -> bool:
        return True

    async def execute(self, stmt: Any) -> _FakeResult:
        compiled = stmt.compile(dialect=postgresql.dialect())
        self.executed.append((str(compiled), dict(compiled.params)))
        return _FakeResult()

    def add(self, obj: Any) -> None:
        self.added.append(obj)

    async def flush(self) -> None:
        return None

    async def get(self, model: Any, pk: uuid.UUID) -> ScanJob:
        return ScanJob(id=pk)

    async def refresh(self, obj: Any) -> None:
        return None


@pytest.fixture(autouse=True)
def _stub_append_event(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _noop_append(*_: Any, **__: Any) -> None:
        return None

    monkeypatch.setattr(scan_job_service, "append_event", _noop_append)


def _run_transition(**kwargs: Any) -> _RecordingSession:
    job_id = uuid.uuid4()
    session = _RecordingSession(job_id)

    async def go() -> None:
        await transition_job(
            session,  # type: ignore[arg-type]
            job_id=job_id,
            expected_status="running",
            actor="worker",
            expected_fence=1,
            lease_owner=WORKER,
            commit=False,
            **kwargs,
        )

    asyncio.run(go())
    return session


def _split_set_where(sql: str) -> tuple[str, str]:
    set_part, where_part = sql.split(" WHERE ", 1)
    return set_part, where_part


def test_completed_with_new_counts_uses_new_values_not_old_columns() -> None:
    session = _run_transition(
        new_status="completed",
        progress=100,
        planned_url_count=3,
        processed_url_count=3,
        unreached_url_count=0,
    )

    assert len(session.executed) == 1
    sql, params = session.executed[0]
    set_part, where_part = _split_set_where(sql)

    assert "CASE WHEN" not in set_part
    assert "nullif" not in set_part
    assert params["progress"] == 100
    assert params["planned_url_count"] == 3
    assert params["processed_url_count"] == 3
    assert params["unreached_url_count"] == 0

    assert "scan_jobs.status =" in where_part
    assert "scan_jobs.fence =" in where_part
    assert "scan_jobs.lease_owner =" in where_part
    assert "scan_jobs.lease_expires_at > now()" in where_part
    assert "scan_jobs.progress <=" in where_part
    assert "scan_jobs.planned_url_count" not in where_part
    assert "scan_jobs.processed_url_count" not in where_part
    assert "scan_jobs.unreached_url_count" not in where_part


def test_completed_with_zero_counts_is_allowed() -> None:
    session = _run_transition(
        new_status="completed",
        progress=100,
        planned_url_count=0,
        processed_url_count=0,
        unreached_url_count=0,
    )

    assert len(session.executed) == 1
    _, params = session.executed[0]
    assert params["progress"] == 100
    assert params["planned_url_count"] == 0
    assert params["processed_url_count"] == 0
    assert params["unreached_url_count"] == 0


def test_partial_with_new_counts_uses_new_values_not_old_columns() -> None:
    session = _run_transition(
        new_status="partial",
        progress=100,
        planned_url_count=3,
        processed_url_count=3,
        unreached_url_count=1,
    )

    assert len(session.executed) == 1
    sql, params = session.executed[0]
    set_part, where_part = _split_set_where(sql)

    assert "nullif" not in set_part
    assert params["progress"] == 100
    assert params["planned_url_count"] == 3
    assert params["processed_url_count"] == 3
    assert params["unreached_url_count"] == 1
    assert "scan_jobs.planned_url_count" not in where_part
    assert "scan_jobs.processed_url_count" not in where_part
    assert "scan_jobs.unreached_url_count" not in where_part


def test_completed_without_counts_preserves_db_columns_and_sql_checks() -> None:
    session = _run_transition(
        new_status="completed",
        progress=100,
    )

    assert len(session.executed) == 1
    sql, params = session.executed[0]
    set_part, where_part = _split_set_where(sql)

    assert "planned_url_count=" not in set_part
    assert "processed_url_count=" not in set_part
    assert "unreached_url_count=" not in set_part
    assert "CASE WHEN (scan_jobs.planned_url_count >" in set_part
    assert "scan_jobs.planned_url_count =" in where_part
    assert "scan_jobs.processed_url_count = scan_jobs.planned_url_count" in where_part
    assert "scan_jobs.unreached_url_count =" in where_part
    assert "planned_url_count" not in params


def test_partial_without_counts_preserves_db_columns_and_sql_checks() -> None:
    session = _run_transition(
        new_status="partial",
        progress=100,
    )

    assert len(session.executed) == 1
    sql, params = session.executed[0]
    set_part, where_part = _split_set_where(sql)

    assert "planned_url_count=" not in set_part
    assert "processed_url_count=" not in set_part
    assert "unreached_url_count=" not in set_part
    assert "nullif(scan_jobs.planned_url_count" in set_part
    assert "scan_jobs.planned_url_count >" in where_part
    assert "scan_jobs.processed_url_count = scan_jobs.planned_url_count" in where_part
    assert "scan_jobs.unreached_url_count >" in where_part
    assert "planned_url_count" not in params


@pytest.mark.parametrize(
    ("planned", "processed", "unreached"),
    [
        (1, 0, 0),
        (3, 2, 0),
        (1, 1, 1),
        (3, 3, 1),
        (-1, 0, 0),
        (1, 2, 0),
        (1, 0, 1),
        (True, True, False),
    ],
)
def test_completed_rejects_inconsistent_counts_before_db(
    planned: Any, processed: Any, unreached: Any
) -> None:
    job_id = uuid.uuid4()
    session = _RecordingSession(job_id)

    async def go() -> None:
        await transition_job(
            session,  # type: ignore[arg-type]
            job_id=job_id,
            expected_status="running",
            new_status="completed",
            actor="worker",
            expected_fence=1,
            lease_owner=WORKER,
            progress=100,
            planned_url_count=planned,
            processed_url_count=processed,
            unreached_url_count=unreached,
            commit=False,
        )

    with pytest.raises(InvalidTransitionError):
        asyncio.run(go())

    assert session.executed == []


@pytest.mark.parametrize(
    ("planned", "processed", "unreached"),
    [
        (0, 0, 0),
        (3, 3, 0),
        (3, 2, 1),
        (3, 2, 0),
        (1, 0, 1),
        (-1, 0, 0),
    ],
)
def test_partial_rejects_inconsistent_counts_before_db(
    planned: int, processed: int, unreached: int
) -> None:
    job_id = uuid.uuid4()
    session = _RecordingSession(job_id)

    async def go() -> None:
        await transition_job(
            session,  # type: ignore[arg-type]
            job_id=job_id,
            expected_status="running",
            new_status="partial",
            actor="worker",
            expected_fence=1,
            lease_owner=WORKER,
            progress=100,
            planned_url_count=planned,
            processed_url_count=processed,
            unreached_url_count=unreached,
            commit=False,
        )

    with pytest.raises(InvalidTransitionError):
        asyncio.run(go())

    assert session.executed == []


def test_failed_and_cancelled_accept_counts_without_forcing_progress() -> None:
    failed = _run_transition(
        new_status="failed",
        error_code="SCANNER_ERROR",
        planned_url_count=1,
        processed_url_count=1,
        unreached_url_count=1,
    )
    set_part, _ = _split_set_where(failed.executed[0][0])
    assert "progress=" not in set_part
    assert failed.executed[0][1]["unreached_url_count"] == 1

    job_id = uuid.uuid4()
    cancelled = _RecordingSession(job_id)

    async def cancel_go() -> None:
        await transition_job(
            cancelled,  # type: ignore[arg-type]
            job_id=job_id,
            expected_status="cancelling",
            new_status="cancelled",
            actor="worker",
            expected_fence=1,
            lease_owner=WORKER,
            error_code="USER_CANCELLED",
            planned_url_count=1,
            processed_url_count=0,
            unreached_url_count=0,
            commit=False,
        )

    asyncio.run(cancel_go())
    set_part, _ = _split_set_where(cancelled.executed[0][0])
    assert "progress=" not in set_part
    assert cancelled.executed[0][1]["planned_url_count"] == 1
    assert cancelled.executed[0][1]["processed_url_count"] == 0


def test_counts_rejected_on_non_terminal_and_partial_arguments() -> None:
    with pytest.raises(InvalidTransitionError):
        _run_transition(
            new_status="cancelling",
            planned_url_count=1,
            processed_url_count=1,
            unreached_url_count=0,
        )

    with pytest.raises(InvalidTransitionError):
        _run_transition(
            new_status="completed",
            progress=100,
            planned_url_count=1,
        )
