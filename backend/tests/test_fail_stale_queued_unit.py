"""fail_stale_queued() のユニットテスト（DB 不要）。

- scan_failed イベントに {"error_code": "STALE_QUEUED"} が渡ること
- 行ロック (FOR UPDATE SKIP LOCKED) -> Host Advisory Lock -> 隔離再確認 -> 遷移の順序
- 候補 0 件や隔離競合・例外時に未終了トランザクションを残さないこと
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy.dialects import postgresql

from app.services import reaper, stop_control
from app.services.errors import HostLockTimeoutError


@pytest.fixture(autouse=True)
def _control_active(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _fake_read(session: Any, *, for_update: bool = False) -> stop_control.ControlSnapshot:
        return stop_control.ControlSnapshot(stopped=False, heartbeat_at=datetime.now(UTC))

    monkeypatch.setattr(stop_control, "read_control", _fake_read)


class _FakeResult:
    def __init__(self, row: tuple[Any, ...] | None) -> None:
        self._row = row

    def first(self) -> tuple[Any, ...] | None:
        return self._row


class _FakeSession:
    def __init__(
        self,
        candidates: list[tuple[uuid.UUID, str, int]],
        quarantined_hosts: set[str],
    ) -> None:
        self._candidates = list(candidates)
        self._quarantined = quarantined_hosts
        self.in_tx = False
        self.commits = 0
        self.rollbacks = 0
        self.ops: list[str] = []
        self.select_sqls: list[str] = []

    async def execute(self, stmt: Any) -> _FakeResult:
        self.in_tx = True
        compiled = stmt.compile(dialect=postgresql.dialect())
        sql = str(compiled)
        if "FROM scan_jobs" in sql:
            self.ops.append("select_candidate")
            self.select_sqls.append(sql)
            excluded_ids = set()
            for key, value in compiled.params.items():
                if key.startswith("id_") and isinstance(value, (list, tuple, set)):
                    excluded_ids.update(value)
            for item in self._candidates:
                job_id, host, _fence = item
                if job_id not in excluded_ids and host not in self._quarantined:
                    return _FakeResult(item)
            return _FakeResult(None)
        if "FROM scan_host_quarantines" in sql:
            self.ops.append("recheck_quarantine")
            host = next(iter(compiled.params.values()))
            return _FakeResult((host,) if host in self._quarantined else None)
        raise AssertionError(f"unexpected SQL: {sql}")

    async def commit(self) -> None:
        self.ops.append("commit")
        self.commits += 1
        self.in_tx = False

    async def rollback(self) -> None:
        self.ops.append("rollback")
        self.rollbacks += 1
        self.in_tx = False


def test_fail_stale_queued_passes_error_code_metadata_and_locks_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    job_id = uuid.uuid4()
    host = "stale.example.com"
    session = _FakeSession([(job_id, host, 0)], set())
    transition_calls: list[dict[str, Any]] = []

    async def fake_lock(s: Any, target_host: str) -> None:
        assert s is session
        assert target_host == host
        session.ops.append("acquire_host_lock")

    async def fake_transition(s: Any, **kwargs: Any) -> None:
        assert s is session
        session.ops.append("transition_job")
        transition_calls.append(kwargs)
        session._candidates = [c for c in session._candidates if c[0] != kwargs["job_id"]]

    monkeypatch.setattr(reaper, "acquire_host_lock", fake_lock)
    monkeypatch.setattr(reaper, "transition_job", fake_transition)

    count = asyncio.run(reaper.fail_stale_queued(session, limit=5))  # type: ignore[arg-type]

    assert count == 1
    assert session.in_tx is False
    assert session.commits == 1
    assert session.rollbacks == 1  # 2 周目の候補 0 件時に rollback で終了
    assert session.ops[:5] == [
        "select_candidate",
        "acquire_host_lock",
        "recheck_quarantine",
        "transition_job",
        "commit",
    ]
    assert "FOR UPDATE SKIP LOCKED" in session.select_sqls[0]
    assert len(transition_calls) == 1
    assert transition_calls[0]["error_code"] == "STALE_QUEUED"
    assert transition_calls[0]["metadata"] == {"error_code": "STALE_QUEUED"}
    assert transition_calls[0]["expected_fence"] == 0
    assert transition_calls[0]["commit"] is False


def test_fail_stale_queued_skips_when_quarantined_after_candidate_select(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    job_id = uuid.uuid4()
    host = "raced.example.com"
    quarantined: set[str] = set()
    session = _FakeSession([(job_id, host, 0)], quarantined)
    transition_called = False

    async def fake_lock(s: Any, target_host: str) -> None:
        session.ops.append("acquire_host_lock")
        # 候補 SELECT 後・ホストロック取得前に別トランザクションが隔離した状況を模擬
        quarantined.add(target_host)

    async def fake_transition(s: Any, **kwargs: Any) -> None:
        nonlocal transition_called
        transition_called = True

    monkeypatch.setattr(reaper, "acquire_host_lock", fake_lock)
    monkeypatch.setattr(reaper, "transition_job", fake_transition)

    count = asyncio.run(reaper.fail_stale_queued(session, limit=5))  # type: ignore[arg-type]

    assert count == 0
    assert transition_called is False
    assert session.in_tx is False
    assert session.commits == 0
    assert session.rollbacks >= 1


def test_fail_stale_queued_rolls_back_when_no_candidates() -> None:
    session = _FakeSession([], set())

    count = asyncio.run(reaper.fail_stale_queued(session))  # type: ignore[arg-type]

    assert count == 0
    assert session.in_tx is False
    assert session.commits == 0
    assert session.rollbacks == 1


def test_fail_stale_queued_skips_locked_job_and_continues_batch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    locked_id = uuid.uuid4()
    ok_id = uuid.uuid4()
    session = _FakeSession(
        [(locked_id, "locked.example.com", 0), (ok_id, "ok.example.com", 0)],
        set(),
    )
    failed_ids: list[uuid.UUID] = []

    async def fake_lock(s: Any, target_host: str) -> None:
        if target_host == "locked.example.com":
            raise HostLockTimeoutError("lock timeout")

    async def fake_transition(s: Any, **kwargs: Any) -> None:
        failed_ids.append(kwargs["job_id"])
        session._candidates = [c for c in session._candidates if c[0] != kwargs["job_id"]]

    monkeypatch.setattr(reaper, "acquire_host_lock", fake_lock)
    monkeypatch.setattr(reaper, "transition_job", fake_transition)

    count = asyncio.run(reaper.fail_stale_queued(session, limit=5))  # type: ignore[arg-type]

    assert count == 1
    assert failed_ids == [ok_id]
    assert session.in_tx is False


def test_fail_stale_queued_rolls_back_on_unexpected_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    job_id = uuid.uuid4()
    session = _FakeSession([(job_id, "err.example.com", 0)], set())

    async def fake_lock(s: Any, target_host: str) -> None:
        raise RuntimeError("db disconnected")

    monkeypatch.setattr(reaper, "acquire_host_lock", fake_lock)

    with pytest.raises(RuntimeError, match="db disconnected"):
        asyncio.run(reaper.fail_stale_queued(session))  # type: ignore[arg-type]

    assert session.in_tx is False
    assert session.rollbacks == 1
