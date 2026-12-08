"""ジョブイベント一覧の並び順ユニットテスト（DB 不要）。

`GET /jobs/{job_id}/events` が `occurred_at ASC, id ASC` で並べ替えることを、
SQL 生成と HTTP レスポンスの両面で検証する。
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.dialects import postgresql
from sqlalchemy.sql.elements import UnaryExpression
from sqlalchemy.sql.operators import desc_op

from app.api.deps import get_session
from app.core.config import Settings
from app.main import create_app


def _event(
    *,
    event_id: uuid.UUID,
    event_type: str,
    occurred_at: datetime,
    from_status: str | None = None,
    to_status: str | None = None,
    actor: str = "worker",
    fence: int = 1,
) -> dict[str, Any]:
    return {
        "id": event_id,
        "event_type": event_type,
        "from_status": from_status,
        "to_status": to_status,
        "actor": actor,
        "fence": fence,
        "occurred_at": occurred_at,
    }


class _FakeResult:
    def __init__(self, rows: list[tuple[Any, ...]]) -> None:
        self._rows = rows

    def all(self) -> list[tuple[Any, ...]]:
        return self._rows


def _apply_order_by(
    rows: list[dict[str, Any]], stmt: Any
) -> list[dict[str, Any]]:
    ordered = list(rows)
    for clause in reversed(stmt._order_by_clauses):
        reverse = isinstance(clause, UnaryExpression) and clause.modifier is desc_op
        col = clause.element if isinstance(clause, UnaryExpression) else clause
        ordered.sort(key=lambda item, name=col.name: item[name], reverse=reverse)
    return ordered


class _FakeSession:
    def __init__(
        self,
        job_id: uuid.UUID,
        events: list[dict[str, Any]],
        captured_sql: list[str],
    ) -> None:
        self._job_id = job_id
        self._events = events
        self._captured_sql = captured_sql

    async def get(self, model: Any, pk: uuid.UUID) -> object | None:
        return object() if pk == self._job_id else None

    async def execute(self, stmt: Any) -> _FakeResult:
        compiled = stmt.compile(dialect=postgresql.dialect())
        self._captured_sql.append(str(compiled))
        ordered = _apply_order_by(self._events, stmt)
        limit = compiled.params.get("param_1")
        if isinstance(limit, int):
            ordered = ordered[:limit]
        rows = [
            (
                item["event_type"],
                item["from_status"],
                item["to_status"],
                item["actor"],
                item["fence"],
                item["occurred_at"],
            )
            for item in ordered
        ]
        return _FakeResult(rows)

    async def rollback(self) -> None:
        return None


def _client_for(
    job_id: uuid.UUID,
    events: list[dict[str, Any]],
    captured_sql: list[str],
) -> TestClient:
    app = create_app(Settings(supabase_db_url=""))

    async def override_session() -> AsyncIterator[_FakeSession]:
        yield _FakeSession(job_id, events, captured_sql)

    app.dependency_overrides[get_session] = override_session
    return TestClient(app)


def test_events_ordered_by_occurred_at_when_uuid_order_is_reversed() -> None:
    job_id = uuid.uuid4()
    t0 = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
    t1 = t0 + timedelta(seconds=5)
    t2 = t0 + timedelta(seconds=10)

    # 発生順と逆の UUIDv4 を割り当てる
    events = [
        _event(
            event_id=uuid.UUID("00000000-0000-4000-8000-000000000001"),
            event_type="scan_completed",
            from_status="running",
            to_status="completed",
            occurred_at=t2,
        ),
        _event(
            event_id=uuid.UUID("ffffffff-0000-4000-8000-000000000003"),
            event_type="job_created",
            from_status=None,
            to_status="queued",
            actor="system",
            fence=0,
            occurred_at=t0,
        ),
        _event(
            event_id=uuid.UUID("88888888-0000-4000-8000-000000000002"),
            event_type="validation_passed",
            from_status="validating",
            to_status="running",
            occurred_at=t1,
        ),
    ]
    captured_sql: list[str] = []

    with _client_for(job_id, events, captured_sql) as client:
        response = client.get(f"/jobs/{job_id}/events")

    assert response.status_code == 200
    items = response.json()["items"]
    assert [item["event_type"] for item in items] == [
        "job_created",
        "validation_passed",
        "scan_completed",
    ]
    assert "ORDER BY scan_job_events.occurred_at ASC, scan_job_events.id ASC" in (
        captured_sql[0]
    )


def test_events_with_same_occurred_at_are_deterministically_ordered_by_id() -> None:
    job_id = uuid.uuid4()
    same_ts = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
    later_ts = same_ts + timedelta(seconds=1)

    ev_same_small = _event(
        event_id=uuid.UUID("11111111-0000-4000-8000-000000000001"),
        event_type="lease_acquired",
        from_status="queued",
        to_status="validating",
        occurred_at=same_ts,
    )
    ev_same_large = _event(
        event_id=uuid.UUID("eeeeeeee-0000-4000-8000-000000000002"),
        event_type="validation_started",
        from_status="validating",
        to_status="validating",
        occurred_at=same_ts,
    )
    ev_later_smallest_uuid = _event(
        event_id=uuid.UUID("00000000-0000-4000-8000-000000000000"),
        event_type="validation_passed",
        from_status="validating",
        to_status="running",
        occurred_at=later_ts,
    )

    order_a: list[str] = []
    order_b: list[str] = []

    with _client_for(
        job_id, [ev_same_large, ev_later_smallest_uuid, ev_same_small], []
    ) as client:
        resp_a = client.get(f"/jobs/{job_id}/events")
        assert resp_a.status_code == 200
        order_a = [item["event_type"] for item in resp_a.json()["items"]]

    with _client_for(
        job_id, [ev_later_smallest_uuid, ev_same_small, ev_same_large], []
    ) as client:
        resp_b = client.get(f"/jobs/{job_id}/events")
        assert resp_b.status_code == 200
        order_b = [item["event_type"] for item in resp_b.json()["items"]]

    expected = ["lease_acquired", "validation_started", "validation_passed"]
    assert order_a == expected
    assert order_b == expected


def test_events_limit_preserves_earliest_events_by_occurred_at() -> None:
    job_id = uuid.uuid4()
    t0 = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
    events = [
        _event(
            event_id=uuid.UUID("ffffffff-0000-4000-8000-000000000003"),
            event_type="job_created",
            occurred_at=t0,
        ),
        _event(
            event_id=uuid.UUID("88888888-0000-4000-8000-000000000002"),
            event_type="validation_passed",
            occurred_at=t0 + timedelta(seconds=1),
        ),
        _event(
            event_id=uuid.UUID("00000000-0000-4000-8000-000000000001"),
            event_type="scan_completed",
            occurred_at=t0 + timedelta(seconds=2),
        ),
    ]

    with _client_for(job_id, events, []) as client:
        response = client.get(f"/jobs/{job_id}/events", params={"limit": 2})

    assert response.status_code == 200
    assert [item["event_type"] for item in response.json()["items"]] == [
        "job_created",
        "validation_passed",
    ]
