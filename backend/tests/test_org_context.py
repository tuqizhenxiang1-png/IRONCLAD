"""組織コンテキストの単体テスト。DB 不要。"""

from __future__ import annotations

import asyncio
import uuid

from app.core.org_context import set_org_context


class _Recorder:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, str]]] = []

    async def execute(self, statement: object, params: dict[str, str]) -> None:
        self.calls.append((str(statement), params))


def test_skips_when_not_configured() -> None:
    session = _Recorder()

    asyncio.run(set_org_context(session, None))  # type: ignore[arg-type]

    assert session.calls == []


def test_sets_uuid_as_text() -> None:
    session = _Recorder()
    org = uuid.uuid4()

    asyncio.run(set_org_context(session, org))  # type: ignore[arg-type]

    assert session.calls == [
        ("SELECT set_config('app.current_org', :org, true)", {"org": str(org)})
    ]


def test_uses_transaction_local_flag() -> None:
    session = _Recorder()

    asyncio.run(set_org_context(session, uuid.uuid4()))  # type: ignore[arg-type]

    assert ", true)" in session.calls[0][0]


def test_applies_each_call() -> None:
    session = _Recorder()
    org = uuid.uuid4()

    async def twice() -> None:
        await set_org_context(session, org)  # type: ignore[arg-type]
        await set_org_context(session, org)  # type: ignore[arg-type]

    asyncio.run(twice())

    assert len(session.calls) == 2
