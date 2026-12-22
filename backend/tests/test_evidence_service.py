"""証拠記録サービスの統合テスト。実 DB 必須。"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, ProgrammingError

from app.core.config import get_settings
from app.core.org_context import set_org_context
from app.services import evidence_service
from app.services.assessment_service import create_assessment
from app.services.evidence_masking import REDACTED
from app.services.evidence_service import (
    DEFAULT_MAX_BYTES,
    _canonical_bytes,
    _truncate,
    record_evidence,
)
from app.services.scan_job_service import AssessmentNotFoundError, create_job
from tests.conftest import (
    build_scope,
    new_host,
    pg_session,
    purge_host,
    role_session,
    run_pg,
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_KIND = "http_response"
_SOURCE = "http_adapter"


def _canonical_sha256(value: Any) -> str:
    raw = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _nest(levels: int, leaf: Any = "leaf") -> dict[str, Any]:
    payload: dict[str, Any] = {"v": leaf}
    for _ in range(levels):
        payload = {"child": payload}
    return payload


async def _assessment(host: str) -> tuple[uuid.UUID, str]:
    """(assessment_id, host) を返す。呼び出し側で後片付けする。"""
    org_id = get_settings().organization_id
    assert org_id is not None
    async with pg_session() as owner:
        assessment = await create_assessment(
            owner,
            organization_id=org_id,
            owner_id=uuid.uuid4(),
            target_url=f"https://{host}/",
            mode="validate",
            autonomy_level="Lv1",
            scope=build_scope(host).to_json_dict(),
            budget={"cost": 100},
            commit=True,
        )
        return assessment.id, host


async def _cleanup(assessment_id: uuid.UUID, host: str) -> None:
    """evidences → scan_jobs 等(purge_host) → assessments の順で削除する。"""
    async with pg_session() as owner:
        await owner.execute(
            text("DELETE FROM evidences WHERE assessment_id = :aid"),
            {"aid": assessment_id},
        )
        await purge_host(owner, host)
        await owner.execute(
            text("DELETE FROM assessments WHERE id = :aid"),
            {"aid": assessment_id},
        )
        await owner.commit()


async def _count_evidences(assessment_id: uuid.UUID) -> int:
    async with pg_session() as reader:
        count = (
            await reader.execute(
                text("SELECT count(*) FROM evidences WHERE assessment_id = :aid"),
                {"aid": assessment_id},
            )
        ).scalar_one()
    return int(count)


async def _count_events(job_id: uuid.UUID) -> int:
    async with pg_session() as owner:
        count = (
            await owner.execute(
                text("SELECT count(*) FROM scan_job_events WHERE job_id = :id"),
                {"id": job_id},
            )
        ).scalar_one()
    return int(count)


def _sqlstate(exc: BaseException) -> str:
    orig = getattr(exc, "orig", None)
    cause = getattr(orig, "__cause__", None)
    return str(
        getattr(orig, "sqlstate", None)
        or getattr(orig, "pgcode", None)
        or getattr(cause, "sqlstate", None)
        or ""
    )


@pytest.mark.parametrize(
    "value",
    [
        {"b": 1, "a": "x"},
        {"n": None, "t": True, "f": False, "i": 42, "d": 1.5},
        {"s": 'quote" back\\slash \n tab\t ctrl\x01 日本語'},
        {"list": [1, "two", None, {"z": 0}]},
        {},
        [],
    ],
)
def test_canonical_bytes_matches_json_dumps(value: Any) -> None:
    expected = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")

    assert _canonical_bytes(value) == expected


def test_canonical_bytes_handles_deep_input() -> None:
    value: Any = "leaf"
    for _ in range(600):
        value = {"child": value}

    assert _canonical_bytes(value).startswith(b'{"child":')


def test_truncate_returns_false_when_within_limit() -> None:
    stored, data, original, truncated = _truncate({"a": "x"}, 1024)

    assert stored == {"a": "x"}
    assert truncated is False
    assert original == len(data)


def test_truncate_returns_true_when_shrunk() -> None:
    stored, data, original, truncated = _truncate({"a": "x" * 500}, 120)

    assert truncated is True
    assert len(data) <= 120
    assert original > len(data)


@pytest.mark.integration
def test_record_evidence_persists_and_sha256_matches_recomputed() -> None:
    host = new_host()

    async def scenario() -> None:
        aid, _ = await _assessment(host)
        try:
            async with pg_session() as session:
                ev = await record_evidence(
                    session,
                    assessment_id=aid,
                    kind=_KIND,
                    source=_SOURCE,
                    payload={"status": 200, "headers": {"Content-Type": "text/plain"}},
                )
                await session.commit()

            assert _SHA256_RE.match(ev.content_sha256)
            assert ev.integrity_meta["is_masked"] is False
            assert ev.integrity_meta["redacted_count"] == 0
            assert ev.integrity_meta["truncated"] is False
            assert ev.integrity_meta["truncated_depth"] is False

            async with pg_session() as reader:
                row = (
                    await reader.execute(
                        text(
                            "SELECT masked_content, content_sha256, integrity_meta "
                            "FROM evidences WHERE id = :id"
                        ),
                        {"id": ev.id},
                    )
                ).one()
            assert _canonical_sha256(row[0]) == row[1]
            assert row[1] == ev.content_sha256
            assert row[2]["stored_bytes"] == row[2]["original_bytes"]
        finally:
            await _cleanup(aid, host)

    run_pg(scenario)


@pytest.mark.integration
def test_record_evidence_masks_secrets_and_sets_is_masked_true() -> None:
    host = new_host()

    async def scenario() -> None:
        aid, _ = await _assessment(host)
        try:
            async with pg_session() as session:
                ev = await record_evidence(
                    session,
                    assessment_id=aid,
                    kind=_KIND,
                    source=_SOURCE,
                    payload={
                        "headers": {"Authorization": "Bearer supersecret"},
                        "note": "contact user@example.com",
                    },
                )
                await session.commit()

            assert ev.masked_content == {
                "headers": {"Authorization": REDACTED},
                "note": f"contact {REDACTED}",
            }
            assert "supersecret" not in json.dumps(ev.masked_content)
            assert ev.integrity_meta["is_masked"] is True
            assert ev.integrity_meta["redacted_count"] == 2
            assert _canonical_sha256(ev.masked_content) == ev.content_sha256
        finally:
            await _cleanup(aid, host)

    run_pg(scenario)


@pytest.mark.integration
def test_record_evidence_truncates_large_string_within_max_bytes() -> None:
    host = new_host()

    async def scenario() -> None:
        aid, _ = await _assessment(host)
        try:
            big_body = "あ" * 40_000  # UTF-8 で 120,000 バイト (> 64 KiB)
            async with pg_session() as session:
                ev = await record_evidence(
                    session,
                    assessment_id=aid,
                    kind=_KIND,
                    source=_SOURCE,
                    payload={"body": big_body, "status": 200},
                )
                await session.commit()

            meta = ev.integrity_meta
            assert meta["truncated"] is True
            assert meta["original_bytes"] > DEFAULT_MAX_BYTES
            assert meta["stored_bytes"] <= DEFAULT_MAX_BYTES
            assert meta["original_bytes"] > meta["stored_bytes"]
            assert _canonical_sha256(ev.masked_content) == ev.content_sha256
            assert isinstance(ev.masked_content["body"], str)
            assert len(ev.masked_content["body"]) < len(big_body)
        finally:
            await _cleanup(aid, host)

    run_pg(scenario)


@pytest.mark.integration
def test_record_evidence_falls_back_when_no_shrinkable_strings() -> None:
    host = new_host()

    async def scenario() -> None:
        aid, _ = await _assessment(host)
        try:
            async with pg_session() as session:
                ev = await record_evidence(
                    session,
                    assessment_id=aid,
                    kind=_KIND,
                    source=_SOURCE,
                    payload={"nums": list(range(200))},
                    max_bytes=64,
                )
                await session.commit()

            assert ev.masked_content == {"_truncated": True}
            assert ev.integrity_meta["truncated"] is True
            assert ev.integrity_meta["stored_bytes"] <= 64
            assert _canonical_sha256(ev.masked_content) == ev.content_sha256
        finally:
            await _cleanup(aid, host)

    run_pg(scenario)


@pytest.mark.integration
def test_deep_payload_does_not_raise_recursion_error() -> None:
    host = new_host()

    async def scenario() -> None:
        aid, _ = await _assessment(host)
        try:
            async with role_session("app_worker") as worker:
                ev = await record_evidence(
                    worker,
                    assessment_id=aid,
                    kind=_KIND,
                    source=_SOURCE,
                    payload=_nest(400),
                )
                await worker.commit()

            assert ev.integrity_meta["truncated_depth"] is True
            assert _canonical_sha256(ev.masked_content) == ev.content_sha256
        finally:
            await _cleanup(aid, host)

    run_pg(scenario)


@pytest.mark.integration
def test_record_evidence_with_scan_job_appends_event_within_512_bytes() -> None:
    host = new_host()
    org_id = get_settings().organization_id
    assert org_id is not None

    async def scenario() -> None:
        aid, _ = await _assessment(host)
        try:
            async with pg_session() as session:
                job = await create_job(
                    session,
                    target_url=f"https://{host}/",
                    scope=build_scope(host),
                    profile="light",
                    organization_id=org_id,
                    assessment_id=aid,
                    commit=True,
                )
                ev = await record_evidence(
                    session,
                    assessment_id=aid,
                    kind=_KIND,
                    source=_SOURCE,
                    payload={"Authorization": "Bearer secret-tok"},
                    scan_job_id=job.id,
                    fence=job.fence,
                    request_id="req-evidence-01",
                )
                await session.commit()

            async with pg_session() as reader:
                rows = (
                    await reader.execute(
                        text(
                            "SELECT event_type, actor, fence, metadata "
                            "FROM scan_job_events "
                            "WHERE job_id = :jid AND event_type = 'evidence_recorded'"
                        ),
                        {"jid": job.id},
                    )
                ).all()

            assert len(rows) == 1
            event_type, actor, fence, metadata = rows[0]
            assert event_type == "evidence_recorded"
            assert actor == "worker"
            assert fence == job.fence
            assert metadata == {
                "evidence_id": str(ev.id),
                "kind": _KIND,
                "content_sha256": ev.content_sha256,
                "is_masked": True,
            }
            encoded = json.dumps(metadata, ensure_ascii=False).encode("utf-8")
            assert len(encoded) <= 512
        finally:
            await _cleanup(aid, host)

    run_pg(scenario)


@pytest.mark.integration
def test_record_evidence_without_scan_job_appends_no_event() -> None:
    host = new_host()
    org_id = get_settings().organization_id
    assert org_id is not None

    async def scenario() -> None:
        aid, _ = await _assessment(host)
        try:
            async with pg_session() as session:
                job = await create_job(
                    session,
                    target_url=f"https://{host}/",
                    scope=build_scope(host),
                    profile="light",
                    organization_id=org_id,
                    assessment_id=aid,
                    commit=True,
                )
                await record_evidence(
                    session,
                    assessment_id=aid,
                    kind=_KIND,
                    source=_SOURCE,
                    payload={"ok": True},
                )
                await session.commit()

            async with pg_session() as reader:
                count = (
                    await reader.execute(
                        text(
                            "SELECT count(*) FROM scan_job_events "
                            "WHERE job_id = :jid AND event_type = 'evidence_recorded'"
                        ),
                        {"jid": job.id},
                    )
                ).scalar_one()
            assert count == 0
        finally:
            await _cleanup(aid, host)

    run_pg(scenario)


@pytest.mark.integration
def test_event_failure_rolls_back_evidence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host = new_host()
    org_id = get_settings().organization_id
    assert org_id is not None

    async def _boom(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("simulated event append failure")

    monkeypatch.setattr(evidence_service, "append_event", _boom)

    async def scenario() -> None:
        aid, _ = await _assessment(host)
        try:
            async with pg_session() as owner:
                job = await create_job(
                    owner,
                    target_url=f"https://{host}/",
                    scope=build_scope(host),
                    profile="light",
                    organization_id=org_id,
                    assessment_id=aid,
                    commit=True,
                )
            before_events = await _count_events(job.id)
            assert before_events > 0  # job_created が記録されている前提

            async with role_session("app_worker") as worker:
                with pytest.raises(RuntimeError, match="simulated event append failure"):
                    await record_evidence(
                        worker,
                        assessment_id=aid,
                        kind=_KIND,
                        source=_SOURCE,
                        payload={"status": 200},
                        scan_job_id=job.id,
                        fence=job.fence,
                    )
                await worker.rollback()

            assert await _count_evidences(aid) == 0
            assert await _count_events(job.id) == before_events
        finally:
            await _cleanup(aid, host)

    run_pg(scenario)


@pytest.mark.integration
@pytest.mark.parametrize(
    ("kind", "source"),
    [
        ("", _SOURCE),
        ("   ", _SOURCE),
        ("k" * 65, _SOURCE),
        (_KIND, ""),
        (_KIND, "   "),
        (_KIND, "s" * 129),
    ],
)
def test_invalid_kind_or_source_raises_value_error(kind: str, source: str) -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            with pytest.raises(ValueError):
                await record_evidence(
                    session,
                    assessment_id=uuid.uuid4(),
                    kind=kind,
                    source=source,
                    payload={"a": 1},
                )

    run_pg(scenario)


@pytest.mark.integration
def test_scan_job_id_without_fence_raises_value_error() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            with pytest.raises(ValueError, match="fence"):
                await record_evidence(
                    session,
                    assessment_id=uuid.uuid4(),
                    kind=_KIND,
                    source=_SOURCE,
                    payload={"a": 1},
                    scan_job_id=uuid.uuid4(),
                    fence=None,
                )

    run_pg(scenario)


@pytest.mark.integration
def test_max_bytes_below_min_raises_value_error() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            with pytest.raises(ValueError, match="max_bytes"):
                await record_evidence(
                    session,
                    assessment_id=uuid.uuid4(),
                    kind=_KIND,
                    source=_SOURCE,
                    payload={"a": 1},
                    max_bytes=16,
                )

    run_pg(scenario)


@pytest.mark.integration
def test_json_incompatible_payload_raises_type_error() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            with pytest.raises(TypeError):
                await record_evidence(
                    session,
                    assessment_id=uuid.uuid4(),
                    kind=_KIND,
                    source=_SOURCE,
                    payload={"bad": (1, 2)},
                )

    run_pg(scenario)


@pytest.mark.integration
def test_nonexistent_assessment_id_raises_assessment_not_found() -> None:
    async def scenario() -> None:
        async with role_session("app_worker") as session:
            with pytest.raises(AssessmentNotFoundError):
                await record_evidence(
                    session,
                    assessment_id=uuid.uuid4(),
                    kind=_KIND,
                    source=_SOURCE,
                    payload={"a": 1},
                )
            await session.rollback()

    run_pg(scenario)


@pytest.mark.integration
def test_other_fk_violation_is_not_converted_to_assessment_not_found() -> None:
    host = new_host()

    async def scenario() -> None:
        aid, _ = await _assessment(host)
        try:
            async with role_session("app_worker") as session:
                with pytest.raises(IntegrityError):
                    await record_evidence(
                        session,
                        assessment_id=aid,
                        kind=_KIND,
                        source=_SOURCE,
                        payload={"a": 1},
                        scan_job_id=uuid.uuid4(),
                        fence=1,
                    )
                await session.rollback()
        finally:
            await _cleanup(aid, host)

    run_pg(scenario)


@pytest.mark.integration
def test_app_worker_inserts_without_assessments_select_and_is_append_only() -> None:
    host = new_host()

    async def scenario() -> None:
        aid, _ = await _assessment(host)
        try:
            async with pg_session() as owner:
                has_select = (
                    await owner.execute(
                        text(
                            "SELECT has_table_privilege('app_worker', 'assessments', 'SELECT')"
                        )
                    )
                ).scalar_one()
            assert has_select is False

            async with role_session("app_worker") as worker:
                ev = await record_evidence(
                    worker,
                    assessment_id=aid,
                    kind=_KIND,
                    source=_SOURCE,
                    payload={"status": 200},
                )
                await worker.commit()

            async with role_session("app_worker") as worker:
                with pytest.raises(ProgrammingError) as upd_exc:
                    await worker.execute(
                        text("UPDATE evidences SET kind = 'tampered' WHERE id = :id"),
                        {"id": ev.id},
                    )
                assert _sqlstate(upd_exc.value) == "42501"
                await worker.rollback()

            async with role_session("app_worker") as worker:
                with pytest.raises(ProgrammingError) as del_exc:
                    await worker.execute(
                        text("DELETE FROM evidences WHERE id = :id"),
                        {"id": ev.id},
                    )
                assert _sqlstate(del_exc.value) == "42501"
                await worker.rollback()
        finally:
            await _cleanup(aid, host)

    run_pg(scenario)


@pytest.mark.integration
def test_app_web_inserts_and_is_append_only() -> None:
    host = new_host()
    org_id = get_settings().organization_id
    assert org_id is not None

    async def scenario() -> None:
        aid, _ = await _assessment(host)
        try:
            async with role_session("app_web") as web:
                await set_org_context(web, org_id)
                ev = await record_evidence(
                    web,
                    assessment_id=aid,
                    kind=_KIND,
                    source=_SOURCE,
                    payload={"status": 200},
                )
                await web.commit()

            async with role_session("app_web") as web:
                await set_org_context(web, org_id)
                with pytest.raises(ProgrammingError) as upd_exc:
                    await web.execute(
                        text("UPDATE evidences SET kind = 'tampered' WHERE id = :id"),
                        {"id": ev.id},
                    )
                assert _sqlstate(upd_exc.value) == "42501"
                await web.rollback()

            async with role_session("app_web") as web:
                await set_org_context(web, org_id)
                with pytest.raises(ProgrammingError) as del_exc:
                    await web.execute(
                        text("DELETE FROM evidences WHERE id = :id"),
                        {"id": ev.id},
                    )
                assert _sqlstate(del_exc.value) == "42501"
                await web.rollback()
        finally:
            await _cleanup(aid, host)

    run_pg(scenario)
