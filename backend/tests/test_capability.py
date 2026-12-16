"""Stage 10c-1: capability 導出・スキーマ制約・worker 権限・create_job 導出のテスト。"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, ProgrammingError

from app.core.org_context import set_org_context
from app.services.assessment_service import create_assessment
from app.services.capability import achieved_capability_for, granted_capability_for
from app.services.scan_job_service import create_job
from tests.conftest import (
    build_scope,
    new_host,
    pg_session,
    purge_host,
    role_session,
    run_pg,
)


def _sqlstate(exc: BaseException) -> str:
    orig = getattr(exc, "orig", None)
    cause = getattr(orig, "__cause__", None)
    return str(
        getattr(orig, "sqlstate", None)
        or getattr(orig, "pgcode", None)
        or getattr(cause, "sqlstate", None)
        or ""
    )


async def _create_assessment_row(
    host: str,
    *,
    org_id: uuid.UUID | None = None,
    mode: str = "validate",
    autonomy_level: str = "Lv1",
) -> tuple[uuid.UUID, uuid.UUID]:
    org = org_id or uuid.uuid4()
    scope = build_scope(host).to_json_dict()
    async with pg_session() as owner:
        assessment = await create_assessment(
            owner,
            organization_id=org,
            owner_id=uuid.uuid4(),
            target_url=f"https://{host}/",
            mode=mode,
            autonomy_level=autonomy_level,
            scope=scope,
            budget={"cost": 100},
            commit=True,
        )
    return assessment.id, org


async def _cleanup(
    *,
    hosts: tuple[str, ...] = (),
    assessment_ids: tuple[uuid.UUID, ...] = (),
) -> None:
    async with pg_session() as owner:
        for aid in assessment_ids:
            await owner.execute(
                text("DELETE FROM evidences WHERE assessment_id = :a"),
                {"a": aid},
            )
            await owner.execute(
                text("DELETE FROM execution_steps WHERE assessment_id = :a"),
                {"a": aid},
            )
        await owner.commit()
    for host in hosts:
        async with pg_session() as owner:
            await purge_host(owner, host)
    if assessment_ids:
        async with pg_session() as owner:
            for aid in assessment_ids:
                await owner.execute(
                    text("DELETE FROM assessments WHERE id = :a"),
                    {"a": aid},
                )
            await owner.commit()


# --- 1〜4: 純粋関数 ---


@pytest.mark.parametrize(
    ("mode", "autonomy", "expected"),
    [
        ("monitor", "Lv0", "none"),
        ("monitor", "Lv1", "none"),
        ("monitor", "Lv2", "none"),
        ("monitor", "Lv3", "none"),
        ("validate", "Lv0", "none"),
        ("validate", "Lv1", "passive"),
        ("validate", "Lv2", "passive"),
        ("validate", "Lv3", "passive"),
        ("attack", "Lv0", "none"),
        ("attack", "Lv1", "passive"),
        ("attack", "Lv2", "active"),
        ("attack", "Lv3", "active"),
    ],
)
def test_granted_matrix(mode: str, autonomy: str, expected: str) -> None:
    assert granted_capability_for(mode, autonomy) == expected


def test_granted_unknown_values() -> None:
    assert granted_capability_for(None, None) == "none"
    assert granted_capability_for("bogus", "Lv1") == "none"
    assert granted_capability_for("attack", None) == "none"
    assert granted_capability_for("attack", "Lv9") == "none"
    assert granted_capability_for("", "Lv2") == "none"


@pytest.mark.parametrize(
    ("granted", "required", "expected"),
    [
        ("none", "none", "none"),
        ("none", "passive", "none"),
        ("none", "active", "none"),
        ("passive", "none", "none"),
        ("passive", "passive", "passive"),
        ("passive", "active", "passive"),
        ("active", "none", "none"),
        ("active", "passive", "passive"),
        ("active", "active", "active"),
    ],
)
def test_achieved_matrix(granted: str, required: str, expected: str) -> None:
    assert achieved_capability_for(granted, required) == expected


def test_achieved_unknown_values() -> None:
    assert achieved_capability_for(None, "active") == "none"
    assert achieved_capability_for("active", None) == "none"
    assert achieved_capability_for("bogus", "active") == "none"
    assert achieved_capability_for("active", "bogus") == "none"
    assert achieved_capability_for(None, None) == "none"


# --- 5〜8: DB 既定値・CHECK 制約 ---


@pytest.mark.integration
def test_scan_job_default_is_none() -> None:
    host = new_host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                row = (
                    await owner.execute(
                        text(
                            "INSERT INTO scan_jobs ("
                            "target_url, target_host, target_port, scan_profile, "
                            "scanner_type, status, progress, scope, scope_version"
                            ") VALUES ("
                            ":url, :host, 443, 'light', 'builtin', 'queued', 0, "
                            "CAST(:scope AS jsonb), 1"
                            ") RETURNING granted_capability"
                        ),
                        {
                            "url": f"https://{host}/",
                            "host": host,
                            "scope": build_scope(host).model_dump_json(),
                        },
                    )
                ).one()
                await owner.commit()
            assert row[0] == "none"
        finally:
            await _cleanup(hosts=(host,))

    run_pg(scenario)


@pytest.mark.integration
def test_scan_job_rejects_unknown_capability() -> None:
    host = new_host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                with pytest.raises(IntegrityError):
                    await owner.execute(
                        text(
                            "INSERT INTO scan_jobs ("
                            "target_url, target_host, target_port, scan_profile, "
                            "scanner_type, status, progress, scope, scope_version, "
                            "granted_capability"
                            ") VALUES ("
                            ":url, :host, 443, 'light', 'builtin', 'queued', 0, "
                            "CAST(:scope AS jsonb), 1, 'bogus'"
                            ")"
                        ),
                        {
                            "url": f"https://{host}/",
                            "host": host,
                            "scope": build_scope(host).model_dump_json(),
                        },
                    )
                await owner.rollback()
        finally:
            await _cleanup(hosts=(host,))

    run_pg(scenario)


@pytest.mark.integration
def test_execution_step_rejects_unknown_capability() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            aid, _ = await _create_assessment_row(host)
            async with pg_session() as owner:
                with pytest.raises(IntegrityError):
                    await owner.execute(
                        text(
                            "INSERT INTO execution_steps ("
                            "assessment_id, step_index, tool_id, proposal_hash, "
                            "tool_input, tier, scope_version, updated_at, achieved_capability"
                            ") VALUES ("
                            ":a, 1, 'http_fetch', 'h', '{}'::jsonb, 1, 1, now(), 'bogus'"
                            ")"
                        ),
                        {"a": aid},
                    )
                await owner.rollback()
        finally:
            await _cleanup(
                hosts=(host,),
                assessment_ids=(aid,) if aid is not None else (),
            )

    run_pg(scenario)


@pytest.mark.integration
def test_execution_step_accepts_null_capability() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            aid, _ = await _create_assessment_row(host)
            async with pg_session() as owner:
                row = (
                    await owner.execute(
                        text(
                            "INSERT INTO execution_steps ("
                            "assessment_id, step_index, tool_id, proposal_hash, "
                            "tool_input, tier, scope_version, updated_at, achieved_capability"
                            ") VALUES ("
                            ":a, 1, 'http_fetch', 'h', '{}'::jsonb, 1, 1, now(), NULL"
                            ") RETURNING achieved_capability"
                        ),
                        {"a": aid},
                    )
                ).one()
                await owner.commit()
            assert row[0] is None
        finally:
            await _cleanup(
                hosts=(host,),
                assessment_ids=(aid,) if aid is not None else (),
            )

    run_pg(scenario)


# --- 9〜12: app_worker の INSERT / UPDATE / RLS 権限 ---


@pytest.mark.integration
def test_worker_can_insert_execution_step() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            aid, _ = await _create_assessment_row(host)
            async with role_session("app_worker") as worker:
                step_id = (
                    await worker.execute(
                        text(
                            "INSERT INTO execution_steps ("
                            "assessment_id, step_index, tool_id, proposal_hash, "
                            "tool_input, tier, scope_version, updated_at, "
                            "gate_decision, achieved_capability"
                            ") VALUES ("
                            ":a, 1, 'http_fetch', 'hash-1', '{}'::jsonb, 1, 1, now(), "
                            "'allowed', 'passive'"
                            ") RETURNING id"
                        ),
                        {"a": aid},
                    )
                ).scalar_one()
                await worker.commit()

            async with pg_session() as owner:
                row = (
                    await owner.execute(
                        text(
                            "SELECT assessment_id, gate_decision, achieved_capability "
                            "FROM execution_steps WHERE id = :id"
                        ),
                        {"id": step_id},
                    )
                ).one()
            assert row == (aid, "allowed", "passive")
        finally:
            await _cleanup(
                hosts=(host,),
                assessment_ids=(aid,) if aid is not None else (),
            )

    run_pg(scenario)


@pytest.mark.integration
def test_worker_can_update_capability_and_state() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            aid, _ = await _create_assessment_row(host)
            async with role_session("app_worker") as worker:
                step_id = (
                    await worker.execute(
                        text(
                            "INSERT INTO execution_steps ("
                            "assessment_id, step_index, tool_id, proposal_hash, "
                            "tool_input, tier, scope_version, updated_at"
                            ") VALUES ("
                            ":a, 1, 'http_fetch', 'hash-2', '{}'::jsonb, 1, 1, now()"
                            ") RETURNING id"
                        ),
                        {"a": aid},
                    )
                ).scalar_one()
                await worker.commit()

            async with role_session("app_worker") as worker:
                await worker.execute(
                    text(
                        "UPDATE execution_steps "
                        "SET state = 'succeeded', "
                        "    achieved_capability = 'passive', "
                        "    execution_status = 'success', "
                        "    gate_decision = 'allowed', "
                        "    updated_at = now() "
                        "WHERE id = :id"
                    ),
                    {"id": step_id},
                )
                await worker.commit()

            async with pg_session() as owner:
                row = (
                    await owner.execute(
                        text(
                            "SELECT state, achieved_capability, execution_status, gate_decision "
                            "FROM execution_steps WHERE id = :id"
                        ),
                        {"id": step_id},
                    )
                ).one()
            assert row == ("succeeded", "passive", "success", "allowed")
        finally:
            await _cleanup(
                hosts=(host,),
                assessment_ids=(aid,) if aid is not None else (),
            )

    run_pg(scenario)


@pytest.mark.integration
def test_worker_cannot_update_ungranted_column() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            aid, _ = await _create_assessment_row(host)
            async with role_session("app_worker") as worker:
                step_id = (
                    await worker.execute(
                        text(
                            "INSERT INTO execution_steps ("
                            "assessment_id, step_index, tool_id, proposal_hash, "
                            "tool_input, tier, scope_version, updated_at"
                            ") VALUES ("
                            ":a, 1, 'http_fetch', 'hash-3', '{}'::jsonb, 1, 1, now()"
                            ") RETURNING id"
                        ),
                        {"a": aid},
                    )
                ).scalar_one()
                await worker.commit()

            async with role_session("app_worker") as worker:
                with pytest.raises(ProgrammingError) as excinfo:
                    await worker.execute(
                        text(
                            "UPDATE execution_steps SET tool_id = 'http_fetch' "
                            "WHERE id = :id"
                        ),
                        {"id": step_id},
                    )
                assert _sqlstate(excinfo.value) == "42501"
                await worker.rollback()
        finally:
            await _cleanup(
                hosts=(host,),
                assessment_ids=(aid,) if aid is not None else (),
            )

    run_pg(scenario)


@pytest.mark.integration
def test_worker_insert_policy_allows_cross_org() -> None:
    host_a = new_host()
    host_b = new_host()

    async def scenario() -> None:
        aid_a: uuid.UUID | None = None
        aid_b: uuid.UUID | None = None
        try:
            aid_a, org_a = await _create_assessment_row(host_a)
            aid_b, org_b = await _create_assessment_row(host_b)
            assert org_a != org_b

            # WITH CHECK (true) により別組織の assessment に対しても INSERT できる
            async with role_session("app_worker") as worker:
                step_a = (
                    await worker.execute(
                        text(
                            "INSERT INTO execution_steps ("
                            "assessment_id, step_index, tool_id, proposal_hash, "
                            "tool_input, tier, scope_version, updated_at"
                            ") VALUES ("
                            ":a, 1, 'http_fetch', 'h-a', '{}'::jsonb, 1, 1, now()"
                            ") RETURNING id"
                        ),
                        {"a": aid_a},
                    )
                ).scalar_one()
                step_b = (
                    await worker.execute(
                        text(
                            "INSERT INTO execution_steps ("
                            "assessment_id, step_index, tool_id, proposal_hash, "
                            "tool_input, tier, scope_version, updated_at"
                            ") VALUES ("
                            ":a, 1, 'http_fetch', 'h-b', '{}'::jsonb, 1, 1, now()"
                            ") RETURNING id"
                        ),
                        {"a": aid_b},
                    )
                ).scalar_one()
                await worker.commit()
            assert step_a != step_b

            # 実在しない assessment_id は FK 違反（23503）でのみ拒否される
            missing_aid = uuid.uuid4()
            async with role_session("app_worker") as worker:
                with pytest.raises(IntegrityError) as excinfo:
                    await worker.execute(
                        text(
                            "INSERT INTO execution_steps ("
                            "assessment_id, step_index, tool_id, proposal_hash, "
                            "tool_input, tier, scope_version, updated_at"
                            ") VALUES ("
                            ":a, 1, 'http_fetch', 'h-miss', '{}'::jsonb, 1, 1, now()"
                            ")"
                        ),
                        {"a": missing_aid},
                    )
                assert _sqlstate(excinfo.value) == "23503"
                await worker.rollback()
        finally:
            aids = tuple(x for x in (aid_a, aid_b) if x is not None)
            await _cleanup(hosts=(host_a, host_b), assessment_ids=aids)

    run_pg(scenario)


# --- 13〜14: create_job での granted_capability 導出 ---


@pytest.mark.integration
def test_create_job_derives_granted_capability() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            aid, org_id = await _create_assessment_row(
                host, mode="validate", autonomy_level="Lv1"
            )
            async with role_session("app_web") as web:
                await set_org_context(web, org_id)
                job = await create_job(
                    web,
                    target_url=f"https://{host}/",
                    scope=build_scope(host),
                    profile="light",
                    organization_id=org_id,
                    assessment_id=aid,
                    commit=False,
                )
                await web.commit()
            assert job.granted_capability == "passive"

            async with pg_session() as owner:
                stored = (
                    await owner.execute(
                        text("SELECT granted_capability FROM scan_jobs WHERE id = :id"),
                        {"id": job.id},
                    )
                ).scalar_one()
            assert stored == "passive"
        finally:
            await _cleanup(
                hosts=(host,),
                assessment_ids=(aid,) if aid is not None else (),
            )

    run_pg(scenario)


@pytest.mark.integration
def test_create_job_without_assessment_is_none() -> None:
    host = new_host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job = await create_job(
                    owner,
                    target_url=f"https://{host}/",
                    scope=build_scope(host),
                    profile="light",
                    assessment_id=None,
                    commit=True,
                )
            assert job.granted_capability == "none"

            async with pg_session() as owner:
                stored = (
                    await owner.execute(
                        text("SELECT granted_capability FROM scan_jobs WHERE id = :id"),
                        {"id": job.id},
                    )
                ).scalar_one()
            assert stored == "none"
        finally:
            await _cleanup(hosts=(host,))

    run_pg(scenario)
