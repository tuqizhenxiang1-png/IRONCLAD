"""Stage 10d-1: approval_service・requeued_at・awaiting_approval Reaper 非回収の統合テスト。"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import text

from app.core.org_context import set_org_context
from app.services.approval_service import (
    ApprovalStateError,
    ApprovalStepNotFoundError,
    approve_step,
    deny_step,
)
from app.services.assessment_service import create_assessment
from app.services.reaper import fail_stale_queued, reap_expired_job
from app.services.scan_job_service import create_job
from tests.conftest import (
    build_scope,
    new_host,
    pg_session,
    purge_host,
    role_session,
    run_pg,
)


async def _setup_awaiting(
    host: str,
    *,
    org_id: uuid.UUID | None = None,
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID]:
    """assessment + awaiting_approval job + awaiting_approval step を構築する。"""
    resolved_org = org_id or uuid.uuid4()
    scope = build_scope(host)
    async with pg_session() as owner:
        assessment = await create_assessment(
            owner,
            organization_id=resolved_org,
            owner_id=uuid.uuid4(),
            target_url=f"https://{host}/",
            mode="monitor",
            autonomy_level="Lv1",
            scope=scope.to_json_dict(),
            budget={"cost": 100},
            commit=False,
        )
        job = await create_job(
            owner,
            target_url=f"https://{host}/",
            scope=scope,
            profile="light",
            organization_id=resolved_org,
            assessment_id=assessment.id,
            commit=False,
        )
        await owner.execute(
            text(
                "UPDATE scan_jobs "
                "SET status = 'awaiting_approval', lease_owner = NULL, "
                "    lease_expires_at = NULL, fence = 1 "
                "WHERE id = :jid"
            ),
            {"jid": job.id},
        )
        step_id = (
            await owner.execute(
                text(
                    "INSERT INTO execution_steps ("
                    "assessment_id, scan_job_id, step_index, tool_id, proposal_hash, "
                    "tool_input, tier, scope_version, state, updated_at, "
                    "gate_decision, gate_reason, tool_version, achieved_capability"
                    ") VALUES ("
                    ":aid, :jid, 1, 'http_fetch', :ph, '{}'::jsonb, 1, 1, "
                    "'awaiting_approval', now(), 'approval_required', "
                    "'approval_required', '1', 'none'"
                    ") RETURNING id"
                ),
                {"aid": assessment.id, "jid": job.id, "ph": "a" * 64},
            )
        ).scalar_one()
        await owner.commit()
    return resolved_org, assessment.id, job.id, step_id


async def _cleanup(host: str, aid: uuid.UUID | None) -> None:
    async with pg_session() as owner:
        if aid is not None:
            await owner.execute(
                text("DELETE FROM evidences WHERE assessment_id = :aid"),
                {"aid": aid},
            )
            await owner.execute(
                text("DELETE FROM execution_steps WHERE assessment_id = :aid"),
                {"aid": aid},
            )
            await owner.commit()
        await purge_host(owner, host)
        if aid is not None:
            await owner.execute(
                text("DELETE FROM assessments WHERE id = :aid"),
                {"aid": aid},
            )
            await owner.commit()


@pytest.mark.integration
def test_approve_step_requeues_job_under_app_web_rls() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            org_id, aid, job_id, step_id = await _setup_awaiting(host)
            async with role_session("app_web") as web:
                await set_org_context(web, org_id)
                res = await approve_step(
                    web,
                    assessment_id=aid,
                    step_id=step_id,
                    actor="user",
                    commit=True,
                )
            assert res.decision == "approved"
            assert res.step_state == "pending"
            assert res.job_status == "queued"

            async with pg_session() as owner:
                step_row = (
                    await owner.execute(
                        text(
                            "SELECT state, gate_decision FROM execution_steps "
                            "WHERE id = :sid"
                        ),
                        {"sid": step_id},
                    )
                ).one()
                job_row = (
                    await owner.execute(
                        text(
                            "SELECT status, requeued_at, lease_owner, lease_expires_at "
                            "FROM scan_jobs WHERE id = :jid"
                        ),
                        {"jid": job_id},
                    )
                ).one()
                ev_meta = (
                    await owner.execute(
                        text(
                            "SELECT metadata FROM scan_job_events "
                            "WHERE job_id = :jid AND event_type = 'approval_decided'"
                        ),
                        {"jid": job_id},
                    )
                ).scalar_one()
            assert step_row == ("pending", "approval_required")
            assert job_row[0] == "queued"
            assert job_row[1] is not None
            assert job_row[2] is None
            assert job_row[3] is None
            assert ev_meta == {
                "execution_step_id": str(step_id),
                "decision": "approved",
            }
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_deny_step_fails_job_with_approval_denied_under_app_web_rls() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            org_id, aid, job_id, step_id = await _setup_awaiting(host)
            async with role_session("app_web") as web:
                await set_org_context(web, org_id)
                res = await deny_step(
                    web,
                    assessment_id=aid,
                    step_id=step_id,
                    actor="user",
                    commit=True,
                )
            assert res.decision == "denied"
            assert res.step_state == "rejected"
            assert res.job_status == "failed"

            async with pg_session() as owner:
                step_row = (
                    await owner.execute(
                        text(
                            "SELECT state, gate_decision, gate_reason, finished_at "
                            "FROM execution_steps WHERE id = :sid"
                        ),
                        {"sid": step_id},
                    )
                ).one()
                job_row = (
                    await owner.execute(
                        text(
                            "SELECT status, error_code, finished_at "
                            "FROM scan_jobs WHERE id = :jid"
                        ),
                        {"jid": job_id},
                    )
                ).one()
                ev_meta = (
                    await owner.execute(
                        text(
                            "SELECT metadata FROM scan_job_events "
                            "WHERE job_id = :jid AND event_type = 'approval_decided'"
                        ),
                        {"jid": job_id},
                    )
                ).scalar_one()
            assert step_row[0] == "rejected"
            assert step_row[1] == "rejected"
            assert step_row[2] == "approval_denied"
            assert step_row[3] is not None
            assert job_row[0] == "failed"
            assert job_row[1] == "APPROVAL_DENIED"
            assert job_row[2] is not None
            assert ev_meta == {
                "execution_step_id": str(step_id),
                "decision": "denied",
                "error_code": "APPROVAL_DENIED",
            }
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_cross_org_app_web_cannot_approve_or_deny() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            org_a, aid, job_id, step_id = await _setup_awaiting(host)
            org_b = uuid.uuid4()
            assert org_a != org_b

            async with role_session("app_web") as web:
                await set_org_context(web, org_b)
                with pytest.raises(ApprovalStepNotFoundError):
                    await approve_step(
                        web, assessment_id=aid, step_id=step_id, commit=False
                    )
                await web.rollback()

            async with role_session("app_web") as web:
                await set_org_context(web, org_b)
                with pytest.raises(ApprovalStepNotFoundError):
                    await deny_step(
                        web, assessment_id=aid, step_id=step_id, commit=False
                    )
                await web.rollback()

            async with pg_session() as owner:
                state = (
                    await owner.execute(
                        text("SELECT state FROM execution_steps WHERE id = :sid"),
                        {"sid": step_id},
                    )
                ).scalar_one()
                status = (
                    await owner.execute(
                        text("SELECT status FROM scan_jobs WHERE id = :jid"),
                        {"jid": job_id},
                    )
                ).scalar_one()
            assert state == "awaiting_approval"
            assert status == "awaiting_approval"
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_double_approve_raises_state_error() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            org_id, aid, _job_id, step_id = await _setup_awaiting(host)
            async with role_session("app_web") as web:
                await set_org_context(web, org_id)
                await approve_step(
                    web, assessment_id=aid, step_id=step_id, commit=True
                )

            async with role_session("app_web") as web:
                await set_org_context(web, org_id)
                with pytest.raises(ApprovalStateError):
                    await approve_step(
                        web, assessment_id=aid, step_id=step_id, commit=False
                    )
                await web.rollback()
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_fail_stale_queued_uses_requeued_at_and_skips_awaiting_approval() -> None:
    """D26 / D27: awaiting_approval は Reaper 対象外、requeued_at が新しければ STALE_QUEUED にならない。"""
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            org_id, aid, job_id, step_id = await _setup_awaiting(host)
            # created_at を 20 分前に戻して awaiting_approval 状態で Reaper を走らせる
            async with pg_session() as owner:
                await owner.execute(
                    text(
                        "UPDATE global_control "
                        "SET stopped = false, stopped_at = NULL, stopped_by = NULL, "
                        "    heartbeat_at = now() WHERE id = 1"
                    )
                )
                await owner.execute(
                    text(
                        "UPDATE scan_jobs "
                        "SET created_at = now() - interval '20 minutes' "
                        "WHERE id = :jid"
                    ),
                    {"jid": job_id},
                )
                await owner.commit()

            async with pg_session() as owner:
                assert await reap_expired_job(owner, target_host=host) is None
                await fail_stale_queued(owner, older_than_seconds=600)
                status = (
                    await owner.execute(
                        text("SELECT status FROM scan_jobs WHERE id = :jid"),
                        {"jid": job_id},
                    )
                ).scalar_one()
            assert status == "awaiting_approval"

            # 承認して queued + requeued_at=now() に戻す → created_at が古くても回収されない
            async with role_session("app_web") as web:
                await set_org_context(web, org_id)
                await approve_step(
                    web, assessment_id=aid, step_id=step_id, commit=True
                )

            async with pg_session() as owner:
                await fail_stale_queued(owner, older_than_seconds=600)
                status = (
                    await owner.execute(
                        text("SELECT status FROM scan_jobs WHERE id = :jid"),
                        {"jid": job_id},
                    )
                ).scalar_one()
            assert status == "queued"

            # requeued_at も 20 分前にすると STALE_QUEUED で回収される
            async with pg_session() as owner:
                await owner.execute(
                    text(
                        "UPDATE scan_jobs "
                        "SET requeued_at = now() - interval '20 minutes' "
                        "WHERE id = :jid"
                    ),
                    {"jid": job_id},
                )
                await owner.commit()

            async with pg_session() as owner:
                await fail_stale_queued(owner, older_than_seconds=600)
                row = (
                    await owner.execute(
                        text("SELECT status, error_code FROM scan_jobs WHERE id = :jid"),
                        {"jid": job_id},
                    )
                ).one()
            assert row == ("failed", "STALE_QUEUED")
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)
