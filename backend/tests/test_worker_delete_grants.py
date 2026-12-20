"""app_worker の DELETE 権限。PostgreSQL 実接続が必要。"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import text

from app.models.assessment import Assessment
from app.models.evidence import Evidence
from app.models.execution_step import ExecutionStep
from app.models.finding import Finding
from app.models.finding_evidence import FindingEvidence
from app.models.scan_host_quarantine import ScanHostQuarantine
from app.services.scan_job_service import create_job
from tests.conftest import (
    build_scope,
    new_host,
    pg_session,
    purge_host,
    role_session,
    run_pg,
)


async def _job_with_quarantine(session, host: str):
    """削除対象として、ジョブ 1 件と隔離 1 件を作る。"""
    job = await create_job(
        session,
        target_url=f"https://{host}/",
        scope=build_scope(host),
        profile="light",
        commit=False,
    )
    session.add(
        ScanHostQuarantine(target_host=host, job_id=job.id, reason="LEASE_EXPIRED")
    )
    await session.flush()
    return job


_TOOL_SQL = text(
    "insert into tool_registry"
    " (tool_id, name, version, operation_tier, input_schema, output_schema,"
    "  timeout_ms, retry_max, idempotent, resource_limits)"
    " values (:tool_id,'test','1',0,'{}'::jsonb,'{}'::jsonb,1000,0,true,'{}'::jsonb)"
)


async def _job_with_graph(session, host: str):
    """全依存行を持つジョブを作る。特権接続の purge 検証専用。"""
    tool_id = f"test.tool.{uuid.uuid4().hex[:8]}"
    await session.execute(_TOOL_SQL, {"tool_id": tool_id})
    assessment = Assessment(
        organization_id=uuid.uuid4(),
        owner_id=uuid.uuid4(),
        target_url=f"https://{host}/",
        mode="monitor",
        autonomy_level="Lv0",
        scope={},
        budget={},
        updated_at=datetime.now(UTC),
    )
    session.add(assessment)
    await session.flush()

    job = await create_job(
        session,
        target_url=f"https://{host}/",
        scope=build_scope(host),
        profile="light",
        commit=False,
    )
    session.add(
        ScanHostQuarantine(target_host=host, job_id=job.id, reason="LEASE_EXPIRED")
    )
    step = ExecutionStep(
        assessment_id=assessment.id,
        scan_job_id=job.id,
        step_index=1,
        tool_id=tool_id,
        proposal_hash="proposal",
        tool_input={},
        tier=0,
        scope_version=1,
        updated_at=datetime.now(UTC),
    )
    session.add(step)
    await session.flush()
    evidence = Evidence(
        assessment_id=assessment.id,
        execution_step_id=step.id,
        scan_job_id=job.id,
        kind="response",
        source="http",
        masked_content={},
        content_sha256="0" * 64,
        observed_at=datetime.now(UTC),
    )
    session.add(evidence)
    await session.flush()
    finding = Finding(
        assessment_id=assessment.id,
        title="t",
        description="d",
        verdict="potential",
        confidence={},
        cvss={},
        environmental_risk={},
        updated_at=datetime.now(UTC),
        reference_ids=[str(evidence.id)],
    )
    session.add(finding)
    await session.flush()
    session.add(
        FindingEvidence(finding_id=finding.id, evidence_id=evidence.id, role="primary")
    )
    await session.flush()
    return job.id, assessment.id, finding.id, tool_id


async def _drop_graph(session, assessment_id, tool_id) -> None:
    """purge_host の対象外（assessments / findings / tool_registry）を片付ける。

    assessment 配下の findings は step 紐づき可否を問わず全削除する（グラフ後片付けのため）。
    """
    await session.execute(
        text(
            "delete from finding_evidences where finding_id in"
            " (select id from findings where assessment_id = :a)"
        ),
        {"a": assessment_id},
    )
    await session.execute(
        text("delete from findings where assessment_id = :a"), {"a": assessment_id}
    )
    await session.execute(
        text("delete from evidences where assessment_id = :a"), {"a": assessment_id}
    )
    await session.execute(
        text("delete from execution_steps where assessment_id = :a"),
        {"a": assessment_id},
    )
    await session.execute(
        text("delete from assessments where id = :a"), {"a": assessment_id}
    )
    await session.execute(
        text("delete from tool_registry where tool_id = :t"), {"t": tool_id}
    )


@pytest.mark.integration
def test_worker_can_delete_each_table() -> None:
    host = new_host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job = await _job_with_quarantine(owner, host)
                await owner.commit()

            async with role_session("app_worker") as worker:
                await worker.execute(
                    text("delete from scan_job_events where job_id = :i"), {"i": job.id}
                )
                await worker.execute(
                    text("delete from scan_host_quarantines where job_id = :i"),
                    {"i": job.id},
                )
                await worker.execute(
                    text("delete from scan_jobs where id = :i"), {"i": job.id}
                )
                await worker.commit()

            async with pg_session() as owner:
                remaining = (
                    await owner.execute(
                        text("select count(*) from scan_jobs where id = :i"),
                        {"i": job.id},
                    )
                ).scalar_one()
                assert remaining == 0
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_can_purge_with_subquery() -> None:
    """purge の実文と同じ形（job_id を副問い合わせで引く）が通ること。"""
    host = new_host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                await _job_with_quarantine(owner, host)
                await owner.commit()

            async with role_session("app_worker") as worker:
                for statement in (
                    "delete from scan_job_events where job_id in "
                    "(select id from scan_jobs where target_host = :h)",
                    "delete from scan_host_quarantines where job_id in "
                    "(select id from scan_jobs where target_host = :h)",
                    "delete from scan_jobs where target_host = :h",
                ):
                    await worker.execute(text(statement), {"h": host})
                await worker.commit()

            async with pg_session() as owner:
                remaining = (
                    await owner.execute(
                        text("select count(*) from scan_jobs where target_host = :h"),
                        {"h": host},
                    )
                ).scalar_one()
                assert remaining == 0
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_delete_is_limited_to_its_own_rows() -> None:
    """DELETE 自体は全件可能。条件を絞れば他ホストは残ること。"""
    keep_host = new_host()
    drop_host = new_host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                await _job_with_quarantine(owner, keep_host)
                await _job_with_quarantine(owner, drop_host)
                await owner.commit()

            async with role_session("app_worker") as worker:
                for statement in (
                    "delete from scan_job_events where job_id in "
                    "(select id from scan_jobs where target_host = :h)",
                    "delete from scan_host_quarantines where job_id in "
                    "(select id from scan_jobs where target_host = :h)",
                    "delete from scan_jobs where target_host = :h",
                ):
                    await worker.execute(text(statement), {"h": drop_host})
                await worker.commit()

            async with pg_session() as owner:
                kept = (
                    await owner.execute(
                        text("select count(*) from scan_jobs where target_host = :h"),
                        {"h": keep_host},
                    )
                ).scalar_one()
                assert kept == 1
                dropped = (
                    await owner.execute(
                        text("select count(*) from scan_jobs where target_host = :h"),
                        {"h": drop_host},
                    )
                ).scalar_one()
                assert dropped == 0
        finally:
            async with pg_session() as owner:
                await purge_host(owner, keep_host)
                await purge_host(owner, drop_host)

    run_pg(scenario)


@pytest.mark.integration
@pytest.mark.parametrize("role", ["app_web", "app_readonly"])
def test_other_roles_cannot_delete(role: str) -> None:
    host = new_host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job = await _job_with_quarantine(owner, host)
                await owner.commit()

            async with role_session(role) as session:
                with pytest.raises(Exception, match="permission denied"):
                    await session.execute(
                        text("delete from scan_jobs where id = :i"), {"i": job.id}
                    )
                await session.rollback()
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_purge_host_removes_dependent_rows_only() -> None:
    """特権接続で6段の順序が成立し、対象外の行が残ることを確認する。"""
    host = new_host()
    keep = new_host()

    async def scenario() -> None:
        target = keep_graph = other_assessment_id = None
        try:
            async with pg_session() as owner:
                target = await _job_with_graph(owner, host)
                keep_graph = await _job_with_graph(owner, keep)
                job_id, target_assessment_id, target_finding_id, _ = target

                # 対象外 assessment の finding から、対象 evidence を参照させる
                other = Assessment(
                    organization_id=uuid.uuid4(),
                    owner_id=uuid.uuid4(),
                    target_url="https://elsewhere.example.com/",
                    mode="monitor",
                    autonomy_level="Lv0",
                    scope={},
                    budget={},
                    updated_at=datetime.now(UTC),
                )
                owner.add(other)
                await owner.flush()
                target_evidence_id = (
                    await owner.execute(
                        text("select id from evidences where scan_job_id = :i"),
                        {"i": job_id},
                    )
                ).scalar_one()
                foreign = Finding(
                    assessment_id=other.id,
                    title="foreign",
                    description="d",
                    verdict="potential",
                    confidence={},
                    cvss={},
                    environmental_risk={},
                    updated_at=datetime.now(UTC),
                    reference_ids=[str(target_evidence_id)],
                )
                owner.add(foreign)
                await owner.flush()
                owner.add(
                    FindingEvidence(
                        finding_id=foreign.id,
                        evidence_id=target_evidence_id,
                        role="primary",
                    )
                )
                await owner.commit()
                foreign_id, other_assessment_id = foreign.id, other.id

            async with pg_session() as owner:
                await purge_host(owner, host)

            async with pg_session() as owner:
                async def count(sql: str, params: dict) -> int:
                    return (
                        await owner.execute(text(sql), params)
                    ).scalar_one()

                assert await count(
                    "select count(*) from scan_jobs where target_host = :h", {"h": host}
                ) == 0
                assert await count(
                    "select count(*) from scan_job_events where job_id = :i",
                    {"i": job_id},
                ) == 0
                assert await count(
                    "select count(*) from scan_host_quarantines where target_host = :h",
                    {"h": host},
                ) == 0
                assert await count(
                    "select count(*) from execution_steps where scan_job_id = :i",
                    {"i": job_id},
                ) == 0
                assert await count(
                    "select count(*) from evidences where scan_job_id = :i",
                    {"i": job_id},
                ) == 0
                assert await count(
                    "select count(*) from finding_evidences where finding_id = :i",
                    {"i": target_finding_id},
                ) == 0

                # 対象外は残る
                keep_job_id, keep_assessment_id, keep_finding_id, _ = keep_graph
                assert await count(
                    "select count(*) from scan_jobs where id = :i", {"i": keep_job_id}
                ) == 1
                assert await count(
                    "select count(*) from execution_steps where scan_job_id = :i",
                    {"i": keep_job_id},
                ) == 1
                assert await count(
                    "select count(*) from evidences where scan_job_id = :i",
                    {"i": keep_job_id},
                ) == 1
                assert await count(
                    "select count(*) from finding_evidences where finding_id = :i",
                    {"i": keep_finding_id},
                ) == 1
                # 対象外 assessment の finding は残り、紐付けだけ消える
                assert await count(
                    "select count(*) from findings where id = :i", {"i": foreign_id}
                ) == 1
                assert await count(
                    "select count(*) from finding_evidences where finding_id = :i",
                    {"i": foreign_id},
                ) == 0
                assert await count(
                    "select count(*) from findings where id = :i and reference_ids <> '{}'",
                    {"i": foreign_id},
                ) == 1
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)
                await purge_host(owner, keep)
                for graph in (target, keep_graph):
                    if graph is not None:
                        await _drop_graph(owner, graph[1], graph[3])
                if other_assessment_id is not None:
                    await owner.execute(
                        text("delete from findings where assessment_id = :a"),
                        {"a": other_assessment_id},
                    )
                    await owner.execute(
                        text("delete from assessments where id = :a"),
                        {"a": other_assessment_id},
                    )
                await owner.commit()

    run_pg(scenario)
