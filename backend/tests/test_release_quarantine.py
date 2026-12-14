"""隔離解除のテスト。実 DB 前提。"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import pytest
from sqlalchemy import select, text

from app.models.scan_host_quarantine import QuarantineReason
from app.models.scan_job import ScanJobEvent
from app.services import quarantine as quarantine_module
from app.services.errors import HostNotQuarantinedError, InvalidReleaseInputError
from app.services.quarantine import (
    MAX_OPERATOR_ID_LENGTH,
    inspect_host,
    list_quarantines,
    release_host,
)
from app.worker.release_quarantine import _parser, _validate_args
from app.services.scan_job_service import claim_next_job
from tests.conftest import create_queued_job, pg_session, purge_host, role_session, run_pg

WORKER = "worker-1"


async def _quarantined(session: Any) -> tuple[str, uuid.UUID]:
    host = f"q{uuid.uuid4().hex[:8]}.example.com"
    job = await create_queued_job(session, host=host)
    await session.execute(
        text("UPDATE scan_jobs SET fence = 1 WHERE id = :j"),
        {"j": job.id},
    )
    await session.execute(
        text(
            "INSERT INTO scan_host_quarantines (target_host, job_id, reason) "
            "VALUES (:h, :j, :r)"
        ),
        {"h": host, "j": job.id, "r": QuarantineReason.LEASE_EXPIRED.value},
    )
    await session.commit()
    return host, job.id


@pytest.mark.integration
def test_release_removes_row_and_records_event() -> None:
    async def scenario() -> None:
        host: str | None = None
        try:
            async with pg_session() as owner:
                host, job_id = await _quarantined(owner)

            async with role_session("app_worker") as worker:
                returned = await release_host(
                    worker,
                    target_host=host,
                    release_reason="worker stopped",
                    operator_id="ops-1",
                )
                assert returned == job_id
                remaining = (
                    await worker.execute(
                        text(
                            "SELECT count(*) FROM scan_host_quarantines WHERE target_host = :h"
                        ),
                        {"h": host},
                    )
                ).scalar_one()
                assert remaining == 0
                await worker.commit()

            async with pg_session() as owner:
                event = (
                    await owner.execute(
                        select(ScanJobEvent).where(
                            ScanJobEvent.job_id == job_id,
                            ScanJobEvent.event_type == "host_quarantine_released",
                        )
                    )
                ).scalar_one()
                assert event.actor == "operator"
                assert event.event_metadata["operator_id"] == "ops-1"
                assert event.event_metadata["target_host"] == host
                assert event.fence == 1
        finally:
            if host is not None:
                async with pg_session() as owner:
                    await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_release_normalizes_port_and_case() -> None:
    async def scenario() -> None:
        host: str | None = None
        try:
            async with pg_session() as owner:
                host, _ = await _quarantined(owner)

            async with role_session("app_worker") as worker:
                await release_host(
                    worker,
                    target_host=f"{host.upper()}:8443",
                    release_reason="r",
                    operator_id="ops-1",
                )
                await worker.commit()

            async with pg_session() as owner:
                assert (
                    await owner.execute(
                        text(
                            "SELECT count(*) FROM scan_host_quarantines WHERE target_host = :h"
                        ),
                        {"h": host},
                    )
                ).scalar_one() == 0
        finally:
            if host is not None:
                async with pg_session() as owner:
                    await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_release_unknown_host_raises() -> None:
    async def scenario() -> None:
        async with role_session("app_worker") as worker:
            with pytest.raises(HostNotQuarantinedError):
                await release_host(
                    worker,
                    target_host=f"n{uuid.uuid4().hex[:8]}.example.com",
                    release_reason="r",
                    operator_id="ops-1",
                )

    run_pg(scenario)


@pytest.mark.integration
def test_release_twice_raises_second_time() -> None:
    async def scenario() -> None:
        host: str | None = None
        try:
            async with pg_session() as owner:
                host, _ = await _quarantined(owner)

            async with role_session("app_worker") as worker:
                await release_host(
                    worker, target_host=host, release_reason="r", operator_id="ops-1"
                )
                await worker.commit()

            async with role_session("app_worker") as worker2:
                with pytest.raises(HostNotQuarantinedError):
                    await release_host(
                        worker2,
                        target_host=host,
                        release_reason="r",
                        operator_id="ops-1",
                    )
        finally:
            if host is not None:
                async with pg_session() as owner:
                    await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_queued_job_becomes_claimable_after_release() -> None:
    async def scenario() -> None:
        host: str | None = None
        try:
            async with pg_session() as owner:
                host, _ = await _quarantined(owner)
                assert (
                    await claim_next_job(
                        owner, worker_id=WORKER, target_host=host, commit=False
                    )
                    is None
                )
                await owner.commit()

            async with role_session("app_worker") as worker:
                await release_host(
                    worker, target_host=host, release_reason="r", operator_id="ops-1"
                )
                await worker.commit()

            async with pg_session() as owner:
                claimed = await claim_next_job(
                    owner, worker_id=WORKER, target_host=host, commit=False
                )
                assert claimed is not None
                assert claimed.status == "validating"
                await owner.rollback()
        finally:
            if host is not None:
                async with pg_session() as owner:
                    await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_event_failure_rolls_back_release() -> None:
    async def scenario() -> None:
        host: str | None = None
        try:
            async with pg_session() as owner:
                host, _ = await _quarantined(owner)

            async def boom(*_: object, **__: object) -> None:
                raise RuntimeError("event failed")

            async with role_session("app_worker") as worker:
                original = quarantine_module.append_event
                quarantine_module.append_event = boom  # type: ignore[assignment]
                try:
                    with pytest.raises(RuntimeError):
                        await release_host(
                            worker,
                            target_host=host,
                            release_reason="r",
                            operator_id="ops-1",
                        )
                finally:
                    quarantine_module.append_event = original  # type: ignore[assignment]

            async with pg_session() as owner:
                assert (
                    await owner.execute(
                        text(
                            "SELECT count(*) FROM scan_host_quarantines WHERE target_host = :h"
                        ),
                        {"h": host},
                    )
                ).scalar_one() == 1
        finally:
            if host is not None:
                async with pg_session() as owner:
                    await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_web_cannot_release() -> None:
    async def scenario() -> None:
        host: str | None = None
        try:
            async with pg_session() as owner:
                host, _ = await _quarantined(owner)

            async with role_session("app_web") as web:
                with pytest.raises(Exception, match="permission denied"):
                    await release_host(
                        web, target_host=host, release_reason="r", operator_id="ops-1"
                    )
        finally:
            if host is not None:
                async with pg_session() as owner:
                    await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_concurrent_release_is_serialized() -> None:
    async def scenario() -> None:
        host: str | None = None
        try:
            async with pg_session() as owner:
                host, _ = await _quarantined(owner)

            barrier = asyncio.Barrier(2)

            async def attempt() -> str:
                async with role_session("app_worker") as worker:
                    await barrier.wait()
                    try:
                        await release_host(
                            worker,
                            target_host=host,
                            release_reason="r",
                            operator_id="ops-1",
                        )
                        await worker.commit()
                        return "ok"
                    except HostNotQuarantinedError:
                        return "gone"

            assert sorted(await asyncio.gather(attempt(), attempt())) == ["gone", "ok"]
        finally:
            if host is not None:
                async with pg_session() as owner:
                    await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_reason_is_required() -> None:
    async def scenario() -> None:
        async with role_session("app_worker") as worker:
            with pytest.raises(InvalidReleaseInputError):
                await release_host(
                    worker,
                    target_host="a.example.com",
                    release_reason="  ",
                    operator_id="o",
                )

    run_pg(scenario)


@pytest.mark.integration
def test_operator_id_is_required() -> None:
    async def scenario() -> None:
        async with role_session("app_worker") as worker:
            with pytest.raises(InvalidReleaseInputError):
                await release_host(
                    worker,
                    target_host="a.example.com",
                    release_reason="r",
                    operator_id="",
                )

    run_pg(scenario)


@pytest.mark.integration
def test_operator_id_accepts_upper_and_symbols() -> None:
    async def scenario() -> None:
        host: str | None = None
        try:
            async with pg_session() as owner:
                host, job_id = await _quarantined(owner)

            async with role_session("app_worker") as worker:
                await release_host(
                    worker,
                    target_host=host,
                    release_reason="r",
                    operator_id="  Ops.Team-1@example  ",
                )
                await worker.commit()

            async with pg_session() as owner:
                event = (
                    await owner.execute(
                        select(ScanJobEvent).where(
                            ScanJobEvent.job_id == job_id,
                            ScanJobEvent.event_type == "host_quarantine_released",
                        )
                    )
                ).scalar_one()
                assert event.event_metadata["operator_id"] == "Ops.Team-1@example"
        finally:
            if host is not None:
                async with pg_session() as owner:
                    await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_operator_id_rejects_invalid_values() -> None:
    invalid = (
        "   ",
        "ops 1",
        "運用者",
        "ops/1",
        "a" * (MAX_OPERATOR_ID_LENGTH + 1),
    )

    async def scenario() -> None:
        async with role_session("app_worker") as worker:
            for value in invalid:
                with pytest.raises(InvalidReleaseInputError):
                    await release_host(
                        worker,
                        target_host="a.example.com",
                        release_reason="r",
                        operator_id=value,
                    )

    run_pg(scenario)


@pytest.mark.integration
def test_inspect_reports_job_state() -> None:
    async def scenario() -> None:
        host: str | None = None
        try:
            async with pg_session() as owner:
                host, job_id = await _quarantined(owner)
                await owner.execute(
                    text(
                        "UPDATE scan_jobs SET status = 'running', lease_owner = 'w1', "
                        "lease_expires_at = now() + interval '60 seconds' WHERE id = :id"
                    ),
                    {"id": job_id},
                )
                await owner.commit()

            async with role_session("app_worker") as worker:
                info = await inspect_host(worker, target_host=host)
                assert info.status == "running"
                assert info.lease_owner == "w1"
                assert info.lease_active is True
                await worker.rollback()
        finally:
            if host is not None:
                async with pg_session() as owner:
                    await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_inspect_reports_no_active_lease() -> None:
    async def scenario() -> None:
        host: str | None = None
        try:
            async with pg_session() as owner:
                host, _ = await _quarantined(owner)

            async with role_session("app_worker") as worker:
                info = await inspect_host(worker, target_host=host)
                assert info.status == "queued"
                assert info.lease_owner is None
                assert info.lease_active is False
                await worker.rollback()
        finally:
            if host is not None:
                async with pg_session() as owner:
                    await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_inspect_unknown_host_raises() -> None:
    async def scenario() -> None:
        async with role_session("app_worker") as worker:
            with pytest.raises(HostNotQuarantinedError):
                await inspect_host(
                    worker, target_host=f"i{uuid.uuid4().hex[:8]}.example.com"
                )

    run_pg(scenario)


@pytest.mark.integration
def test_inspect_does_not_release() -> None:
    async def scenario() -> None:
        host: str | None = None
        try:
            async with pg_session() as owner:
                host, job_id = await _quarantined(owner)

            async with role_session("app_worker") as worker:
                await inspect_host(worker, target_host=host)
                await worker.rollback()

            async with pg_session() as owner:
                assert (
                    await owner.execute(
                        text(
                            "SELECT count(*) FROM scan_host_quarantines WHERE target_host = :h"
                        ),
                        {"h": host},
                    )
                ).scalar_one() == 1
                assert (
                    await owner.execute(
                        text("SELECT count(*) FROM scan_job_events WHERE job_id = :j"),
                        {"j": job_id},
                    )
                ).scalar_one() == 1
        finally:
            if host is not None:
                async with pg_session() as owner:
                    await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_list_quarantines_includes_host() -> None:
    async def scenario() -> None:
        host: str | None = None
        try:
            async with pg_session() as owner:
                host, _ = await _quarantined(owner)

            async with role_session("app_readonly") as readonly:
                rows = await list_quarantines(readonly, limit=200)
                hosts = [row[0] for row in rows]
                assert host in hosts
                await readonly.rollback()
        finally:
            if host is not None:
                async with pg_session() as owner:
                    await purge_host(owner, host)

    run_pg(scenario)


def test_validate_args_allows_list_without_host() -> None:
    _validate_args(_parser().parse_args(["--list"]))


def test_validate_args_dry_run_needs_only_host() -> None:
    _validate_args(_parser().parse_args(["--host", "a.example.com", "--dry-run"]))


def test_validate_args_requires_reason_and_operator() -> None:
    with pytest.raises(ValueError):
        _validate_args(_parser().parse_args(["--host", "a.example.com"]))
    with pytest.raises(ValueError):
        _validate_args(
            _parser().parse_args(["--host", "a.example.com", "--reason", "r"])
        )


def test_validate_args_rejects_bad_limit() -> None:
    with pytest.raises(ValueError):
        _validate_args(_parser().parse_args(["--list", "--limit", "0"]))
    with pytest.raises(ValueError):
        _validate_args(_parser().parse_args(["--list", "--limit", "999"]))
