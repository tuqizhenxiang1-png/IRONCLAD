"""Finding evaluation service.

Confirmed 4 条件の機械検証と Finding の永続化。

[10b の制約] candidate.achieved_capability は呼び出し側の「申告値」であり、
実行内容から独立に証明された値ではない。10c で dispatcher / worker の実行経路と
結び付けるまで、条件 3 は申告ベースの判定に留まる。
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.evidence import Evidence
from app.models.execution_step import ExecutionStep
from app.models.finding import Finding, FindingVerdict
from app.models.finding_evidence import FindingEvidence
from app.models.kb_record import KbRecord
from app.models.scan_job import ScanJob
from app.models.tool_registry import ToolRegistry
from app.services.errors import ReevaluationLinkError
from app.services.event_metadata import ALLOWED_METADATA
from app.services.event_service import append_event
from app.services.evidence_service import _canonical_bytes
from app.services.risk_service import Confidence, CvssScore, EnvironmentalRisk

# 条件 3 の比較専用マップ。他の箇所から参照しない。
CAPABILITY_LEVEL: dict[str, int] = {"none": 0, "passive": 1, "active": 2}
_ASSESSMENT_FK = "fk_findings_assessment_id_assessments"
# uq_findings_step_cwe / uq_findings_reeval_cwe の部分 UNIQUE 述語。Migration と同一文字列を保つ。
_DEDUP_PREDICATE = (
    "execution_step_id IS NOT NULL AND cwe_id IS NOT NULL "
    "AND analysis_reevaluation_id IS NULL"
)
_REEVAL_DEDUP_PREDICATE = (
    "analysis_reevaluation_id IS NOT NULL AND cwe_id IS NOT NULL"
)


class ReasonCode(StrEnum):
    OK = "OK"
    EVIDENCE_MISMATCH = "EVIDENCE_MISMATCH"
    EVIDENCE_INTEGRITY = "EVIDENCE_INTEGRITY"
    STEP_UNRESOLVED = "STEP_UNRESOLVED"
    TOOL_UNKNOWN = "TOOL_UNKNOWN"
    GATE_PENDING = "GATE_PENDING"
    GATE_REJECTED = "GATE_REJECTED"
    STATUS_INCOMPLETE = "STATUS_INCOMPLETE"
    CAPABILITY_UNKNOWN = "CAPABILITY_UNKNOWN"
    CAPABILITY_SHORT = "CAPABILITY_SHORT"
    REFERENCE_MISSING = "REFERENCE_MISSING"


class AssessmentNotFound(Exception):
    """Assessment が存在しない、またはセッションから可視でない。"""


class FindingCandidate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assessment_id: uuid.UUID
    title: str = Field(min_length=1)
    description: str
    evidence_ids: list[uuid.UUID] = Field(min_length=1)
    execution_step_id: uuid.UUID
    analysis_reevaluation_id: uuid.UUID | None = None
    cwe_id: str | None = None
    achieved_capability: Literal["none", "passive", "active"] | None
    reference_ids: list[str] = Field(default_factory=list)
    cvss: CvssScore = Field(default_factory=CvssScore)
    environmental_risk: EnvironmentalRisk = Field(default_factory=EnvironmentalRisk)
    confidence: Confidence = Field(default_factory=Confidence)

    @field_validator("title")
    @classmethod
    def _strip_title(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("title must not be blank")
        return value

    @field_validator("evidence_ids")
    @classmethod
    def _unique_evidence(cls, value: list[uuid.UUID]) -> list[uuid.UUID]:
        if len(set(value)) != len(value):
            raise ValueError("evidence_ids must be unique")
        return value


class FindingEvaluation(BaseModel):
    finding_id: uuid.UUID
    verdict: FindingVerdict
    reason_code: ReasonCode
    reference_ids: list[str]
    created: bool = True


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _is_assessment_fk(exc: IntegrityError) -> bool:
    orig = getattr(exc, "orig", None)
    cause = getattr(orig, "__cause__", None)
    sqlstate = (
        getattr(orig, "sqlstate", None)
        or getattr(orig, "pgcode", None)
        or getattr(cause, "sqlstate", None)
    )
    if sqlstate != "23503":
        return False
    constraint = (
        getattr(orig, "constraint_name", None)
        or getattr(cause, "constraint_name", None)
        or getattr(getattr(orig, "diag", None), "constraint_name", None)
    )
    if constraint is not None:
        return constraint == _ASSESSMENT_FK
    return _ASSESSMENT_FK in str(orig)


def _integrity_ok(evidences: list[Evidence]) -> bool:
    for evidence in evidences:
        stored = evidence.content_sha256
        if not stored:
            return False
        try:
            actual = hashlib.sha256(
                _canonical_bytes(evidence.masked_content)
            ).hexdigest()
        except Exception:  # noqa: BLE001 - 非 JSON 互換は完全性破綻として扱う
            return False
        if actual != stored:
            return False
    return True


async def _resolve_fence(session: AsyncSession, job_id: uuid.UUID | None) -> int:
    if job_id is None:
        return 0
    value = await session.scalar(select(ScanJob.fence).where(ScanJob.id == job_id))
    return int(value or 0)


async def _valid_references(session: AsyncSession, refs: list[str]) -> list[str]:
    if not refs:
        return []
    rows = await session.scalars(
        select(KbRecord.target).where(
            KbRecord.layer == "reference",
            KbRecord.target.in_(refs),
        )
    )
    valid = set(rows.all())
    return [ref for ref in refs if ref in valid]


async def _persist(
    session: AsyncSession,
    candidate: FindingCandidate,
    verdict: FindingVerdict,
    reason: ReasonCode,
    reference_ids: list[str],
    linkable_evidence_ids: list[uuid.UUID],
    *,
    actor: str,
    request_id: str | None,
    job_id: uuid.UUID | None,
    fence: int,
    tool_id: str | None,
    resolved_step_id: uuid.UUID | None,
    commit: bool,
) -> FindingEvaluation:
    """判定結果を永続化する。

    重複判定キーは初回解析が (execution_step_id, cwe_id)、再評価が
    (analysis_reevaluation_id, cwe_id)。部分 UNIQUE 述語と一致する
    `index_elements` / `index_where` を明示し、競合しても例外でトランザクションを
    壊さず、同一トランザクション内で既存行を返す。

    契約: append_event は SAVEPOINT 解放後に実行するため、イベント記録が失敗しても
    Finding は SAVEPOINT 外で残る。呼び出し側は commit=False で例外を受けた場合、
    必ず session.rollback() すること。
    """
    if candidate.analysis_reevaluation_id is not None and resolved_step_id is None:
        raise ReevaluationLinkError(
            "analysis_reevaluation_id 指定時は resolved_step_id が必須"
        )

    if candidate.analysis_reevaluation_id is None:
        index_elements = [Finding.execution_step_id, Finding.cwe_id]
        index_where = text(_DEDUP_PREDICATE)
    else:
        index_elements = [Finding.analysis_reevaluation_id, Finding.cwe_id]
        index_where = text(_REEVAL_DEDUP_PREDICATE)

    inserted_id: uuid.UUID | None = None
    existing: tuple[uuid.UUID, str, list[str]] | None = None
    try:
        async with session.begin_nested():
            inserted_id = await session.scalar(
                pg_insert(Finding)
                .values(
                    assessment_id=candidate.assessment_id,
                    execution_step_id=resolved_step_id,
                    analysis_reevaluation_id=candidate.analysis_reevaluation_id,
                    cwe_id=candidate.cwe_id,
                    title=candidate.title,
                    description=candidate.description,
                    verdict=verdict,
                    reference_ids=reference_ids,
                    confidence=candidate.confidence.model_dump(),
                    cvss=candidate.cvss.model_dump(),
                    environmental_risk=candidate.environmental_risk.model_dump(),
                    state="open",
                    updated_at=_now(),
                )
                .on_conflict_do_nothing(
                    index_elements=index_elements,
                    index_where=index_where,
                )
                .returning(Finding.id)
            )
            if inserted_id is None:
                if candidate.analysis_reevaluation_id is None:
                    dup_stmt = select(
                        Finding.id, Finding.verdict, Finding.reference_ids
                    ).where(
                        Finding.execution_step_id == resolved_step_id,
                        Finding.cwe_id == candidate.cwe_id,
                        Finding.analysis_reevaluation_id.is_(None),
                    )
                else:
                    dup_stmt = select(
                        Finding.id, Finding.verdict, Finding.reference_ids
                    ).where(
                        Finding.analysis_reevaluation_id
                        == candidate.analysis_reevaluation_id,
                        Finding.cwe_id == candidate.cwe_id,
                    )
                row = (await session.execute(dup_stmt)).first()
                if row is None:
                    raise RuntimeError(
                        "ON CONFLICT DO NOTHING returned no row and no duplicate"
                    )
                existing = (row[0], row[1], list(row[2]))
            else:
                for index, evidence_id in enumerate(linkable_evidence_ids):
                    session.add(
                        FindingEvidence(
                            finding_id=inserted_id,
                            evidence_id=evidence_id,
                            role="primary" if index == 0 else "supporting",
                        )
                    )
                await session.flush()
    except IntegrityError as exc:
        if _is_assessment_fk(exc):
            raise AssessmentNotFound(str(candidate.assessment_id)) from exc
        raise

    if existing is not None:
        if commit:
            await session.commit()
        return FindingEvaluation(
            finding_id=existing[0],
            verdict=FindingVerdict(existing[1]),
            reason_code=reason,
            reference_ids=existing[2],
            created=False,
        )

    assert inserted_id is not None
    if job_id is not None:
        raw: dict[str, Any] = {
            "finding_id": str(inserted_id),
            "assessment_id": str(candidate.assessment_id),
            "execution_step_id": str(candidate.execution_step_id),
            "tool_id": tool_id,
            "verdict": verdict.value,
            "reason_code": reason.value,
            "evidence_count": len(candidate.evidence_ids),
            "linked_evidence_count": len(linkable_evidence_ids),
            "reference_count": len(reference_ids),
        }
        if candidate.analysis_reevaluation_id is not None:
            raw["analysis_reevaluation_id"] = str(candidate.analysis_reevaluation_id)
        allowed_keys = ALLOWED_METADATA["finding_evaluated"].keys()
        metadata = {
            key: value
            for key, value in raw.items()
            if key in allowed_keys and value is not None
        }
        await append_event(
            session,
            job_id=job_id,
            event_type="finding_evaluated",
            actor=actor,
            fence=fence,
            request_id=request_id,
            metadata=metadata,
        )

    if commit:
        await session.commit()

    return FindingEvaluation(
        finding_id=inserted_id,
        verdict=verdict,
        reason_code=reason,
        reference_ids=reference_ids,
    )


async def evaluate_finding(
    session: AsyncSession,
    *,
    candidate: FindingCandidate,
    actor: str,
    request_id: str | None = None,
    commit: bool = False,
) -> FindingEvaluation:
    """Confirmed 4 条件を機械検証し、判定結果を Finding として永続化する。

    判定不能 (inconclusive) と確定失敗 (potential) は混同しない。
    `app_worker` は `assessments` の SELECT 権限を持たないため、Assessment 不存在は
    `_persist()` 内の FK 違反 (`fk_findings_assessment_id_assessments`) 捕捉で
    `AssessmentNotFound` に変換する。
    """
    evidences = list(
        (
            await session.scalars(
                select(Evidence).where(Evidence.id.in_(candidate.evidence_ids))
            )
        ).all()
    )
    evidence_by_id = {e.id: e for e in evidences}
    linkable = [
        evidence_id
        for evidence_id in candidate.evidence_ids
        if evidence_id in evidence_by_id
        and evidence_by_id[evidence_id].assessment_id == candidate.assessment_id
    ]

    step = await session.scalar(
        select(ExecutionStep).where(ExecutionStep.id == candidate.execution_step_id)
    )

    job_id = (
        step.scan_job_id
        if step is not None
        else (evidences[0].scan_job_id if evidences else None)
    )
    fence = await _resolve_fence(session, job_id)
    tool_id = step.tool_id if step is not None else None

    achieved = step.achieved_capability if step is not None else None
    if achieved is None:
        achieved = candidate.achieved_capability

    reference_ids: list[str] = []
    verdict: FindingVerdict
    reason: ReasonCode

    if step is None or step.assessment_id != candidate.assessment_id:
        verdict, reason = FindingVerdict("inconclusive"), ReasonCode.STEP_UNRESOLVED
    elif len(evidences) != len(candidate.evidence_ids):
        verdict, reason = FindingVerdict("inconclusive"), ReasonCode.EVIDENCE_MISMATCH
    elif any(
        e.assessment_id != candidate.assessment_id or e.scan_job_id != step.scan_job_id
        for e in evidences
    ):
        verdict, reason = FindingVerdict("inconclusive"), ReasonCode.EVIDENCE_MISMATCH
    elif not _integrity_ok(evidences):
        verdict, reason = FindingVerdict("inconclusive"), ReasonCode.EVIDENCE_INTEGRITY
    elif step.gate_decision == "rejected":
        verdict, reason = FindingVerdict("potential"), ReasonCode.GATE_REJECTED
    elif step.gate_decision != "allowed":
        verdict, reason = FindingVerdict("inconclusive"), ReasonCode.GATE_PENDING
    elif step.execution_status != "success":
        verdict, reason = FindingVerdict("inconclusive"), ReasonCode.STATUS_INCOMPLETE
    elif achieved is None:
        verdict, reason = FindingVerdict("inconclusive"), ReasonCode.CAPABILITY_UNKNOWN
    else:
        tool = await session.scalar(
            select(ToolRegistry).where(ToolRegistry.tool_id == step.tool_id)
        )
        if tool is None:
            verdict, reason = FindingVerdict("inconclusive"), ReasonCode.TOOL_UNKNOWN
        elif (
            CAPABILITY_LEVEL[achieved]
            < CAPABILITY_LEVEL[tool.required_validation_capability]
        ):
            verdict, reason = FindingVerdict("potential"), ReasonCode.CAPABILITY_SHORT
        else:
            reference_ids = await _valid_references(session, candidate.reference_ids)
            if not candidate.reference_ids or len(reference_ids) != len(
                candidate.reference_ids
            ):
                verdict, reason = (
                    FindingVerdict("potential"),
                    ReasonCode.REFERENCE_MISSING,
                )
            else:
                verdict, reason = FindingVerdict("confirmed"), ReasonCode.OK

    resolved_step_id = (
        step.id
        if step is not None and step.assessment_id == candidate.assessment_id
        else None
    )
    if candidate.analysis_reevaluation_id is not None and resolved_step_id is None:
        raise ReevaluationLinkError(
            "analysis_reevaluation_id 指定時は resolved_step_id が必須"
        )

    return await _persist(
        session,
        candidate,
        verdict,
        reason,
        reference_ids,
        linkable,
        actor=actor,
        request_id=request_id,
        job_id=job_id,
        fence=fence,
        tool_id=tool_id,
        resolved_step_id=resolved_step_id,
        commit=commit,
    )
