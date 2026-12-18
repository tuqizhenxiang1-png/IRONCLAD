"""決定論的なリスク採点。I/O も DB も持たない。

[注意] environmental_risk は「対象の公開度」を表す独自スコアであり、
CVSS の Environmental メトリクスではない。
"""

from __future__ import annotations

import math
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

CVSS_PREFIX = "CVSS:3.1/"
# 候補がベクタを持たない、または不正なときのフォールバック。
DEFAULT_CVSS_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

SeverityLabel = Literal["none", "low", "medium", "high", "critical"]
ConfidenceLabel = Literal["low", "medium", "high"]


class InvalidVectorError(ValueError):
    """CVSS ベクタ文字列が規格に合わない。"""


class CvssScore(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: str = "3.1"
    vector: str = ""
    base_score: float = 0.0
    severity: SeverityLabel = "none"


class EnvironmentalRisk(BaseModel):
    model_config = ConfigDict(extra="forbid")

    score: float = 0.0
    components: dict[str, float] = Field(default_factory=dict)


class Confidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    score: float = 0.0
    label: ConfidenceLabel = "low"
    inputs: dict[str, Any] = Field(default_factory=dict)


class RiskAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cvss: CvssScore
    environmental_risk: EnvironmentalRisk
    confidence: Confidence


def _roundup(value: float) -> float:
    integer = int(round(value * 100000))
    if integer % 10000 == 0:
        return integer / 100000.0
    return (math.floor(integer / 10000) + 1) / 10.0


def _parse(vector: str) -> dict[str, str]:
    if not vector.startswith(CVSS_PREFIX):
        raise InvalidVectorError("vector must start with CVSS:3.1/")
    metrics: dict[str, str] = {}
    for part in vector[len(CVSS_PREFIX) :].split("/"):
        if not part or ":" not in part:
            raise InvalidVectorError(f"malformed metric: {part!r}")
        key, _, value = part.partition(":")
        if key in metrics:
            raise InvalidVectorError(f"duplicate metric: {key}")
        metrics[key] = value
    missing = set(_REQUIRED) - set(metrics)
    unknown = set(metrics) - set(_REQUIRED)
    if missing or unknown:
        raise InvalidVectorError(f"missing={sorted(missing)} unknown={sorted(unknown)}")
    return metrics


def _severity(score: float) -> SeverityLabel:
    if score == 0.0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def _confidence_label(score: float) -> ConfidenceLabel:
    if score >= 0.75:
        return "high"
    if score >= 0.50:
        return "medium"
    return "low"


def cvss_base_score(vector: str) -> CvssScore:
    metrics = _parse(vector)
    for key, table in (("AV", _AV), ("AC", _AC), ("UI", _UI)):
        if metrics[key] not in table:
            raise InvalidVectorError(f"bad {key}: {metrics[key]}")
    if metrics["S"] not in ("U", "C"):
        raise InvalidVectorError(f"bad S: {metrics['S']}")
    for key in ("C", "I", "A"):
        if metrics[key] not in _CIA:
            raise InvalidVectorError(f"bad {key}: {metrics[key]}")
    changed = metrics["S"] == "C"
    pr_table = _PR_CHANGED if changed else _PR_UNCHANGED
    if metrics["PR"] not in pr_table:
        raise InvalidVectorError(f"bad PR: {metrics['PR']}")

    iss = 1.0 - (
        (1.0 - _CIA[metrics["C"]])
        * (1.0 - _CIA[metrics["I"]])
        * (1.0 - _CIA[metrics["A"]])
    )
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = (
        8.22
        * _AV[metrics["AV"]]
        * _AC[metrics["AC"]]
        * pr_table[metrics["PR"]]
        * _UI[metrics["UI"]]
    )
    if impact <= 0:
        score = 0.0
    elif changed:
        score = _roundup(min(1.08 * (impact + exploitability), 10.0))
    else:
        score = _roundup(min(impact + exploitability, 10.0))
    return CvssScore(vector=vector, base_score=score, severity=_severity(score))


def environmental_risk_for(
    *,
    allow_localhost: bool,
    allow_private: bool,
    allowed_port_count: int,
) -> EnvironmentalRisk:
    components = {
        "allow_localhost": 1.0 if allow_localhost else 0.0,
        "allow_private": 1.5 if allow_private else 0.0,
        "extra_ports": min(max(allowed_port_count - 1, 0) * 0.5, 2.0),
    }
    score = round(min(sum(components.values()), 10.0), 1)
    return EnvironmentalRisk(score=score, components=components)


def confidence_for(
    *,
    evidence_count: int,
    execution_status: str | None,
    achieved_capability: str | None,
) -> Confidence:
    base = 0.75 if evidence_count >= 3 else (0.60 if evidence_count == 2 else 0.40)
    status_bonus = {"success": 0.15, "partial": 0.05}.get(execution_status or "", 0.0)
    capability_bonus = {"active": 0.10, "passive": 0.05}.get(
        achieved_capability or "", 0.0
    )
    score = round(min(max(base + status_bonus + capability_bonus, 0.0), 1.0), 2)
    return Confidence(
        score=score,
        label=_confidence_label(score),
        inputs={
            "evidence_count": evidence_count,
            "execution_status": execution_status,
            "achieved_capability": achieved_capability,
        },
    )


def assess_risk(
    *,
    vector: str,
    allow_localhost: bool,
    allow_private: bool,
    allowed_port_count: int,
    evidence_count: int,
    execution_status: str | None,
    achieved_capability: str | None,
) -> RiskAssessment:
    return RiskAssessment(
        cvss=cvss_base_score(vector),
        environmental_risk=environmental_risk_for(
            allow_localhost=allow_localhost,
            allow_private=allow_private,
            allowed_port_count=allowed_port_count,
        ),
        confidence=confidence_for(
            evidence_count=evidence_count,
            execution_status=execution_status,
            achieved_capability=achieved_capability,
        ),
    )
