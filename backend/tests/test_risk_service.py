"""risk_service（CVSS v3.1 Base / 公開度 / 確信度）の単体テスト。DB 非依存。"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.services.risk_service import (
    Confidence,
    CvssScore,
    EnvironmentalRisk,
    InvalidVectorError,
    RiskAssessment,
    _confidence_label,
    _severity,
    assess_risk,
    confidence_for,
    cvss_base_score,
    environmental_risk_for,
)


@pytest.mark.parametrize(
    ("vector", "expected_score", "expected_severity"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "high"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "none"),
        ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N", 4.9, "medium"),
    ],
    ids=["9.8-critical", "7.5-high", "6.1-scope-changed", "0.0-none", "4.9-pr-high"],
)
def test_cvss_known_vectors(
    vector: str, expected_score: float, expected_severity: str
) -> None:
    result = cvss_base_score(vector)
    assert result.version == "3.1"
    assert result.vector == vector
    assert result.base_score == expected_score
    assert result.severity == expected_severity


def test_cvss_metric_order_is_irrelevant() -> None:
    reordered = "CVSS:3.1/A:N/I:L/C:L/S:C/UI:R/PR:N/AC:L/AV:N"
    result = cvss_base_score(reordered)
    assert result.base_score == 6.1
    assert result.severity == "medium"


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0.0, "none"),
        (3.9, "low"),
        (4.0, "medium"),
        (6.9, "medium"),
        (7.0, "high"),
        (8.9, "high"),
        (9.0, "critical"),
    ],
)
def test_cvss_severity_boundaries(score: float, expected: str) -> None:
    assert _severity(score) == expected


@pytest.mark.parametrize(
    "bad_vector",
    [
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
        "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P",
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "",
    ],
    ids=[
        "missing_prefix",
        "missing_metric",
        "duplicate_metric",
        "unknown_metric",
        "invalid_av_value",
        "empty_string",
    ],
)
def test_cvss_invalid_vectors_raise(bad_vector: str) -> None:
    with pytest.raises(InvalidVectorError):
        cvss_base_score(bad_vector)


@pytest.mark.parametrize(
    ("allow_localhost", "allow_private", "port_count", "expected_score", "expected_extra"),
    [
        (False, False, 1, 0.0, 0.0),
        (True, False, 1, 1.0, 0.0),
        (False, True, 1, 1.5, 0.0),
        (True, True, 5, 4.5, 2.0),
        (False, False, 20, 2.0, 2.0),
    ],
    ids=[
        "default-1port",
        "localhost-only",
        "private-only",
        "both-5ports",
        "20ports-capped",
    ],
)
def test_environmental_risk_for(
    allow_localhost: bool,
    allow_private: bool,
    port_count: int,
    expected_score: float,
    expected_extra: float,
) -> None:
    res = environmental_risk_for(
        allow_localhost=allow_localhost,
        allow_private=allow_private,
        allowed_port_count=port_count,
    )
    assert res.score == expected_score
    assert res.components["extra_ports"] == expected_extra


@pytest.mark.parametrize(
    ("evidence_count", "execution_status", "achieved_capability", "expected_score", "expected_label"),
    [
        (1, "success", "passive", 0.60, "medium"),
        (3, "success", "active", 1.0, "high"),
        (1, None, None, 0.40, "low"),
        (1, "timeout", "none", 0.40, "low"),
    ],
    ids=[
        "1-success-passive",
        "3-success-active",
        "1-none-none",
        "1-timeout-none",
    ],
)
def test_confidence_for(
    evidence_count: int,
    execution_status: str | None,
    achieved_capability: str | None,
    expected_score: float,
    expected_label: str,
) -> None:
    res = confidence_for(
        evidence_count=evidence_count,
        execution_status=execution_status,
        achieved_capability=achieved_capability,
    )
    assert res.score == expected_score
    assert res.label == expected_label
    assert res.inputs == {
        "evidence_count": evidence_count,
        "execution_status": execution_status,
        "achieved_capability": achieved_capability,
    }


@pytest.mark.parametrize(
    ("score", "expected_label"),
    [
        (0.49, "low"),
        (0.50, "medium"),
        (0.74, "medium"),
        (0.75, "high"),
    ],
)
def test_confidence_label_boundaries(score: float, expected_label: str) -> None:
    assert _confidence_label(score) == expected_label


def test_assess_risk_and_extra_forbid() -> None:
    assessment = assess_risk(
        vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        allow_localhost=True,
        allow_private=False,
        allowed_port_count=3,
        evidence_count=2,
        execution_status="success",
        achieved_capability="active",
    )
    assert isinstance(assessment, RiskAssessment)
    assert assessment.cvss.base_score == 9.8
    assert assessment.cvss.severity == "critical"
    assert assessment.environmental_risk.score == 2.0
    assert assessment.confidence.score == 0.85
    assert assessment.confidence.label == "high"

    with pytest.raises(ValidationError):
        CvssScore(extra_key=1)  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        EnvironmentalRisk(extra_key=1)  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        Confidence(extra_key=1)  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        RiskAssessment(
            cvss=assessment.cvss,
            environmental_risk=assessment.environmental_risk,
            confidence=assessment.confidence,
            extra_key=1,  # type: ignore[call-arg]
        )
