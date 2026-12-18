"""app.ai 契約と決定論的スタブ（DeterministicMockAI 等）の単体テスト。DB 非依存。"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from pydantic import ValidationError

from app.ai import (
    MAX_FINDINGS,
    AnalysisClient,
    AnalysisRequest,
    DeterministicMockAI,
    FailingMockAI,
    InvalidOutputMockAI,
    ProposedFinding,
)
from app.services.risk_service import DEFAULT_CVSS_VECTOR


def _req(**over: Any) -> AnalysisRequest:
    base: dict[str, Any] = {
        "url": "https://example.test/",
        "method": "GET",
        "status_code": 200,
        "allowed_ports": (443,),
    }
    base.update(over)
    return AnalysisRequest(**base)


def test_server_rule() -> None:
    req = _req(response_headers={"server": ["nginx/1.25.0"]})
    res = asyncio.run(DeterministicMockAI().analyze(req))
    assert len(res.findings) == 1
    assert res.findings[0].cwe_id == "CWE-200"
    assert res.findings[0].cvss_vector == DEFAULT_CVSS_VECTOR


def test_powered_by_rule() -> None:
    req = _req(response_headers={"x-powered-by": ["Express"]})
    res = asyncio.run(DeterministicMockAI().analyze(req))
    assert len(res.findings) == 1
    assert res.findings[0].cwe_id == "CWE-16"
    assert res.findings[0].cvss_vector == DEFAULT_CVSS_VECTOR


def test_csp_rule() -> None:
    req = _req(body_excerpt='<form><INPUT name="q"></form>')
    res = asyncio.run(DeterministicMockAI().analyze(req))
    assert len(res.findings) == 1
    assert res.findings[0].cwe_id == "CWE-79"
    assert res.findings[0].cvss_vector == DEFAULT_CVSS_VECTOR


def test_header_lookup_is_case_insensitive() -> None:
    req = _req(
        response_headers={
            "Server": ["Apache/2.4"],
            "X-Powered-By": ["PHP/8.3"],
        }
    )
    res = asyncio.run(DeterministicMockAI().analyze(req))
    assert [f.cwe_id for f in res.findings] == ["CWE-16", "CWE-200"]


def test_csp_present_suppresses_rule() -> None:
    req = _req(
        response_headers={"Content-Security-Policy": ["default-src 'self'"]},
        body_excerpt='<input type="text" name="q">',
    )
    res = asyncio.run(DeterministicMockAI().analyze(req))
    assert res.findings == []


def test_all_rules_together_sorted_by_cwe() -> None:
    req = _req(
        response_headers={
            "Server": ["nginx"],
            "X-Powered-By": ["Express"],
        },
        body_excerpt='<input type="text">',
    )
    res = asyncio.run(DeterministicMockAI().analyze(req))
    assert [f.cwe_id for f in res.findings] == ["CWE-16", "CWE-200", "CWE-79"]


def test_no_match_returns_empty() -> None:
    req = _req(
        response_headers={"content-type": ["text/plain"]},
        body_excerpt="ok",
    )
    res = asyncio.run(DeterministicMockAI().analyze(req))
    assert res.findings == []


def test_truncates_to_max_findings() -> None:
    def _make_rule(cwe: str):
        def _rule(
            request: AnalysisRequest, headers: dict[str, list[str]]
        ) -> ProposedFinding:
            return ProposedFinding(
                title=f"finding-{cwe}",
                description=f"desc-{cwe}",
                cwe_id=cwe,
                cvss_vector=DEFAULT_CVSS_VECTOR,
            )

        return _rule

    rules = [
        _make_rule("CWE-89"),
        _make_rule("CWE-79"),
        _make_rule("CWE-200"),
        _make_rule("CWE-16"),
    ]
    res = asyncio.run(DeterministicMockAI(rules=rules).analyze(_req()))
    assert len(res.findings) == MAX_FINDINGS
    assert [f.cwe_id for f in res.findings] == ["CWE-16", "CWE-200", "CWE-79"]


def test_dedup_keeps_first_rule_for_same_cwe() -> None:
    # Python の sorted() は安定ソートのため、同一 cwe_id なら先に定義されたルールが先勝ちで残る。
    def _first(
        request: AnalysisRequest, headers: dict[str, list[str]]
    ) -> ProposedFinding:
        return ProposedFinding(
            title="first-title",
            description="first-desc",
            cwe_id="CWE-200",
            cvss_vector=DEFAULT_CVSS_VECTOR,
        )

    def _second(
        request: AnalysisRequest, headers: dict[str, list[str]]
    ) -> ProposedFinding:
        return ProposedFinding(
            title="second-title",
            description="second-desc",
            cwe_id="CWE-200",
            cvss_vector=DEFAULT_CVSS_VECTOR,
        )

    res = asyncio.run(
        DeterministicMockAI(rules=[_first, _second]).analyze(_req())
    )
    assert len(res.findings) == 1
    assert res.findings[0].title == "first-title"


def test_failing_mock_raises() -> None:
    with pytest.raises(RuntimeError, match="mock analysis failure"):
        asyncio.run(FailingMockAI().analyze(_req()))


def test_invalid_output_mock_raises_validation_error() -> None:
    with pytest.raises(ValidationError):
        asyncio.run(InvalidOutputMockAI().analyze(_req()))


def test_proposed_finding_rejects_extra_key() -> None:
    with pytest.raises(ValidationError):
        ProposedFinding(
            title="t",
            description="d",
            cwe_id="CWE-79",
            unexpected=1,  # type: ignore[call-arg]
        )


@pytest.mark.parametrize("bad_cwe", ["CWE-abc", "79"])
def test_proposed_finding_rejects_bad_cwe(bad_cwe: str) -> None:
    with pytest.raises(ValidationError):
        ProposedFinding(title="t", description="d", cwe_id=bad_cwe)


def test_deterministic_mock_satisfies_protocol() -> None:
    assert isinstance(DeterministicMockAI(), AnalysisClient)


def test_analysis_request_rejects_extra_key() -> None:
    with pytest.raises(ValidationError):
        AnalysisRequest(
            url="https://example.test/",
            method="GET",
            status_code=200,
            unexpected=1,  # type: ignore[call-arg]
        )
