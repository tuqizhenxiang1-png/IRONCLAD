"""決定論的な解析スタブ。外部通信しない。"""

from __future__ import annotations

from collections.abc import Callable, Sequence

from app.ai.contract import AnalysisRequest, AnalysisResult, ProposedFinding
from app.services.risk_service import DEFAULT_CVSS_VECTOR

MAX_FINDINGS = 3

Rule = Callable[[AnalysisRequest, dict[str, list[str]]], ProposedFinding | None]


def _server_rule(
    request: AnalysisRequest, headers: dict[str, list[str]]
) -> ProposedFinding | None:
    if "server" not in headers:
        return None
    return ProposedFinding(
        title="Server ヘッダによるソフトウェア開示",
        description=(
            "応答の Server ヘッダからサーバソフトウェアが判別できる。"
            "既知の脆弱性を持つ版である可能性がある。"
        ),
        cwe_id="CWE-200",
        cvss_vector=DEFAULT_CVSS_VECTOR,
    )


def _powered_by_rule(
    request: AnalysisRequest, headers: dict[str, list[str]]
) -> ProposedFinding | None:
    if "x-powered-by" not in headers:
        return None
    return ProposedFinding(
        title="X-Powered-By による技術情報の露出",
        description=(
            "応答の X-Powered-By ヘッダから実行環境が判別できる。"
            "既定構成のまま公開されている可能性がある。"
        ),
        cwe_id="CWE-16",
        cvss_vector=DEFAULT_CVSS_VECTOR,
    )


def _csp_rule(
    request: AnalysisRequest, headers: dict[str, list[str]]
) -> ProposedFinding | None:
    if "<input" not in request.body_excerpt.lower():
        return None
    if "content-security-policy" in headers:
        return None
    return ProposedFinding(
        title="入力フォームに対する CSP 未設定",
        description=(
            "入力要素を含む応答に Content-Security-Policy が付与されていない。"
            "XSS の緩和が効いていない可能性がある。"
        ),
        cwe_id="CWE-79",
        cvss_vector=DEFAULT_CVSS_VECTOR,
    )


DEFAULT_RULES: tuple[Rule, ...] = (_server_rule, _powered_by_rule, _csp_rule)


class DeterministicMockAI:
    """ヘッダと本文だけを見る規則ベースの実装。

    出力は候補であり確定ではない。CWE は reference seed の範囲に限定する。
    `rules` は切り詰め・重複排除のテスト用に差し替え可能。
    重複は `cwe_id` 昇順の安定ソート後の先勝ちで排除する。
    """

    def __init__(self, rules: Sequence[Rule] | None = None) -> None:
        self._rules = tuple(DEFAULT_RULES if rules is None else rules)

    async def analyze(self, request: AnalysisRequest) -> AnalysisResult:
        headers = {key.lower(): value for key, value in request.response_headers.items()}
        proposed = [
            finding
            for rule in self._rules
            if (finding := rule(request, headers)) is not None
        ]
        deduped: list[ProposedFinding] = []
        seen: set[str] = set()
        for finding in sorted(proposed, key=lambda item: item.cwe_id):
            if finding.cwe_id in seen:
                continue
            seen.add(finding.cwe_id)
            deduped.append(finding)
        return AnalysisResult(findings=deduped[:MAX_FINDINGS])


class FailingMockAI:
    """常に送出する。障害経路のテスト用。"""

    async def analyze(self, request: AnalysisRequest) -> AnalysisResult:
        raise RuntimeError("mock analysis failure")


class InvalidOutputMockAI:
    """スキーマ違反の出力を返す。検証境界のテスト用。"""

    async def analyze(self, request: AnalysisRequest) -> AnalysisResult:
        return AnalysisResult.model_validate_json(
            '{"findings": [{"title": "no cwe", "description": "d"}]}'
        )
