"""AI 解析クライアント契約と決定論的スタブの公開エントリポイント。"""

from app.ai.contract import (
    AnalysisClient,
    AnalysisRequest,
    AnalysisResult,
    ProposedFinding,
)
from app.ai.mock_ai import (
    MAX_FINDINGS,
    DeterministicMockAI,
    FailingMockAI,
    InvalidOutputMockAI,
    Rule,
)

__all__ = [
    "AnalysisClient",
    "AnalysisRequest",
    "AnalysisResult",
    "DeterministicMockAI",
    "FailingMockAI",
    "InvalidOutputMockAI",
    "MAX_FINDINGS",
    "ProposedFinding",
    "Rule",
]
