"""AI 解析層の入出力契約とプロトコル定義。

外部通信や DB 依存を持たない純粋な境界モデル。
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ProposedFinding(BaseModel):
    """解析クライアントが提案する単一の所見候補（確定前の入力）。"""

    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1)
    description: str
    cwe_id: str = Field(pattern=r"^CWE-[0-9]+$")
    cvss_vector: str | None = None

    @field_validator("title")
    @classmethod
    def _reject_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("value must not be blank")
        return stripped


class AnalysisResult(BaseModel):
    """解析クライアントの返却モデル。"""

    model_config = ConfigDict(extra="forbid")

    findings: list[ProposedFinding] = Field(default_factory=list)


class AnalysisRequest(BaseModel):
    """解析クライアントへ渡すステップ応答の要約。"""

    model_config = ConfigDict(extra="forbid")

    url: str
    method: str
    status_code: int | None
    response_headers: dict[str, list[str]] = Field(default_factory=dict)
    body_excerpt: str = ""
    allowed_ports: tuple[int, ...] = ()


@runtime_checkable
class AnalysisClient(Protocol):
    """解析クライアントの差し替え用インターフェース。"""

    async def analyze(self, request: AnalysisRequest) -> AnalysisResult: ...
