"""モデル登録用パッケージ。

新しいモデルを追加したら、このモジュールで import して
`Base.metadata` に登録する。Alembic の autogenerate は
ここに登録されたモデルだけを認識する。
"""

from __future__ import annotations

from app.models.analysis_reevaluation import AnalysisReevaluation
from app.models.approval import Approval
from app.models.assessment import Assessment
from app.models.base import Base
from app.models.discovered_asset import DiscoveredAsset
from app.models.evidence import Evidence
from app.models.execution_step import ExecutionStep
from app.models.finding import Finding
from app.models.finding_evidence import FindingEvidence
from app.models.global_control import GlobalControl, GlobalControlEvent
from app.models.kb_record import KbRecord
from app.models.scan_host_quarantine import ScanHostQuarantine
from app.models.scan_job import ScanJob, ScanJobEvent
from app.models.scope_expansion_request import ScopeExpansionRequest
from app.models.ticket_consumption import TicketConsumption
from app.models.tool_registry import ToolRegistry

__all__ = [
    "AnalysisReevaluation",
    "Approval",
    "Assessment",
    "Base",
    "DiscoveredAsset",
    "Evidence",
    "ExecutionStep",
    "Finding",
    "FindingEvidence",
    "GlobalControl",
    "GlobalControlEvent",
    "KbRecord",
    "ScanHostQuarantine",
    "ScanJob",
    "ScanJobEvent",
    "ScopeExpansionRequest",
    "TicketConsumption",
    "ToolRegistry",
]