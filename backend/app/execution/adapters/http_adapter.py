"""http_scan の薄いラップ。判定は持たない。"""

from __future__ import annotations

from typing import Any

from app.services import http_scan


async def run(job: Any, scope: Any, update: Any, cancel: Any) -> http_scan.ScanOutcome:
    return await http_scan.scan(job, scope, update, cancel)
