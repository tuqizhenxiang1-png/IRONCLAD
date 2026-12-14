"""プロセス内の停止ゲート。3 信号で fail-closed を担保する。"""

from __future__ import annotations

import asyncio
import time
from typing import Final

STALL_FACTOR: Final[int] = 2


class StopGate:
    def __init__(self) -> None:
        self._event = asyncio.Event()
        self._task_alive = False
        self._last_cycle_at = time.monotonic()

    def start(self) -> None:
        self._task_alive = True
        self._last_cycle_at = time.monotonic()

    def mark_cycle(self) -> None:
        self._last_cycle_at = time.monotonic()

    def mark_dead(self) -> None:
        self._task_alive = False
        self._event.set()

    def set_blocked(self, blocked: bool) -> None:
        if blocked:
            self._event.set()
        else:
            self._event.clear()

    def blocked(self, *, interval: float, factor: int = STALL_FACTOR) -> bool:
        if not self._task_alive:
            return True
        if time.monotonic() - self._last_cycle_at > interval * factor:
            return True
        return self._event.is_set()
