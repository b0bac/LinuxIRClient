"""进程内共享状态：最近一次各模块采集结果（供 AI 上下文引用）。"""
from __future__ import annotations

from typing import Any


class LastCollected:
    """{module: envelope}，由 /api/collect/{module} 在每次采集成功后更新。"""

    def __init__(self) -> None:
        self._data: dict[str, Any] = {}

    def update(self, module: str, envelope: Any) -> None:
        self._data[module] = envelope

    def get_all(self) -> dict[str, Any]:
        return self._data


last_collected = LastCollected()
