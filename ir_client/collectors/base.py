"""采集器基类：统一 envelope、命令辅助、降级链。"""
from __future__ import annotations

from datetime import datetime, timezone

from ..ssh.manager import ManagedConnection, SSHManager, manager as default_manager


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class BaseCollector:
    module: str = "base"
    supported_methods: tuple[str, ...] = ()   # 可选方式；空 = 单一方式

    def __init__(self, mc: ManagedConnection, ssh: SSHManager | None = None):
        self.mc = mc
        self.ssh = ssh or default_manager

    async def run(self, command: str, timeout: float | None = None):
        return await self.ssh.run_on(self.mc, command, timeout)

    async def run_ok_or_empty(self, command: str, timeout: float | None = None) -> tuple[str, str]:
        """执行命令；返回 (stdout, warning)。命令缺失/失败时 stdout 为空并给出 warning。"""
        cr = await self.run(command, timeout)
        if cr.ok:
            return cr.stdout, ""
        # 常见的"命令不存在" exit code: 127
        warn = f"命令执行失败({cr.exit_status}): {command.split()[0]} — {cr.stderr.strip()[:200]}"
        return cr.stdout, warn

    async def collect(self, method: str | None = None) -> dict:
        if self.supported_methods:
            method = method if method in self.supported_methods else self.supported_methods[0]
        else:
            method = method or "default"
        result = await self._collect(method)
        # 统一 envelope
        result.setdefault("module", self.module)
        result.setdefault("method", method)
        result.setdefault("collected_at", utcnow())
        result.setdefault("source", f"{self.mc.label}")
        result.setdefault("warnings", [])
        return result

    async def _collect(self, method: str) -> dict:  # pragma: no cover - 子类实现
        raise NotImplementedError
