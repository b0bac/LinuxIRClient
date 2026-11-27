"""近 N 天变化文件采集：find 命令模式（默认，无痕） / 脚本模式（并发提速，短暂落盘）。"""
from __future__ import annotations

import os
from datetime import datetime, timezone

from ..core.db import get_preferences
from .base import BaseCollector

WEB_SHELL_EXTS = (".php", ".jsp", ".jspx", ".asp", ".aspx", ".cer", ".asa")


def parse_find_output(text: str) -> list[dict]:
    """解析 find -printf '%T@|%s|%u|%m|%p\\n' 输出（每行 5 段，路径中 | 并入第 5 段之后）。"""
    files = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split("|", 4)
        if len(parts) < 5:
            continue
        try:
            mtime = float(parts[0])
        except ValueError:
            continue
        try:
            size = int(parts[1])
        except ValueError:
            size = 0
        files.append({
            "mtime_epoch": mtime,
            "mtime": datetime.fromtimestamp(mtime, tz=timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S"),
            "size": size,
            "owner": parts[2],
            "mode": parts[3],
            "path": parts[4],
        })
    return files


def _mode_flags(mode: str) -> tuple[bool, bool]:
    """解析 find -printf %m 的数字模式（如 755、4755）→ (suid_sgids, executable)。"""
    if not mode.isdigit():
        # 容错：符号模式（rwsr-xr-x）
        return "s" in mode or "S" in mode, "x" in mode
    suid = len(mode) == 4 and (int(mode[0]) & 0o6) != 0     # 4=SUID 2=SGID
    executable = any(ch in "1357" for ch in mode[-3:])
    return suid, executable


def annotate_files(files: list[dict], days: int, now_epoch: float | None = None) -> list[dict]:
    """风险标注：SUID/SGID、临时目录可执行、隐藏文件、web 脚本、近 24h。"""
    now = now_epoch or datetime.now().timestamp()
    for f in files:
        mode = f["mode"]
        path = f["path"]
        base = path.rsplit("/", 1)[-1]
        suid, executable = _mode_flags(mode)
        risks: list[str] = []
        level = ""
        if suid:
            risks.append("SUID/SGID")
            level = "high"
        if path.startswith(("/tmp/", "/dev/shm/", "/var/tmp/")) and executable:
            risks.append("临时目录可执行文件")
            level = "high"
        if base.startswith(".") and level != "high":
            risks.append("隐藏文件")
            level = level or "medium"
        if path.lower().endswith(WEB_SHELL_EXTS):
            risks.append("Web 脚本文件")
            level = level or "medium"
        if now - f["mtime_epoch"] < 86400:
            risks.append("24 小时内新增")
            level = level or "medium"
        f["risks"] = risks
        f["risk_level"] = level
    return files


class FilesCollector(BaseCollector):
    module = "files"
    supported_methods = ("cmd", "script")

    async def _collect(self, method: str) -> dict:
        prefs = get_preferences()
        dirs: list[str] = [d.strip() for d in prefs.get("file_scan_dirs", []) if d.strip()]
        days: int = int(prefs.get("file_scan_days", 7))
        warnings: list[str] = []

        if method == "script":
            out, warn = await self._collect_script(dirs, days)
            warnings.extend(warn)
        else:
            out, warn = await self._collect_cmd(dirs, days)
            if not out and warn:
                # find 不可用时降级为脚本模式（内建 find 仍需 find 存在，一般都有）
                warnings.extend(warn)
            else:
                warnings.extend(warn)

        files = annotate_files(parse_find_output(out), days)
        files.sort(key=lambda f: -f["mtime_epoch"])

        # 目录计数摘要
        dir_count: dict[str, int] = {}
        for f in files:
            top = "/" + (f["path"].lstrip("/").split("/", 1)[0] if f["path"].count("/") > 1 else "")
            dir_count[top] = dir_count.get(top, 0) + 1

        high = sum(1 for f in files if f["risk_level"] == "high")
        return {
            "items": {
                "days": days,
                "scan_dirs": dirs,
                "files": files[:20000],
                "total": len(files),
                "truncated": len(files) > 20000,
                "dir_summary": sorted(dir_count.items(), key=lambda x: -x[1]),
                "high_risk_count": high,
            },
            "warnings": warnings,
        }

    async def _collect_cmd(self, dirs: list[str], days: int) -> tuple[str, list[str]]:
        dirs_str = " ".join(f"'{d}'" for d in dirs)
        cmd = (
            f"find {dirs_str} -type f -mtime -{days} "
            "-printf '%T@|%s|%u|%m|%p\\n' 2>/dev/null"
        )
        cr = await self.run(cmd, timeout=120)
        warnings = []
        if not cr.ok and not cr.stdout:
            warnings.append(f"find 采集异常(exit={cr.exit_status}): {cr.stderr[:200]}")
        return cr.stdout, warnings

    async def _collect_script(self, dirs: list[str], days: int) -> tuple[str, list[str]]:
        """推送并发扫描脚本到目标机执行后删除。注意：会在目标机留下短暂痕迹。"""
        dirs_str = " ".join(dirs)
        script = (
            "#!/bin/sh\n"
            f"DAYS={days}\n"
            f"for d in {dirs_str}; do\n"
            '  [ -d "$d" ] || continue\n'
            '  (find "$d" -type f -mtime -"$DAYS" -printf \'%T@|%s|%u|%m|%p\\n\' 2>/dev/null) &\n'
            "done\n"
            "wait\n"
        )
        remote_path = f"/tmp/.ir_scan_{os.urandom(4).hex()}.sh"
        try:
            await self.mc.conn.run(f"rm -f {remote_path}", timeout=10)
            sftp = await self.mc.conn.open_sftp_client()
            try:
                with sftp.open(remote_path, "w") as fp:
                    fp.write(script)
            finally:
                sftp.close()
            cr = await self.run(f"sh {remote_path}; rm -f {remote_path}", timeout=180)
            warnings = ["脚本模式：已在目标机 /tmp 短暂写入并删除采集脚本（存在痕迹）"]
            if not cr.ok and not cr.stdout:
                warnings.append(f"脚本采集异常(exit={cr.exit_status}): {cr.stderr[:200]}")
            return cr.stdout, warnings
        except Exception as e:
            # 兜底清理 + 回退命令模式
            try:
                await self.mc.conn.run(f"rm -f {remote_path}", timeout=10)
            except Exception:
                pass
            warnings = [f"脚本模式失败({type(e).__name__}: {e})，已回退命令模式"]
            out, w2 = await self._collect_cmd(dirs, days)
            return out, warnings + w2
