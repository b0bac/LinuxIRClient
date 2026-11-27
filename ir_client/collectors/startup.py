"""启动项采集：systemd 服务/timer、rc.local、init.d、profile 系、ld.so.preload、udev、autostart。"""
from __future__ import annotations

import re

from .base import BaseCollector

LD_PRELOAD_RE = re.compile(r"^\s*(/[^\s#]+)")


def parse_systemctl_unit_files(text: str) -> list[dict]:
    """解析 systemctl list-unit-files --type=service 输出。"""
    services = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("UNIT FILE") or "unit files listed" in s:
            continue
        parts = s.split()
        if len(parts) >= 2 and parts[0].endswith(".service"):
            state = parts[1] if len(parts) > 2 or parts[1] in ("enabled", "disabled", "static", "masked", "generated", "indirect", "transient") else parts[1]
            # 两列：unit state；三列（含 preset）。取 state（enabled/disabled/...）
            if parts[1] in ("enabled", "enabled-runtime", "disabled", "static", "masked", "generated", "indirect", "transient"):
                state = parts[1]
            else:
                state = parts[-2] if len(parts) >= 3 else parts[1]
            services.append({
                "unit": parts[0], "state": state,
                "enabled": state.startswith("enabled"),
            })
    return services


def parse_systemctl_running(text: str) -> set[str]:
    """解析 systemctl list-units --state=running 输出，返回运行中 unit 名集合。"""
    running = set()
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("UNIT") or "units listed" in s or s.startswith("LOAD"):
            continue
        parts = s.split()
        if parts and parts[0].endswith(".service"):
            running.add(parts[0])
    return running


def parse_list_timers(text: str) -> list[dict]:
    """解析 systemctl list-timers --all 输出。

    时间戳含时区后缀（如 CST）导致列数与表头不对齐，改用锚点定位：
    unit 一定是 *.timer；其前为 NEXT/LEFT/LAST/PASSED，其后为 ACTIVATES。
    """
    timers = []
    for line in text.splitlines():
        s = line.strip()
        if not s or "timers listed" in s or ("NEXT" in s and "ACTIVATES" in s):
            continue
        parts = s.split()
        unit_idx = next((i for i, t in enumerate(parts) if t.endswith(".timer")), None)
        if unit_idx is None:
            continue
        timers.append({
            "unit": parts[unit_idx],
            "next": " ".join(parts[:unit_idx]) or "-",
            "activates": " ".join(parts[unit_idx + 1:]) or "-",
            "left": "-",
        })
    return timers


def parse_find_listing(text: str) -> list[dict]:
    """解析 find -printf '%m|%u|%g|%s|%TY-..|%p|%l' 输出（7 字段，路径内 | 并入 path 段保护）。"""
    entries = []
    for line in text.splitlines():
        if not line.strip() or line.startswith("=") or "chkconfig" in line:
            continue
        head = line.split("|", 5)
        if len(head) < 6 or not head[0].isdigit():
            continue
        mode, user, group, size, mtime, rest = head
        if "|" in rest:
            path, link = rest.rsplit("|", 1)
        else:
            path, link = rest, ""
        entries.append({
            "path": path, "exists": True, "mode": mode, "owner": user,
            "size": size if size.isdigit() else "0", "mtime": mtime,
            "symlink_target": link, "content": "", "risks": [], "risk_level": "",
        })
    return entries


def scan_shell_risk(content: str, path: str) -> tuple[list[str], str]:
    """启动脚本内容风险扫描。"""
    risks: list[str] = []
    level = ""
    low = content.lower()
    if "ld.so.preload" in path:
        stripped = content.strip()
        if stripped:
            return ["ld.so.preload 非空（典型 rootkit 劫持点）"], "high"
        return [], ""
    if re.search(r"(curl|wget)\s+[^|;]*[|;]|(curl|wget).*\|\s*(ba)?sh", content):
        risks.append("下载并执行（curl/wget | sh）")
        level = "high"
    if "/dev/tcp/" in content or "nc -e" in content or "bash -i >&" in content:
        risks.append("反弹 shell 特征")
        level = "high"
    if "/tmp/" in low or "/dev/shm" in low:
        risks.append("引用临时目录")
        level = level or "medium"
    if "chmod +x" in low or "chmod 777" in low:
        risks.append("提权可执行")
        level = level or "medium"
    if "nohup" in low and ("&" in content):
        risks.append("后台驻留（nohup &）")
        level = level or "medium"
    return risks, level


class StartupCollector(BaseCollector):
    module = "startup"
    supported_methods = ()

    async def _collect(self, method: str) -> dict:
        import asyncio
        warnings: list[str] = []
        results = await asyncio.gather(
            self._services(), self._timers(), self._files_group(), return_exceptions=True,
        )
        services = results[0] if not isinstance(results[0], Exception) else {}
        if isinstance(results[0], Exception):
            warnings.append(f"systemd 服务采集失败: {results[0]}")
        timers = results[1] if not isinstance(results[1], Exception) else []
        if isinstance(results[1], Exception):
            warnings.append(f"timer 采集失败: {results[1]}")
        file_groups = results[2] if not isinstance(results[2], Exception) else {}
        if isinstance(results[2], Exception):
            warnings.append(f"启动文件采集失败: {results[2]}")

        # 服务合并 running 状态
        svc_list = services.get("services", [])
        running_set = services.get("running", set())
        for s in svc_list:
            s["running"] = s["unit"] in running_set
        enabled_running = sum(1 for s in svc_list if s["enabled"] and s["running"])

        return {
            "items": {
                "has_systemd": services.get("has_systemd", False),
                "services": svc_list,
                "services_total": len(svc_list),
                "enabled_running": enabled_running,
                "timers": timers,
                "file_groups": file_groups,   # {group: [entry]}
            },
            "warnings": warnings,
        }

    async def _services(self) -> dict:
        cr_uf = await self.run(
            "systemctl list-unit-files --type=service --no-pager 2>/dev/null; echo '=RC='$?", 30)
        cr_run = await self.run(
            "systemctl list-units --type=service --state=running --no-pager 2>/dev/null", 30)
        has_systemd = "=RC=0" in cr_uf.stdout
        services = parse_systemctl_unit_files(cr_uf.stdout.split("=RC=")[0]) if has_systemd else []
        running = parse_systemctl_running(cr_run.stdout) if has_systemd else set()
        return {"has_systemd": has_systemd, "services": services, "running": running}

    async def _timers(self) -> list[dict]:
        cr = await self.run("systemctl list-timers --all --no-pager 2>/dev/null", 30)
        return parse_list_timers(cr.stdout)

    async def _files_group(self) -> dict:
        """文件类启动项：find -printf 一次取全量绝对路径清单（含属主/权限/时间/链接目标），再读关键文件内容。"""
        listing_cmd = (
            "find /etc/rc.local /etc/rc.d/rc.local /etc/init.d /etc/rc0.d /etc/rc1.d /etc/rc2.d "
            "/etc/rc3.d /etc/rc4.d /etc/rc5.d /etc/rc6.d /etc/profile /etc/profile.d "
            "/etc/bashrc /etc/bash.bashrc /etc/ld.so.preload /etc/ld.so.conf.d "
            "/etc/udev/rules.d /root/.config/autostart /home/*/.config/autostart "
            "-maxdepth 1 -printf '%m|%u|%g|%s|%TY-%Tm-%Td %TH:%TM|%p|%l\\n' 2>/dev/null; "
            "echo '=CHKCFG='; chkconfig --list 2>/dev/null; echo '=END='"
        )
        cr = await self.run(listing_cmd, 45)
        entries = parse_find_listing(cr.stdout)

        groups: dict[str, list] = {
            "rc.local": [], "init.d 脚本": [], "SysV 运行级链接": [], "登录脚本(profile)": [],
            "动态链接(ld.so)": [], "udev 规则": [], "桌面自启(autostart)": [],
        }
        for e in entries:
            p = e["path"]
            if p.endswith("/rc.local"):
                groups["rc.local"].append(e)
            elif p.startswith("/etc/init.d/"):
                groups["init.d 脚本"].append(e)
            elif re.match(r"^/etc/rc[0-6]\.d/", p):
                groups["SysV 运行级链接"].append(e)
            elif p.startswith(("/etc/profile", "/etc/bashrc", "/etc/bash.bashrc", "/etc/profile.d/")):
                groups["登录脚本(profile)"].append(e)
            elif p.startswith("/etc/ld.so"):
                groups["动态链接(ld.so)"].append(e)
            elif p.startswith("/etc/udev/rules.d/"):
                groups["udev 规则"].append(e)
            elif "/.config/autostart/" in p:
                groups["桌面自启(autostart)"].append(e)

        # chkconfig（CentOS 6）
        chk = ""
        if "=CHKCFG=" in cr.stdout:
            chk = cr.stdout.split("=CHKCFG=", 1)[1].split("=END=")[0].strip()
        if chk:
            groups["chkconfig(CentOS6)"] = [{
                "path": "chkconfig --list", "exists": True, "mode": "",
                "owner": "", "size": "", "mtime": "", "symlink_target": "",
                "content": chk[:8000], "risks": [], "risk_level": "",
            }]

        # 读关键文件内容（存在才读）
        key_entries = [
            e for lst in groups.values() for e in lst
            if ("profile" in e["path"] or "ld.so" in e["path"]
                or e["path"].endswith("rc.local") or "/udev/rules.d/" in e["path"])
        ]
        for entry in key_entries[:60]:
            ccr = await self.run(f"head -c 32768 '{entry['path']}' 2>/dev/null", 15)
            entry["content"] = ccr.stdout
            risks, level = scan_shell_risk(ccr.stdout, entry["path"])
            entry["risks"] = risks
            entry["risk_level"] = level
        return {g: lst for g, lst in groups.items() if lst}
