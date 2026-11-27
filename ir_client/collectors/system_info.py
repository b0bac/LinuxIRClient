"""主机概览：系统信息 + 资源占用（性能页签的主机级数据源）。"""
from __future__ import annotations

import re

from .base import BaseCollector


def parse_os_release(text: str) -> dict:
    info: dict = {}
    for line in text.splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            info[k.strip()] = v.strip().strip('"')
    return info


def parse_uptime(uptime_line: str) -> dict:
    """uptime -p / uptime 输出解析。"""
    out = {"pretty": uptime_line.strip(), "loadavg": ""}
    m = re.search(r"load average:\s*([\d.,\s]+)", uptime_line)
    if m:
        out["loadavg"] = m.group(1).strip()
    return out


def parse_free(text: str) -> dict:
    """free -m 输出解析（MB）。"""
    mem = {"total_mb": 0, "used_mb": 0, "available_mb": 0}
    for line in text.splitlines():
        parts = line.split()
        if parts and parts[0] == "Mem:":
            mem["total_mb"] = int(parts[1]) if len(parts) > 1 else 0
            mem["used_mb"] = int(parts[2]) if len(parts) > 2 else 0
            mem["available_mb"] = int(parts[6]) if len(parts) > 6 else 0
    return mem


def parse_df(text: str) -> list[dict]:
    rows = []
    lines = [l for l in text.splitlines() if l.strip()]
    for line in lines[1:]:
        parts = line.split()
        if len(parts) >= 6:
            rows.append({
                "filesystem": parts[0], "size": parts[1], "used": parts[2],
                "avail": parts[3], "use_pct": parts[4], "mount": parts[5],
            })
    return rows


class SystemInfoCollector(BaseCollector):
    module = "system_info"
    supported_methods = ()

    async def _collect(self, method: str) -> dict:
        script = (
            'echo "=UNAME="; uname -a;'
            'echo "=OS="; cat /etc/os-release 2>/dev/null || cat /etc/redhat-release 2>/dev/null;'
            'echo "=HOST="; hostname;'
            'echo "=UPTIME="; uptime;'
            'echo "=LOADAVG="; cat /proc/loadavg;'
            'echo "=CPUINFO="; grep -c "^processor" /proc/cpuinfo;'
            'echo "=MEM="; free -m 2>/dev/null;'
            'echo "=DF="; df -h -x tmpfs -x devtmpfs 2>/dev/null;'
            'echo "=WHOAMI="; whoami; echo "=ID="; id;'
            'echo "=IPS="; ip -o -4 addr 2>/dev/null | awk \'{print $2, $4}\' || ifconfig 2>/dev/null | grep inet;'
            'echo "=CLK="; getconf CLK_TCK 2>/dev/null || echo 100;'
            'echo "=PAGESIZE="; getconf PAGESIZE 2>/dev/null || echo 4096;'
            'echo "=DATE="; date "+%Y-%m-%d %H:%M:%S %Z";'
            'echo "=END="'
        )
        cr = await self.run(script, timeout=20)
        sections: dict[str, str] = {}
        cur = None
        for line in (cr.stdout or "").splitlines():
            m = re.match(r"^=([A-Z]+)=$", line.strip())
            if m:
                cur = m.group(1)
                sections[cur] = ""
            elif cur:
                sections[cur] += line + "\n"

        os_info = parse_os_release(sections.get("OS", ""))
        mem = parse_free(sections.get("MEM", ""))
        disks = parse_df(sections.get("DF", ""))
        ips = [l.strip() for l in sections.get("IPS", "").splitlines() if l.strip()]

        return {
            "items": {
                "kernel": sections.get("UNAME", "").strip(),
                "os": os_info.get("PRETTY_NAME", sections.get("OS", "").strip()),
                "hostname": sections.get("HOST", "").strip(),
                "uptime": parse_uptime(sections.get("UPTIME", "")),
                "loadavg": sections.get("LOADAVG", "").strip(),
                "cpu_cores": sections.get("CPUINFO", "").strip(),
                "memory": mem,
                "disks": disks,
                "current_user": sections.get("WHOAMI", "").strip(),
                "current_id": sections.get("ID", "").strip(),
                "ips": ips,
                "remote_date": sections.get("DATE", "").strip(),
                "clk_tck": sections.get("CLK", "100").strip(),
                "pagesize": sections.get("PAGESIZE", "4096").strip(),
            },
            "warnings": [] if cr.ok else [f"系统信息采集异常: {cr.stderr[:200]}"],
        }
