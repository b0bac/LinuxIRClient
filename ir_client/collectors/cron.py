"""计划任务采集：用户/系统 crontab、cron.d、周期目录、at、anacron、systemd timer。"""
from __future__ import annotations

import re

from .base import BaseCollector
from .startup import parse_list_timers

CRON_LINE_RE = re.compile(
    r"^\s*((?:[\d*,/-]+\s+){5})(.*)$"
)

CRON_RISK_HIGH = [
    (r"(curl|wget)[^|;&]*\|\s*(ba)?sh", "下载并执行（curl/wget | sh）"),
    (r"/dev/tcp/", "反弹 shell（/dev/tcp）"),
    (r"\bnc\s+-e|\bncat\s+-e", "反弹 shell（nc -e）"),
    (r"bash\s+-i\s+>&", "反弹 shell（bash -i >&）"),
    (r"/tmp/|/dev/shm|/var/tmp", "引用临时目录"),
    (r"stratum\+tcp|xmrig|minerd|pool\.|minexmr", "挖矿特征"),
]
CRON_RISK_MEDIUM = [
    (r"base64\s+-d|eval\s|python\s+-c\s", "编码/动态执行"),
    (r"chmod\s+\+x|nohup", "提权/驻留"),
    (r"\.onion|tor2web", "暗网地址"),
]


def parse_cron_content(content: str, source: str, mtime: str = "") -> list[dict]:
    """解析一段 crontab 内容为条目列表。"""
    entries = []
    user_field = ":" in source and not source.startswith("/")
    for raw in content.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#") or line.lstrip().startswith("CRON_TZ"):
            continue
        env_m = re.match(r"^\s*([A-Z_]+)\s*=\s*(.*)$", line)
        if env_m:
            continue
        m = CRON_LINE_RE.match(line)
        if m:
            schedule = m.group(1).strip()
            rest = m.group(2).strip()
            if user_field and not source.startswith("/etc/"):
                # /etc/crontab 与 cron.d 带用户字段；用户 spool 不带
                pass
            if source.startswith("/etc/crontab") or source.startswith("/etc/cron.d/"):
                parts = rest.split(None, 1)
                if len(parts) == 2 and re.match(r"^[A-Za-z_][\w-]*$", parts[0]):
                    run_as, command = parts[0], parts[1]
                else:
                    run_as, command = "-", rest
            else:
                run_as, command = "-", rest
            risks, level = scan_cron_command(command)
            entries.append({
                "source": source, "schedule": schedule, "run_as": run_as,
                "command": command[:1000], "raw": line[:1200],
                "mtime": mtime, "risks": risks, "risk_level": level,
            })
        else:
            # 非标准行（如 anacron START_HOURS_RANGE 等）跳过
            continue
    return entries


def scan_cron_command(command: str) -> tuple[list[str], str]:
    risks: list[str] = []
    level = ""
    for pat, desc in CRON_RISK_HIGH:
        if re.search(pat, command, re.IGNORECASE):
            risks.append(desc)
            level = "high"
    for pat, desc in CRON_RISK_MEDIUM:
        if level != "high" and re.search(pat, command, re.IGNORECASE):
            risks.append(desc)
            level = level or "medium"
    return risks, level


def parse_crontab_l(text: str, user: str) -> list[dict]:
    """解析 `crontab -l -u user` 输出（无用户字段）。"""
    entries = []
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = CRON_LINE_RE.match(line)
        if m:
            command = m.group(2).strip()
            risks, level = scan_cron_command(command)
            entries.append({
                "source": f"crontab:{user}", "schedule": m.group(1).strip(),
                "run_as": user, "command": command[:1000], "raw": line[:1200],
                "mtime": "", "risks": risks, "risk_level": level,
            })
    return entries


CRON_LISTING_SCRIPT = (
    "echo '=SPOOL_D='; ls -l --time-style=long-iso /var/spool/cron/crontabs/ 2>/dev/null;"
    "echo '=SPOOL_R='; ls -l --time-style=long-iso /var/spool/cron/ 2>/dev/null;"
    "echo '=ETC_CTAB='; ls -l --time-style=long-iso /etc/crontab 2>/dev/null;"
    "echo '=CRON_D='; ls -l --time-style=long-iso /etc/cron.d/ 2>/dev/null;"
    "echo '=PERIOD='; ls -l --time-style=long-iso /etc/cron.hourly/ /etc/cron.daily/ "
    "/etc/cron.weekly/ /etc/cron.monthly/ 2>/dev/null;"
    "echo '=ANACRON='; ls -l --time-style=long-iso /etc/anacrontab 2>/dev/null;"
    "echo '=ATQ='; atq 2>/dev/null; echo '=RCA='$?;"
    "echo '=END='"
)

READ_ALL_SCRIPT = (
    "for f in /var/spool/cron/crontabs/* /var/spool/cron/*; do"
    ' [ -f "$f" ] || continue;'
    ' echo "=F $f $(stat -c %y "$f" 2>/dev/null)"; cat "$f" 2>/dev/null; echo "=FEND="; done;'
    "for f in /etc/crontab /etc/cron.d/* /etc/anacrontab; do"
    ' [ -f "$f" ] || continue; echo "=F $f $(stat -c %y "$f" 2>/dev/null)"; cat "$f" 2>/dev/null; echo "=FEND="; done;'
    "for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do"
    ' [ -d "$d" ] || continue; for f in "$d"/*; do [ -f "$f" ] || continue;'
    ' echo "=F $f $(stat -c %y "$f" 2>/dev/null)"; head -c 16384 "$f" 2>/dev/null; echo "=FEND="; done; done'
)


class CronCollector(BaseCollector):
    module = "cron"
    supported_methods = ()

    async def _collect(self, method: str) -> dict:
        import asyncio
        warnings: list[str] = []
        t_list, t_read, t_at, t_timers = await asyncio.gather(
            self.run(CRON_LISTING_SCRIPT, 30),
            self.run(READ_ALL_SCRIPT, 60),
            self.run("for j in $(atq 2>/dev/null | awk '{print $1}'); do echo \"=AT $j=\"; at -c $j 2>/dev/null | tail -c 8192; done", 30),
            self.run("systemctl list-timers --all --no-pager 2>/dev/null", 30),
        )

        entries = self._parse_file_blocks(t_read.stdout)

        # at 队列
        at_jobs = 0
        for block in (t_at.stdout or "").split("=AT ")[1:]:
            at_jobs += 1
            job_id = block.split("=", 1)[0]
            content = block.split("=", 1)[1] if "=" in block else ""
            risks, level = scan_cron_command(content)
            entries.append({
                "source": f"at:{job_id}", "schedule": "一次性任务", "run_as": "-",
                "command": content.strip().splitlines()[-1][:1000] if content.strip() else "",
                "raw": content[:1500], "mtime": "", "risks": risks, "risk_level": level,
            })

        # systemd timers
        timers = parse_list_timers(t_timers.stdout)
        for t in timers:
            risks, level = scan_cron_command(t.get("activates", "") + " " + t.get("unit", ""))
            entries.append({
                "source": "systemd-timer", "schedule": f"下次: {t.get('next', '-')}",
                "run_as": "-", "command": f"[{t['unit']}] {t.get('activates', '')}",
                "raw": str(t), "mtime": "", "risks": risks, "risk_level": level,
            })

        if "RCA=0" not in t_list.stdout and "RCA=127" in t_list.stdout:
            warnings.append("目标机无 at 命令，at 队列未采集")
        spool_empty = "=SPOOL_D=" in t_list.stdout and "=SPOOL_R=" in t_list.stdout
        if not entries and spool_empty:
            warnings.append("未发现任何计划任务（或权限不足无法读取 /var/spool/cron）")

        high = sum(1 for e in entries if e["risk_level"] == "high")
        return {
            "items": {
                "entries": entries,
                "total": len(entries),
                "high_risk_count": high,
                "timers": timers,
            },
            "warnings": warnings,
        }

    @staticmethod
    def _parse_file_blocks(text: str) -> list[dict]:
        entries: list[dict] = []
        current: dict | None = None
        buf: list[str] = []
        for line in text.splitlines():
            if line.startswith("=F "):
                parts = line[3:].split(None, 2)
                path = parts[0]
                mtime = parts[2].strip()[:19] if len(parts) > 2 else ""
                current = {"path": path, "mtime": mtime}
                buf = []
                continue
            if line.startswith("=FEND="):
                if current is not None:
                    entries.extend(parse_cron_content("\n".join(buf), current["path"], current["mtime"]))
                current = None
                continue
            if current is not None:
                buf.append(line)
        return entries
