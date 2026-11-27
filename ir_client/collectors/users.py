"""用户与登录采集：账号/登录历史/异常账号/sudoers/命令历史/authorized_keys。"""
from __future__ import annotations

import re

from ..core.config import HISTORY_SUSPICIOUS_KEYWORDS
from .base import BaseCollector

NO_LOGIN_SHELLS = {"/sbin/nologin", "/usr/sbin/nologin", "/bin/false", "/usr/bin/false", "/sbin/shutdown", "/sbin/halt"}

AUTH_KEY_RE = re.compile(r"^(?:(?P<options>[a-z0-9,\-\"= ]+?)\s+)?(?P<type>sk-ssh-ed25519@openssh\.com|ssh-ed25519|ecdsa-sha2-\S+|sk-ecdsa-sha2-nistp\d+@openssh\.com|ssh-rsa|ssh-dss|rsa-sha2-\S+)\s+(?P<b64>[A-Za-z0-9+/=]{40,})\s*(?P<comment>.*)$")


# ---------------- 解析器（纯函数） ----------------

def parse_passwd(text: str) -> list[dict]:
    """解析 /etc/passwd，附风险标注。"""
    accounts = []
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) < 7:
            continue
        name, _, uid, gid, gecos, home, shell = parts[:7]
        try:
            uid_i = int(uid)
        except ValueError:
            uid_i = -1
        risks: list[str] = []
        level = ""
        if uid_i == 0 and name != "root":
            risks.append("UID=0 的非 root 账号")
            level = "high"
        accounts.append({
            "name": name, "uid": uid_i, "gid": gid, "gecos": gecos,
            "home": home, "shell": shell,
            "login_capable": shell.strip() not in NO_LOGIN_SHELLS and shell.strip() != "",
            "risks": risks, "risk_level": level,
        })
    return accounts


def parse_shadow(text: str, accounts: list[dict]) -> tuple[list[dict], bool]:
    """解析 /etc/shadow。返回 (每账号密码状态, 是否可读)。"""
    status: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) >= 2:
            status[parts[0]] = parts[1]
    if not status:
        return [], False
    out = []
    for acc in accounts:
        pw = status.get(acc["name"])
        if pw is None:
            continue
        empty = pw == ""
        locked = pw.startswith("!") or pw.startswith("!!") or pw in ("*", "x", "NP")
        risks: list[str] = []
        level = ""
        if empty and acc["login_capable"]:
            risks.append("空密码且可登录")
            level = "high"
        elif empty:
            risks.append("空密码")
            level = "medium"
        elif not locked:
            risks.append("有密码哈希（可密码登录）")
            level = ""
        out.append({
            "name": acc["name"], "empty_password": empty,
            "locked": locked, "hash_prefix": pw[:3] if pw else "",
            "risks": risks, "risk_level": level,
        })
    return out, True


def parse_who(text: str) -> list[dict]:
    """解析 who -u：user tty login_time 来源 host pid。"""
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        m = re.match(r"(\S+)\s+(\S+)\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2})\s+(?:\(([^)]+)\))?\s*(?:pid\s+(\d+))?", line)
        if m:
            rows.append({
                "user": m.group(1), "tty": m.group(2), "login_time": m.group(3),
                "from": m.group(4) or "-", "pid": m.group(5) or "-",
            })
        else:
            # 老格式: user tty YYYY-MM-DD HH:MM (addr)
            parts = line.split()
            rows.append({"user": parts[0] if parts else "?", "tty": parts[1] if len(parts) > 1 else "?",
                         "login_time": " ".join(parts[2:4]) if len(parts) >= 4 else "?",
                         "from": parts[4].strip("()") if len(parts) > 4 else "-", "pid": "-"})
    return rows


def parse_last(text: str, kind: str = "last") -> list[dict]:
    """解析 last -F -a 输出。"""
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        if "begins" in line:
            continue
        parts = line.split()
        if not parts:
            continue
        user = parts[0]
        # 最后两个 token 通常是 "login" "logout(info)"；-a 模式 IP 在最后
        # 格式: user tty from... ip day mon date hh:mm:ss year - hh:mm:ss duration
        m = re.search(
            r"^(\S+)\s+(\S+)\s+(?:(\S+)\s+)?((?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})"
            r"\s*(?:-\s*((?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4}))?"
            r"\s*(\((?:\d+\+)?\d+:\d+\)|still logged in|gone - no logout|crashed)?",
            line,
        )
        row = {
            "user": user, "kind": kind,
            "tty": parts[1] if len(parts) > 1 else "-",
            "from": "-", "login_at": "-", "logout_at": "-", "duration": "-",
        }
        if m:
            row["tty"] = m.group(2) or "-"
            row["from"] = m.group(3) or "-"
            row["login_at"] = m.group(4) or "-"
            row["logout_at"] = m.group(5) or "-"
            row["duration"] = (m.group(6) or "").strip("()") or ("still logged in" if "still logged in" in line else "-")
        else:
            row["raw"] = line
        rows.append(row)
    return rows


def scan_history(text: str) -> dict:
    """扫描单个 history 文件内容，返回条目与可疑行。"""
    entries: list[str] = []
    for raw in text.splitlines():
        line = raw.rstrip("\x1a")
        # zsh 时间戳格式: ": 1699999999:0;cmd"
        m = re.match(r"^: \d+:\d+;(.*)$", line)
        if m:
            line = m.group(1)
        entries.append(line)
    suspects = []
    for i, line in enumerate(entries, 1):
        low = line.lower()
        for kw in HISTORY_SUSPICIOUS_KEYWORDS:
            if kw.lower() in low:
                suspects.append({"line_no": i, "text": line[:300], "keyword": kw})
                break
    return {"entries": entries, "suspects": suspects}


# ---------------- 采集器 ----------------

class UsersCollector(BaseCollector):
    module = "users"
    supported_methods = ()

    async def _collect(self, method: str) -> dict:
        warnings: list[str] = []
        results = await self._gather(warnings)
        results["warnings"] = warnings
        return results

    async def _gather(self, warnings: list[str]) -> dict:
        import asyncio

        t_who, t_last, t_lastb, t_pw, t_sudo, t_ak, t_hist = await asyncio.gather(
            self.run("who -u 2>/dev/null; echo '=SEP='; w -h 2>/dev/null", 15),
            self.run("last -F -a -n 200 2>/dev/null", 15),
            self.run("lastb -F -a -n 100 2>/dev/null", 15),
            self.run("cat /etc/passwd; echo '=SEP='; cat /etc/shadow 2>/dev/null; echo '=SEP2='; echo rc=$?", 15),
            self.run(
                "cat /etc/sudoers 2>/dev/null; echo '=SEP='; "
                "for f in /etc/sudoers.d/*; do [ -f \"$f\" ] && echo \"###FILE $f\" && cat \"$f\"; done 2>/dev/null",
                15,
            ),
            self.run(self._authorized_keys_script(), 25),
            self.run(self._history_script(), 60),
        )

        accounts = parse_passwd(t_pw.stdout.split("=SEP=")[0])
        shadow_part = t_pw.stdout.split("=SEP2=")[0]
        shadow_text = shadow_part.split("=SEP=", 1)[1] if "=SEP=" in shadow_part else ""
        password_status, shadow_readable = parse_shadow(shadow_text, accounts)
        if not shadow_readable:
            warnings.append("无法读取 /etc/shadow（需要 root 权限），空密码检测不可用")

        who_text = t_who.stdout.split("=SEP=")[0]
        current_logins = parse_who(who_text)
        last_logins = parse_last(t_last.stdout, "last")
        failed_logins = parse_last(t_lastb.stdout, "lastb")
        if t_lastb.exit_status != 0:
            warnings.append("lastb 不可读（需要 root），失败登录记录不可用")

        sudo_rules = self._parse_sudoers(t_sudo.stdout)
        authorized_keys = self._parse_authorized_keys(t_ak.stdout)
        history_files = self._parse_history_blocks(t_hist.stdout)
        if t_hist.exit_status != 0:
            warnings.append("命令历史采集异常")

        # 汇总 risk 计数
        high = sum(1 for a in accounts if a["risk_level"] == "high")
        high += sum(1 for p in password_status if p["risk_level"] == "high")
        high += sum(len(hf["suspects"]) for hf in history_files)

        return {
            "items": {
                "accounts": accounts,
                "password_status": password_status,
                "shadow_readable": shadow_readable,
                "current_logins": current_logins,
                "last_logins": last_logins,
                "failed_logins": failed_logins,
                "sudo_rules": sudo_rules,
                "authorized_keys": authorized_keys,
                "history_files": history_files,
                "risk_summary": {"high": high},
            }
        }

    @staticmethod
    def _authorized_keys_script() -> str:
        return (
            "while IFS=: read -r u _x _uid _g _gecos home _shell; do "
            '[ -d "$home" ] || continue; '
            'p="$home/.ssh/authorized_keys"; '
            'if [ -f "$p" ]; then '
            'echo "AK|$u|$p|$(stat -c %y "$p" 2>/dev/null)"; '
            'cat "$p" 2>/dev/null; echo "=AKEND="; '
            "fi; done < /etc/passwd"
        )

    @staticmethod
    def _history_script() -> str:
        return (
            "while IFS=: read -r u _x _uid _g _gecos home _shell; do "
            '[ -d "$home" ] || continue; '
            "for hf in .bash_history .zsh_history; do "
            'p="$home/$hf"; '
            'if [ -r "$p" ]; then '
            'echo "H|$u|$p|$(stat -c %y "$p" 2>/dev/null)"; '
            'tail -n 500 "$p" 2>/dev/null | head -c 262144; echo; echo "=HEND="; '
            "fi; done; done < /etc/passwd"
        )

    @staticmethod
    def _parse_sudoers(text: str) -> list[dict]:
        files: list[dict] = []
        current = {"file": "/etc/sudoers", "lines": []}
        for line in text.splitlines():
            if line.startswith("###FILE "):
                if current["lines"]:
                    files.append(current)
                current = {"file": line.split(None, 1)[1], "lines": []}
                continue
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            current["lines"].append(s)
        if current["lines"]:
            files.append(current)
        for f in files:
            f["nopasswd"] = any("NOPASSWD" in l for l in f["lines"])
        return files

    @staticmethod
    def _parse_authorized_keys(text: str) -> list[dict]:
        out: list[dict] = []
        current: dict | None = None
        for line in text.splitlines():
            if line.startswith("AK|"):
                parts = line.split("|", 3)
                current = {"user": parts[1], "path": parts[2], "mtime": parts[3].strip(), "keys": []}
                out.append(current)
                continue
            if line.startswith("=AKEND="):
                current = None
                continue
            if current is None or not line.strip() or line.startswith("#"):
                continue
            m = AUTH_KEY_RE.match(line.strip())
            if m:
                current["keys"].append({
                    "type": m.group("type"), "options": m.group("options") or "",
                    "comment": m.group("comment").strip(),
                    "fingerprint_hint": m.group("b64")[:16] + "...",
                    "raw": line.strip()[:500],
                })
            else:
                current["keys"].append({"type": "?", "options": "", "comment": "", "fingerprint_hint": "", "raw": line.strip()[:500]})
        return out

    @staticmethod
    def _parse_history_blocks(text: str) -> list[dict]:
        files: list[dict] = []
        current: dict | None = None
        buf: list[str] = []
        for line in text.splitlines():
            if line.startswith("H|"):
                parts = line.split("|", 3)
                current = {"user": parts[1], "path": parts[2], "mtime": parts[3].strip(),
                           "readable": True, "entries": [], "suspects": []}
                files.append(current)
                buf = []
                continue
            if line.startswith("=HEND="):
                if current is not None:
                    scanned = scan_history("\n".join(buf))
                    current["entries"] = scanned["entries"]
                    current["suspects"] = scanned["suspects"]
                current = None
                continue
            if current is not None:
                buf.append(line)
        return files
