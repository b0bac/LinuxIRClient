"""命令风险分级：L0 只读 / L1 低危写 / L2 高危写。

原则（fail-safe）：
- 无法判定的一律 L2
- L0 判定 = 命令名在只读白名单 且 参数不含写语义（find -delete、crontab -r 等）
- 管道逐段分类取最高级；命令替换 $(...) / 反引号内容参与判定
- 重定向 > / >> 使所在段升为 L2
- sudo / sh -c 前缀剥离后递归判定
"""
from __future__ import annotations

import re
import shlex

LEVEL_ORDER = {"L0": 0, "L1": 1, "L2": 2}
LEVEL_LABELS = {"L0": "只读", "L1": "低危写", "L2": "高危写"}

# 只读白名单（命令名）
L0_COMMANDS = {
    "awk", "basename", "cat", "cksum", "cut", "diff", "dirname", "dmesg",
    "dmidecode", "du", "df", "env", "file", "free", "grep", "egrep", "fgrep",
    "getent", "group", "head", "host", "id", "ifconfig", "journalctl",
    "last", "lastb", "ls", "lsof", "lsmod", "lspci", "lsusb", "md5sum",
    "sha1sum", "sha256sum", "netstat", "nslookup", "nmcli", "pgrep", "pidof",
    "ping", "printenv", "ps", "pstree", "rpm", "readlink", "stat", "strings",
    "ss", "systemctl", "top", "tty", "uname", "uptime", "vmstat", "w", "wc",
    "who", "whoami", "date", "history", "crontab", "find", "echo", "printf",
    "sort", "uniq", "tr", "base64", "od", "xxd", "jq", "tree", "sleep",
    "ip", "atos", "pwd", "which", "type", "locale", "lscpu", "lsblk",
}

# L0 命令中含这些参数时升级（写语义）
L0_PARAM_UPGRADE = {
    "find": {"-delete", "-ok", "-fls", "-fprint", "-fprintf", "-exec", "-execdir"},
    "crontab": {"-r", "--remove", "-e", "--edit"},
    "rpm": {"-e", "--erase", "-i", "--install", "-U", "--upgrade", "-F", "--freshen"},
    "systemctl": set(),  # systemctl 单独处理（L1）
    "ip": set(),         # ip 子命令判定
}

# ip 只读子命令
IP_READONLY_SUBCMDS = {"addr", "a", "address", "link", "l", "route", "r", "neigh", "n", "rule", "netconf", "help"}

# systemctl 只读子命令（其余 stop/start/restart 等为 L1 写）
SYSTEMCTL_READONLY = {
    "status", "list-units", "list-unit-files", "list-timers", "list-sockets",
    "list-jobs", "list-dependencies", "list-machines", "show", "cat", "help",
    "is-active", "is-enabled", "is-failed", "state",
}

# 高危写（L2）
L2_COMMANDS = {
    "rm", "mv", "cp", "chmod", "chown", "chgrp", "chattr", "setcap", "useradd",
    "userdel", "usermod", "groupadd", "groupdel", "passwd", "gpasswd", "kill",
    "killall", "pkill", "iptables", "ip6tables", "nft", "firewall-cmd", "ufw",
    "shutdown", "reboot", "halt", "poweroff", "init", "telinit", "dd", "tee",
    "truncate", "sed", "visudo", "vipw", "vigr", "mount", "umount", "swapoff",
    "swapon", "mkfs", "fdisk", "parted", "insmod", "rmmod", "modprobe",
    "apt", "apt-get", "yum", "dnf", "dpkg", "pip", "wget", "curl", "nc", "ncat",
    "socat", "nmap", "masscan", "hydra", "john", "hashcat", "svn", "git",
    "make", "gcc", "perl", "python", "python3", "ruby", "php", "node",
    "mysql", "psql", "redis-cli", "mongo", "su",
}

# 低危写（L1）：影响可控、可快速回退
L1_COMMANDS = {
    "systemctl",  # start/stop/enable/disable 等（只读子命令除外）
    "service",
}

REDIRECT_RE = re.compile(r"(^|\s)(>{1,2})(\s|$)|(^|\s)<(>|&)")


def _max(a: str, b: str) -> str:
    return a if LEVEL_ORDER[a] >= LEVEL_ORDER[b] else b


def _split_pipeline(command: str) -> list[str]:
    """按管道拆段（忽略 || 与 |&，粗粒度容错）。"""
    # 保护引号内的 | ：先用 shlex 切词再还原太复杂，改用状态机
    segments: list[str] = []
    cur: list[str] = []
    quote: str | None = None
    i = 0
    while i < len(command):
        ch = command[i]
        if quote:
            if ch == quote:
                quote = None
            cur.append(ch)
        elif ch in ("'", '"'):
            quote = ch
            cur.append(ch)
        elif ch == "|":
            nxt = command[i + 1] if i + 1 < len(command) else ""
            if nxt == "|":  # || 逻辑或：视为新段
                segments.append("".join(cur).strip())
                cur = []
                i += 2
                continue
            segments.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    segments.append("".join(cur).strip())
    return [s for s in segments if s]


def _classify_segment(seg: str) -> tuple[str, str]:
    """对单个管道段分类。返回 (level, reason)。"""
    # 命令替换内容参与判定
    level = "L0"
    reason = ""
    for inner in re.findall(r"\$\(([^)]*)\)|`([^`]*)`", seg):
        sub = inner[0] or inner[1]
        if sub.strip():
            sub_level, _ = classify(sub)
            if LEVEL_ORDER[sub_level] > LEVEL_ORDER[level]:
                level, reason = sub_level, f"含命令替换 $({sub.strip()[:40]}…)"

    # 重定向检测（在引号外）
    stripped = _strip_quotes(seg)
    if re.search(r"(?<![<>])>{1,2}(?![<>])", stripped):
        return "L2", "输出重定向写文件"

    try:
        toks = shlex.split(stripped)
    except ValueError:
        toks = stripped.split()
    if not toks:
        return level, reason or "空命令"

    # 剥离环境变量前缀与 sudo/nohup/timeout 等包装
    while toks and (re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[0])
                    or toks[0] in ("sudo", "nohup", "command", "builtin")):
        toks = toks[1:]
        if not toks:
            return level, reason or "包装命令"
    # timeout N cmd
    if toks and toks[0] == "timeout" and len(toks) > 1:
        toks = toks[2:] if re.match(r"^\d+(\.\d+)?[smhd]?$", toks[1]) else toks[1:]
    # sh -c '...'
    if toks and toks[0] in ("sh", "bash", "dash", "zsh", "/bin/sh", "/bin/bash"):
        flags = []
        idx = 1
        while idx < len(toks) and toks[idx].startswith("-"):
            flags.append(toks[idx])
            idx += 1
        if idx < len(toks) and "-c" in flags or (len(flags) == 1 and flags[0] == "-c"):
            inner = " ".join(toks[idx:])
            inner_level, inner_reason = classify(inner)
            if LEVEL_ORDER[inner_level] > LEVEL_ORDER[level]:
                return inner_level, f"sh -c 包裹：{inner_reason}"
            return level, reason or "sh -c 包裹的只读命令"

    cmd = toks[0].rsplit("/", 1)[-1]

    if cmd in L2_COMMANDS:
        return "L2", f"{cmd} 属高危命令"
    if cmd in L1_COMMANDS:
        # systemctl/service 子命令细分
        if cmd == "systemctl":
            sub = toks[1] if len(toks) > 1 and not toks[1].startswith("-") else ""
            if sub in SYSTEMCTL_READONLY:
                return _max(level, "L0"), reason or f"systemctl {sub}（只读）"
            return "L1", f"systemctl {sub}（服务状态变更，可回退）"
        return "L1", f"{cmd}（服务状态变更，可回退）"
    if cmd in L0_COMMANDS:
        bad = L0_PARAM_UPGRADE.get(cmd, set())
        if bad and any(t in bad or t.startswith("-exec") for t in toks[1:]):
            return "L2", f"{cmd} 含写参数（{[t for t in toks[1:] if t in bad or t.startswith('-exec')][0]}）"
        if cmd == "ip":
            rest = [t for t in toks[1:] if not t.startswith("-")]
            sub = rest[0] if rest else ""
            write_verbs = {"add", "del", "delete", "flush", "change", "replace", "set"}
            if sub in ("", "help") or (sub in IP_READONLY_SUBCMDS
                                       and not any(t in write_verbs for t in rest[1:])):
                return _max(level, "L0"), reason or "ip 查看子命令"
            return "L2", f"ip {sub}（网络配置变更）"
        if cmd == "sed":
            # sed 已在 L2；占位
            return "L2", "sed"
        return _max(level, "L0"), reason or f"{cmd}（只读白名单）"
    return "L2", f"{cmd} 不在白名单（fail-safe 判高危）"


def _strip_quotes(seg: str) -> str:
    """去除段内引号（用于重定向/词法检测）。"""
    return seg.replace("'", "").replace('"', "")


def classify(command: str) -> tuple[str, str]:
    """分类完整命令（含管道/逻辑或/命令替换）。返回 (level, reason)。"""
    command = command.strip()
    if not command:
        return "L0", "空命令"
    if not _strip_quotes(command) or _strip_quotes(command) in (";", "&&"):
        return "L0", "空操作"

    level, reason = "L0", ""
    # && / ; 也分段
    for part in re.split(r"\s*(?:&&|;)\s*", command):
        if not part.strip():
            continue
        for seg in _split_pipeline(part):
            seg_level, seg_reason = _classify_segment(seg)
            if LEVEL_ORDER[seg_level] > LEVEL_ORDER[level]:
                level, reason = seg_level, f"[{seg[:60]}] {seg_reason}" if seg_reason else seg_level
    return level, reason
