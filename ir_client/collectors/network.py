"""网络连接采集：ss / netstat / proc(/proc/net/tcp*) 三方式。"""
from __future__ import annotations

import re

from ..core.config import HIGH_RISK_PORTS
from .base import BaseCollector

TCP_STATES = {
    "01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
    "05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
    "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING",
}

SS_PROCESS_RE = re.compile(r'\("([^"]*)",pid=(\d+),fd=(\d+)\)')


def split_addr(addr: str) -> tuple[str, int]:
    """'1.2.3.4:22' / '[::]:22' / '*:22' → (ip, port)。端口为十进制（ss/netstat）。"""
    if ":" not in addr:
        return addr, 0
    ip, _, port = addr.rpartition(":")
    ip = ip.strip("[]")
    if ip in ("*", ""):
        ip = "0.0.0.0"
    try:
        return ip, int(port)
    except ValueError:
        return ip, 0


def annotate_conn(conn: dict) -> None:
    """风险标注：高危端口监听 / 公网监听 / 可疑进程名。"""
    risks: list[str] = []
    level = ""
    if conn.get("state") == "LISTEN":
        if conn["lport"] in HIGH_RISK_PORTS:
            risks.append(f"高危端口 {conn['lport']} 监听")
            level = "high"
        lip = conn.get("lip", "")
        if lip in ("0.0.0.0", "::", "*"):
            if not risks:
                level = level or "medium"
            risks.append("绑定全部网卡（0.0.0.0/::）")
    proc = conn.get("process", "")
    if proc and any(proc.startswith(p) for p in ("/tmp", "/dev/shm", "/var/tmp")):
        risks.append("进程可执行文件位于临时目录")
        level = "high"
    conn["risks"] = risks
    conn["risk_level"] = level


# ---------------- 解析器（纯函数） ----------------

def parse_ss(text: str) -> list[dict]:
    """解析 ss -tunap。列：Netid State Recv-Q Send-Q Local Peer [Process]。"""
    conns = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("Netid ") or s.startswith("State "):
            continue
        toks = s.split(None, 6)
        if len(toks) < 6:
            continue
        netid = toks[0].lower()
        if netid not in ("tcp", "udp", "vtcp", "mptcp"):
            continue
        state = toks[1]
        local, peer = toks[4], toks[5]
        process_part = toks[6] if len(toks) > 6 else ""
        procs = [{"name": m.group(1), "pid": int(m.group(2)), "fd": m.group(3)}
                 for m in SS_PROCESS_RE.finditer(process_part)]
        lip, lport = split_addr(local)
        rip, rport = split_addr(peer)
        conn = {
            "proto": netid, "state": state if netid == "tcp" else ("UNCONN" if state in ("UNCONN", "") else state),
            "lip": lip, "lport": lport, "rip": rip, "rport": rport,
            "process": procs[0]["name"] if procs else "-",
            "pid": procs[0]["pid"] if procs else None,
            "processes": procs,
        }
        annotate_conn(conn)
        conns.append(conn)
    return conns


def parse_netstat(text: str) -> list[dict]:
    """解析 netstat -tunap（自动在 UNIX 段前截断）。"""
    if "Active UNIX domain sockets" in text:
        text = text.split("Active UNIX domain sockets")[0]
    conns = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("Proto ") or s.startswith("Active Internet"):
            continue
        toks = s.split()
        if not toks or toks[0].lower() not in ("tcp", "udp", "tcp6", "udp6"):
            continue
        proto = toks[0].lower()
        try:
            if proto.startswith("tcp"):
                if len(toks) < 6:
                    continue
                local, peer, state = toks[3], toks[4], toks[5]
                pidprog = toks[6] if len(toks) > 6 else "-"
            else:
                if len(toks) < 5:
                    continue
                local, peer = toks[3], toks[4]
                state = "UNCONN"
                pidprog = toks[5] if len(toks) > 5 else "-"
        except IndexError:
            continue
        pid, proc = None, "-"
        if pidprog and "/" in pidprog:
            pp = pidprog.split("/", 1)
            if pp[0].isdigit():
                pid, proc = int(pp[0]), pp[1]
        lip, lport = split_addr(local)
        rip, rport = split_addr(peer)
        conn = {
            "proto": proto.replace("6", ""), "state": state,
            "lip": lip, "lport": lport, "rip": rip, "rport": rport,
            "process": proc, "pid": pid, "processes": [],
        }
        annotate_conn(conn)
        conns.append(conn)
    return conns


def _hex_ip_to_str(hexip: str) -> str:
    if len(hexip) == 8:
        b = bytes.fromhex(hexip)[::-1]
        return ".".join(str(x) for x in b)
    if len(hexip) == 32:
        b = bytes.fromhex(hexip)
        out = []
        for i in range(0, 16, 4):
            chunk = b[i : i + 4][::-1]
            out.append("{:02x}{:02x}:{:02x}{:02x}".format(chunk[0], chunk[1], chunk[2], chunk[3]))
        return ":".join(out)
    return hexip


def parse_proc_net(text: str) -> list[dict]:
    """解析带文件标记的 /proc/net/tcp* 拼接输出。"""
    conns = []
    current_file = ""
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("=FILE "):
            current_file = s.split(None, 1)[1]
            continue
        if not s or s.startswith("sl "):
            continue
        toks = s.split()
        if len(toks) < 10 or ":" not in toks[1]:
            continue
        proto = "udp" if "udp" in current_file else "tcp"
        local_hex = toks[1]
        lip_hex, _, lport_hex = local_hex.partition(":")
        rem_hex = toks[2]
        rip_hex, _, rport_hex = rem_hex.partition(":")
        state_hex = toks[3]
        try:
            inode = int(toks[9])
        except (ValueError, IndexError):
            inode = 0
        state = TCP_STATES.get(state_hex.upper(), state_hex) if proto == "tcp" else "UNCONN"
        conn = {
            "proto": proto, "state": state,
            "lip": _hex_ip_to_str(lip_hex), "lport": int(lport_hex, 16),
            "rip": _hex_ip_to_str(rip_hex), "rport": int(rport_hex, 16),
            "inode": inode, "process": "-", "pid": None, "processes": [],
        }
        annotate_conn(conn)
        conns.append(conn)
    return conns


def parse_socket_map(text: str) -> dict[int, tuple[int, str]]:
    """解析 'pid socket:[inode]' 行 → {inode: (pid, '')}。"""
    out: dict[int, tuple[int, str]] = {}
    for line in text.splitlines():
        toks = line.split()
        if len(toks) >= 2 and toks[0].isdigit():
            m = re.search(r"socket:\[(\d+)\]", line)
            if m:
                out[int(m.group(1))] = (int(toks[0]), "")
    return out


# ---------------- 采集器 ----------------

SOCKET_MAP_SCRIPT = (
    'for p in /proc/[0-9]*; do pid=${p##*/}; '
    'ls -l "$p/fd" 2>/dev/null | grep -o "socket:\\[[0-9]*\\]" | sed "s/^/$pid /"; '
    "done 2>/dev/null"
)

PROC_NET_SCRIPT = (
    'for f in /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; do '
    '[ -r "$f" ] && echo "=FILE $f" && cat "$f"; done 2>/dev/null'
)


class NetworkCollector(BaseCollector):
    module = "network"
    supported_methods = ("ss", "netstat", "proc")

    async def _collect(self, method: str) -> dict:
        if method == "netstat":
            return await self._collect_netstat()
        if method == "proc":
            return await self._collect_proc()
        return await self._collect_ss()

    async def _collect_ss(self) -> dict:
        cr = await self.run("ss -tunap 2>/dev/null || ss -tuna 2>/dev/null", 25)
        if not cr.stdout.strip():
            return await self._collect_netstat(fallback_from="ss")
        conns = parse_ss(cr.stdout)
        if "pid=" not in cr.stdout:
            return {"items": {"connections": conns},
                    "warnings": ["ss 无 -p 权限信息（需 root 关联进程），仅展示连接"]}
        return {"items": {"connections": conns}, "warnings": []}

    async def _collect_netstat(self, fallback_from: str = "") -> dict:
        cr = await self.run("netstat -tunap 2>/dev/null || netstat -tuna 2>/dev/null", 25)
        if not cr.stdout.strip():
            if fallback_from:
                return await self._collect_proc(fallback_from="ss/netstat")
            return {"items": {"connections": []}, "warnings": ["netstat 不可用"]}
        conns = parse_netstat(cr.stdout)
        warnings = []
        if fallback_from:
            warnings.append(f"{fallback_from} 不可用，已降级为 netstat")
        if "/" not in cr.stdout:
            warnings.append("netstat 无进程关联信息（需 root）")
        return {"items": {"connections": conns}, "warnings": warnings}

    async def _collect_proc(self, fallback_from: str = "") -> dict:
        import asyncio
        t_net, t_map = await asyncio.gather(
            self.run(PROC_NET_SCRIPT, 25),
            self.run(SOCKET_MAP_SCRIPT, 60),
        )
        conns = parse_proc_net(t_net.stdout)
        sock_map = parse_socket_map(t_map.stdout)
        mapped = 0
        for c in conns:
            inode = c.get("inode")
            if inode and inode in sock_map:
                pid, _ = sock_map[inode]
                c["pid"] = pid
                c["process"] = f"pid:{pid}"
                mapped += 1
        warnings = []
        if fallback_from:
            warnings.append(f"{fallback_from} 不可用，已降级为 /proc/net 解析")
        warnings.append(f"进程关联 {mapped}/{len(conns)}（/proc fd 仅对本用户/root 可见）")
        conns.sort(key=lambda x: (0 if x["state"] == "LISTEN" else 1, -(x["lport"])))
        return {"items": {"connections": conns}, "warnings": warnings}
