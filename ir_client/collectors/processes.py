"""进程与线程采集：ps / top / proc 三方式 + 隐藏进程检测。"""
from __future__ import annotations

import re

from ..core.config import SUSPICIOUS_PATH_PREFIXES
from .base import BaseCollector

# /proc/[pid]/stat 字段（1-based）：1 pid 2 comm 3 state 4 ppid ... 14 utime 15 stime
# 22 starttime 23 vsize 24 rss。去掉 "pid (comm) " 后 0-based：state=0 ppid=1 utime=11 stime=12 starttime=19 vsize=20 rss=21
PROC_STAT_UTIME = 11
PROC_STAT_STIME = 12
PROC_STAT_STARTTIME = 19
PROC_STAT_RSS = 21


def split_proc_stat(stat_line: str) -> tuple[str, str, list[str]] | None:
    """拆 /proc/[pid]/stat：返回 (pid, comm, fields-after-comm) 或 None。"""
    idx = stat_line.rfind(")")
    if idx == -1 or "(" not in stat_line:
        return None
    head = stat_line[:idx]
    lpar = head.find("(")
    if lpar == -1:
        return None
    pid = head[:lpar].strip()
    comm = head[lpar + 1:]
    rest = stat_line[idx + 1:].split()
    return pid, comm, rest


# ---------------- ps 方式 ----------------

PS_THREAD_COLS = ["pid", "lwp", "ppid", "user", "pcpu", "pmem", "rss_kb", "vsz_kb", "stat", "nlwp", "etimes"]


def parse_ps_threads(text: str) -> list[dict]:
    """解析 ps -eLo pid,lwp,ppid,user,pcpu,pmem,rss,vsz,stat,nlwp,etimes --no-headers。"""
    rows = []
    for line in text.splitlines():
        toks = line.split(None, len(PS_THREAD_COLS) - 1)
        if len(toks) < len(PS_THREAD_COLS):
            continue
        try:
            r = {
                "pid": int(toks[0]), "tid": int(toks[1]), "ppid": int(toks[2]),
                "user": toks[3],
                "pcpu": float(toks[4] or 0), "pmem": float(toks[5] or 0),
                "rss_kb": int(toks[6] or 0), "vsz_kb": int(toks[7] or 0),
                "stat": toks[8], "nlwp": int(toks[9] or 1),
                "etimes": int(toks[10]) if toks[10].lstrip("-").isdigit() else 0,
            }
        except ValueError:
            continue
        rows.append(r)
    return rows


def parse_ps_args(text: str) -> dict[int, str]:
    """解析 ps -eo pid,args --no-headers → {pid: cmdline}。"""
    out: dict[int, str] = {}
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        parts = s.split(None, 1)
        try:
            pid = int(parts[0])
        except ValueError:
            continue
        out[pid] = parts[1] if len(parts) > 1 else ""
    return out


# ---------------- top 方式 ----------------

def parse_top(text: str, frame: int = 2) -> tuple[list[dict], str]:
    """解析 top -b -H -n 2 输出的指定帧（默认第二帧=实时值）。"""
    lines = text.splitlines()
    header_idx = -1
    seen = 0
    for i, line in enumerate(lines):
        stripped = line.strip()
        if re.match(r"^\s*PID\s+USER\s+", stripped) and "%CPU" in stripped:
            seen += 1
            if seen == frame:
                header_idx = i
                break
    if header_idx == -1:
        return [], "top 输出中未找到表头"
    cols = lines[header_idx].split()
    idx = {c: j for j, c in enumerate(cols)}
    rows = []
    for line in lines[header_idx + 1:]:
        s = line.strip()
        if not s:
            continue
        toks = s.split(None, len(cols) - 1)
        if len(toks) < len(cols):
            continue
        try:
            res_raw = toks[idx["RES"]] if "RES" in idx else "0"
            res_digits = re.sub(r"[^\d]", "", res_raw) or "0"
            row = {
                "tid": int(toks[idx["PID"]]),
                "user": toks[idx["USER"]],
                "pcpu": float(toks[idx["%CPU"]] or 0),
                "pmem": float(toks[idx["%MEM"]] or 0),
                "res_kb": int(float(res_digits)),
                "state": toks[idx["S"]] if "S" in idx else "",
                "command": toks[idx["COMMAND"]] if "COMMAND" in idx else "",
            }
        except (ValueError, KeyError):
            continue
        rows.append(row)
    return rows, ""


# ---------------- proc 方式 ----------------

def parse_proc_sample(text: str) -> dict:
    """解析一次 proc 采样输出。

    脚本行格式：
      T=<epoch.ns>      总时间
      cpu <cpuline>     /proc/stat 首行
      P|pid|stat
      S|pid|Name=x PPid=x Uid=x Threads=x
      C|pid|cmdline
      T|pid|stat(线程)
    """
    procs: dict[int, dict] = {}
    threads: dict[int, dict[int, dict]] = {}
    t_stamp = 0.0
    cpu_total = 0
    for line in text.splitlines():
        if line.startswith("T="):
            try:
                t_stamp = float(line[2:])
            except ValueError:
                pass
        elif line.startswith("cpu "):
            parts = line.split()[1:]
            try:
                cpu_total = sum(int(p) for p in parts if p.isdigit())
            except ValueError:
                pass
        elif line.startswith("P|"):
            parts = line.split("|", 2)
            if len(parts) < 3:
                continue
            sp = split_proc_stat(parts[2])
            if not sp:
                continue
            pid, comm, f = sp
            try:
                pid_i = int(pid)
            except ValueError:
                continue
            procs[pid_i] = {
                "pid": pid_i, "comm": comm, "state": f[0] if f else "",
                "ppid": int(f[1]) if len(f) > 1 else 0,
                "utime": int(f[PROC_STAT_UTIME]) if len(f) > PROC_STAT_UTIME else 0,
                "stime": int(f[PROC_STAT_STIME]) if len(f) > PROC_STAT_STIME else 0,
                "rss_pages": int(f[PROC_STAT_RSS]) if len(f) > PROC_STAT_RSS else 0,
            }
        elif line.startswith("S|"):
            parts = line.split("|", 2)
            if len(parts) < 3:
                continue
            try:
                pid_i = int(parts[1])
            except ValueError:
                continue
            kv = dict(re.findall(r"(\w+):\s*(\S+)", parts[2]))
            p = procs.setdefault(pid_i, {"pid": pid_i, "comm": "", "state": "", "ppid": 0,
                                         "utime": 0, "stime": 0, "rss_pages": 0})
            p["name"] = kv.get("Name", "")
            p["threads_total"] = int(kv.get("Threads", "1") or 1)
            uid = kv.get("Uid", "0").split(",")[0]
            p["uid"] = uid
        elif line.startswith("C|"):
            parts = line.split("|", 2)
            if len(parts) >= 3:
                try:
                    pid_i = int(parts[1])
                except ValueError:
                    continue
                p = procs.setdefault(pid_i, {"pid": pid_i, "comm": "", "state": "", "ppid": 0,
                                             "utime": 0, "stime": 0, "rss_pages": 0})
                p["cmdline"] = parts[2].strip()
        elif line.startswith("T|"):
            parts = line.split("|", 2)
            if len(parts) < 3:
                continue
            try:
                pid_i = int(parts[1])
            except ValueError:
                continue
            sp = split_proc_stat(parts[2])
            if not sp:
                continue
            _, tcomm, f = sp
            tid = int(_)
            threads.setdefault(pid_i, {})[tid] = {
                "tid": tid, "comm": tcomm,
                "utime": int(f[PROC_STAT_UTIME]) if len(f) > PROC_STAT_UTIME else 0,
                "stime": int(f[PROC_STAT_STIME]) if len(f) > PROC_STAT_STIME else 0,
            }
    return {"t": t_stamp, "cpu_total": cpu_total, "procs": procs, "threads": threads}


# ---------------- 采集器 ----------------

PROC_SAMPLE_SCRIPT = r"""
sample() {
  echo "T=$(date +%s.%N 2>/dev/null || date +%s)"
  head -n 1 /proc/stat
  for d in /proc/[0-9]*; do
    pid=${d#/proc/}
    [ -r "$d/stat" ] || continue
    echo "P|$pid|$(cat "$d/stat" 2>/dev/null)"
    grep -E '^(Name|PPid|Uid|Threads):' "$d/status" 2>/dev/null | tr '\n' ';' | sed 's/;$//' | sed "s/^/S|$pid|/"
    echo ""
    c=$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null | head -c 1024)
    echo "C|$pid|$c"
    for t in "$d"/task/[0-9]*; do
      [ -r "$t/stat" ] && echo "T|$pid|$(cat "$t/stat" 2>/dev/null)"
    done
  done
}
sample
sleep 1
sample
"""

TID_PID_MAP_SCRIPT = (
    'for d in /proc/[0-9]*; do p=${d##*/}; '
    'for t in "$d"/task/[0-9]*; do echo "${t##*/} $p"; done; done 2>/dev/null'
)


class ProcessesCollector(BaseCollector):
    module = "processes"
    supported_methods = ("ps", "top", "proc")

    async def _collect(self, method: str) -> dict:
        if method == "ps":
            return await self._collect_ps()
        if method == "top":
            return await self._collect_top()
        return await self._collect_proc()

    async def _common_extra(self, items: dict, warnings: list[str]) -> None:
        """隐藏进程检测 + uid 映射 + 风险标注（所有方式共用）。"""
        import asyncio
        t_proc_pids, t_passwd = await asyncio.gather(
            self.run('ls -d /proc/[0-9]* 2>/dev/null | sed "s|/proc/||"', 20),
            self.run("cat /etc/passwd", 10),
        )
        proc_pids = {int(x) for x in t_proc_pids.stdout.split() if x.isdigit()}
        ps_pids = {p["pid"] for p in items.get("processes", [])}
        hidden = sorted(proc_pids - ps_pids)
        items["hidden_pids"] = hidden
        if hidden:
            warnings.append(f"发现 {len(hidden)} 个 /proc 存在但 ps 不可见的 PID（疑似用户态隐藏）：{hidden[:20]}")

        uid_map: dict[str, str] = {}
        for line in t_passwd.stdout.splitlines():
            parts = line.split(":")
            if len(parts) >= 3:
                uid_map[parts[2]] = parts[0]
        self._annotate(items, uid_map)

    async def _collect_ps(self) -> dict:
        import asyncio
        warnings: list[str] = []
        t_thr, t_args = await asyncio.gather(
            self.run("ps -eLo pid,lwp,ppid,user:32,pcpu,pmem,rss,vsz,stat,nlwp,etimes --no-headers 2>/dev/null", 25),
            self.run("ps -eo pid,args --no-headers 2>/dev/null", 25),
        )
        if not t_thr.ok and not t_thr.stdout:
            return {"items": {"processes": [], "threads": []},
                    "warnings": [f"ps 采集失败: {t_thr.stderr[:200]}"]}
        threads_raw = parse_ps_threads(t_thr.stdout)
        args_map = parse_ps_args(t_args.stdout)
        processes: dict[int, dict] = {}
        threads_by_pid: dict[int, list[dict]] = {}
        for t in threads_raw:
            pid = t["pid"]
            if pid not in processes:
                processes[pid] = {
                    "pid": pid, "ppid": t["ppid"], "user": t["user"],
                    "pcpu": 0.0, "pmem": t["pmem"], "rss_kb": t["rss_kb"],
                    "vsz_kb": t["vsz_kb"], "state": t["stat"], "nlwp": t["nlwp"],
                    "etimes": t["etimes"], "cmdline": args_map.get(pid, ""),
                    "comm": (args_map.get(pid, "") or "").split(" ")[0].split("/")[-1],
                }
                threads_by_pid[pid] = []
            processes[pid]["pcpu"] += t["pcpu"]
            threads_by_pid[pid].append({
                "tid": t["tid"], "user": t["user"], "pcpu": t["pcpu"],
                "rss_kb": t["rss_kb"], "state": t["stat"], "etimes": t["etimes"],
                "comm": "",
            })
        items = {"processes": sorted(processes.values(), key=lambda x: -x["pcpu"]),
                 "threads": threads_by_pid}
        await self._common_extra(items, warnings)
        return {"items": items, "warnings": warnings}

    async def _collect_top(self) -> dict:
        import asyncio
        warnings: list[str] = []
        t_top, t_map, t_passwd = await asyncio.gather(
            self.run("top -b -H -n 2 -d 1 -w 512 2>/dev/null | tail -n +1", 40),
            self.run(TID_PID_MAP_SCRIPT, 30),
            self.run("cat /etc/passwd", 10),
        )
        rows, err = parse_top(t_top.stdout, frame=2)
        if not rows and err:
            # 尝试第一帧
            rows, err2 = parse_top(t_top.stdout, frame=1)
            if rows:
                warnings.append("top 仅取到第一帧（首帧 CPU 为历史均值）")
            else:
                return {"items": {"processes": [], "threads": {}}, "warnings": [f"top 解析失败: {err}"]}
        tid_pid: dict[int, int] = {}
        for line in t_map.stdout.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                tid_pid[int(parts[0])] = int(parts[1])
        processes: dict[int, dict] = {}
        threads_by_pid: dict[int, list[dict]] = {}
        for r in rows:
            pid = tid_pid.get(r["tid"], r["tid"])
            p = processes.get(pid)
            if p is None:
                p = processes[pid] = {
                    "pid": pid, "ppid": 0, "user": r["user"], "pcpu": 0.0,
                    "pmem": r["pmem"], "rss_kb": r["res_kb"], "vsz_kb": 0,
                    "state": r["state"], "nlwp": 0, "etimes": 0,
                    "cmdline": r["command"], "comm": (r["command"] or "").split(" ")[0].split("/")[-1],
                }
                threads_by_pid[pid] = []
            p["pcpu"] += r["pcpu"]
            p["nlwp"] += 1
            threads_by_pid[pid].append({
                "tid": r["tid"], "user": r["user"], "pcpu": r["pcpu"],
                "rss_kb": r["res_kb"], "state": r["state"], "etimes": 0, "comm": r["command"],
            })
        uid_map = {}
        for line in t_passwd.stdout.splitlines():
            parts = line.split(":")
            if len(parts) >= 3:
                uid_map[parts[2]] = parts[0]
        items = {"processes": sorted(processes.values(), key=lambda x: -x["pcpu"]),
                 "threads": threads_by_pid}
        await self._common_extra(items, warnings)
        warnings.append("top 方式无父进程与启动时间（top 输出限制），切换 ps/proc 方式可获取")
        return {"items": items, "warnings": warnings}

    async def _collect_proc(self) -> dict:
        import asyncio
        warnings: list[str] = []
        t_proc, t_clk, t_passwd = await asyncio.gather(
            self.run(PROC_SAMPLE_SCRIPT, 90),
            self.run("getconf CLK_TCK 2>/dev/null || echo 100", 10),
            self.run("cat /etc/passwd", 10),
        )
        text = t_proc.stdout
        # 脚本输出两段采样，用时间戳行(T=)切分
        chunks: list[str] = []
        cur: list[str] = []
        for line in text.splitlines():
            if line.startswith("T=") and cur:
                chunks.append("\n".join(cur))
                cur = [line]
            else:
                cur.append(line)
        if cur:
            chunks.append("\n".join(cur))
        # 第一段以 T= 开头时 chunks[0] 为空
        chunks = [c for c in chunks if c.strip()]
        if len(chunks) < 2:
            return {"items": {"processes": [], "threads": {}},
                    "warnings": ["proc 采样失败（输出不完整）"]}
        s1 = parse_proc_sample(chunks[0])
        s2 = parse_proc_sample(chunks[1])
        try:
            clk = int(t_clk.stdout.strip() or 100)
        except ValueError:
            clk = 100
        dt = s2["t"] - s1["t"] if s2["t"] and s1["t"] and s2["t"] > s1["t"] else 1.0

        processes: dict[int, dict] = {}
        threads_by_pid: dict[int, list[dict]] = {}
        for pid, p2 in s2["procs"].items():
            p1 = s1["procs"].get(pid)
            ut2, st2 = p2["utime"], p2["stime"]
            ut1, st1 = (p1["utime"], p1["stime"]) if p1 else (0, 0)
            cpu = (ut2 + st2 - ut1 - st1) / (clk * dt) * 100.0 if dt > 0 else 0.0
            processes[pid] = {
                "pid": pid, "ppid": p2.get("ppid", 0), "user": "",
                "uid": p2.get("uid"),
                "pcpu": round(cpu, 2), "pmem": 0.0,
                "rss_kb": p2.get("rss_pages", 0) * 4,
                "vsz_kb": 0, "state": p2.get("state", ""),
                "nlwp": p2.get("threads_total", len(s2["threads"].get(pid, {}))),
                "cmdline": p2.get("cmdline", "") or f"[{p2.get('name') or p2.get('comm') or pid}]",
                "comm": p2.get("name") or p2.get("comm", ""),
            }
            tlist = []
            for tid, th2 in s2["threads"].get(pid, {}).items():
                th1 = s1["threads"].get(pid, {}).get(tid)
                t_ut1, t_st1 = (th1["utime"], th1["stime"]) if th1 else (0, 0)
                t_cpu = (th2["utime"] + th2["stime"] - t_ut1 - t_st1) / (clk * dt) * 100.0 if dt > 0 else 0.0
                tlist.append({"tid": tid, "user": "", "pcpu": round(t_cpu, 2), "rss_kb": 0,
                              "state": "", "etimes": 0, "comm": th2["comm"]})
            threads_by_pid[pid] = sorted(tlist, key=lambda x: -x["pcpu"])
        items = {"processes": sorted(processes.values(), key=lambda x: -x["pcpu"]),
                 "threads": threads_by_pid}
        await self._common_extra(items, warnings)
        # proc 方式本身即全集，隐藏检测无意义时移除
        return {"items": items, "warnings": warnings}

    def _annotate(self, items: dict, uid_map: dict[str, str]) -> None:
        """风险标注 + uid 补全。"""
        for p in items.get("processes", []):
            if not p.get("user"):
                p["user"] = uid_map.get(str(p.get("uid", "")), str(p.get("uid", "?")))
            risks: list[str] = []
            level = ""
            cmd = p.get("cmdline", "") or ""
            first = cmd.split(" ")[0] if cmd else ""
            path_prefix = first if first.startswith("/") else ""
            if path_prefix.startswith(SUSPICIOUS_PATH_PREFIXES):
                risks.append("可执行文件位于临时目录")
                level = "high"
            if path_prefix and not cmd.startswith("["):
                # 展示真实路径：cmdline[0] 即 exe 参数
                p["exe"] = first
            if p.get("pcpu", 0) > 80:
                risks.append(f"CPU {p['pcpu']:.0f}%")
                level = level or "medium"
            p["risks"] = risks
            p["risk_level"] = level
