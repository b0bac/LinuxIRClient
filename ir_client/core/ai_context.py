"""AI 上下文组装：把已采集数据压缩为紧凑摘要注入对话，附内置应急 Playbook。"""
from __future__ import annotations

import json

MAX_CTX_CHARS = 24000  # 采集摘要总长上限（约 8-12k token）


def summarize_module(module: str, env: dict) -> str:
    """单个模块 envelope → 紧凑摘要文本。"""
    items = env.get("items") or {}
    out: list[str] = []

    if module == "system_info":
        host = items.get("hostname", "?")
        out.append(f"主机 {host} | 系统 {items.get('os', '?')} | 内核 {items.get('kernel', '')[:40]} | "
                   f"CPU {items.get('cpu_cores', '?')} 核 | 当前用户 {items.get('current_user', '?')}")

    elif module == "users":
        accounts = items.get("accounts", [])
        out.append(f"账号共 {len(accounts)} 个")
        risky = [a for a in accounts if a.get("risk_level") == "high"]
        if risky:
            out.append("UID=0 非 root 账号: " + ", ".join(a["name"] for a in risky))
        pw = items.get("password_status", [])
        empty_pw = [p["name"] for p in pw if p.get("empty_password")]
        if empty_pw:
            out.append(f"空密码账号: {', '.join(empty_pw)}")
        logins = items.get("current_logins", [])
        if logins:
            out.append("当前在线: " + "; ".join(f"{l['user']}@{l.get('from', '-')}" for l in logins[:8]))
        failed = items.get("failed_logins", [])
        if failed:
            out.append(f"失败登录 {len(failed)} 条（lastb）")
        sus = []
        for hf in items.get("history_files", []):
            for s in hf.get("suspects", [])[:10]:
                sus.append(f"[{hf['user']}] #{s['line_no']} {s['text'][:100]}")
        if sus:
            out.append("可疑命令历史:\n" + "\n".join(sus[:30]))
        aks = items.get("authorized_keys", [])
        if aks:
            out.append(f"authorized_keys: {len(aks)} 用户持有（" + ", ".join(f"{a['user']}:{len(a['keys'])}把" for a in aks[:10]) + "）")

    elif module == "processes":
        procs = items.get("processes", [])
        out.append(f"进程 {len(procs)} 个")
        top = sorted(procs, key=lambda p: -(p.get("pcpu") or 0))[:10]
        out.append("CPU TOP10:\n" + "\n".join(
            f"  [{p['pid']}] {p.get('user', '?')} cpu={p.get('pcpu', 0)}% {p.get('cmdline', '')[:90]}" for p in top))
        risky = [p for p in procs if p.get("risk_level") in ("high", "medium")][:15]
        if risky:
            out.append("可疑进程:\n" + "\n".join(
                f"  [{p['pid']}] {p.get('cmdline', '')[:90]} ({';'.join(p.get('risks', []))})" for p in risky))
        hidden = items.get("hidden_pids", [])
        if hidden:
            out.append(f"隐藏进程 PID（/proc 有 ps 无）: {hidden[:20]}")

    elif module == "network":
        conns = items.get("connections", [])
        listen = [c for c in conns if c.get("state") == "LISTEN"]
        estab = [c for c in conns if c.get("state") == "ESTABLISHED"]
        out.append(f"连接 {len(conns)} 条（监听 {len(listen)}，已建立 {len(estab)}）")
        if listen:
            out.append("监听端口:\n" + "\n".join(
                f"  {c['proto']} {c['lip']}:{c['lport']} <- {c.get('process', '-')}({c.get('pid', '-')})"
                + (f" [!{'；'.join(c['risks'])}]" if c.get("risks") else "")
                for c in listen[:25]))
        if estab:
            out.append("外联 TOP:\n" + "\n".join(
                f"  {c['lip']}:{c['lport']} -> {c['rip']}:{c['rport']} ({c.get('process', '-')})" for c in estab[:20]))

    elif module == "files":
        files = items.get("files", [])
        out.append(f"近 {items.get('days', 7)} 天变化文件 {items.get('total', len(files))} 个（高危 {items.get('high_risk_count', 0)}）")
        risky = [f for f in files if f.get("risk_level") == "high"][:20]
        if risky:
            out.append("高危文件:\n" + "\n".join(
                f"  {f['mtime']} {f['mode']} {f['path']} ({';'.join(f['risks'])})" for f in risky))

    elif module == "startup":
        out.append(f"systemd 服务 {items.get('services_total', 0)} 个（自启且运行 {items.get('enabled_running', 0)}），timer {len(items.get('timers', []))} 个")
        risky_files = []
        for g, lst in (items.get("file_groups") or {}).items():
            for e in lst:
                if e.get("risk_level") in ("high", "medium"):
                    risky_files.append(f"  [{g}] {e['path']} ({';'.join(e.get('risks', []))})")
        if risky_files:
            out.append("可疑启动文件:\n" + "\n".join(risky_files[:20]))

    elif module == "cron":
        entries = items.get("entries", [])
        out.append(f"计划任务 {len(entries)} 条（高危 {items.get('high_risk_count', 0)}）")
        all_lines = [f"  [{e['source']}] {e['schedule']} {e['command'][:90]}" for e in entries[:40]]
        if all_lines:
            out.append("任务清单:\n" + "\n".join(all_lines))

    warnings = env.get("warnings") or []
    if warnings:
        out.append(f"(采集警告: {'; '.join(warnings[:3])})")
    return "\n".join(out)


def build_context(collected: dict[str, dict], use_modules: list[str] | None = None) -> str:
    """collected: {module: envelope}（前端勾选过滤后传入）。"""
    parts: list[str] = []
    total = 0
    for mod in use_modules or list(collected.keys()):
        env = collected.get(mod)
        if not env:
            continue
        s = f"### {mod}\n{summarize_module(mod, env)}"
        parts.append(s)
        total += len(s)
        if total > MAX_CTX_CHARS:
            parts.append("…（其余模块因长度限制省略）")
            break
    return "\n\n".join(parts)


SYSTEM_PROMPT = """你是资深 Linux 应急响应专家，正通过一个 SSH 应急工具协助工程师处置一台疑似被入侵的服务器。

## 你的工作方式
1. **基于真实采集数据分析**：下方提供的"主机采集摘要"是真实数据，优先引用它推理，不要凭空假设。
2. **启发式引导**：像现场指挥一样，一次给出 1-2 个最值得排查的方向和理由，等待用户反馈后继续深入，而不是一次性罗列所有检查项。
3. **建议命令**：需要进一步取证时，给出具体命令。**必须**将建议执行的命令放在独立代码块中，语言标记为 cmd-exec，格式：

```cmd-exec
命令内容
```

4. **风险意识**：只读命令可以放心建议；需要处置（kill/封禁/删文件/禁账号）时，必须先说明影响与回退方法，再给命令。不要主动建议破坏性操作，除非证据充分。
5. **结论克制**：区分"确凿证据"与"疑似"，不确定时明说。

## 常见入侵场景排查要点（内部参考）
- **挖矿木马**：异常高 CPU 进程（常伪装系统名）、/tmp 与 /dev/shm 可执行文件、crontab 持久化、stratum+tcp 外联、ld.so.preload 劫持、失陷后 SSH 公钥植入
- **Webshell**：web 目录新脚本文件、对外监听异常端口、www-data 用户的 shell 进程、异常 POST 外联
- **后门账号**：/etc/passwd 中 UID=0 非 root、空密码、新 authorized_keys、隐藏用户（名类似系统服务）
- **恶意定时任务**：crontab 中 curl|bash、wget 下载执行、/tmp 路径、base64 解码执行
- **异常外联**：ESTABLISHED 到陌生 IP 的高位端口、UDP 大流量、DNS 隧道特征
- **暴力破解**：lastb 失败突增、auth 日志、成功登录的陌生 IP（结合 last 来源）

## 输出风格
- 中文，简洁专业，先结论后依据
- 引用采集数据时给出具体字段值（PID/路径/账号名）
- 每轮回复保持聚焦，避免信息倾倒"""


def build_system_prompt(collected: dict[str, dict], use_modules: list[str] | None = None,
                        custom_playbook: str = "") -> str:
    parts = [SYSTEM_PROMPT]
    ctx = build_context(collected, use_modules)
    if ctx:
        parts.append("## 主机采集摘要（真实数据）\n" + ctx)
    if custom_playbook.strip():
        parts.append("## 用户自定义排查手册\n" + custom_playbook.strip())
    return "\n\n".join(parts)
