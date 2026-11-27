"""应急报告导出：基于快照生成 Markdown / HTML。"""
from __future__ import annotations

import html as html_mod
from datetime import datetime

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response

from ..core import db, snapshots as snap_store

router = APIRouter(prefix="/api/report")

MODULE_TITLES = {
    "system_info": "主机概览", "users": "用户与登录", "processes": "进程与线程",
    "network": "网络连接", "files": "近 N 天变化文件", "startup": "启动项", "cron": "计划任务",
}


def _md_module(mod: str, env: dict) -> str:
    from ..core.ai_context import summarize_module
    summary = summarize_module(mod, env)
    warnings = env.get("warnings") or []
    warn_txt = ("\n> 采集警告：" + "；".join(warnings)) if warnings else ""
    return f"### {MODULE_TITLES.get(mod, mod)}\n\n```\n{summary}\n```{warn_txt}\n"


def build_markdown(snap: dict, audit: list[dict]) -> str:
    meta = snap.get("modules", {}).get("system_info", {}).get("items", {})
    lines = [
        "# Linux 应急响应报告",
        "",
        f"- **主机**：{meta.get('hostname', snap.get('host', '?'))}（{snap.get('host', '')}）",
        f"- **系统**：{meta.get('os', '?')} / {meta.get('kernel', '')}",
        f"- **快照时间**：{snap.get('created_at', '')}（{snap.get('name', '') or '未命名'}）",
        f"- **报告生成**：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **生成工具**：IR-Client v0.1.0",
        "",
        "---",
        "",
    ]
    for mod in ("system_info", "users", "processes", "network", "files", "startup", "cron"):
        env = snap.get("modules", {}).get(mod)
        if env:
            lines.append(_md_module(mod, env))
    if audit:
        lines.append("### 操作与处置时间线（审计日志）\n")
        lines.append("| 时间 | 主机 | 动作 | 详情 | 级别 |")
        lines.append("|------|------|------|------|------|")
        for a in audit[-80:]:
            lines.append(f"| {a['ts']} | {a['host']} | {a['action']} | {str(a['detail'])[:120].replace('|', '\\|')} | {a['level']} |")
        lines.append("")
    lines.append("---")
    lines.append("*本报告由 IR-Client 基于采集快照自动生成，风险标注为规则初筛结果，请结合人工研判。*")
    return "\n".join(lines)


HTML_TMPL = """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>Linux 应急响应报告</title>
<style>
body{{font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;max-width:900px;margin:40px auto;padding:0 24px;color:#1f2937;line-height:1.7}}
h1{{border-bottom:3px solid #0891b2;padding-bottom:8px}} h3{{color:#0e7490;margin-top:28px;border-left:4px solid #0891b2;padding-left:8px}}
pre{{background:#f1f5f9;border:1px solid #e2e8f0;border-radius:6px;padding:12px;white-space:pre-wrap;word-break:break-all;font-size:12.5px}}
table{{border-collapse:collapse;width:100%;font-size:12.5px}} th,td{{border:1px solid #cbd5e1;padding:4px 8px;text-align:left}}
th{{background:#f1f5f9}} .muted{{color:#64748b;font-size:12px}}
@media print{{body{{margin:0}}}}
</style></head><body>{body}</body></html>"""


def _md_to_html(md: str) -> str:
    """极简 Markdown → HTML（标题/粗体/行内代码/代码块/表格/引用/分隔线）。"""
    import re
    out: list[str] = []
    in_code = False
    in_table = False
    for line in md.splitlines():
        if line.startswith("```"):
            if in_code:
                out.append("</pre>")
                in_code = False
            else:
                out.append("<pre>")
                in_code = True
            continue
        if in_code:
            out.append(html_mod.escape(line))
            continue
        if line.startswith("|"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if all(re.fullmatch(r":?-+:?", c) for c in cells):
                continue
            row = "".join(f"<td>{html_mod.escape(c)}</td>" for c in cells)
            tag = "th" if not in_table else "td"
            if not in_table:
                out.append("<table>")
                in_table = True
                row = "".join(f"<th>{html_mod.escape(c)}</th>" for c in cells)
            out.append(f"<tr>{row}</tr>")
            continue
        if in_table:
            out.append("</table>")
            in_table = False
        if line.startswith("### "):
            out.append(f"<h3>{html_mod.escape(line[4:])}</h3>")
        elif line.startswith("## "):
            out.append(f"<h2>{html_mod.escape(line[3:])}</h2>")
        elif line.startswith("# "):
            out.append(f"<h1>{html_mod.escape(line[2:])}</h1>")
        elif line.startswith("> "):
            out.append(f"<blockquote>{html_mod.escape(line[2:])}</blockquote>")
        elif line.strip() == "---":
            out.append("<hr>")
        elif line.startswith("- "):
            out.append(f"<li>{_inline(line[2:])}</li>")
        elif line.strip().startswith("*") and line.strip().endswith("*") and not line.strip().startswith("**"):
            out.append(f"<p class=muted>{html_mod.escape(line.strip().strip('*'))}</p>")
        elif line.strip():
            out.append(f"<p>{_inline(line)}</p>")
    if in_table:
        out.append("</table>")
    if in_code:
        out.append("</pre>")
    return "\n".join(out)


def _inline(text: str) -> str:
    import re
    t = html_mod.escape(text)
    t = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", t)
    t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)
    return t


@router.get("/{snapshot_id}")
async def export_report(snapshot_id: int, fmt: str = "html"):
    snap = snap_store.get_snapshot(snapshot_id)
    if snap is None:
        raise HTTPException(404, "snapshot not found")
    audit = db.get_audit(500)
    # 只保留该主机的审计
    host = snap.get("host", "")
    audit = [a for a in audit if not host or a["host"] == host] or audit
    md = build_markdown(snap, audit)
    if fmt == "md":
        return Response(content=md, media_type="text/markdown; charset=utf-8",
                        headers={"Content-Disposition": f"attachment; filename=ir_report_{snapshot_id}.md"})
    page = HTML_TMPL.format(body=_md_to_html(md))
    return Response(content=page, media_type="text/html; charset=utf-8")
