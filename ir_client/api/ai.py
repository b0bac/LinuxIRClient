"""AI 应急对话：SSE 流式 + 采集上下文注入 + 命令执行（风险分级门控）。"""
from __future__ import annotations

import json

from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from ..core import crypto, db
from ..core.ai_context import build_system_prompt
from ..core.risk import LEVEL_LABELS, classify
from ..core.db import get_preferences
from ..ssh.manager import manager as ssh_manager

router = APIRouter(prefix="/api/ai")


class ChatMessage(BaseModel):
    role: str
    content: str


class ChatRequest(BaseModel):
    messages: list[ChatMessage]
    use_modules: list[str] | None = None
    llm_id: int | None = None


class ExecRequest(BaseModel):
    conn_id: str | None = None
    command: str
    reason: str = ""


def _load_llm(llm_id: int | None):
    conn = db.get_db()
    if llm_id:
        row = conn.execute("SELECT * FROM llm_configs WHERE id=?", (llm_id,)).fetchone()
    else:
        row = conn.execute("SELECT * FROM llm_configs WHERE is_default=1").fetchone() \
            or conn.execute("SELECT * FROM llm_configs ORDER BY id LIMIT 1").fetchone()
    if row is None:
        raise HTTPException(400, "未配置大模型，请先在「配置」页签添加")
    return row


@router.post("/chat")
async def chat(body: ChatRequest):
    """SSE 流式对话。事件：token（增量文本）/ done（完整回复）/ error。"""
    llm = _load_llm(body.llm_id)

    # 上下文：当前内存中已采集数据不可用（在前端），由前端把摘要内容随 messages 之外传入？
    # 设计：前端维护 use_modules，后端在此重新读取"当前会话最近一次各模块采集结果缓存"。
    from ..state import last_collected
    collected = dict(last_collected.get_all())
    prefs = get_preferences()
    system_prompt = build_system_prompt(collected, body.use_modules, prefs.get("custom_playbook", ""))

    msgs = [{"role": "system", "content": system_prompt}] + [m.model_dump() for m in body.messages]

    import asyncio
    from openai import AsyncOpenAI
    client = AsyncOpenAI(
        base_url=llm["base_url"], api_key=crypto.decrypt(llm["api_key_enc"]) or "EMPTY",
        default_headers=json.loads(llm["extra_json"] or "{}"), timeout=180,
    )

    async def gen():
        full = []
        try:
            stream = await client.chat.completions.create(
                model=llm["model"], temperature=llm["temperature"], max_tokens=llm["max_tokens"],
                messages=msgs, stream=True,
            )
            async for chunk in stream:
                delta = chunk.choices[0].delta.content if chunk.choices else None
                if delta:
                    full.append(delta)
                    yield f"event: token\ndata: {json.dumps(delta, ensure_ascii=False)}\n\n"
            yield f"event: done\ndata: {json.dumps(''.join(full), ensure_ascii=False)}\n\n"
        except Exception as e:
            yield f"event: error\ndata: {json.dumps(f'{type(e).__name__}: {e}', ensure_ascii=False)}\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


class ClassifyRequest(BaseModel):
    command: str


@router.post("/classify")
async def classify_command(body: ClassifyRequest) -> dict:
    level, reason = classify(body.command)
    return {"command": body.command, "level": level, "level_label": LEVEL_LABELS[level], "reason": reason}


@router.post("/exec")
async def exec_command(body: ExecRequest) -> dict:
    """执行 AI/用户命令。L2 拒绝直接执行（前端必须先经确认流程，后端仍强制复核）。"""
    level, reason = classify(body.command)
    mc = ssh_manager.get(body.conn_id) if body.conn_id else ssh_manager.current()
    if mc is None:
        raise HTTPException(409, "无活动 SSH 连接")
    if level == "L2" and not body.reason.startswith("[confirmed]"):
        return {"executed": False, "need_confirm": True, "level": level,
                "level_label": LEVEL_LABELS[level], "reason": reason}
    cr = await ssh_manager.run_on(mc, body.command)
    confirm_mark = "（人工确认后执行）" if level != "L0" else ""
    db.audit(mc.label, "ai_exec" if body.reason else "exec",
             f"{body.command[:300]} => exit={cr.exit_status}{confirm_mark}",
             level="danger" if level == "L2" else ("warn" if level == "L1" else "info"))
    return {
        "executed": True, "level": level, "level_label": LEVEL_LABELS[level], "reason": reason,
        "exit_status": cr.exit_status, "stdout": cr.stdout[:60000], "stderr": cr.stderr[:5000],
        "timed_out": cr.timed_out,
    }
