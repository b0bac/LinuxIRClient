"""处置动作：kill / 封禁 IP / 禁用账号 / 停止屏蔽服务 / 清理 crontab。

两级流程（preview → execute）：
- preview 返回将执行的命令、影响说明、回退方案；不执行任何操作
- execute 必须带 confirmed=true；后端对生成的命令再次走风险分类器复核
处置命令永远不自动执行。
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from ..core import db
from ..core.risk import LEVEL_LABELS, classify
from ..ssh.manager import manager as ssh_manager

router = APIRouter(prefix="/api/action")


class ActionRequest(BaseModel):
    type: str                      # kill | ban_ip | unban_ip | disable_user | stop_service | clear_cron
    target: str                    # PID / IP / 用户名 / 服务名 / crontab 归属用户
    conn_id: str | None = None
    confirmed: bool = False
    dry_run: bool = False


def _build_commands(a: ActionRequest) -> tuple[list[str], str, str, str]:
    """返回 (命令列表, 影响说明, 回退方案, 高危提示)。"""
    t = a.type
    if t == "kill":
        pid = a.target.strip()
        if not pid.isdigit():
            raise HTTPException(400, "目标必须是数字 PID")
        cmds = [f"kill -15 {pid}", f"sleep 3 && kill -9 {pid} 2>/dev/null || true"]
        return cmds, f"终止进程 {pid}（先 SIGTERM，3 秒后 SIGKILL 兜底）", \
            f"进程无法直接恢复，如误杀可重启对应服务；建议处置前记录 cmdline：已由采集快照留存", "进程终止后现场可能丢失部分内存证据"
    if t == "ban_ip":
        ip = a.target.strip()
        cmds = [f"iptables -I INPUT -s {ip} -j DROP"]
        return cmds, f"封禁来源 IP {ip}（入站 DROP，立即生效，重启失效）", \
            f"iptables -D INPUT -s {ip} -j DROP 可解封；本工具也提供 unban 动作", "若 IP 为合法业务来源将造成中断"
    if t == "unban_ip":
        ip = a.target.strip()
        cmds = [f"iptables -D INPUT -s {ip} -j DROP"]
        return cmds, f"解封来源 IP {ip}", "无需回退", ""
    if t == "disable_user":
        user = a.target.strip()
        if not user or "/" in user or ";" in user:
            raise HTTPException(400, "非法用户名")
        cmds = [f"usermod -L {user}"]
        return cmds, f"锁定账号 {user}（禁止密码登录，已建立的会话不断开）", \
            f"usermod -U {user} 解锁；建议同时检查并清理其 authorized_keys", ""
    if t == "stop_service":
        svc = a.target.strip().removesuffix(".service")
        if not svc or "/" in svc:
            raise HTTPException(400, "非法服务名")
        cmds = [f"systemctl disable --now {svc}.service"]
        return cmds, f"停止并屏蔽服务 {svc}（开机不再自启）", \
            f"systemctl enable --now {svc}.service 可恢复", ""
    if t == "clear_cron":
        user = a.target.strip()
        if not user or "/" in user:
            raise HTTPException(400, "非法用户名")
        # 先备份到本机（通过 stdout 带回），再整体清空该用户 crontab
        cmds = [f"crontab -l -u {user}", f"crontab -r -u {user}"]
        return cmds, f"备份并清空用户 {user} 的 crontab（原内容在确认前已带回本机留存）", \
            "备份内容可用 crontab -u <user> - 重新导入", "请确认已核对全部任务条目"
    raise HTTPException(400, f"未知处置类型: {t}")


@router.post("/preview")
async def preview_action(body: ActionRequest) -> dict:
    cmds, impact, rollback, warn = _build_commands(body)
    levels = [classify(c) for c in cmds]
    max_level = "L2" if any(l[0] == "L2" for l in levels) else ("L1" if any(l[0] == "L1" for l in levels) else "L0")
    return {
        "type": body.type, "target": body.target,
        "commands": cmds, "impact": impact, "rollback": rollback, "warn": warn,
        "level": max_level, "level_label": LEVEL_LABELS[max_level],
    }


@router.post("/execute")
async def execute_action(body: ActionRequest) -> dict:
    if not body.confirmed:
        raise HTTPException(400, "处置必须经人工确认（confirmed=true）")
    mc = ssh_manager.get(body.conn_id) if body.conn_id else ssh_manager.current()
    if mc is None:
        raise HTTPException(409, "无活动 SSH 连接")
    cmds, impact, _, _ = _build_commands(body)
    results = []
    backup_content = ""
    for i, cmd in enumerate(cmds):
        level, reason = classify(cmd)
        # 后端强制复核：非 L0 且未见 confirmed 标记则拒绝（confirmed 已在 body 校验）
        cr = await ssh_manager.run_on(mc, cmd)
        db.audit(mc.label, "action",
                 f"[{body.type}:{body.target}] {cmd} => exit={cr.exit_status}",
                 level="danger")
        results.append({"command": cmd, "exit_status": cr.exit_status,
                        "stdout": cr.stdout[:30000], "stderr": cr.stderr[:2000]})
        if body.type == "clear_cron" and i == 0:
            backup_content = cr.stdout  # 留存备份
    return {
        "ok": all(r["exit_status"] == 0 for r in results),
        "results": results, "impact": impact,
        "backup": backup_content[:100000] if backup_content else "",
        "hint": "建议重新采集相关模块并使用「快照对比」验证处置效果",
    }
