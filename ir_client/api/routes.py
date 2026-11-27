"""REST API：连接管理 / 采集 / 配置（LLM、服务器、偏好）/ 审计。"""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ..collectors import get_collector_class
from ..core import crypto, db
from ..core.db import get_preferences, set_preferences
from ..ssh.manager import AuthSpec, ConnectionSpec, HopSpec, manager as ssh_manager

router = APIRouter(prefix="/api")


# ---------- 模型 ----------

class AuthModel(BaseModel):
    method: str = "password"          # password | key
    password: str = ""
    key_path: str = ""
    passphrase: str = ""


class HopModel(BaseModel):
    host: str
    port: int = 22
    username: str = "root"
    auth: AuthModel = Field(default_factory=AuthModel)


class ConnectSpecModel(BaseModel):
    host: str = ""
    port: int = 22
    username: str = "root"
    auth: AuthModel = Field(default_factory=AuthModel)
    jumps: list[HopModel] = Field(default_factory=list)
    server_id: int | None = None      # 传入则使用已保存配置
    use_sudo: bool = False
    sudo_password: str = ""


class LLMModel(BaseModel):
    name: str
    base_url: str
    api_key: str = ""
    model: str
    temperature: float = 0.2
    max_tokens: int = 4096
    extra_headers: dict[str, str] = Field(default_factory=dict)
    is_default: bool = False


class LLMUpdateModel(BaseModel):
    name: str | None = None
    base_url: str | None = None
    api_key: str | None = None        # 为空表示不修改
    model: str | None = None
    temperature: float | None = None
    max_tokens: int | None = None
    extra_headers: dict[str, str] | None = None
    is_default: bool | None = None


class ServerModel(BaseModel):
    name: str
    host: str
    port: int = 22
    username: str = "root"
    auth_method: str = "password"
    secret: str = ""                  # 密码 或 passphrase（保存时加密）
    key_path: str = ""
    jumps: list[HopModel] = Field(default_factory=list)
    use_sudo: bool = False
    sudo_secret: str = ""             # sudo 密码（空=仅免密；保存时加密）


class CollectModel(BaseModel):
    conn_id: str | None = None
    method: str | None = None


def _auth_from(m: AuthModel) -> AuthSpec:
    return AuthSpec(method=m.method, password=m.password, key_path=m.key_path, passphrase=m.passphrase)


def _spec_from(m: ConnectSpecModel) -> ConnectionSpec:
    return ConnectionSpec(
        host=m.host, port=m.port, username=m.username, auth=_auth_from(m.auth),
        jumps=[HopSpec(host=j.host, port=j.port, username=j.username, auth=_auth_from(j.auth)) for j in m.jumps],
    )


# ---------- 基础 ----------

@router.get("/health")
async def health() -> dict:
    from .. import __version__
    return {"ok": True, "version": __version__}


# ---------- 连接 ----------

async def _resolve_spec(body: ConnectSpecModel) -> ConnectionSpec:
    if body.server_id:
        row = db.get_db().execute("SELECT * FROM servers WHERE id=?", (body.server_id,)).fetchone()
        if row is None:
            raise HTTPException(404, f"server {body.server_id} not found")
        auth = AuthSpec(
            method=row["auth_method"],
            password=crypto.decrypt(row["secret_enc"]) if row["auth_method"] == "password" else "",
            key_path=row["key_path"] or "",
            passphrase=crypto.decrypt(row["secret_enc"]) if row["auth_method"] == "key" else "",
        )
        jumps_raw = json.loads(row["jump_json"] or "[]")
        jumps = [
            HopSpec(
                host=j["host"], port=j.get("port", 22), username=j.get("username", "root"),
                auth=AuthSpec(
                    method=j.get("auth", {}).get("method", "password"),
                    password=j.get("auth", {}).get("password", ""),
                    key_path=j.get("auth", {}).get("key_path", ""),
                    passphrase=j.get("auth", {}).get("passphrase", ""),
                ),
            )
            for j in jumps_raw
        ]
        return ConnectionSpec(
            host=row["host"], port=row["port"], username=row["username"], auth=auth, jumps=jumps,
            use_sudo=bool(row["use_sudo"]),
            sudo_password=crypto.decrypt(row["sudo_secret_enc"]),
        )
    if not body.host:
        raise HTTPException(400, "host 或 server_id 必填")
    return _spec_from(body)


@router.post("/connections/test")
async def test_connection(body: ConnectSpecModel) -> dict:
    spec = await _resolve_spec(body)
    return await ssh_manager.test(spec)


@router.post("/connections")
async def create_connection(body: ConnectSpecModel) -> dict:
    spec = await _resolve_spec(body)
    try:
        mc = await ssh_manager.connect(spec)
    except Exception as e:  # asyncssh.Error / OSError
        raise HTTPException(502, f"连接失败: {type(e).__name__}: {e}")
    from ..collectors import SystemInfoCollector
    info = await SystemInfoCollector(mc).collect()
    return {
        "conn_id": mc.id, "label": mc.label, "system_info": info,
        "is_root": mc.is_root, "sudo_mode": mc.sudo_mode,
    }


@router.get("/connections")
async def list_connections() -> dict:
    return {"connections": ssh_manager.list(), "current": (ssh_manager.current().id if ssh_manager.current() else None)}


@router.delete("/connections/{conn_id}")
async def close_connection(conn_id: str) -> dict:
    ok = await ssh_manager.close(conn_id)
    if not ok:
        raise HTTPException(404, "connection not found")
    return {"ok": True}


# ---------- 采集 ----------

@router.post("/collect/{module}")
async def collect(module: str, body: CollectModel) -> dict:
    cls = get_collector_class(module)
    if cls is None:
        raise HTTPException(404, f"unknown module: {module}")
    mc = ssh_manager.get(body.conn_id) if body.conn_id else ssh_manager.current()
    if mc is None:
        raise HTTPException(409, "无活动 SSH 连接")
    try:
        env = await cls(mc).collect(body.method)
        from ..state import last_collected
        last_collected.update(module, env)
        return env
    except Exception as e:
        import logging
        import traceback
        logging.error("collect %s failed: %s\n%s", module, e, traceback.format_exc())
        raise HTTPException(500, f"采集失败: {type(e).__name__}: {e}")


# ---------- LLM 配置 ----------

def _row_to_llm(r) -> dict:
    return {
        "id": r["id"], "name": r["name"], "base_url": r["base_url"],
        "api_key_masked": crypto.mask(crypto.decrypt(r["api_key_enc"])),
        "model": r["model"], "temperature": r["temperature"], "max_tokens": r["max_tokens"],
        "extra_headers": json.loads(r["extra_json"] or "{}"),
        "is_default": bool(r["is_default"]),
    }


@router.get("/llm")
async def list_llm() -> dict:
    rows = db.get_db().execute("SELECT * FROM llm_configs ORDER BY id").fetchall()
    return {"items": [_row_to_llm(r) for r in rows]}


@router.post("/llm")
async def create_llm(body: LLMModel) -> dict:
    conn = db.get_db()
    if body.is_default:
        conn.execute("UPDATE llm_configs SET is_default=0")
    cur = conn.execute(
        "INSERT INTO llm_configs (name, base_url, api_key_enc, model, temperature, max_tokens, extra_json, is_default, created_at, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?)",
        (body.name, body.base_url.rstrip("/"), crypto.encrypt(body.api_key), body.model,
         body.temperature, body.max_tokens, json.dumps(body.extra_headers), int(body.is_default),
         db.now_iso(), db.now_iso()),
    )
    conn.commit()
    row = conn.execute("SELECT * FROM llm_configs WHERE id=?", (cur.lastrowid,)).fetchone()
    return _row_to_llm(row)


@router.put("/llm/{llm_id}")
async def update_llm(llm_id: int, body: LLMUpdateModel) -> dict:
    conn = db.get_db()
    row = conn.execute("SELECT * FROM llm_configs WHERE id=?", (llm_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "not found")
    fields: dict[str, Any] = {}
    if body.name is not None:
        fields["name"] = body.name
    if body.base_url is not None:
        fields["base_url"] = body.base_url.rstrip("/")
    if body.model is not None:
        fields["model"] = body.model
    if body.temperature is not None:
        fields["temperature"] = body.temperature
    if body.max_tokens is not None:
        fields["max_tokens"] = body.max_tokens
    if body.extra_headers is not None:
        fields["extra_json"] = json.dumps(body.extra_headers)
    if body.api_key:  # 为空 = 不修改
        fields["api_key_enc"] = crypto.encrypt(body.api_key)
    if body.is_default is not None and body.is_default:
        conn.execute("UPDATE llm_configs SET is_default=0")
        fields["is_default"] = 1
    if fields:
        sets = ", ".join(f"{k}=?" for k in fields)
        conn.execute(f"UPDATE llm_configs SET {sets}, updated_at=? WHERE id=?",
                     (*fields.values(), db.now_iso(), llm_id))
        conn.commit()
    row = conn.execute("SELECT * FROM llm_configs WHERE id=?", (llm_id,)).fetchone()
    return _row_to_llm(row)


@router.delete("/llm/{llm_id}")
async def delete_llm(llm_id: int) -> dict:
    conn = db.get_db()
    conn.execute("DELETE FROM llm_configs WHERE id=?", (llm_id,))
    conn.commit()
    return {"ok": True}


@router.post("/llm/{llm_id}/test")
async def test_llm(llm_id: int) -> dict:
    row = db.get_db().execute("SELECT * FROM llm_configs WHERE id=?", (llm_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "not found")
    try:
        from openai import OpenAI
        client = OpenAI(
            base_url=row["base_url"], api_key=crypto.decrypt(row["api_key_enc"]) or "EMPTY",
            default_headers=json.loads(row["extra_json"] or "{}"),
        )
        resp = client.chat.completions.create(
            model=row["model"], max_tokens=32,
            messages=[{"role": "user", "content": "回复：ok"}],
        )
        text = (resp.choices[0].message.content or "").strip() if resp.choices else ""
        return {"ok": True, "reply": text[:100]}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}


# ---------- SSH 服务器配置 ----------

def _row_to_server(r) -> dict:
    return {
        "id": r["id"], "name": r["name"], "host": r["host"], "port": r["port"],
        "username": r["username"], "auth_method": r["auth_method"],
        "secret_masked": crypto.mask(crypto.decrypt(r["secret_enc"])),
        "key_path": r["key_path"], "jumps": json.loads(r["jump_json"] or "[]"),
        "use_sudo": bool(r["use_sudo"]),
        "sudo_secret_masked": crypto.mask(crypto.decrypt(r["sudo_secret_enc"])),
    }


@router.get("/servers")
async def list_servers() -> dict:
    rows = db.get_db().execute("SELECT * FROM servers ORDER BY id").fetchall()
    return {"items": [_row_to_server(r) for r in rows]}


@router.post("/servers")
async def create_server(body: ServerModel) -> dict:
    conn = db.get_db()
    jumps = [j.model_dump() for j in body.jumps]
    cur = conn.execute(
        "INSERT INTO servers (name, host, port, username, auth_method, secret_enc, key_path, jump_json, use_sudo, sudo_secret_enc, created_at, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (body.name, body.host, body.port, body.username, body.auth_method,
         crypto.encrypt(body.secret), body.key_path, json.dumps(jumps, ensure_ascii=False),
         int(body.use_sudo), crypto.encrypt(body.sudo_secret),
         db.now_iso(), db.now_iso()),
    )
    conn.commit()
    row = conn.execute("SELECT * FROM servers WHERE id=?", (cur.lastrowid,)).fetchone()
    return _row_to_server(row)


@router.put("/servers/{server_id}")
async def update_server(server_id: int, body: ServerModel) -> dict:
    conn = db.get_db()
    row = conn.execute("SELECT * FROM servers WHERE id=?", (server_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "not found")
    jumps = [j.model_dump() for j in body.jumps]
    secret_enc = crypto.encrypt(body.secret) if body.secret else row["secret_enc"]
    sudo_enc = crypto.encrypt(body.sudo_secret) if body.sudo_secret else row["sudo_secret_enc"]
    conn.execute(
        "UPDATE servers SET name=?, host=?, port=?, username=?, auth_method=?, secret_enc=?, key_path=?, jump_json=?, use_sudo=?, sudo_secret_enc=?, updated_at=? WHERE id=?",
        (body.name, body.host, body.port, body.username, body.auth_method, secret_enc,
         body.key_path, json.dumps(jumps, ensure_ascii=False), int(body.use_sudo), sudo_enc,
         db.now_iso(), server_id),
    )
    conn.commit()
    row = conn.execute("SELECT * FROM servers WHERE id=?", (server_id,)).fetchone()
    return _row_to_server(row)


@router.delete("/servers/{server_id}")
async def delete_server(server_id: int) -> dict:
    conn = db.get_db()
    conn.execute("DELETE FROM servers WHERE id=?", (server_id,))
    conn.commit()
    return {"ok": True}


# ---------- 偏好 / 审计 ----------

@router.get("/preferences")
async def read_preferences() -> dict:
    return get_preferences()


@router.put("/preferences")
async def write_preferences(patch: dict) -> dict:
    return set_preferences(patch)


@router.get("/audit")
async def read_audit(limit: int = 300) -> dict:
    return {"items": db.get_audit(limit)}


# ---------- 快照与 diff ----------

from ..collectors import get_collector_class  # noqa: E402
from ..core import snapshots as snap_store  # noqa: E402

SNAPSHOT_MODULES = ("system_info", "users", "processes", "network", "files", "startup", "cron")


class SnapshotRequest(BaseModel):
    conn_id: str | None = None
    name: str = ""


@router.post("/snapshots")
async def create_snapshot(body: SnapshotRequest) -> dict:
    """对当前连接并发采集全部模块并保存快照。"""
    mc = ssh_manager.get(body.conn_id) if body.conn_id else ssh_manager.current()
    if mc is None:
        raise HTTPException(409, "无活动 SSH 连接")
    prefs = get_preferences()
    methods = {"processes": prefs.get("process_method", "ps"), "network": prefs.get("network_method", "ss")}

    import asyncio

    async def run_module(mod: str) -> tuple[str, dict | None]:
        cls = get_collector_class(mod)
        if cls is None:
            return mod, None
        try:
            env = await cls(mc).collect(methods.get(mod))
            return mod, env
        except Exception as e:
            return mod, {"module": mod, "warnings": [f"采集失败: {type(e).__name__}: {e}"], "items": None}

    results = await asyncio.gather(*(run_module(m) for m in SNAPSHOT_MODULES))
    data = {mod: env for mod, env in results if env is not None}
    failed = [mod for mod, env in results if env is not None and env.get("items") is None]
    snap_id = snap_store.save_snapshot(mc.label, body.name, data)
    return {"id": snap_id, "host": mc.label, "modules": list(data.keys()),
            "warnings": [f"{m} 采集异常" for m in failed]}


@router.get("/snapshots")
async def list_snapshots(host: str | None = None) -> dict:
    return {"items": snap_store.list_snapshots(host)}


@router.get("/snapshots/{snap_id}")
async def get_snapshot(snap_id: int) -> dict:
    snap = snap_store.get_snapshot(snap_id)
    if snap is None:
        raise HTTPException(404, "snapshot not found")
    return snap


@router.delete("/snapshots/{snap_id}")
async def delete_snapshot(snap_id: int) -> dict:
    ok = snap_store.delete_snapshot(snap_id)
    if not ok:
        raise HTTPException(404, "snapshot not found")
    return {"ok": True}


@router.get("/snapshots/{a_id}/diff/{b_id}")
async def diff_snapshots(a_id: int, b_id: int) -> dict:
    a = snap_store.get_snapshot(a_id)
    b = snap_store.get_snapshot(b_id)
    if a is None or b is None:
        raise HTTPException(404, "snapshot not found")
    if a["host"] != b["host"]:
        raise HTTPException(400, "两个快照不属于同一主机")
    return snap_store.diff_snapshots(a, b)
