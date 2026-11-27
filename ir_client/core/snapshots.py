"""快照：SQLite 存储全模块采集数据 + 同主机两快照 diff。

diff 语义（应急视角）：
- added（红）：B 中新增 —— 重点排查是否恶意植入
- removed（绿）：A 有 B 无 —— 处置成功的验证
- changed（橙）：键相同但关键字段变化
"""
from __future__ import annotations

import json

from . import db

MODULE_LABELS = {
    "users": "用户与登录", "processes": "进程与线程", "network": "网络连接",
    "files": "近 N 天文件", "startup": "启动项", "cron": "计划任务",
}


def _init_snapshot_table() -> None:
    with db._lock:
        db.get_db().execute(
            """
            CREATE TABLE IF NOT EXISTS snapshots (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                host       TEXT NOT NULL,
                name       TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                data       TEXT NOT NULL
            )
            """
        )
        db.get_db().commit()


def save_snapshot(host: str, name: str, data: dict) -> int:
    _init_snapshot_table()
    summary = {k: _count_module(k, v) for k, v in data.items()}
    with db._lock:
        cur = db.get_db().execute(
            "INSERT INTO snapshots (host, name, created_at, data) VALUES (?,?,?,?)",
            (host, name, db.now_iso(), json.dumps({"modules": data, "summary": summary}, ensure_ascii=False)),
        )
        db.get_db().commit()
        db.audit(host, "snapshot", f"id={cur.lastrowid} name={name} modules={list(data.keys())}")
        return cur.lastrowid


def _count_module(module: str, envelope: dict) -> int:
    items = envelope.get("items", {})
    if module == "users":
        return len(items.get("accounts", []))
    if module == "processes":
        return len(items.get("processes", []))
    if module == "network":
        return len(items.get("connections", []))
    if module == "files":
        return len(items.get("files", []))
    if module == "startup":
        return len(items.get("services", [])) + sum(len(v) for v in items.get("file_groups", {}).values())
    if module == "cron":
        return len(items.get("entries", []))
    return 0


def list_snapshots(host: str | None = None) -> list[dict]:
    _init_snapshot_table()
    with db._lock:
        if host:
            rows = db.get_db().execute(
                "SELECT id, host, name, created_at, length(data) AS size FROM snapshots WHERE host=? ORDER BY id DESC",
                (host,),
            ).fetchall()
        else:
            rows = db.get_db().execute(
                "SELECT id, host, name, created_at, length(data) AS size FROM snapshots ORDER BY id DESC LIMIT 200"
            ).fetchall()
    out = []
    for r in rows:
        out.append({"id": r["id"], "host": r["host"], "name": r["name"], "created_at": r["created_at"], "size": r["size"]})
    return out


def get_snapshot(snap_id: int) -> dict | None:
    _init_snapshot_table()
    with db._lock:
        row = db.get_db().execute("SELECT * FROM snapshots WHERE id=?", (snap_id,)).fetchone()
    if row is None:
        return None
    parsed = json.loads(row["data"])
    return {
        "id": row["id"], "host": row["host"], "name": row["name"],
        "created_at": row["created_at"], "modules": parsed.get("modules", {}),
        "summary": parsed.get("summary", {}),
    }


def delete_snapshot(snap_id: int) -> bool:
    _init_snapshot_table()
    with db._lock:
        cur = db.get_db().execute("DELETE FROM snapshots WHERE id=?", (snap_id,))
        db.get_db().commit()
    return cur.rowcount > 0


# ---------------- diff 引擎 ----------------

def _key_processes(p: dict) -> str:
    return p.get("cmdline") or p.get("exe") or f"pid:{p.get('pid')}"


def _diff_list(a_items: list, b_items: list, key_fn, changed_fn=None) -> dict:
    a_map = {key_fn(x): x for x in a_items}
    b_map = {key_fn(x): x for x in b_items}
    added = [b_map[k] for k in b_map if k not in a_map]
    removed = [a_map[k] for k in a_map if k not in b_map]
    changed = []
    if changed_fn:
        for k in b_map:
            if k in a_map and changed_fn(a_map[k], b_map[k]):
                changed.append({"key": k, "before": changed_fn.pick(a_map[k]), "after": changed_fn.pick(b_map[k])})
    return {"added": added, "removed": removed, "changed": changed}


class _PidChanged:
    """进程 changed 判定：cmdline 相同但 pid/ppid/user 变化。"""
    @staticmethod
    def __call__(a: dict, b: dict) -> bool:
        return a.get("pid") != b.get("pid") or a.get("ppid") != b.get("ppid") or a.get("user") != b.get("user")

    @staticmethod
    def pick(p: dict) -> dict:
        return {"pid": p.get("pid"), "ppid": p.get("ppid"), "user": p.get("user")}


def _make_pick(*fields):
    def pick(item: dict) -> dict:
        return {f: item.get(f) for f in fields}
    return pick


class _FieldChanged:
    def __init__(self, *fields):
        self.fields = fields
        self.pick = _make_pick(*fields)

    def __call__(self, a: dict, b: dict) -> bool:
        return any(a.get(f) != b.get(f) for f in self.fields)


def diff_snapshots(a: dict, b: dict) -> dict:
    """两个快照（get_snapshot 返回值）的模块级 diff。"""
    result: dict = {}
    ma, mb = a.get("modules", {}), b.get("modules", {})

    # 进程
    if "processes" in ma or "processes" in mb:
        pa = ma.get("processes", {}).get("items", {}).get("processes", [])
        pb = mb.get("processes", {}).get("items", {}).get("processes", [])
        result["processes"] = _diff_list(pa, pb, _key_processes, _PidChanged())

    # 账号
    if "users" in ma or "users" in mb:
        ua = ma.get("users", {}).get("items", {}).get("accounts", [])
        ub = mb.get("users", {}).get("items", {}).get("accounts", [])
        result["users"] = _diff_list(ua, ub, lambda x: x.get("name"))

    # 监听端口（仅 LISTEN）
    if "network" in ma or "network" in mb:
        na = [c for c in ma.get("network", {}).get("items", {}).get("connections", []) if c.get("state") == "LISTEN"]
        nb = [c for c in mb.get("network", {}).get("items", {}).get("connections", []) if c.get("state") == "LISTEN"]
        result["network_listen"] = _diff_list(
            na, nb, lambda c: f"{c.get('proto')}:{c.get('lip')}:{c.get('lport')}",
        )

    # 计划任务
    if "cron" in ma or "cron" in mb:
        ca = ma.get("cron", {}).get("items", {}).get("entries", [])
        cb = mb.get("cron", {}).get("items", {}).get("entries", [])
        result["cron"] = _diff_list(ca, cb, lambda e: f"{e.get('source')}|{e.get('command')}")

    # 启动项：服务状态 + 文件条目
    if "startup" in ma or "startup" in mb:
        sa = ma.get("startup", {}).get("items", {}).get("services", [])
        sb = mb.get("startup", {}).get("items", {}).get("services", [])
        result["startup_services"] = _diff_list(
            sa, sb, lambda s: s.get("unit"), _FieldChanged("state", "running"),
        )
        fa = [e for lst in ma.get("startup", {}).get("items", {}).get("file_groups", {}).values() for e in lst]
        fb = [e for lst in mb.get("startup", {}).get("items", {}).get("file_groups", {}).values() for e in lst]
        result["startup_files"] = _diff_list(
            fa, fb, lambda e: e.get("path"), _FieldChanged("mtime", "size", "mode"),
        )

    # 近 N 天文件
    if "files" in ma or "files" in mb:
        fa = ma.get("files", {}).get("items", {}).get("files", [])
        fb = mb.get("files", {}).get("items", {}).get("files", [])
        result["files"] = _diff_list(
            fa, fb, lambda f: f.get("path"), _FieldChanged("mtime", "size", "mode"),
        )

    # 汇总计数
    summary = {}
    for mod, d in result.items():
        summary[mod] = {"added": len(d["added"]), "removed": len(d["removed"]), "changed": len(d["changed"])}
    return {"diff": result, "summary": summary, "a": {"id": a["id"], "created_at": a["created_at"], "host": a["host"]},
            "b": {"id": b["id"], "created_at": b["created_at"], "host": b["host"]}}
