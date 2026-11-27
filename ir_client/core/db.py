"""SQLite 存储：LLM 配置 / SSH 服务器配置 / 偏好 / 审计日志 / 快照（M2）。

全部使用同步 sqlite3（本地单用户场景，量小，无需 aiomutex 复杂化）。
敏感字段（api_key、密码、passphrase）由 crypto 模块加密后入库。
"""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone

from .config import DB_PATH, DEFAULT_PREFERENCES

_lock = threading.Lock()
_conn: sqlite3.Connection | None = None


def get_db() -> sqlite3.Connection:
    global _conn
    if _conn is None:
        _conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        _conn.row_factory = sqlite3.Row
        _conn.execute("PRAGMA journal_mode=WAL")
        _init_schema(_conn)
    return _conn


def _init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS llm_configs (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            name        TEXT NOT NULL,
            base_url    TEXT NOT NULL,
            api_key_enc TEXT NOT NULL DEFAULT '',
            model       TEXT NOT NULL,
            temperature REAL NOT NULL DEFAULT 0.2,
            max_tokens  INTEGER NOT NULL DEFAULT 4096,
            extra_json  TEXT NOT NULL DEFAULT '{}',
            is_default  INTEGER NOT NULL DEFAULT 0,
            created_at  TEXT NOT NULL,
            updated_at  TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS servers (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            name         TEXT NOT NULL,
            host         TEXT NOT NULL,
            port         INTEGER NOT NULL DEFAULT 22,
            username     TEXT NOT NULL DEFAULT 'root',
            auth_method  TEXT NOT NULL DEFAULT 'password',  -- password | key
            secret_enc   TEXT NOT NULL DEFAULT '',          -- 密码 或 passphrase
            key_path     TEXT NOT NULL DEFAULT '',
            jump_json    TEXT NOT NULL DEFAULT '[]',        -- 跳板机链（敏感字段加密）
            use_sudo       INTEGER NOT NULL DEFAULT 0,      -- 非 root 时 sudo 提权采集
            sudo_secret_enc TEXT NOT NULL DEFAULT '',       -- sudo 密码（空=仅免密）
            created_at   TEXT NOT NULL,
            updated_at   TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS preferences (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            ts        TEXT NOT NULL,
            host      TEXT NOT NULL DEFAULT '',
            action    TEXT NOT NULL,
            detail    TEXT NOT NULL DEFAULT '',
            level     TEXT NOT NULL DEFAULT 'info'   -- info | warn | danger
        );
        """
    )
    conn.commit()
    _migrate(conn)


def _migrate(conn: sqlite3.Connection) -> None:
    """旧库平滑迁移：补齐后加的列。"""
    cols = {r[1] for r in conn.execute("PRAGMA table_info(servers)").fetchall()}
    if "use_sudo" not in cols:
        conn.execute("ALTER TABLE servers ADD COLUMN use_sudo INTEGER NOT NULL DEFAULT 0")
    if "sudo_secret_enc" not in cols:
        conn.execute("ALTER TABLE servers ADD COLUMN sudo_secret_enc TEXT NOT NULL DEFAULT ''")
    conn.commit()


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def audit(host: str, action: str, detail: str = "", level: str = "info") -> None:
    """写审计日志（连接、命令执行、处置、确认动作均调用）。"""
    with _lock:
        get_db().execute(
            "INSERT INTO audit_logs (ts, host, action, detail, level) VALUES (?,?,?,?,?)",
            (now_iso(), host, action, detail[:4000], level),
        )
        get_db().commit()


def get_audit(limit: int = 500) -> list[dict]:
    with _lock:
        rows = get_db().execute(
            "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]


# ---------- 偏好 ----------

def get_preferences() -> dict:
    with _lock:
        rows = get_db().execute("SELECT key, value FROM preferences").fetchall()
    stored = {r["key"]: r["value"] for r in rows}
    merged = dict(DEFAULT_PREFERENCES)
    for k, v in stored.items():
        try:
            merged[k] = json.loads(v)
        except (json.JSONDecodeError, TypeError):
            merged[k] = v
    return merged


def set_preferences(patch: dict) -> dict:
    with _lock:
        for k, v in patch.items():
            get_db().execute(
                "INSERT INTO preferences (key, value) VALUES (?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (k, json.dumps(v, ensure_ascii=False)),
            )
        get_db().commit()
    return get_preferences()
