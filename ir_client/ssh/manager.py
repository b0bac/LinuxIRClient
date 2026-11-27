"""SSH 连接管理：密码 / 私钥 / 多级跳板机链式连接 + 命令执行。

模型：一个 ManagedConnection 持有一条到目标机的 asyncssh 连接（若配置跳板机，
则底层是 hop1 -> hop2 -> ... -> target 的隧道链）。
"""
from __future__ import annotations

import asyncio
import shlex
import uuid
from dataclasses import dataclass, field

import asyncssh

from ..core import db
from ..core.config import SSH_COMMAND_TIMEOUT


@dataclass
class AuthSpec:
    method: str = "password"            # password | key
    password: str = ""
    key_path: str = ""
    passphrase: str = ""


@dataclass
class HopSpec:
    """跳板机一跳。"""
    host: str
    port: int = 22
    username: str = "root"
    auth: AuthSpec = field(default_factory=AuthSpec)


@dataclass
class ConnectionSpec:
    host: str
    port: int = 22
    username: str = "root"
    auth: AuthSpec = field(default_factory=AuthSpec)
    jumps: list[HopSpec] = field(default_factory=list)
    use_sudo: bool = False              # 非 root 时尝试 sudo 提权采集
    sudo_password: str = ""             # 空则仅尝试免密 sudo


@dataclass
class CommandResult:
    command: str
    exit_status: int
    stdout: str
    stderr: str
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.exit_status == 0 and not self.timed_out


class ManagedConnection:
    def __init__(self, conn_id: str, spec: ConnectionSpec, conn: asyncssh.SSHClientConnection):
        self.id = conn_id
        self.spec = spec
        self.conn = conn
        self.created_at = db.now_iso()
        # sudo 提权状态（connect 后由 _detect_identity 填充）
        self.is_root = False
        self.sudo_mode = "off"           # off | noninteractive | password | unavailable

    @property
    def label(self) -> str:
        return f"{self.spec.username}@{self.spec.host}:{self.spec.port}"


def _auth_kwargs(auth: AuthSpec) -> dict:
    if auth.method == "key":
        kwargs: dict = {"client_keys": [auth.key_path]}
        if auth.passphrase:
            kwargs["passphrase"] = auth.passphrase
        return kwargs
    return {"password": auth.password}


async def _connect_chain(spec: ConnectionSpec) -> asyncssh.SSHClientConnection:
    """建立连接；跳板机链：逐跳 open_connection 打隧道直至目标机。

    keepalive：防止空闲会话被中间 NAT/防火墙静默断开（公网目标高发），
    并让半开连接能被及时发现（默认 15s 探测、3 次无响应判死）。
    """
    ka = {"keepalive_interval": 15, "keepalive_count_max": 3}
    tunnel: asyncssh.SSHClientConnection | None = None
    for hop in spec.jumps:
        if tunnel is None:
            tunnel = await asyncssh.connect(
                hop.host, port=hop.port, username=hop.username,
                known_hosts=None, connect_timeout=10, **ka, **_auth_kwargs(hop.auth),
            )
        else:
            tunnel = await tunnel.open_connection(
                host=hop.host, port=hop.port, username=hop.username,
                known_hosts=None, **ka, **_auth_kwargs(hop.auth),
            )
    if tunnel is None:
        return await asyncssh.connect(
            spec.host, port=spec.port, username=spec.username,
            known_hosts=None, connect_timeout=10, **ka, **_auth_kwargs(spec.auth),
        )
    return await tunnel.open_connection(
        host=spec.host, port=spec.port, username=spec.username,
        known_hosts=None, **ka, **_auth_kwargs(spec.auth),
    )


def wrap_sudo(is_root: bool, sudo_mode: str, command: str) -> tuple[str, bool]:
    """按连接身份包装命令。返回 (包装后命令, 是否需要经 stdin 传 sudo 密码)。

    - root：原样执行
    - noninteractive：sudo -n（免密 sudo）
    - password：sudo -S，密码经 stdin 传入（不落入命令行/审计明文）
    其余情况原样执行。
    """
    if is_root or sudo_mode not in ("noninteractive", "password"):
        return command, False
    quoted = shlex.quote(command)
    if sudo_mode == "noninteractive":
        return f"sudo -n -- sh -c {quoted}", False
    return f"sudo -S -k -p '' -- sh -c {quoted}", True


class SSHManager:
    """全局连接池（进程内单例）。"""

    def __init__(self) -> None:
        self._conns: dict[str, ManagedConnection] = {}

    async def connect(self, spec: ConnectionSpec) -> ManagedConnection:
        conn_id = uuid.uuid4().hex[:12]
        conn = await _connect_chain(spec)
        mc = ManagedConnection(conn_id, spec, conn)
        self._conns[conn_id] = mc
        await self._detect_identity(mc)
        db.audit(mc.label, "connect",
                 f"jumps={len(spec.jumps)} root={mc.is_root} sudo={mc.sudo_mode}")
        return mc

    @staticmethod
    async def _detect_identity(mc: ManagedConnection) -> None:
        """探测登录身份；非 root 且开启 sudo 时探测可用提权方式。"""
        try:
            r = await asyncio.wait_for(mc.conn.run("id -u", timeout=10), 15)
            mc.is_root = (r.stdout or "").strip() == "0"
        except (asyncio.TimeoutError, asyncssh.Error, OSError):
            mc.is_root = False
        if mc.is_root or not mc.spec.use_sudo:
            return
        try:
            rn = await asyncio.wait_for(mc.conn.run("sudo -n true 2>/dev/null", timeout=10), 15)
            if rn.exit_status == 0:
                mc.sudo_mode = "noninteractive"
                return
        except (asyncio.TimeoutError, asyncssh.Error, OSError):
            pass
        if mc.spec.sudo_password:
            try:
                rp = await asyncio.wait_for(
                    mc.conn.run("sudo -S -k -p '' true", input=mc.spec.sudo_password + "\n", timeout=10),
                    15,
                )
                if rp.exit_status == 0:
                    mc.sudo_mode = "password"
                    return
            except (asyncio.TimeoutError, asyncssh.Error, OSError):
                pass
        mc.sudo_mode = "unavailable"

    async def test(self, spec: ConnectionSpec) -> dict:
        """仅测试连通性，不保留会话。"""
        try:
            conn = await _connect_chain(spec)
            result = await conn.run("echo ok", timeout=10)
            conn.close()
            return {"ok": result.exit_status == 0, "error": ""}
        except (asyncssh.Error, OSError, ValueError) as e:
            return {"ok": False, "error": f"{type(e).__name__}: {e}"}

    def get(self, conn_id: str) -> ManagedConnection | None:
        mc = self._conns.get(conn_id)
        if mc is None or mc.conn.is_closed():
            self._conns.pop(conn_id, None)
            return None
        return mc

    def current(self) -> ManagedConnection | None:
        """M1 单活动连接语义：返回最新一个存活连接。"""
        alive = [mc for mc in self._conns.values() if not mc.conn.is_closed()]
        if not alive:
            return None
        return alive[-1]

    def list(self) -> list[dict]:
        return [
            {
                "id": mc.id, "label": mc.label, "created_at": mc.created_at,
                "closed": mc.conn.is_closed(),
                "jumps": len(mc.spec.jumps),
            }
            for mc in self._conns.values()
        ]

    async def run(self, conn_id: str, command: str, timeout: float | None = None) -> CommandResult:
        mc = self.get(conn_id)
        if mc is None:
            raise KeyError(f"connection {conn_id} not found or closed")
        return await self.run_on(mc, command, timeout)

    async def run_on(self, mc: ManagedConnection, command: str, timeout: float | None = None) -> CommandResult:
        """执行命令并审计。采集器统一走这里；sudo 提权自动应用。"""
        wrapped, need_password = wrap_sudo(mc.is_root, mc.sudo_mode, command)
        real_input = mc.spec.sudo_password + "\n" if need_password else None
        try:
            result = await asyncio.wait_for(
                mc.conn.run(wrapped, input=real_input, timeout=timeout or SSH_COMMAND_TIMEOUT),
                timeout=(timeout or SSH_COMMAND_TIMEOUT) + 5,
            )
            cr = CommandResult(
                command=command,
                exit_status=result.exit_status or 0,
                stdout=result.stdout or "",
                stderr=result.stderr or "",
            )
            # sudo 提权失败的常见错误给出明确归因
            if cr.exit_status != 0 and mc.sudo_mode in ("password", "noninteractive"):
                low = cr.stderr.lower()
                if "a password is required" in low or "incorrect password" in low or "not in the sudoers file" in low:
                    cr.stderr = f"[sudo 提权失败] {cr.stderr.strip()}"
        except asyncio.TimeoutError:
            cr = CommandResult(command=command, exit_status=-1, stdout="", stderr="command timed out", timed_out=True)
        except asyncssh.Error as e:
            cr = CommandResult(command=command, exit_status=-1, stdout="", stderr=f"ssh error: {e}")
            # 连接已断：从池中剔除，后续请求明确报"无活动连接"而非反复半开失败
            if mc.conn.is_closed():
                self._conns.pop(mc.id, None)
                db.audit(mc.label, "disconnect", f"connection lost: {e}", level="warn")
        db.audit(mc.label, "exec", command[:500], level="info")
        # 10MB 截断保护
        if len(cr.stdout.encode("utf-8", "replace")) > 10 * 1024 * 1024:
            cr.stdout = cr.stdout[: 10 * 1024 * 1024] + "\n...[truncated by IR-Client]"
        return cr

    async def close(self, conn_id: str) -> bool:
        mc = self._conns.pop(conn_id, None)
        if mc is None:
            return False
        mc.conn.close()
        db.audit(mc.label, "disconnect")
        return True

    async def close_all(self) -> None:
        for conn_id in list(self._conns):
            await self.close(conn_id)


manager = SSHManager()
