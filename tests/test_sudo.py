"""sudo 提权包装逻辑单测。"""
from ir_client.ssh.manager import wrap_sudo


def test_root_no_wrap():
    cmd, need_pw = wrap_sudo(True, "password", "cat /etc/shadow")
    assert cmd == "cat /etc/shadow"
    assert need_pw is False


def test_sudo_off_no_wrap():
    cmd, need_pw = wrap_sudo(False, "off", "cat /etc/shadow")
    assert cmd == "cat /etc/shadow"
    assert need_pw is False


def test_sudo_unavailable_no_wrap():
    cmd, need_pw = wrap_sudo(False, "unavailable", "ls /")
    assert cmd == "ls /"
    assert need_pw is False


def test_noninteractive():
    cmd, need_pw = wrap_sudo(False, "noninteractive", "cat /etc/shadow")
    assert cmd == "sudo -n -- sh -c 'cat /etc/shadow'"
    assert need_pw is False


def test_password_mode():
    cmd, need_pw = wrap_sudo(False, "password", "cat /etc/shadow")
    assert cmd.startswith("sudo -S -k -p '' -- sh -c ")
    assert need_pw is True


def test_complex_command_quoted():
    # 含单引号/管道/分号的复合命令必须被安全包裹
    inner = "cat /etc/passwd | grep -v nologin; echo 'done'"
    cmd, _ = wrap_sudo(False, "noninteractive", inner)
    assert cmd.startswith("sudo -n -- sh -c ")
    # 引号内单引号已被转义（不会破坏 sh -c 结构）
    assert "\\'" in cmd or "done" in cmd
    # 还原验证：去掉前缀后应可被 sh 解析为原命令
    quoted = cmd.split("sh -c ", 1)[1]
    import shlex
    parts = shlex.split("sh -c " + quoted)
    assert parts == ["sh", "-c", inner]
