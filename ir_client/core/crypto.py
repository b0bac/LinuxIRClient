"""凭据加密：Fernet(AES128-CBC+HMAC) + 本机随机密钥文件（权限 600）。

密钥文件 data/.keyfile 首次启动生成；丢失则已存密文不可解（重新录入即可），
不会导致数据库结构损坏。
"""
from __future__ import annotations

import os
import secrets

from cryptography.fernet import Fernet, InvalidToken

from .config import KEYFILE_PATH

_fernet: Fernet | None = None


def _load_fernet() -> Fernet:
    global _fernet
    if _fernet is None:
        if KEYFILE_PATH.exists():
            key = KEYFILE_PATH.read_bytes().strip()
        else:
            key = Fernet.generate_key()
            KEYFILE_PATH.write_bytes(key)
            try:
                os.chmod(KEYFILE_PATH, 0o600)
            except OSError:
                pass
        _fernet = Fernet(key)
    return _fernet


def encrypt(plain: str) -> str:
    """加密明文，返回可入库字符串；空串原样返回。"""
    if not plain:
        return ""
    return _load_fernet().encrypt(plain.encode()).decode()


def decrypt(token: str) -> str:
    """解密；空串或密钥不匹配时返回空串（视为未填写）。"""
    if not token:
        return ""
    try:
        return _load_fernet().decrypt(token.encode()).decode()
    except (InvalidToken, ValueError):
        return ""


def mask(plain: str) -> str:
    """脱敏展示：保留首尾各 2 字符。"""
    if not plain:
        return ""
    if len(plain) <= 4:
        return "****"
    return f"{plain[:2]}{'*' * (len(plain) - 4)}{plain[-2:]}"
