"""全局配置：路径、端口、默认偏好。"""
from __future__ import annotations

import os
import sys
from pathlib import Path

# frozen（PyInstaller 打包的 .app）与源码两种形态：
# - 源码：数据存项目 data/（开发隔离）
# - frozen：数据存 macOS 规范位置 ~/Library/Application Support/IR-Client
#   （/Applications 只读且升级覆盖会丢数据，绝不能放 app 内）
def _default_data_dir() -> Path:
    if getattr(sys, "frozen", False):
        home = Path.home()
        if sys.platform == "darwin":
            return home / "Library" / "Application Support" / "IR-Client"
        return home / ".ir_client"
    return Path(__file__).resolve().parent.parent.parent / "data"


DATA_DIR = Path(os.environ.get("IR_DATA_DIR", _default_data_dir()))
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = DATA_DIR / "ir_client.db"
KEYFILE_PATH = DATA_DIR / ".keyfile"

# Web 服务
DEFAULT_PORT = int(os.environ.get("IR_PORT", "17776"))
DEFAULT_HOST = "127.0.0.1"

# SSH
SSH_COMMAND_TIMEOUT = float(os.environ.get("IR_SSH_TIMEOUT", "30"))

# 采集默认偏好（可被 preferences 表覆盖）
DEFAULT_PREFERENCES: dict = {
    # 近 7 天文件扫描默认目录集
    "file_scan_dirs": [
        "/tmp", "/var/tmp", "/dev/shm", "/root", "/home",
        "/etc", "/usr/bin", "/usr/sbin", "/usr/local/bin",
        "/usr/local/sbin", "/opt", "/var/spool", "/var/cron",
        "/lib", "/usr/lib",
    ],
    "file_scan_days": 7,
    "file_script_mode": False,          # 大扫描脚本模式开关
    "process_method": "ps",             # ps | top | proc
    "network_method": "ss",             # ss | netstat | proc
    "perf_sample_interval": 5,          # 性能趋势采样间隔（秒）
    "ai_exec_mode": "confirm",          # confirm | auto
}

# 进程可疑路径前缀（风险标注）
SUSPICIOUS_PATH_PREFIXES = ("/tmp", "/var/tmp", "/dev/shm", "/run/shm")

# 常见高危端口（监听标红）
HIGH_RISK_PORTS = {4444, 5555, 6666, 6667, 8443, 9001, 9030, 9090, 31337, 44445}

# 命令历史可疑关键词（风险标注）
HISTORY_SUSPICIOUS_KEYWORDS = [
    "nc -e", "ncat -e", "bash -i >&", "/dev/tcp/", "mkfifo", "wget http", "curl http",
    "useradd", "adduser", "passwd ", "chmod +s", "chattr +i", "crontab -e",
    "iptables -", "history -c", "ssh-keygen", "mining", "stratum+tcp",
    "xmrig", "masscan", "nmap -", "hydra ", "john ", "hashcat ",
]
