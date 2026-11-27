"""采集器注册表。"""
from __future__ import annotations

from .base import BaseCollector
from .system_info import SystemInfoCollector
from .users import UsersCollector
from .processes import ProcessesCollector
from .network import NetworkCollector
from .files import FilesCollector
from .startup import StartupCollector
from .cron import CronCollector

COLLECTORS: dict[str, type[BaseCollector]] = {
    "system_info": SystemInfoCollector,
    "users": UsersCollector,
    "processes": ProcessesCollector,
    "network": NetworkCollector,
    "files": FilesCollector,
    "startup": StartupCollector,
    "cron": CronCollector,
}


def get_collector_class(module: str) -> type[BaseCollector] | None:
    return COLLECTORS.get(module)
