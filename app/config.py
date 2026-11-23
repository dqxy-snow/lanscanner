"""集中配置：环境变量 > 配置文件(netping.conf) > 默认值，启动时校验。"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path


def _conf_path() -> Path:
    """netping.conf 位置：打包模式在 exe 旁边，源码模式在项目根。"""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent / "netping.conf"
    return Path(__file__).resolve().parent.parent / "netping.conf"


def _load_conf_file() -> None:
    """读取 netping.conf（KEY=VALUE 行），作为环境变量默认值。

    已存在的环境变量优先，配置文件不会覆盖它。这样既能用脚本/面板改端口，
    又不影响习惯用环境变量部署的用户。
    """
    conf = _conf_path()
    if not conf.is_file():
        return
    for line in conf.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key, val = key.strip(), val.strip()
        if key and key not in os.environ:
            os.environ[key] = val


_load_conf_file()


def _flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    host: str = os.getenv("NETPING_HOST", "127.0.0.1")
    port: int = int(os.getenv("NETPING_PORT", "8000"))
    default_concurrency: int = int(os.getenv("NETPING_CONCURRENCY", "256"))
    default_timeout: float = float(os.getenv("NETPING_TIMEOUT", "1.0"))
    default_arp_rounds: int = int(os.getenv("NETPING_ARP_ROUNDS", "3"))
    keep_jobs: int = int(os.getenv("NETPING_KEEP_JOBS", "8"))
    auto_open_browser: bool = _flag("NETPING_OPEN_BROWSER", True)
    log_level: str = os.getenv("NETPING_LOG_LEVEL", "INFO")

    def validate(self) -> None:
        if not (1 <= self.port <= 65535):
            raise ValueError(f"端口不合法: {self.port}")
        if not (1 <= self.default_concurrency <= 2048):
            raise ValueError(f"并发数不合法: {self.default_concurrency}")
        if not (0.2 <= self.default_timeout <= 10):
            raise ValueError(f"超时时间不合法: {self.default_timeout}")


settings = Settings()
settings.validate()
