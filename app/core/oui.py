"""MAC 厂商识别。

数据来源：IEEE 官方 OUI 数据库（40369 条），已压缩内嵌在 oui_data.py。
为什么不放 CSV：本机企业加密软件（E-SafeNet）会把落盘的 .csv 透明加密，
导致 Python 读到的是密文头，因此改为源码内嵌，同时也便于打包成单文件 exe。
"""
from __future__ import annotations

import base64
import zlib
from functools import lru_cache
from typing import Dict

from . import oui_data


@lru_cache(maxsize=1)
def _table() -> Dict[str, str]:
    table: Dict[str, str] = {}
    try:
        raw = zlib.decompress(base64.b64decode(oui_data.BLOB))
        for line in raw.decode("utf-8", errors="ignore").splitlines():
            if "\t" not in line:
                continue
            prefix, name = line.split("\t", 1)
            if len(prefix) == 6:
                table[prefix] = name
    except Exception:
        pass
    return table


def count() -> int:
    return len(_table())


def normalize(mac: str) -> str:
    return mac.replace(":", "").replace("-", "").replace(".", "").upper()


@lru_cache(maxsize=8192)
def vendor_for(mac: str) -> str:
    clean = normalize(mac)
    if len(clean) < 6:
        return ""
    if clean == "FFFFFFFFFFFF":
        return "广播地址"
    prefix = clean[:6]
    try:
        first = int(clean[:2], 16)
    except ValueError:
        return ""
    name = _table().get(prefix)
    if name:
        return name
    if first & 0x02:
        return "本地管理地址（随机/虚拟 MAC）"
    return "未知厂商"


def is_locally_administered(mac: str) -> bool:
    clean = normalize(mac)
    if len(clean) < 2:
        return False
    try:
        return bool(int(clean[:2], 16) & 0x02)
    except ValueError:
        return False
