"""路由追踪（跨平台）。

Windows 用 tracert，Linux 用 traceroute，解析每跳 IP 与最小延迟。
"""
from __future__ import annotations

import re
import subprocess
import sys
from typing import Dict, List

_IPV4 = re.compile(r"(\d+\.\d+\.\d+\.\d+)")


def trace(target: str, max_hops: int = 20, timeout_ms: int = 1000) -> Dict:
    if sys.platform == "win32":
        return _trace_windows(target, max_hops, timeout_ms)
    return _trace_unix(target, max_hops, timeout_ms)


def _parse_hops(text: str, rtt_pattern: str) -> List[Dict]:
    hops: List[Dict] = []
    for line in text.splitlines():
        m = re.match(r"^\s*(\d+)\s+(.+)$", line)
        if not m:
            continue
        hop = int(m.group(1))
        rest = m.group(2)
        ips = _IPV4.findall(rest)
        rtts = re.findall(rtt_pattern, rest)
        if not ips:
            hops.append({"hop": hop, "ip": "*", "rtt": None, "timeout": True})
        else:
            rtt = None
            if rtts:
                try:
                    rtt = round(min(float(x) for x in rtts), 1)
                except ValueError:
                    rtt = None
            hops.append({"hop": hop, "ip": ips[-1], "rtt": rtt, "timeout": False})
    return hops


def _trace_windows(target: str, max_hops: int, timeout_ms: int) -> Dict:
    cmd = ["tracert", "-d", "-w", str(timeout_ms), "-h", str(max_hops), target]
    # tracert 每跳探测 3 次，最坏总时长 = 跳数 × 3 × 每包超时
    limit = max_hops * 3 * (timeout_ms / 1000) + 15
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=limit)
        text = out.stdout.decode("gbk", errors="ignore")
    except subprocess.TimeoutExpired as exc:
        raw = exc.stdout or b""
        text = raw.decode("gbk", errors="ignore") if raw else ""
        hops = _parse_hops(text, r"([\d.]+)\s*(?:ms|毫秒)")
        return {"hops": hops, "partial": True,
                "error": f"追踪超过 {int(limit)} 秒，已返回前面的跳"}
    except Exception as exc:
        return {"hops": [], "error": f"{type(exc).__name__}: {exc}"}
    return {"hops": _parse_hops(text, r"([\d.]+)\s*(?:ms|毫秒)")}


def _trace_unix(target: str, max_hops: int, timeout_ms: int) -> Dict:
    from shutil import which
    if not which("traceroute"):
        return {"hops": [], "error": "未安装 traceroute (yum/apt install traceroute)"}
    cmd = ["traceroute", "-n", "-w", str(max(1, timeout_ms // 1000)),
           "-m", str(max_hops), target]
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=max_hops * 3 + 12)
        text = out.stdout.decode("utf-8", errors="ignore")
    except Exception as exc:
        return {"hops": [], "error": f"{type(exc).__name__}: {exc}"}
    return {"hops": _parse_hops(text, r"([\d.]+)\s*ms")}
