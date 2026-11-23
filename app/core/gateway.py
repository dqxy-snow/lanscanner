"""目标网段网关识别。

三种来源，置信度从高到低：

1. 本机路由表（route）
   目标网段恰好就是本机所在网段时，默认网关直接就是答案。

2. 路由追踪（trace）
   跨网段时本机路由表只知道自己这一跳的网关，得主动探。
   对目标网段内一台在线设备做 tracert，路径中最后一个仍然落在目标网段内的
   地址，就是该网段的出口网关（例如 193.254 → 190.254 → 190.5，答案 190.254）。

3. 地址特征推断（infer）
   追踪被防火墙挡住时，退化为「常见网关地址（.1/.254/.253）+ 在线 + 延迟最低
   + 网络设备厂商」打分。只能算疑似，需要人工确认。

4. 手动指定（manual）
   用户最清楚自己网段的网关，界面提供输入框，优先级最高。
"""
from __future__ import annotations

import ipaddress
import re
import subprocess
from typing import List, Optional

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HOP_LINE = re.compile(r"^\s*(\d+)\s+(\S.*)$")

GATEWAY_HOSTS = (1, 254, 253, 252, 251)

NETWORK_VENDOR_KEYWORDS = (
    "huawei", "h3c", "new h3c", "cisco", "ruijie", "zte", "tp-link",
    "d-link", "juniper", "fortinet", "aruba", "maipu", "sangfor",
    "topsec", "hillstone", "peoplesoft", "raisecom", "fs.com",
)


def is_network_vendor(vendor: str) -> bool:
    text = (vendor or "").lower()
    return any(keyword in text for keyword in NETWORK_VENDOR_KEYWORDS)


def _has_cmd(name: str) -> bool:
    from shutil import which
    return which(name) is not None


def trace_route(target_ip: str, max_hops: int = 5,
                timeout_ms: int = 300) -> List[str]:
    """返回路径上的 IP 列表（按跳序），解析失败或不可达时返回空列表。

    跨平台：Windows 用 tracert，Linux 用 traceroute（-n 不反解主机名）。
    """
    import sys
    if sys.platform == "win32":
        cmd = ["tracert", "-d", "-w", str(timeout_ms), "-h", str(max_hops),
               target_ip]
        decode = "gbk"
    else:
        if not _has_cmd("traceroute"):
            return []
        # traceroute 的 -w 单位是秒，tracert 是毫秒
        cmd = ["traceroute", "-n", "-w", str(max(1, timeout_ms // 1000)),
               "-m", str(max_hops), target_ip]
        decode = "utf-8"
    try:
        completed = subprocess.run(
            cmd, capture_output=True, timeout=max(10, max_hops * 3 + 5),
        )
        text = completed.stdout.decode(decode, errors="ignore")
    except Exception:
        return []

    hops: List[str] = []
    for line in text.splitlines():
        match = _HOP_LINE.match(line)
        if not match:
            continue
        addresses = _IPV4.findall(match.group(2))
        if addresses:
            hops.append(addresses[-1])
    return hops


def pick_gateway_from_hops(hops: List[str], network: ipaddress.IPv4Network,
                           target_ip: str) -> Optional[str]:
    """路径中最后一个落在目标网段内、且不是目标本身的地址。"""
    inside: List[str] = []
    for hop in hops:
        if hop == target_ip:
            continue
        try:
            if ipaddress.IPv4Address(hop) in network:
                inside.append(hop)
        except ValueError:
            continue
    return inside[-1] if inside else None


def candidate_ips(network: ipaddress.IPv4Network) -> List[str]:
    """常见网关地址，按可能性排序。"""
    result: List[str] = []
    for host in GATEWAY_HOSTS:
        try:
            address = network.network_address + host
        except Exception:
            continue
        if address in network and str(address) not in result:
            result.append(str(address))
    for edge in (network.broadcast_address - 2, network.broadcast_address - 1):
        if edge in network and str(edge) not in result:
            result.append(str(edge))
    return result


def score_candidate(ip: str, network: ipaddress.IPv4Network,
                    latency: Optional[float], vendor: str,
                    hostname: str,
                    latency_baseline: Optional[float] = None) -> int:
    """给网关候选地址打分，用于低置信度推断。"""
    score = 0
    host_part = int(ipaddress.IPv4Address(ip)) - int(network.network_address)
    if host_part == 1:
        score += 40          # x.x.x.1 是最常见的网关
    elif host_part == network.num_addresses - 1:
        score += 38          # x.x.x.254
    elif host_part >= network.num_addresses - 4:
        score += 25          # 靠近末尾的地址

    if is_network_vendor(vendor):
        score += 35          # 网络设备厂商，强特征

    lower_name = (hostname or "").lower()
    for keyword in ("gw", "gateway", "router", "core", "fw", "firewall", "sw"):
        if keyword in lower_name:
            score += 20
            break

    if latency is not None:
        # 网关是同网段设备的出口，延迟通常不会明显高于网段平均水平；
        # 慢 2.5 倍以上多半是普通主机（打印机、摄像头之类）。
        if latency_baseline and latency > max(latency_baseline * 2.5, 10):
            score -= 18
        elif latency <= 2:
            score += 12
        elif latency <= 10:
            score += 6
        elif latency > 100:
            score -= 8
    return score


def detect_target_network(start_ip: str, end_ip: Optional[str],
                          tokens: List[str]) -> Optional[ipaddress.IPv4Network]:
    """推断用户想扫的目标网段。

    优先用显式 CIDR；否则按起止地址的前三段推断 /24。
    """
    for token in tokens:
        if "/" in token:
            try:
                return ipaddress.IPv4Network(token, strict=False)
            except ValueError:
                continue
    try:
        last = end_ip or start_ip
        parts = start_ip.split(".")
        if not last:
            return ipaddress.IPv4Network(f"{start_ip}/24", strict=False)
        return ipaddress.IPv4Network(
            f"{parts[0]}.{parts[1]}.{parts[2]}.0/24", strict=False)
    except ValueError:
        return None
