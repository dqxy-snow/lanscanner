"""ARP 扫描与 IP 冲突检测。

冲突判定原理：
    向网段广播 ARP 请求若干轮，同时用嗅探器收集所有 ARP 应答 (psrc -> hwsrc)。
    同一个 IP 若在窗口内由 >= 2 个不同 MAC 应答，即为地址冲突。
    这比"ping 一下通不通"可靠得多 —— 冲突双方都能 ping 通，但 ARP 应答会出现两个 MAC。

依赖 scapy + Npcap；不可用时降级为 Windows SendARP（只能取单个 MAC，无法判冲突）。
"""
from __future__ import annotations

import ctypes
import ipaddress
import logging
import os
import socket
import struct
import sys
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Dict, List, Optional

IS_WINDOWS = sys.platform == "win32"

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
logging.getLogger("scapy.loading").setLevel(logging.ERROR)

SCAPY_OK = False
SCAPY_ERROR = ""
try:
    from scapy.all import (ARP, AsyncSniffer, Ether, conf, sendp,  # noqa: F401
                           srp)

    SCAPY_OK = True
except Exception as exc:  # pragma: no cover
    SCAPY_ERROR = str(exc)

# 光能 import scapy 不代表二层可用：Windows 上还必须有 Npcap/WinPcap
# （且安装时勾选 WinPcap API 兼容模式），否则 AsyncSniffer/srp 会在扫描时
# 才抛出「监听器启动超时 / winpcap is not installed」。这里提前判定，
# 让界面在扫描前就显示「ARP 降级」，并跳过无意义的 5 秒监听等待。
L2_READY = False
L2_ERROR = ""
if SCAPY_OK:
    try:
        if IS_WINDOWS:
            if not getattr(conf, "use_pcap", False):
                L2_ERROR = (
                    "未检测到 Npcap / WinPcap 二层驱动：已在降级模式下运行"
                    "（ICMP + 系统 ARP 缓存 + 多轮 SendARP）。"
                    "安装 Npcap 并勾选「WinPcap API 兼容模式」可恢复广播级冲突检测，"
                    "下载地址 https://npcap.com/#download"
                )
            elif not getattr(conf, "L2socket", None):
                L2_ERROR = (
                    "Npcap 已加载但二层套接字不可用：驱动未启动、"
                    "权限不足或被安全软件拦截"
                )
            else:
                L2_READY = True
        else:
            if getattr(conf, "L2socket", None):
                L2_READY = True
            else:
                L2_ERROR = "二层套接字不可用（需要 root 权限或系统缺少 libpcap）"
    except Exception as exc:
        L2_ERROR = f"二层能力检测失败：{type(exc).__name__}: {exc}"

if SCAPY_OK and not L2_READY and not SCAPY_ERROR:
    SCAPY_ERROR = L2_ERROR

# 调试/测试用：强制按「没有 Npcap」的降级路径运行，验证无二层能力时的发现效果
if os.environ.get("NETPING_FORCE_NO_L2") == "1":
    L2_READY = False
    L2_ERROR = "NETPING_FORCE_NO_L2=1，已强制关闭二层能力（模拟未安装 Npcap）"


@dataclass
class ArpSweepResult:
    hosts: Dict[str, List[str]] = field(default_factory=dict)
    duration: float = 0.0
    rounds: int = 0
    target_count: int = 0
    engine: str = "scapy"
    error: str = ""

    def conflicts(self) -> Dict[str, List[str]]:
        return {ip: macs for ip, macs in self.hosts.items() if len(macs) > 1}


def scapy_ready() -> bool:
    return SCAPY_OK and L2_READY


def resolve_iface(target_ip: str) -> Optional[str]:
    """找出通往目标 IP 的本机 Npcap 接口名。

    必须用网关或同网段的邻居地址来解析：用本机 IP 查询会命中本地路由，
    返回 \\Device\\NPF_Loopback，在该接口上广播 ARP 永远收不到应答。
    """
    if not SCAPY_OK:
        return None
    try:
        iface = conf.route.route(target_ip)[0]
        if not iface:
            return None
        if "loopback" in iface.lower():
            return None
        return iface
    except Exception:
        return None


def _ip_range(start_ip: str, end_ip: str) -> List[str]:
    start = int(ipaddress.IPv4Address(start_ip))
    end = int(ipaddress.IPv4Address(end_ip))
    if end < start:
        start, end = end, start
    return [str(ipaddress.IPv4Address(i)) for i in range(start, end + 1)]


def arp_sweep(
    iface: str,
    start_ip: str,
    end_ip: Optional[str] = None,
    rounds: int = 3,
    interval: float = 0.25,
    settle: float = 0.6,
    batch: int = 512,
    stop: Optional[threading.Event] = None,
    targets: Optional[List[str]] = None,
) -> ArpSweepResult:
    """对本机广播域内的地址做多轮 ARP 探测。

    `targets` 显式给出要探测的地址列表时优先使用，避免「目标稀疏但跨度很大」
    时（例如 /16 里只扫 .5 和 .200.5）把中间几万个地址全部广播一遍。

    注意：sendp 不会像 srp 那样自动展开 pdst 范围，必须显式构造包列表，
    否则只会发出一个 pdst 为字符串的畸形包（实测表现为 0 结果、耗时 0 秒）。
    """
    if not SCAPY_OK:
        return ArpSweepResult(engine="unavailable")

    end_ip = end_ip or start_ip
    ips = list(targets) if targets else _ip_range(start_ip, end_ip)

    seen: Dict[str, set] = defaultdict(set)
    guard = threading.Lock()
    ready = threading.Event()

    def on_packet(pkt) -> None:
        try:
            if not pkt.haslayer(ARP):
                return
            arp_layer = pkt[ARP]
            if arp_layer.op != 2:  # 只认 is-at 应答
                return
            src_ip = arp_layer.psrc
            src_mac = (arp_layer.hwsrc or "").lower()
            if not src_ip or not src_mac:
                return
            if src_mac == "00:00:00:00:00:00" or src_mac.startswith("ff:ff:ff"):
                return
            with guard:
                seen[src_ip].add(src_mac)
        except Exception:
            return

    started = time.perf_counter()
    error_text = ""
    engine = "scapy-sniffer"
    sniffer = AsyncSniffer(iface=iface, filter="arp", prn=on_packet,
                           store=False, started_callback=ready.set)
    try:
        sniffer.start()
        if not ready.wait(4.0):
            raise RuntimeError("监听器启动超时")
        for _ in range(max(1, rounds)):
            if stop is not None and stop.is_set():
                break
            for offset in range(0, len(ips), batch):
                chunk = ips[offset:offset + batch]
                packets = [
                    Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip) for ip in chunk
                ]
                sendp(packets, iface=iface, verbose=0, inter=0.001)
            time.sleep(interval)
        time.sleep(settle)
    except Exception as exc:
        error_text = f"{type(exc).__name__}: {exc}"
    finally:
        try:
            sniffer.stop()
        except Exception:
            pass

    # 监听器不可用时回退到 srp：srp 内部自带收发配对，容错性更好。
    if error_text:
        try:
            packets = [Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip) for ip in ips]
            answered, _unanswered = srp(packets, iface=iface, timeout=1.2,
                                        retry=1, verbose=0, inter=0)
            with guard:
                seen.clear()
                for _sent, received in answered:
                    source_ip = received[ARP].psrc
                    source_mac = (received[ARP].hwsrc or "").lower()
                    if source_ip and source_mac:
                        seen[source_ip].add(source_mac)
            engine = "srp"
            error_text = ""
        except Exception as exc:
            error_text = f"{error_text}；srp 回退失败: {exc}"

    duration = time.perf_counter() - started
    with guard:
        hosts = {ip: sorted(macs) for ip, macs in seen.items()}
    return ArpSweepResult(
        hosts=hosts,
        duration=round(duration, 2),
        rounds=rounds,
        target_count=len(ips),
        engine=engine,
        error=error_text,
    )


_iphlpapi = None


def _send_arp_func():
    global _iphlpapi
    if _iphlpapi is None:
        lib = ctypes.WinDLL("iphlpapi", use_last_error=True)
        lib.SendARP.argtypes = [
            ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_ulong),
        ]
        lib.SendARP.restype = ctypes.c_ulong
        _iphlpapi = lib
    return _iphlpapi.SendARP


def send_arp_mac(ip: str) -> Optional[str]:
    """Windows SendARP 单播查询 MAC。仅对在线地址调用（离线地址会阻塞约 3 秒）。

    Linux 无 SendARP，返回 None（MAC 由 scapy ARP sweep 或 /proc/net/arp 提供）。
    """
    if not IS_WINDOWS:
        return None
    try:
        dest = struct.unpack("<I", socket.inet_aton(ip))[0]
        buf = ctypes.create_string_buffer(8)
        length = ctypes.c_ulong(6)
        ret = _send_arp_func()(dest, 0, buf, ctypes.byref(length))
        if ret != 0:
            return None
        raw = buf.raw[:6]
        if raw == b"\x00" * 6:
            return None
        return ":".join("%02x" % b for b in raw)
    except Exception:
        return None


def fetch_macs(ips: List[str], workers: int = 48,
               timeout: float = 1.5) -> Dict[str, str]:
    """并发补 MAC，只对已确认在线的地址使用。"""
    if not ips:
        return {}
    result: Dict[str, str] = {}

    def task(ip: str) -> None:
        mac = send_arp_mac(ip)
        if mac:
            result[ip] = mac

    with ThreadPoolExecutor(max_workers=min(workers, max(1, len(ips)))) as pool:
        list(pool.map(task, ips))
    return result


def read_system_arp_table() -> Dict[str, str]:
    """读取本机 ARP 缓存，零权限、瞬时完成，用于首轮结果兜底。

    跨平台：Windows 走 arp -a，Linux 直接读 /proc/net/arp（任何发行版都有）。
    """
    table: Dict[str, str] = {}
    try:
        if IS_WINDOWS:
            import subprocess
            out = subprocess.run(["arp", "-a"], capture_output=True, timeout=8)
            text = out.stdout.decode("gbk", errors="ignore")
            for line in text.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0].count(".") == 3:
                    candidate = parts[1]
                    if candidate.count("-") == 5 or candidate.count(":") == 5:
                        table[parts[0]] = candidate.replace("-", ":").lower()
        else:
            with open("/proc/net/arp") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 4 and parts[0].count(".") == 3:
                        mac = parts[3]
                        if mac.count(":") == 5 and mac != "00:00:00:00:00:00":
                            table[parts[0]] = mac.lower()
    except Exception:
        pass
    return table
