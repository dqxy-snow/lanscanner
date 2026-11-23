"""网卡、IP、掩码、网关识别。

优先调用 Windows IP Helper API（GetAdaptersInfo），零第三方依赖；
非 Windows 或调用失败时降级解析 ipconfig / ip route。
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import struct
import subprocess
import sys
from dataclasses import dataclass, field, asdict
from typing import List, Optional

IS_WINDOWS = sys.platform == "win32"


@dataclass
class NicInfo:
    name: str
    description: str
    mac: str
    ip: str
    netmask: str
    prefix: int
    gateway: Optional[str]
    network: str
    broadcast: str
    is_virtual: bool = False
    usable: bool = True

    def to_dict(self) -> dict:
        return asdict(self)


if IS_WINDOWS:
    import ctypes
    from ctypes import wintypes

    MAX_ADAPTER_NAME_LENGTH = 256
    MAX_ADAPTER_DESCRIPTION_LENGTH = 128
    MAX_ADAPTER_ADDRESS_LENGTH = 8

    class IP_ADDR_STRING(ctypes.Structure):
        pass

    IP_ADDR_STRING._fields_ = [
        ("Next", ctypes.POINTER(IP_ADDR_STRING)),
        ("IpAddress", ctypes.c_char * 16),
        ("IpMask", ctypes.c_char * 16),
        ("Context", ctypes.c_ulong),
    ]

    class IP_ADAPTER_INFO(ctypes.Structure):
        pass

    IP_ADAPTER_INFO._fields_ = [
        ("Next", ctypes.POINTER(IP_ADAPTER_INFO)),
        ("ComboIndex", ctypes.c_ulong),
        ("AdapterName", ctypes.c_char * (MAX_ADAPTER_NAME_LENGTH + 4)),
        ("Description", ctypes.c_char * (MAX_ADAPTER_DESCRIPTION_LENGTH + 4)),
        ("AddressLength", ctypes.c_uint),
        ("Address", ctypes.c_ubyte * MAX_ADAPTER_ADDRESS_LENGTH),
        ("Index", ctypes.c_ulong),
        ("Type", ctypes.c_uint),
        ("DhcpEnabled", ctypes.c_uint),
        ("CurrentIpAddress", ctypes.POINTER(IP_ADDR_STRING)),
        ("IpAddressList", IP_ADDR_STRING),
        ("GatewayList", IP_ADDR_STRING),
        ("DhcpServer", IP_ADDR_STRING),
        ("HaveWmi", ctypes.c_int),
    ]


VIRTUAL_KEYWORDS = (
    "virtual", "vmware", "virtualbox", "hyper-v", "vethernet", "tap-windows",
    "wintun", "loopback", "bluetooth", "vpn", "zerotier", "tailscale",
    "docker", "npcap loopback", "sangfor", "svn adapter",
)


def _decode(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("gbk", errors="ignore").strip()


def _is_virtual(desc: str, name: str) -> bool:
    text = f"{desc} {name}".lower()
    return any(k in text for k in VIRTUAL_KEYWORDS)


def _mask_to_prefix(mask: str) -> int:
    try:
        return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
    except ValueError:
        return 24


def _build(name: str, desc: str, mac: str, ip: str, mask: str,
           gateway: Optional[str]) -> Optional[NicInfo]:
    try:
        iface = ipaddress.IPv4Interface(f"{ip}/{mask}")
    except ValueError:
        return None
    net = iface.network
    return NicInfo(
        name=name,
        description=desc,
        mac=mac,
        ip=ip,
        netmask=mask,
        prefix=net.prefixlen,
        gateway=gateway,
        network=str(net),
        broadcast=str(net.broadcast_address),
        is_virtual=_is_virtual(desc, name),
        usable=not ip.startswith("127."),
    )


def _from_windows_api() -> List[NicInfo]:
    iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
    iphlpapi.GetAdaptersInfo.argtypes = [
        ctypes.POINTER(IP_ADAPTER_INFO),
        ctypes.POINTER(wintypes.ULONG),
    ]
    iphlpapi.GetAdaptersInfo.restype = wintypes.ULONG
    buf = ctypes.create_string_buffer(16384)
    size = wintypes.ULONG(16384)
    ret = iphlpapi.GetAdaptersInfo(
        ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_INFO)),
        ctypes.byref(size),
    )
    if ret == 111:  # ERROR_BUFFER_OVERFLOW
        buf = ctypes.create_string_buffer(size.value)
        ret = iphlpapi.GetAdaptersInfo(
            ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_INFO)),
            ctypes.byref(size),
        )
    if ret != 0:
        raise OSError(f"GetAdaptersInfo failed: {ret}")

    result: List[NicInfo] = []
    ptr = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_INFO))
    while ptr:
        a = ptr.contents
        desc = _decode(a.Description)
        mac = ":".join("%02x" % b for b in a.Address[: a.AddressLength]) \
            if a.AddressLength else ""

        gw: Optional[str] = None
        g = a.GatewayList
        while True:
            ip = _decode(g.IpAddress)
            if ip and ip != "0.0.0.0":
                gw = ip
                break
            if not g.Next:
                break
            g = g.Next.contents

        node = a.IpAddressList
        while True:
            ip = _decode(node.IpAddress)
            mask = _decode(node.IpMask)
            if ip and ip != "0.0.0.0":
                nic = _build("", desc, mac, ip, mask, gw)
                if nic:
                    nic.name = desc.split(" - ")[0] if desc else ip
                    result.append(nic)
            if not node.Next:
                break
            node = node.Next.contents

        ptr = a.Next if a.Next else None

    return result


def _run(cmd: List[str]) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=8)
        raw = out.stdout or b""
        for enc in ("gbk", "utf-8", "latin-1"):
            try:
                return raw.decode(enc)
            except UnicodeDecodeError:
                continue
        return raw.decode("gbk", errors="ignore")
    except Exception:
        return ""


def _gateway_map_windows() -> dict:
    """从路由表取每个网卡的默认网关: {interface_ip: gateway}"""
    text = _run(["route", "print", "-4"])
    mapping = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
            gw = parts[2]
            iface_ip = parts[3]
            if gw != "0.0.0.0":
                mapping[iface_ip] = gw
    return mapping


def _from_fallback() -> List[NicInfo]:
    """解析 ipconfig，主要用于 API 失败时兜底。"""
    if not IS_WINDOWS:
        # Linux: 用 ip 命令取地址/掩码，默认路由取网关，sysfs 取 MAC
        addr_out = _run(["ip", "-o", "-4", "addr", "show"])
        route_out = _run(["ip", "-o", "-4", "route", "show", "default"])
        gw_map: dict = {}
        for m in re.finditer(r"default via (\d+\.\d+\.\d+\.\d+) dev (\S+)",
                             route_out):
            gw_map[m.group(2)] = m.group(1)
        result = []
        # 行格式: "2: eth0    inet 192.168.1.100/24 brd ... scope global eth0"
        for m in re.finditer(
            r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)\s",
            addr_out, re.M,
        ):
            ifname, ip_str, prefix = m.group(1), m.group(2), int(m.group(3))
            try:
                iface = ipaddress.IPv4Interface(f"{ip_str}/{prefix}")
            except ValueError:
                continue
            mac = ""
            try:
                with open(f"/sys/class/net/{ifname}/address") as f:
                    mac = f.read().strip()
            except OSError:
                pass
            result.append(NicInfo(
                name=ifname, description=ifname, mac=mac,
                ip=str(iface.ip), netmask=str(iface.netmask),
                prefix=iface.network.prefixlen,
                gateway=gw_map.get(ifname),
                network=str(iface.network),
                broadcast=str(iface.network.broadcast_address),
                is_virtual=_is_virtual(ifname, ifname),
                usable=not ip_str.startswith("127."),
            ))
        return result

    text = _run(["ipconfig"])
    blocks = re.split(r"\r?\n(?=\S)", text)
    gw_map = _gateway_map_windows()
    result = []
    for block in blocks:
        if "IPv4" not in block:
            continue
        ip_m = re.search(r"IPv4[^:]*:\s*(\d+\.\d+\.\d+\.\d+)", block)
        mask_m = re.search(r"子网掩码[^:]*:\s*(\d+\.\d+\.\d+\.\d+)", block) or \
            re.search(r"Subnet Mask[^:]*:\s*(\d+\.\d+\.\d+\.\d+)", block)
        gw_m = re.search(r"默认网关[^:]*:\s*(\d+\.\d+\.\d+\.\d+)", block) or \
            re.search(r"Default Gateway[^:]*:\s*(\d+\.\d+\.\d+\.\d+)", block)
        if not (ip_m and mask_m):
            continue
        ip, mask = ip_m.group(1), mask_m.group(1)
        gw = gw_m.group(1) if gw_m else gw_map.get(ip)
        head = block.strip().splitlines()[0].strip().rstrip(":")
        nic = _build(head, head, "", ip, mask, gw)
        if nic:
            result.append(nic)
    return result


def list_nics() -> List[NicInfo]:
    """枚举所有可用 IPv4 网卡，物理网卡排前。"""
    nics: List[NicInfo] = []
    if IS_WINDOWS:
        try:
            nics = _from_windows_api()
        except Exception:
            nics = []
    if not nics:
        nics = _from_fallback()

    seen = set()
    unique = []
    for n in nics:
        key = (n.ip, n.network)
        if key in seen:
            continue
        seen.add(key)
        unique.append(n)

    unique.sort(key=lambda n: (n.is_virtual, n.ip))
    return unique


def primary_nic(nics: Optional[List[NicInfo]] = None) -> Optional[NicInfo]:
    """选默认路由所在网卡：有网关且非虚拟的优先。"""
    nics = nics if nics is not None else list_nics()
    with_gw = [n for n in nics if n.gateway and not n.is_virtual]
    if with_gw:
        return with_gw[0]
    solid = [n for n in nics if not n.is_virtual and n.usable]
    return solid[0] if solid else (nics[0] if nics else None)


def nic_by_ip(ip: str) -> Optional[NicInfo]:
    for n in list_nics():
        if n.ip == ip:
            return n
    return None


def iface_for_ip(ip: str) -> Optional[NicInfo]:
    """给定目标 IP，找出会承载它的本机网卡（用于 ARP 选口）。"""
    try:
        target = ipaddress.IPv4Address(ip)
    except ValueError:
        return None
    best = None
    for n in list_nics():
        try:
            net = ipaddress.IPv4Network(n.network, strict=False)
        except ValueError:
            continue
        if target in net:
            if best is None or net.prefixlen > ipaddress.IPv4Network(
                    best.network, strict=False).prefixlen:
                best = n
    return best


if __name__ == "__main__":
    for item in list_nics():
        print(item.to_dict())
