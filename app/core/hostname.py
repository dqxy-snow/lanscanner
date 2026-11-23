"""主机名反查。

三条路径并发尝试，任何一条先成功就用：
1. NetBIOS NBSTAT（UDP 137）—— Windows 局域网最有效
2. mDNS 反向 PTR（UDP 5353）—— Linux / 打印机 / 苹果设备
3. 反向 DNS（系统解析器）—— 有内网 DNS 时生效
"""
from __future__ import annotations

import random
import socket
import struct
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional

NBNS_SUFFIX_WORKSTATION = 0x00
NBNS_SUFFIX_FILESERVER = 0x20


def _encode_nbname() -> bytes:
    raw = b"*" + b"\x00" * 15
    out = bytearray([32])
    for byte in raw:
        out.append(ord("A") + (byte >> 4))
        out.append(ord("A") + (byte & 0x0F))
    out.append(0)
    return bytes(out)


def _parse_nbstat(data: bytes) -> Optional[str]:
    if len(data) < 12:
        return None
    ancount = struct.unpack("!H", data[6:8])[0]
    if ancount == 0:
        return None

    offset = 12
    if offset >= len(data):
        return None
    if data[offset] & 0xC0:
        offset += 2
    else:
        offset += data[offset] + 1
    offset += 2 + 2 + 4
    if offset + 2 > len(data):
        return None
    rdlen = struct.unpack("!H", data[offset:offset + 2])[0]
    offset += 2
    rdata = data[offset:offset + rdlen]
    if not rdata:
        return None

    count = rdata[0]
    entries = []
    for index in range(count):
        segment = rdata[1 + index * 18: 1 + (index + 1) * 18]
        if len(segment) < 18:
            break
        name = segment[:15].rstrip(b"\x00").decode("ascii", errors="ignore").strip()
        suffix = segment[15]
        if name:
            entries.append((name, suffix))

    for wanted in (NBNS_SUFFIX_WORKSTATION, NBNS_SUFFIX_FILESERVER):
        for name, suffix in entries:
            if suffix == wanted:
                return name
    skip = {0x01, 0x1B, 0x1C, 0x1D, 0x1E}
    for name, suffix in entries:
        if suffix not in skip:
            return name
    return entries[0][0] if entries else None


def netbios_name(ip: str, timeout: float = 0.5) -> Optional[str]:
    tid = random.randint(0, 0xFFFF)
    query = struct.pack("!HHHHHH", tid, 0x0000, 1, 0, 0, 0)
    query += _encode_nbname()
    query += struct.pack("!HH", 0x0021, 0x0001)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(query, (ip, 137))
        for _ in range(2):
            try:
                data, _addr = sock.recvfrom(2048)
            except socket.timeout:
                return None
            if len(data) >= 2 and struct.unpack("!H", data[:2])[0] != tid:
                continue
            name = _parse_nbstat(data)
            if name:
                return name
        return None
    except OSError:
        return None
    finally:
        sock.close()


def _dns_name(labels: List[str]) -> bytes:
    out = bytearray()
    for label in labels:
        encoded = label.encode("idna") if label.isascii() is False else label.encode()
        if not encoded:
            continue
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def _skip_dns_name(data: bytes, offset: int) -> int:
    while offset < len(data):
        length = data[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            return offset + 2
        offset += length + 1
    return offset


def _read_dns_name(data: bytes, offset: int, depth: int = 0) -> str:
    if depth > 8:
        return ""
    labels = []
    while offset < len(data):
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                break
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            labels.append(_read_dns_name(data, pointer, depth + 1))
            offset += 2
            break
        offset += 1
        labels.append(data[offset:offset + length].decode("utf-8", errors="ignore"))
        offset += length
    return ".".join([x for x in labels if x])


def _parse_dns_ptr(data: bytes, want_type: int = 12) -> Optional[str]:
    if len(data) < 12:
        return None
    qd, an = struct.unpack("!HH", data[4:8])
    offset = 12
    for _ in range(qd):
        offset = _skip_dns_name(data, offset)
        offset += 4
    for _ in range(an):
        offset = _skip_dns_name(data, offset)
        if offset + 10 > len(data):
            return None
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        rdata_offset = offset
        offset += rdlen
        if rtype == want_type:
            name = _read_dns_name(data, rdata_offset)
            name = name.rstrip(".")
            if name:
                return name
        elif rtype == 1 and rdlen == 4 and want_type == 1:
            return socket.inet_ntoa(data[rdata_offset:rdata_offset + 4])
    return None


def mdns_name(ip: str, timeout: float = 0.6) -> Optional[str]:
    reversed_ip = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    tid = random.randint(0, 0xFFFF)
    packet = struct.pack("!HHHHHH", tid, 0x0000, 1, 0, 0, 0)
    packet += _dns_name(reversed_ip.split("."))
    packet += struct.pack("!HH", 12, 1)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, ("224.0.0.251", 5353))
        for _ in range(3):
            try:
                data, _addr = sock.recvfrom(2048)
            except socket.timeout:
                return None
            name = _parse_dns_ptr(data)
            if name:
                return name.replace(".local", "")
        return None
    except OSError:
        return None
    finally:
        sock.close()


def reverse_dns(ip: str, timeout: float = 0.6) -> Optional[str]:
    try:
        socket.setdefaulttimeout(timeout)
        host, _aliases, _addrs = socket.gethostbyaddr(ip)
        if host and not host.startswith(ip):
            return host.split(".")[0]
    except (OSError, socket.herror, socket.gaierror):
        return None
    finally:
        socket.setdefaulttimeout(None)
    return None


def resolve_hostnames(ips: List[str], workers: int = 48) -> Dict[str, str]:
    """把 (IP, 解析方式) 全部摊平到一个线程池里并发跑，谁先成功用谁。

    串行试三种方式会让每台设备最坏等 2.6 秒（实测 6 台拖慢 6 秒），
    摊平并发后每台的上限就是单次超时。
    """
    if not ips:
        return {}
    found: Dict[str, str] = {}
    # 只用 NetBIOS + mDNS：两者都有硬超时，能在 1 秒内收敛。
    # 反向 DNS 走系统解析器，无内网 DNS 时会长时间挂起（实测拖慢 4 秒），默认不启用。
    resolvers = (netbios_name, mdns_name)
    total_tasks = len(ips) * len(resolvers)
    with ThreadPoolExecutor(max_workers=min(workers, max(1, total_tasks))) as pool:
        futures = {}
        for ip in ips:
            for resolver in resolvers:
                futures[pool.submit(resolver, ip)] = ip
        for future in as_completed(futures):
            ip = futures[future]
            if ip in found:
                continue
            try:
                name = future.result()
            except Exception:
                name = None
            if name:
                found[ip] = name[:63]
    return found
