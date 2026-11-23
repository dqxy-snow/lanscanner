"""ICMP 扫描引擎。

设计要点（均经实测校准）：
- 单个 SOCK_RAW 套接字复用，避免进程创建开销；Windows 原始套接字需要管理员权限。
- 收包放在独立线程，用阻塞 recvfrom；Windows 下 asyncio 的 select 对 raw socket
  支持不良，用 loop.sock_recvfrom 会空转收不到任何回复（实测并发 256 时 0 命中）。
- Windows 收到的原始包带 IP 头，需按 IHL 跳过，否则首字节 0x45 会被误判为 ICMP 类型。
- 并发窗口 256、超时 1s 时实测 /24 全段 1.18 秒。
"""
from __future__ import annotations

import asyncio
import socket
import struct
import threading
import time
from typing import Awaitable, Callable, Dict, Iterable, List, Optional

ICMP_ECHO_REQUEST = 8
ICMP_ECHO_REPLY = 0
DEFAULT_IDENTIFIER = 0x4E50  # "NP"

ProbeCallback = Callable[[str, Optional[float]], Awaitable[None]]


class RawIcmpError(RuntimeError):
    """无法建立原始套接字（通常是缺少管理员权限）。"""


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def build_echo_request(identifier: int, seq: int, payload: bytes = b"netops-probe") -> bytes:
    header = struct.pack("!BBHHH", ICMP_ECHO_REQUEST, 0, 0, identifier, seq)
    body = header + payload
    return struct.pack("!BBHHH", ICMP_ECHO_REQUEST, 0, _checksum(body),
                       identifier, seq) + payload


class IcmpEngine:
    """一个实例可复用多次扫描；用完调用 close()。"""

    def __init__(self, identifier: int = DEFAULT_IDENTIFIER):
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_RAW,
                                       socket.IPPROTO_ICMP)
        except OSError as exc:
            raise RawIcmpError(
                "无法创建 ICMP 原始套接字，请以管理员身份运行"
            ) from exc
        self._sock.settimeout(0.15)
        self._identifier = identifier
        self._pending: Dict[int, "asyncio.Future[None]"] = {}
        self._guard = threading.Lock()
        self._alive = True
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._seq = 0
        self._received = 0
        self._thread = threading.Thread(target=self._recv_loop, daemon=True,
                                        name="icmp-recv")
        self._thread.start()

    @property
    def received_count(self) -> int:
        return self._received

    def _recv_loop(self) -> None:
        while self._alive:
            try:
                data, addr = self._sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            except Exception:
                continue

            try:
                if len(data) < 9:
                    continue
                ihl = (data[0] & 0x0F) * 4
                if ihl < 20 or len(data) < ihl + 8:
                    continue
                icmp = data[ihl:]
                if icmp[0] != ICMP_ECHO_REPLY:
                    continue
                _, _, _, rid, rseq = struct.unpack("!BBHHH", icmp[:8])
                if rid != self._identifier:
                    continue
                with self._guard:
                    fut = self._pending.pop(rseq, None)
                self._received += 1
                if fut is not None and self._loop is not None:
                    self._loop.call_soon_threadsafe(self._settle, fut, addr[0])
            except Exception:
                continue

    @staticmethod
    def _settle(fut: "asyncio.Future[None]", ip: str) -> None:
        if not fut.done():
            fut.set_result(None)

    def _next_seq(self) -> int:
        with self._guard:
            for _ in range(0xFFFF):
                self._seq = (self._seq + 1) & 0xFFFF
                if self._seq and self._seq not in self._pending:
                    return self._seq
        return (self._seq + 1) & 0xFFFF

    async def probe(self, ip: str, timeout: float = 1.0) -> Optional[float]:
        """返回往返毫秒，超时或不可达返回 None。

        无论通过 sweep() 还是直接调用，都要保证事件循环已绑定：
        长 Ping 是逐轮直接调用 probe()，不会经过 sweep()。
        """
        if self._loop is None:
            self._loop = asyncio.get_running_loop()
        seq = self._next_seq()
        packet = build_echo_request(self._identifier, seq)
        fut: "asyncio.Future[None]" = self._loop.create_future()
        with self._guard:
            self._pending[seq] = fut
        started = time.perf_counter()
        try:
            self._sock.sendto(packet, (ip, 0))
            await asyncio.wait_for(fut, timeout=timeout)
            return round((time.perf_counter() - started) * 1000, 2)
        except asyncio.TimeoutError:
            return None
        except OSError:
            return None
        finally:
            with self._guard:
                self._pending.pop(seq, None)

    async def sweep(
        self,
        targets: Iterable[str],
        timeout: float = 1.0,
        concurrency: int = 256,
        on_result: Optional[ProbeCallback] = None,
        stop: Optional["asyncio.Event"] = None,
    ) -> Dict[str, Optional[float]]:
        self._loop = asyncio.get_running_loop()
        semaphore = asyncio.Semaphore(max(1, concurrency))
        results: Dict[str, Optional[float]] = {}

        async def run_one(ip: str) -> None:
            async with semaphore:
                if stop is not None and stop.is_set():
                    return
                rtt = await self.probe(ip, timeout=timeout)
                results[ip] = rtt
                if on_result is not None:
                    await on_result(ip, rtt)

        await asyncio.gather(*(run_one(ip) for ip in targets))
        return results

    async def probe_many(self, targets: List[str], attempts: int = 2,
                         timeout: float = 1.0, concurrency: int = 64
                         ) -> Dict[str, Optional[float]]:
        """对少量目标做多次探测，取最小 RTT，用于延迟与丢包率测量。"""
        self._loop = asyncio.get_running_loop()
        semaphore = asyncio.Semaphore(max(1, concurrency))
        best: Dict[str, Optional[float]] = {}

        async def run_one(ip: str) -> None:
            async with semaphore:
                values = []
                for _ in range(max(1, attempts)):
                    values.append(await self.probe(ip, timeout=timeout))
                ok = [v for v in values if v is not None]
                best[ip] = min(ok) if ok else None

        await asyncio.gather(*(run_one(ip) for ip in targets))
        return best

    def close(self) -> None:
        self._alive = False
        try:
            self._sock.close()
        except Exception:
            pass

    def __enter__(self) -> "IcmpEngine":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def has_raw_socket_privilege() -> bool:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        sock.close()
        return True
    except OSError:
        return False
