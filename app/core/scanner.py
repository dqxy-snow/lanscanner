"""扫描任务编排。

三条通道协作顺序（按可靠性与速度权衡）：
1. 系统 ARP 缓存 —— 瞬时、零权限，先给出已知邻接
2. ARP 多轮广播 —— 仅本机广播域，1~5 秒，拿全 MAC 并判定冲突
3. ICMP 并发探测 —— 全量兜底，覆盖跨网段与禁 ping 之外的地址
4. 二次 ARP 缓存 —— ICMP 逼出 ARP 解析，捞回「禁 ping 但存活」的设备
5. 降级冲突探测 —— 无 Npcap 时用多轮 SendARP 找多 MAC 应答
6. MAC 补全（SendARP）—— 只对广播域内在线地址，跨网段的不做（会阻塞 3 秒）
7. 主机名反查 —— 仅在线地址，数量受限
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
import statistics
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Tuple

from . import arp as arp_mod
from . import gateway as gateway_mod
from . import hostname as hostname_mod
from . import icmp as icmp_mod
from . import netinfo
from .oui import vendor_for

MAX_TARGETS = 70000
ARP_MAX_TARGETS = 2048
HOSTNAME_LIMIT = 300


class TargetError(ValueError):
    """网段表达式无法解析。"""


def _expand_token(token: str) -> List[str]:
    token = token.strip()
    if not token:
        return []
    if "/" in token:
        network = ipaddress.IPv4Network(token, strict=False)
        hosts = list(network.hosts())
        if not hosts and network.num_addresses == 1:
            hosts = [network.network_address]
        return [str(item) for item in hosts]
    if "-" in token:
        left, right = token.split("-", 1)
        start = ipaddress.IPv4Address(left.strip())
        right = right.strip()
        if "." in right:
            end = ipaddress.IPv4Address(right)
        else:
            parts = str(start).split(".")
            parts[-1] = right
            end = ipaddress.IPv4Address(".".join(parts))
        if int(end) < int(start):
            start, end = end, start
        return [str(ipaddress.IPv4Address(i)) for i in range(int(start), int(end) + 1)]
    return [str(ipaddress.IPv4Address(token))]


def parse_targets(text: str) -> Tuple[List[str], List[str]]:
    raw = (text or "").strip()
    if not raw:
        raise TargetError("请输入要探测的地址或网段，例如 192.168.110.0/24")
    tokens = [t for t in re.split(r"[,;\s]+", raw) if t]
    ordered: List[str] = []
    seen = set()
    for token in tokens:
        try:
            expanded = _expand_token(token)
        except (ValueError, ipaddress.AddressValueError, ipaddress.NetmaskValueError):
            raise TargetError(f"无法解析：{token}") from None
        for ip in expanded:
            if ip not in seen:
                seen.add(ip)
                ordered.append(ip)
    if not ordered:
        raise TargetError("没有解析出任何地址")
    if len(ordered) > MAX_TARGETS:
        raise TargetError(f"目标地址过多（{len(ordered)}），上限 {MAX_TARGETS}")
    ordered.sort(key=lambda x: int(ipaddress.IPv4Address(x)))
    return ordered, tokens


@dataclass
class ScanOptions:
    concurrency: int = 256
    timeout: float = 1.0
    arp_rounds: int = 3
    detect_conflict: bool = True
    resolve_hostname: bool = True
    use_arp: bool = True
    gateway_hint: Optional[str] = None


@dataclass
class HostRecord:
    ip: str
    status: str = "offline"
    latency: Optional[float] = None
    macs: List[str] = field(default_factory=list)
    vendor: str = ""
    hostname: str = ""
    methods: List[str] = field(default_factory=list)
    is_gateway: bool = False
    is_self: bool = False
    note: str = ""

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "status": self.status,
            "latency": self.latency,
            "mac": self.macs[0] if self.macs else "",
            "macs": self.macs,
            "vendor": self.vendor,
            "hostname": self.hostname,
            "methods": self.methods,
            "is_gateway": self.is_gateway,
            "is_self": self.is_self,
            "note": self.note,
        }


class ScanJob:
    def __init__(self, targets_text: str, nic_ip: Optional[str],
                 options: ScanOptions):
        self.id = uuid.uuid4().hex[:12]
        self.targets_text = targets_text
        self.ips, self.tokens = parse_targets(targets_text)
        nics = netinfo.list_nics()
        self.nic = netinfo.nic_by_ip(nic_ip) if nic_ip else None
        if self.nic is None:
            self.nic = netinfo.primary_nic(nics)
        self.options = options
        self.hosts: Dict[str, HostRecord] = {ip: HostRecord(ip=ip) for ip in self.ips}
        self.state = "pending"
        self.phase = "待启动"
        self.error = ""
        self.started_at: Optional[float] = None
        self.finished_at: Optional[float] = None
        self.scanned = 0
        self.notes: List[str] = []
        self.arp_duration = 0.0
        self.icmp_duration = 0.0
        self._arp_progress = 0.0
        self._stop = asyncio.Event()
        self._created = time.time()
        self.gateway_result: Optional[dict] = None
        self._target_network = gateway_mod.detect_target_network(
            self.ips[0], self.ips[-1] if self.ips else None, self.tokens)

    def cancel(self) -> None:
        self._stop.set()
        if self.state in ("pending", "running"):
            self.state = "cancelling"

    @property
    def total(self) -> int:
        return len(self.ips)

    def _broadcast_scope(self) -> List[str]:
        """落在本机广播域内、且本次要扫的地址。"""
        if not self.nic:
            return []
        try:
            network = ipaddress.IPv4Network(self.nic.network, strict=False)
        except ValueError:
            return []
        return [ip for ip in self.ips if ipaddress.IPv4Address(ip) in network]

    def _mark(self, ip: str, method: str) -> None:
        record = self.hosts.get(ip)
        if record and method not in record.methods:
            record.methods.append(method)

    async def _phase_arp_cache(self) -> None:
        self.phase = "读取系统 ARP 缓存"
        table = await asyncio.get_running_loop().run_in_executor(
            None, arp_mod.read_system_arp_table)
        for ip, mac in table.items():
            record = self.hosts.get(ip)
            if record and not record.macs:
                record.macs = [mac]
                record.vendor = vendor_for(mac)
                record.methods.append("arp缓存")

    async def _phase_arp_sweep(self) -> None:
        scope = self._broadcast_scope()
        if not self.options.use_arp or not self.nic:
            return
        if not arp_mod.scapy_ready():
            self.notes.append(
                f"未启用 ARP 广播（{arp_mod.SCAPY_ERROR or '缺少 scapy/Npcap'}）："
                "已改用 ICMP + 系统 ARP 缓存 + 多轮 SendARP 三条通道，"
                "设备发现与 MAC 识别不受影响；" "仅「同一 IP 多设备同时应答」的冲突可能漏判")
            return
        if not scope:
            self.notes.append("本次目标不在本机广播域内，跳过 ARP 探测（跨网段无法获取 MAC）")
            return
        if len(scope) > ARP_MAX_TARGETS:
            self.notes.append(
                f"广播域内待扫地址 {len(scope)} 个超过 {ARP_MAX_TARGETS}，"
                "跳过 ARP 全量广播（会导致发包时间过长），改用 ICMP 探测")
            return

        # 用网关或邻居地址解析抓包网卡；用本机 IP 会命中 Loopback 接口
        probe_ip = self.nic.gateway if self.nic.gateway else None
        if probe_ip not in scope:
            probe_ip = next((ip for ip in scope if ip != self.nic.ip), scope[0])
        iface = await asyncio.get_running_loop().run_in_executor(
            None, arp_mod.resolve_iface, probe_ip)
        if not iface:
            self.notes.append(
                f"未能定位抓包网卡（探测地址 {probe_ip} 解析到回环接口），跳过 ARP 阶段")
            return

        self.phase = f"ARP 多轮探测（{len(scope)} 个地址，{self.options.arp_rounds} 轮）"
        rounds = self.options.arp_rounds if self.options.detect_conflict else 1
        started = time.perf_counter()
        result = await asyncio.get_running_loop().run_in_executor(
            None,
            lambda: arp_mod.arp_sweep(
                iface, scope[0], scope[-1], rounds=rounds,
                interval=0.2, settle=0.5, targets=scope,
            ),
        )
        self.arp_duration = round(time.perf_counter() - started, 2)
        self._arp_progress = 0.3
        if result.error:
            self.notes.append(
                f"ARP 探测异常：{result.error}（MAC 改由 SendARP 补全，冲突检测可能不完整）")

        scope_set = set(scope)
        for ip, macs in result.hosts.items():
            if ip not in scope_set:
                continue
            record = self.hosts.get(ip)
            if record is None:
                continue
            merged = sorted(set(record.macs) | set(macs))
            record.macs = merged
            record.vendor = vendor_for(merged[0]) if merged else ""
            if "arp" not in record.methods:
                record.methods.append("arp")
            if len(merged) > 1:
                record.status = "conflict"
                record.note = f"同一 IP 出现 {len(merged)} 个 MAC"
            else:
                record.status = "online"

    async def _phase_icmp(self) -> None:
        if self._stop.is_set():
            return
        self.phase = "ICMP 并发探测"
        started = time.perf_counter()
        engine = None
        try:
            engine = icmp_mod.IcmpEngine()
        except icmp_mod.RawIcmpError:
            self.notes.append("无管理员权限，ICMP 原始套接字不可用，已降级为系统 ping")
            await self._phase_ping_fallback()
            self.icmp_duration = round(time.perf_counter() - started, 2)
            return

        counter = {"done": 0}
        loop = asyncio.get_running_loop()

        async def on_result(ip: str, rtt: Optional[float]) -> None:
            counter["done"] += 1
            record = self.hosts.get(ip)
            if record is not None and rtt is not None:
                if record.status != "conflict":
                    record.status = "online"
                if record.latency is None or rtt < record.latency:
                    record.latency = rtt
                if "icmp" not in record.methods:
                    record.methods.append("icmp")
            if counter["done"] % 64 == 0:
                self.scanned = counter["done"]
                await asyncio.sleep(0)

        try:
            await engine.sweep(self.ips, timeout=self.options.timeout,
                               concurrency=self.options.concurrency,
                               on_result=on_result, stop=self._stop)
        finally:
            engine.close()
        self.scanned = counter["done"]
        self.icmp_duration = round(time.perf_counter() - started, 2)

    async def _phase_ping_fallback(self) -> None:
        """无原始套接字权限时的降级：并发调用系统 ping。"""
        semaphore = asyncio.Semaphore(max(8, self.options.concurrency // 4))
        timeout_ms = int(self.options.timeout * 1000)

        async def ping_one(ip: str) -> None:
            async with semaphore:
                if self._stop.is_set():
                    return
                try:
                    proc = await asyncio.create_subprocess_exec(
                        "ping", "-n", "1", "-w", str(timeout_ms), ip,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.DEVNULL,
                    )
                    stdout, _ = await proc.communicate()
                    self.scanned += 1
                    record = self.hosts.get(ip)
                    if record is None:
                        return
                    text = stdout.decode("gbk", errors="ignore")
                    if "TTL=" in text.upper():
                        if record.status != "conflict":
                            record.status = "online"
                        if "icmp" not in record.methods:
                            record.methods.append("ping")
                        for match in re.finditer(r"[=<]\s*(\d+)\s*ms", text, re.I):
                            value = float(match.group(1))
                            record.latency = value if record.latency is None \
                                else min(record.latency, value)
                except Exception:
                    return

        await asyncio.gather(*(ping_one(ip) for ip in self.ips))

    async def _phase_arp_cache_refresh(self) -> None:
        """ICMP 之后再读一次系统 ARP 缓存，捞回「禁 ping 但存活」的设备。

        ICMP 探测会强制操作系统对每个目标做 ARP 解析（因为发 IP 包必须先有 MAC），
        即使对方屏蔽了 ICMP，它在 ARP 层仍然会应答，条目就会落进系统 ARP 缓存。

        这是没有 Npcap 时最接近 ARP 广播扫描的替代方案：ARP 广播能发现的设备，
        这里同样能发现，区别只是冲突检测要靠后面的多轮 SendARP 补。
        """
        if self._stop.is_set():
            return
        scope = set(self._broadcast_scope())
        if not scope:
            return
        table = await asyncio.get_running_loop().run_in_executor(
            None, arp_mod.read_system_arp_table)
        rescued = 0
        for ip, mac in table.items():
            if ip not in scope:
                continue
            record = self.hosts.get(ip)
            if record is None or record.is_self:
                continue
            mac = mac.lower()
            if mac in record.macs:
                # 已有这个 MAC，但可能之前被判离线（ICMP 不通）
                if record.status in ("offline", "pending"):
                    record.status = "online"
                    record.note = record.note or "ARP 有应答，ICMP 无响应（禁 ping 或丢包）"
                    rescued += 1
                continue
            if record.status in ("offline", "pending"):
                # ARP 有应答说明设备活着，改判在线
                record.status = "online"
                record.macs = [mac]
                record.vendor = vendor_for(mac)
                record.methods.append("arp缓存")
                record.note = "ARP 有应答，ICMP 无响应（禁 ping 或丢包）"
                rescued += 1
            elif not record.macs:
                record.macs = [mac]
                record.vendor = vendor_for(mac)
                record.methods.append("arp缓存")
        if rescued:
            self.notes.append(
                f"有 {rescued} 台设备只有 ARP 应答、ICMP 无响应（禁 ping 或丢包），已按在线计入")

    async def _phase_conflict_l2less(self) -> None:
        """没有 Npcap 时的轻量冲突探测：对在线地址做多轮 SendARP。

        ARP 广播能一次听到所有应答，从而直接判冲突；没有二层能力时只能退一步：
        对每台在线设备重复单播查询，若不同轮次返回不同 MAC，说明这个 IP 上有
        多台设备在应答。相比广播弱一些（可能漏判同时应答的场景），但能抓到
        「两台设备抢同一 IP 且轮流响应」这种最常见的冲突。
        """
        if self._stop.is_set() or not self.options.detect_conflict:
            return
        if arp_mod.scapy_ready():
            return  # 有二层能力时由 ARP 广播负责，不必重复查询
        if not arp_mod.IS_WINDOWS:
            return  # 非 Windows 走 scapy 原生 socket，不会落到这里
        scope = set(self._broadcast_scope())
        alive = [
            ip for ip in self.ips
            if ip in scope and not self.hosts[ip].is_self
            and self.hosts[ip].status in ("online", "conflict")
        ]
        if not alive:
            return
        if len(alive) > 512:
            self.notes.append(
                f"在线设备 {len(alive)} 台过多，跳过降级冲突探测（上限 512 台）")
            return

        self.phase = f"降级冲突探测（{len(alive)} 台，多轮 SendARP）"
        loop = asyncio.get_running_loop()
        seen: Dict[str, set] = {}
        for round_no in range(3):
            if self._stop.is_set():
                return
            macs = await loop.run_in_executor(None, arp_mod.fetch_macs, alive)
            for ip, mac in macs.items():
                if ip in self.hosts:
                    seen.setdefault(ip, set()).add(mac.lower())
            if round_no < 2:
                await asyncio.sleep(0.35)

        if not seen:
            self.notes.append("SendARP 未取到任何 MAC，冲突检测不可用")
            return

        conflicts = {ip: sorted(v) for ip, v in seen.items() if len(v) > 1}
        for ip, macs in conflicts.items():
            record = self.hosts[ip]
            merged = sorted(set(record.macs) | set(macs))
            record.macs = merged
            record.status = "conflict"
            record.note = f"同一 IP 出现 {len(merged)} 个 MAC（多轮 SendARP 发现）"
            if "SendARP" not in record.methods:
                record.methods.append("SendARP")
        for ip, macs in seen.items():
            record = self.hosts[ip]
            if not record.macs and len(macs) == 1:
                mac = next(iter(macs))
                record.macs = [mac]
                record.vendor = vendor_for(mac)
                record.methods.append("SendARP")
        if conflicts:
            self.notes.append(
                f"降级模式下发现 {len(conflicts)} 个 IP 存在多 MAC 应答，已标记为冲突")

    async def _phase_mac_fill(self) -> None:
        if self._stop.is_set():
            return
        self.phase = "补全 MAC 地址"
        scope = set(self._broadcast_scope())
        pending = [
            ip for ip in self.ips
            if ip in scope
            and self.hosts[ip].status in ("online", "conflict")
            and not self.hosts[ip].macs
        ]
        if not pending:
            return
        macs = await asyncio.get_running_loop().run_in_executor(
            None, arp_mod.fetch_macs, pending)
        for ip, mac in macs.items():
            record = self.hosts.get(ip)
            if record and not record.macs:
                record.macs = [mac]
                record.vendor = vendor_for(mac)
                record.methods.append("SendARP")

    async def _phase_hostname(self) -> None:
        if self._stop.is_set() or not self.options.resolve_hostname:
            return
        alive = [ip for ip in self.ips
                 if self.hosts[ip].status in ("online", "conflict")]
        if not alive:
            return
        target = alive[:HOSTNAME_LIMIT]
        if len(alive) > HOSTNAME_LIMIT:
            self.notes.append(
                f"在线设备 {len(alive)} 台，仅对前 {HOSTNAME_LIMIT} 台做主机名反查")
        self.phase = f"反查主机名（{len(target)} 台）"
        found = await asyncio.get_running_loop().run_in_executor(
            None, hostname_mod.resolve_hostnames, target)
        for ip, name in found.items():
            record = self.hosts.get(ip)
            if record:
                record.hostname = name

    def _probe_target(self, network) -> Optional[str]:
        """挑一台目标网段内的在线设备用于路由追踪。"""
        candidates = [
            ip for ip in self.ips
            if ip in self.hosts
            and self.hosts[ip].status in ("online", "conflict")
            and not self.hosts[ip].is_self
        ]
        if not candidates:
            return None
        if network is not None:
            commons = set(gateway_mod.candidate_ips(network))
            for ip in candidates:
                if ip not in commons:
                    return ip
        return candidates[0]

    def _infer_gateway(self, network, trace_note: str = "") -> Optional[dict]:
        """追踪不可用时的退化判断：常见网关地址 + 在线 + 厂商/延迟特征。

        只给低置信度结论，并附带候选清单，让运维自己判断比硬猜一个更靠谱。
        """
        if network is None:
            return None

        latencies = [
            record.latency for record in self.hosts.values()
            if record.latency is not None
            and record.status in ("online", "conflict")
        ]
        baseline = statistics.median(latencies) if len(latencies) >= 3 else None

        scored = []
        for ip in gateway_mod.candidate_ips(network):
            record = self.hosts.get(ip)
            if record is None or record.status not in ("online", "conflict"):
                continue
            score = gateway_mod.score_candidate(
                ip, network, record.latency, record.vendor, record.hostname,
                baseline)
            scored.append((score, ip, record))

        if not scored:
            return None
        scored.sort(key=lambda item: item[0], reverse=True)
        top_score, top_ip, top_record = scored[0]
        if top_score < 40:
            return None

        candidates = [
            {
                "ip": ip,
                "score": score,
                "latency": record.latency,
                "vendor": record.vendor,
                "hostname": record.hostname,
                "likely": score == top_score,
            }
            for score, ip, record in scored[:4]
        ]

        parts = [f"{top_ip} 是常见网关地址且在线"]
        if top_record.latency is not None:
            parts.append(f"延迟 {top_record.latency} ms")
            if baseline:
                parts.append(f"网段中位 {round(baseline, 1)} ms")
        if trace_note:
            parts.append(trace_note)
        return {
            "ip": top_ip,
            "source": "infer",
            "source_label": "地址特征推断",
            "confidence": "low",
            "evidence": "；".join(parts) + "。建议对照下方候选或手动指定确认",
            "candidates": candidates,
        }

    async def _detect_gateway(self) -> None:
        """识别「目标网段」的网关，而不只是本机网卡的网关。"""
        manual = (self.options.gateway_hint or "").strip()
        if manual:
            try:
                ipaddress.IPv4Address(manual)
            except ValueError:
                manual = ""
        if manual:
            self.gateway_result = {
                "ip": manual,
                "source": "manual",
                "source_label": "手动指定",
                "confidence": "high",
                "evidence": "由用户在扫描配置中指定",
            }
            return

        network = self._target_network

        if self.nic and self.nic.gateway and self.nic.gateway in self.hosts:
            self.gateway_result = {
                "ip": self.nic.gateway,
                "source": "route",
                "source_label": "本机路由表",
                "confidence": "high",
                "evidence": "默认路由下一跳，且位于目标网段内",
            }
            return

        trace_note = ""
        probe = self._probe_target(network)
        if probe and network is not None:
            self.phase = "识别目标网段网关"
            hops = await asyncio.get_running_loop().run_in_executor(
                None, gateway_mod.trace_route, probe)
            found = gateway_mod.pick_gateway_from_hops(hops, network, probe)
            if found:
                trail = " → ".join(hops[-4:]) if hops else probe
                self.gateway_result = {
                    "ip": found,
                    "source": "trace",
                    "source_label": "路由追踪",
                    "confidence": "high",
                    "evidence": f"追踪到 {probe} 的路径：{trail}",
                }
                return
            if not hops:
                trace_note = "路由追踪无响应"
            elif len(hops) <= 2:
                trace_note = "路由追踪中间跳被设备隐藏，无法定位网关"
            else:
                trace_note = "路由追踪未发现目标网段内的中间跳"

        inferred = self._infer_gateway(network, trace_note)
        if inferred:
            self.gateway_result = inferred
            return

        self.gateway_result = {
            "ip": None,
            "source": "none",
            "source_label": "未识别",
            "confidence": "none",
            "evidence": "跨网段，且路由追踪未返回目标网段内的跳，"
                        "可在扫描配置的「目标网关」里手动填写",
        }

    def _finalize(self) -> None:
        gateway = None
        if self.gateway_result and self.gateway_result.get("ip"):
            gateway = self.gateway_result["ip"]
        elif self.nic:
            gateway = self.nic.gateway
        self_ip = self.nic.ip if self.nic else None
        scope = set(self._broadcast_scope())
        for ip, record in self.hosts.items():
            if gateway and ip == gateway:
                record.is_gateway = True
            if self_ip and ip == self_ip:
                record.is_self = True
                record.status = "online"
                if "local" not in record.methods:
                    record.methods.append("local")
                if not record.macs and self.nic and self.nic.mac:
                    record.macs = [self.nic.mac.lower()]
                    record.vendor = vendor_for(self.nic.mac)
            if record.status in ("online", "conflict") and not record.macs:
                if ip not in scope:
                    record.note = record.note or "跨网段，MAC 需从路由器 ARP 表获取"
                else:
                    record.note = record.note or "ARP 无应答，可能开启了防火墙"

    async def run(self) -> None:
        self.state = "running"
        self.started_at = time.time()
        try:
            self._mark_gateway_hint()
            await self._phase_arp_cache()
            await self._phase_arp_sweep()
            if self._stop.is_set():
                self.state = "cancelled"
                return
            await self._phase_icmp()
            if self._stop.is_set():
                self.state = "cancelled"
                return
            await self._phase_arp_cache_refresh()
            await self._phase_conflict_l2less()
            await self._phase_mac_fill()
            await self._phase_hostname()
            if not self._stop.is_set():
                await self._detect_gateway()
            self._finalize()
            self.phase = "完成"
            self.state = "done"
        except asyncio.CancelledError:
            self.state = "cancelled"
            raise
        except Exception as exc:  # pragma: no cover
            self.state = "error"
            self.error = f"{type(exc).__name__}: {exc}"
            self.phase = "出错"
        finally:
            self.finished_at = time.time()

    def _mark_gateway_hint(self) -> None:
        if not self.nic or not self.nic.gateway:
            return
        record = self.hosts.get(self.nic.gateway)
        if record:
            record.is_gateway = True

    @property
    def elapsed(self) -> float:
        if not self.started_at:
            return 0.0
        end = self.finished_at or time.time()
        return round(end - self.started_at, 1)

    def counts(self) -> dict:
        online = conflict = gateway = 0
        for record in self.hosts.values():
            if record.status == "conflict":
                conflict += 1
                online += 1
            elif record.status == "online":
                online += 1
            if record.is_gateway:
                gateway += 1
        total = self.total
        return {
            "total": total,
            "online": online,
            "offline": total - online,
            "conflict": conflict,
            "gateway": gateway,
            "usage": round(online / total * 100, 1) if total else 0.0,
        }

    def gateway_info(self) -> Optional[dict]:
        result = self.gateway_result
        if result is None:
            # 尚未扫描：先给出本机网关作为占位，标注来源便于区分
            if not self.nic or not self.nic.gateway:
                return None
            return {
                "ip": self.nic.gateway,
                "source": "route",
                "source_label": "本机路由表",
                "confidence": "high",
                "evidence": "目标尚未扫描，显示的是本机默认网关",
                "mac": "",
                "vendor": "",
                "latency": None,
                "hostname": "",
                "online": None,
                "in_scope": self.nic.gateway in self.hosts,
            }

        gw_ip = result.get("ip")
        record = self.hosts.get(gw_ip) if gw_ip else None
        merged = dict(result)
        merged.update({
            "mac": record.macs[0] if record and record.macs else "",
            "vendor": record.vendor if record else "",
            "latency": record.latency if record else None,
            "hostname": record.hostname if record else "",
            "online": (record.status in ("online", "conflict")) if record else None,
            "in_scope": record is not None,
        })
        return merged

    def _progress_value(self) -> float:
        if self.state == "done":
            return 1.0
        ratio = self.scanned / self.total if self.total else 0.0
        base = self._arp_progress
        return min(0.995, base + (1.0 - base) * ratio)

    def snapshot(self) -> dict:
        return {
            "id": self.id,
            "targets": self.targets_text,
            "state": self.state,
            "phase": self.phase,
            "error": self.error,
            "scanned": self.scanned,
            "progress": round(self._progress_value(), 3),
            "elapsed": self.elapsed,
            "nic": self.nic.to_dict() if self.nic else None,
            "notes": self.notes,
            "arp_duration": self.arp_duration,
            "icmp_duration": self.icmp_duration,
            "counts": self.counts(),
            "gateway": self.gateway_info(),
        }

    def query(self, status: str = "all", keyword: str = "",
              page: int = 1, size: int = 100) -> dict:
        keyword = (keyword or "").strip().lower()
        rows: List[HostRecord] = []
        for ip in self.ips:
            record = self.hosts[ip]
            if status == "online" and record.status not in ("online", "conflict"):
                continue
            if status == "offline" and record.status != "offline":
                continue
            if status == "conflict" and record.status != "conflict":
                continue
            if status == "gateway" and not record.is_gateway:
                continue
            if keyword:
                haystack = " ".join([
                    record.ip, record.hostname, record.vendor,
                    " ".join(record.macs), record.note,
                ]).lower()
                if keyword not in haystack:
                    continue
            rows.append(record)

        rows.sort(key=lambda r: (
            0 if r.status in ("online", "conflict") else 1,
            int(ipaddress.IPv4Address(r.ip)),
        ) if status == "all" else int(ipaddress.IPv4Address(r.ip)))

        total = len(rows)
        size = max(1, min(size, 1000))
        page = max(1, page)
        start = (page - 1) * size
        chunk = rows[start:start + size]
        return {
            "total": total,
            "page": page,
            "size": size,
            "pages": max(1, (total + size - 1) // size),
            "rows": [r.to_dict() for r in chunk],
        }

    def export_rows(self) -> List[dict]:
        rows = []
        for ip in self.ips:
            record = self.hosts[ip]
            rows.append({
                "IP 地址": record.ip,
                "状态": {"online": "在线", "offline": "离线",
                         "conflict": "IP 冲突"}[record.status],
                "延迟(ms)": "" if record.latency is None else record.latency,
                "MAC 地址": " / ".join(record.macs),
                "厂商": record.vendor,
                "主机名": record.hostname,
                "备注": record.note,
                "探测方式": "+".join(record.methods),
            })
        return rows
