"""长 Ping（持续探测）与链路质量测量。

与快速扫描的区别：
- 快速扫描每个地址只打一次，目标是"在不在"
- 长 Ping 对每个目标按固定间隔反复探测，目标是"稳不稳"

质量指标：
- 丢包率、最长连续丢包（判断链路闪断比总丢包率更敏感）
- 延迟 min / avg / max、标准差
- 抖动 jitter：相邻两次 RTT 差值的平均绝对值（反映链路稳定性）
- 综合评级：优秀 / 良好 / 一般 / 较差 / 差

统计用增量方式维护（Welford 式累加），不保存全部样本；
仅保留最近 120 个点用于前端画趋势，避免长时间运行吃内存。
"""
from __future__ import annotations

import asyncio
import math
import time
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from . import icmp as icmp_mod
from .scanner import TargetError, parse_targets

MAX_TARGETS = 256
SAMPLE_WINDOW = 120


@dataclass
class TargetStat:
    ip: str
    sent: int = 0
    received: int = 0
    lost: int = 0
    min_rtt: Optional[float] = None
    max_rtt: Optional[float] = None
    sum_rtt: float = 0.0
    sum_sq_rtt: float = 0.0
    last_rtt: Optional[float] = None
    jitter_sum: float = 0.0
    jitter_count: int = 0
    consecutive_lost: int = 0
    max_consecutive_lost: int = 0
    samples: List[Optional[float]] = field(default_factory=list)

    def record(self, rtt: Optional[float]) -> None:
        self.sent += 1
        if rtt is None:
            self.lost += 1
            self.consecutive_lost += 1
            if self.consecutive_lost > self.max_consecutive_lost:
                self.max_consecutive_lost = self.consecutive_lost
        else:
            self.received += 1
            self.consecutive_lost = 0
            self.sum_rtt += rtt
            self.sum_sq_rtt += rtt * rtt
            self.min_rtt = rtt if self.min_rtt is None else min(self.min_rtt, rtt)
            self.max_rtt = rtt if self.max_rtt is None else max(self.max_rtt, rtt)
            if self.last_rtt is not None:
                self.jitter_sum += abs(rtt - self.last_rtt)
                self.jitter_count += 1
            self.last_rtt = rtt
        self.samples.append(rtt)
        if len(self.samples) > SAMPLE_WINDOW:
            del self.samples[0]

    @property
    def loss_rate(self) -> float:
        return round(self.lost / self.sent * 100, 2) if self.sent else 0.0

    @property
    def avg_rtt(self) -> Optional[float]:
        return round(self.sum_rtt / self.received, 2) if self.received else None

    @property
    def jitter(self) -> float:
        if not self.jitter_count:
            return 0.0
        return round(self.jitter_sum / self.jitter_count, 2)

    @property
    def std_dev(self) -> float:
        if self.received < 2:
            return 0.0
        mean = self.sum_rtt / self.received
        variance = self.sum_sq_rtt / self.received - mean * mean
        return round(math.sqrt(max(0.0, variance)), 2)

    def grade(self) -> tuple[str, str]:
        return quality_grade(self.loss_rate, self.avg_rtt, self.jitter)

    def to_dict(self) -> dict:
        grade, level = self.grade()
        return {
            "ip": self.ip,
            "sent": self.sent,
            "received": self.received,
            "lost": self.lost,
            "loss_rate": self.loss_rate,
            "min_rtt": self.min_rtt,
            "avg_rtt": self.avg_rtt,
            "max_rtt": self.max_rtt,
            "jitter": self.jitter,
            "std_dev": self.std_dev,
            "max_consecutive_lost": self.max_consecutive_lost,
            "last_rtt": self.last_rtt,
            "grade": grade,
            "level": level,
            "samples": self.samples[-60:],
        }


def quality_grade(loss_rate: float, avg: Optional[float],
                  jitter: float) -> tuple[str, str]:
    """按丢包、延迟、抖动给出综合评级。"""
    if loss_rate >= 100:
        return "不通", "dead"
    if loss_rate >= 10:
        return "差", "bad"
    if loss_rate >= 3:
        return "较差", "poor"
    if loss_rate >= 1:
        return "一般", "fair"

    slow = avg is not None and avg > 60
    if loss_rate == 0 and jitter <= 5 and not slow:
        return "优秀", "excellent"
    if loss_rate < 1 and jitter <= 15:
        return "良好", "good"
    if jitter <= 30:
        return "一般", "fair"
    return "较差", "poor"


@dataclass
class LongPingOptions:
    interval: float = 1.0
    duration: int = 60          # 秒；0 表示手动停止
    timeout: float = 0.9
    concurrency: int = 128


class LongPingJob:
    def __init__(self, targets_text: str, nic_ip: Optional[str],
                 options: LongPingOptions):
        self.id = uuid.uuid4().hex[:12]
        self.targets_text = targets_text
        self.ips, self.tokens = parse_targets(targets_text)
        if len(self.ips) > MAX_TARGETS:
            raise ValueError(
                f"长 Ping 目标过多（{len(self.ips)}），建议不超过 {MAX_TARGETS} 个；"
                "大网段请先用快速扫描定位在线设备，再对重点地址做长 Ping")
        self.options = options
        self.stats: Dict[str, TargetStat] = {ip: TargetStat(ip) for ip in self.ips}
        self.state = "pending"
        self.error = ""
        self.probe_error = ""
        self.rounds = 0
        self.started_at: Optional[float] = None
        self.finished_at: Optional[float] = None
        self.nic_ip = nic_ip
        self._stop = asyncio.Event()

    def stop(self) -> None:
        self._stop.set()
        if self.state == "running":
            self.state = "stopping"

    @property
    def total(self) -> int:
        return len(self.ips)

    @property
    def elapsed(self) -> float:
        if not self.started_at:
            return 0.0
        end = self.finished_at or time.time()
        return round(end - self.started_at, 1)

    async def _probe(self, engine: icmp_mod.IcmpEngine, ip: str) -> None:
        if self._stop.is_set():
            return
        try:
            rtt = await engine.probe(ip, timeout=self.options.timeout)
        except Exception as exc:
            # 不静默吞掉：探测异常与"超时"是两回事，吞掉会变成假的全丢包
            if not self.probe_error:
                self.probe_error = f"{type(exc).__name__}: {exc}"
            rtt = None
        self.stats[ip].record(rtt)

    async def run(self) -> None:
        self.state = "running"
        self.started_at = time.time()
        try:
            try:
                engine = icmp_mod.IcmpEngine()
            except icmp_mod.RawIcmpError as exc:
                self.state = "error"
                self.error = str(exc)
                return

            deadline = (self.started_at + self.options.duration
                        if self.options.duration else None)
            try:
                while not self._stop.is_set():
                    if deadline is not None and time.time() >= deadline:
                        break
                    round_start = time.monotonic()
                    semaphore = asyncio.Semaphore(
                        max(8, self.options.concurrency))

                    async def guarded(ip: str) -> None:
                        async with semaphore:
                            await self._probe(engine, ip)

                    await asyncio.gather(*(guarded(ip) for ip in self.ips))
                    self.rounds += 1

                    wait = self.options.interval - (time.monotonic() - round_start)
                    if wait > 0:
                        try:
                            await asyncio.wait_for(self._stop.wait(), timeout=wait)
                        except asyncio.TimeoutError:
                            pass
                self.state = "stopped" if self._stop.is_set() else "done"
            finally:
                engine.close()
                self.finished_at = time.time()
        except asyncio.CancelledError:
            self.state = "stopped"
            raise
        except Exception as exc:  # pragma: no cover
            self.state = "error"
            self.error = f"{type(exc).__name__}: {exc}"
        finally:
            if self.finished_at is None:
                self.finished_at = time.time()

    def _progress(self) -> float:
        if not self.options.duration:
            return 0.0
        return round(min(1.0, self.elapsed / self.options.duration), 3)

    def summary(self) -> dict:
        stats = list(self.stats.values())
        alive = [s for s in stats if s.received > 0]
        dead = [s for s in stats if s.sent and s.received == 0]
        total = len(stats)

        # 平均丢包只算「有响应的目标」：空地址本来就没有设备，
        # 计入平均会把整段扫描的评级拉到「差」，失去参考意义。
        loss_values = [s.loss_rate for s in alive if s.sent]
        avg_loss = (round(sum(loss_values) / len(loss_values), 2)
                    if loss_values else 0.0)
        rtt_values = [s.avg_rtt for s in alive if s.avg_rtt is not None]
        avg_rtt = round(sum(rtt_values) / len(rtt_values), 2) if rtt_values else None
        jitter_values = [s.jitter for s in alive]
        avg_jitter = (round(sum(jitter_values) / len(jitter_values), 2)
                      if jitter_values else 0.0)
        unreachable = round(len(dead) / total * 100, 1) if total else 0.0

        worst = None
        if alive:
            worst_stat = max(alive, key=lambda s: (s.loss_rate, s.jitter))
            if worst_stat.loss_rate > 0 or worst_stat.jitter > 0:
                grade, level = worst_stat.grade()
                worst = {"ip": worst_stat.ip, "loss_rate": worst_stat.loss_rate,
                         "jitter": worst_stat.jitter, "grade": grade,
                         "level": level}

        if alive:
            overall, overall_level = quality_grade(avg_loss, avg_rtt, avg_jitter)
        elif stats and all(s.sent for s in stats):
            overall, overall_level = "不通", "dead"
        else:
            overall, overall_level = "未开始", "unknown"

        return {
            "total": total,
            "alive": len(alive),
            "dead": len(dead),
            "unreachable_rate": unreachable,
            "avg_loss": avg_loss,
            "avg_rtt": avg_rtt,
            "avg_jitter": avg_jitter,
            "worst": worst,
            "grade": overall,
            "level": overall_level,
        }

    def snapshot(self) -> dict:
        return {
            "id": self.id,
            "targets": self.targets_text,
            "state": self.state,
            "error": self.error,
            "probe_error": self.probe_error,
            "rounds": self.rounds,
            "interval": self.options.interval,
            "duration": self.options.duration,
            "elapsed": self.elapsed,
            "progress": self._progress(),
            "total": self.total,
            "summary": self.summary(),
        }

    def query(self, sort: str = "ip", page: int = 1, size: int = 100) -> dict:
        rows = list(self.stats.values())
        if sort == "loss":
            rows.sort(key=lambda s: (-s.loss_rate, s.ip))
        elif sort == "jitter":
            rows.sort(key=lambda s: (-s.jitter, s.ip))
        elif sort == "rtt":
            rows.sort(key=lambda s: (s.avg_rtt is None, s.avg_rtt or 0))
        else:
            import ipaddress
            rows.sort(key=lambda s: int(ipaddress.IPv4Address(s.ip)))

        total = len(rows)
        size = max(1, min(size, 500))
        page = max(1, page)
        start = (page - 1) * size
        chunk = rows[start:start + size]
        return {
            "total": total,
            "page": page,
            "size": size,
            "pages": max(1, (total + size - 1) // size),
            "rows": [s.to_dict() for s in chunk],
        }

    def export_rows(self) -> List[dict]:
        rows = []
        for stat in self.stats.values():
            grade, _level = stat.grade()
            rows.append({
                "IP 地址": stat.ip,
                "质量评级": grade,
                "发送": stat.sent,
                "接收": stat.received,
                "丢失": stat.lost,
                "丢包率(%)": stat.loss_rate,
                "最小延迟(ms)": "" if stat.min_rtt is None else stat.min_rtt,
                "平均延迟(ms)": "" if stat.avg_rtt is None else stat.avg_rtt,
                "最大延迟(ms)": "" if stat.max_rtt is None else stat.max_rtt,
                "抖动(ms)": stat.jitter,
                "标准差(ms)": stat.std_dev,
                "最长连续丢包": stat.max_consecutive_lost,
            })
        return rows
