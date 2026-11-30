"""端口探测接口（job 模式，刷新可续）。

创建任务后在后台并发探测，前端轮询进度；刷新页面重新连上同一个 job 继续显示。
"""
from __future__ import annotations

import asyncio
import socket
import time
import uuid
from typing import Dict, List

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api/portcheck", tags=["portcheck"])

MAX_PORTS = 2000
_JOBS: Dict[str, dict] = {}
_TASKS: Dict[str, "asyncio.Task[None]"] = {}
_MAX_KEEP = 12


class PortCheckRequest(BaseModel):
    host: str = Field(..., description="IP 或域名，可带端口如 1.2.3.4:22")
    ports: str = Field(default="", description="端口，如 22,80,443 或 1-1024")
    timeout: float = Field(default=2.0, ge=0.3, le=10)


def _split_host_port(raw: str):
    host = (raw or "").strip()
    extra: List[int] = []
    if host.startswith("["):
        end = host.find("]")
        if end != -1:
            rest = host[end + 1:]
            host = host[1:end]
            if rest.startswith(":") and rest[1:].isdigit():
                extra.append(int(rest[1:]))
        return host, extra
    if host.count(":") == 1:
        name, _, port = host.rpartition(":")
        if port.isdigit():
            return name, [int(port)]
    return host, extra


def _parse_ports(text: str) -> List[int]:
    text = (text or "").strip()
    if not text:
        return []
    normalized = text.replace(";", ",").replace(" ", ",").replace("\n", ",")
    parts = [p for p in normalized.split(",") if p]
    ports = set()
    for part in parts:
        if "-" in part:
            a, _, b = part.partition("-")
            if not (a.isdigit() and b.isdigit()):
                raise ValueError(f"端口范围格式错误：{part}")
            lo, hi = int(a), int(b)
            if lo > hi:
                lo, hi = hi, lo
            if lo < 1 or hi > 65535:
                raise ValueError("端口必须在 1-65535")
            ports.update(range(lo, hi + 1))
        else:
            if not part.isdigit():
                raise ValueError(f"端口格式错误：{part}")
            value = int(part)
            if not (1 <= value <= 65535):
                raise ValueError("端口必须在 1-65535")
            ports.add(value)
    return sorted(ports)


async def _probe(host: str, port: int, timeout: float,
                 sem: asyncio.Semaphore) -> dict:
    async with sem:
        started = time.perf_counter()
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout)
            rtt = round((time.perf_counter() - started) * 1000, 2)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            return {"port": port, "state": "open", "rtt": rtt, "note": "端口开放"}
        except asyncio.TimeoutError:
            return {"port": port, "state": "timeout", "rtt": None,
                    "note": "连接超时（可能被防火墙丢弃）"}
        except ConnectionRefusedError:
            return {"port": port, "state": "closed", "rtt": None,
                    "note": "端口关闭（连接被拒绝）"}
        except socket.gaierror:
            return {"port": port, "state": "dns_error", "rtt": None,
                    "note": "域名解析失败"}
        except OSError as exc:
            return {"port": port, "state": "error", "rtt": None,
                    "note": f"连接失败：{exc}"}


def _prune() -> None:
    if len(_JOBS) <= _MAX_KEEP:
        return
    for job_id in list(_JOBS):
        if len(_JOBS) <= _MAX_KEEP:
            break
        if _JOBS[job_id]["state"] == "running":
            continue
        _JOBS.pop(job_id, None)
        _TASKS.pop(job_id, None)


async def _run(job_id: str, host: str, ports: List[int], timeout: float) -> None:
    job = _JOBS[job_id]
    sem = asyncio.Semaphore(64)
    started = time.perf_counter()
    results: List[dict] = []
    lock = asyncio.Lock()

    async def one(port: int) -> None:
        result = await _probe(host, port, timeout, sem)
        async with lock:
            results.append(result)
            job["results"] = sorted(results, key=lambda x: x["port"])
            job["done"] = len(results)

    try:
        await asyncio.gather(*(one(p) for p in ports))
        job["state"] = "done"
        job["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 2)
        job["open"] = sum(1 for r in results if r["state"] == "open")
    except Exception as exc:
        job["state"] = "error"
        job["error"] = f"{type(exc).__name__}: {exc}"


@router.post("")
async def create(payload: PortCheckRequest) -> dict:
    host, extra = _split_host_port(payload.host)
    if not host:
        raise HTTPException(status_code=400, detail="请填写目标地址")
    try:
        ports = _parse_ports(payload.ports)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    ports = sorted(set(ports) | set(extra))
    if not ports:
        raise HTTPException(status_code=400, detail="请填写至少一个端口")
    if len(ports) > MAX_PORTS:
        raise HTTPException(
            status_code=400, detail=f"端口数 {len(ports)} 超过上限 {MAX_PORTS}")

    job_id = uuid.uuid4().hex[:12]
    _JOBS[job_id] = {
        "id": job_id, "host": host, "ports": ports, "state": "running",
        "results": [], "done": 0, "total": len(ports), "open": 0,
        "elapsed_ms": None, "error": "",
    }
    _TASKS[job_id] = asyncio.create_task(
        _run(job_id, host, ports, payload.timeout))
    _prune()
    return {"id": job_id, "host": host, "total": len(ports)}


@router.get("/{job_id}")
async def status(job_id: str) -> dict:
    job = _JOBS.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="任务不存在或已过期")
    return job
