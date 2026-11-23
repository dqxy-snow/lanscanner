"""HTTP 接口层：只做参数校验与状态读取，业务逻辑在 core 层。"""
from __future__ import annotations

import asyncio
import csv
import io
import time
from typing import Dict, List, Optional
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field

from ..config import settings
from ..core import arp as arp_mod
from ..core import icmp as icmp_mod
from ..core import netinfo, oui
from ..core.scanner import ScanJob, ScanOptions, TargetError

router = APIRouter(prefix="/api")

_JOBS: Dict[str, ScanJob] = {}
_TASKS: Dict[str, "asyncio.Task[None]"] = {}


class ScanRequest(BaseModel):
    targets: str = Field(..., description="网段，如 192.168.110.0/24")
    nic_ip: Optional[str] = None
    concurrency: int = Field(default=settings.default_concurrency, ge=8, le=1024)
    timeout: float = Field(default=settings.default_timeout, ge=0.3, le=10)
    arp_rounds: int = Field(default=settings.default_arp_rounds, ge=1, le=6)
    detect_conflict: bool = True
    resolve_hostname: bool = True
    use_arp: bool = True
    gateway: Optional[str] = Field(
        default=None, description="手动指定目标网段网关，留空则自动识别")


def _get_job(job_id: str) -> ScanJob:
    job = _JOBS.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="扫描任务不存在或已过期")
    return job


def _prune() -> None:
    if len(_JOBS) <= settings.keep_jobs:
        return
    ordered = sorted(_JOBS.values(), key=lambda j: j.started_at or 0)
    for job in ordered:
        if len(_JOBS) <= settings.keep_jobs:
            break
        if job.state in ("running", "cancelling", "pending"):
            continue
        _JOBS.pop(job.id, None)
        _TASKS.pop(job.id, None)


@router.get("/info")
async def get_info() -> dict:
    nics = netinfo.list_nics()
    primary = netinfo.primary_nic(nics)
    return {
        "nics": [n.to_dict() for n in nics],
        "primary": primary.to_dict() if primary else None,
        "capabilities": {
            "scapy": arp_mod.scapy_ready(),
            "scapy_error": arp_mod.SCAPY_ERROR,
            "raw_icmp": icmp_mod.has_raw_socket_privilege(),
            "oui_count": oui.count(),
        },
        "defaults": {
            "concurrency": settings.default_concurrency,
            "timeout": settings.default_timeout,
            "arp_rounds": settings.default_arp_rounds,
        },
        "active": [j.id for j in _JOBS.values()
                   if j.state in ("running", "cancelling")],
    }


@router.post("/scan")
async def create_scan(payload: ScanRequest) -> dict:
    for job in _JOBS.values():
        if job.state in ("running", "cancelling"):
            raise HTTPException(
                status_code=409,
                detail=f"已有扫描任务正在运行（{job.id}），请先等待完成或取消",
            )
    try:
        job = ScanJob(
            payload.targets,
            payload.nic_ip,
            ScanOptions(
                concurrency=payload.concurrency,
                timeout=payload.timeout,
                arp_rounds=payload.arp_rounds,
                detect_conflict=payload.detect_conflict,
                resolve_hostname=payload.resolve_hostname,
                use_arp=payload.use_arp,
                gateway_hint=payload.gateway,
            ),
        )
    except TargetError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"参数错误：{exc}") from None

    _JOBS[job.id] = job
    _TASKS[job.id] = asyncio.create_task(job.run())
    _prune()
    return {
        "id": job.id,
        "total": job.total,
        "tokens": job.tokens,
        "nic": job.nic.to_dict() if job.nic else None,
    }


@router.get("/scans")
async def list_scans() -> dict:
    items = []
    for job in sorted(_JOBS.values(), key=lambda j: j.started_at or 0, reverse=True):
        items.append(job.snapshot())
    return {"items": items}


@router.get("/scan/{job_id}")
async def scan_status(job_id: str) -> dict:
    return _get_job(job_id).snapshot()


@router.get("/scan/{job_id}/hosts")
async def scan_hosts(
    job_id: str,
    status: str = Query(default="all",
                        pattern="^(all|online|offline|conflict|gateway)$"),
    keyword: str = "",
    page: int = Query(default=1, ge=1),
    size: int = Query(default=100, ge=1, le=1000),
) -> dict:
    job = _get_job(job_id)
    return job.query(status=status, keyword=keyword, page=page, size=size)


@router.post("/scan/{job_id}/cancel")
async def cancel_scan(job_id: str) -> dict:
    job = _get_job(job_id)
    job.cancel()
    task = _TASKS.get(job_id)
    if task is not None and not task.done():
        task.cancel()
    return {"id": job_id, "state": job.state}


@router.get("/scan/{job_id}/export.csv")
async def export_csv(job_id: str) -> Response:
    job = _get_job(job_id)
    rows = job.export_rows()
    buffer = io.StringIO()
    if rows:
        writer = csv.DictWriter(buffer, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    body = buffer.getvalue().encode("utf-8-sig")

    stamp = time.strftime("%Y%m%d_%H%M%S")
    safe = job.targets_text.replace("/", "-").replace(",", "_").replace(" ", "")
    filename = f"扫描结果_{safe}_{stamp}.csv"
    return Response(
        content=body,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition":
                f"attachment; filename=\"scan_{stamp}.csv\"; "
                f"filename*=UTF-8''{quote(filename)}",
        },
    )


@router.get("/health")
async def health() -> dict:
    return {"status": "ok", "jobs": len(_JOBS), "time": time.time()}
