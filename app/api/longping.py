"""长 Ping 接口。

与扫描接口分开管理：长 Ping 是长时间运行的任务，生命周期和并发约束都不同。
"""
from __future__ import annotations

import asyncio
import csv
import io
import time
from typing import Dict, Optional
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field

from ..core.longping import LongPingJob, LongPingOptions
from ..core.scanner import TargetError

router = APIRouter(prefix="/api/longping", tags=["longping"])

_JOBS: Dict[str, LongPingJob] = {}
_TASKS: Dict[str, "asyncio.Task[None]"] = {}
_MAX_KEEP = 5


class LongPingRequest(BaseModel):
    targets: str = Field(..., description="目标地址或网段")
    nic_ip: Optional[str] = None
    interval: float = Field(default=1.0, ge=0.2, le=10,
                            description="发包间隔（秒）")
    duration: int = Field(default=60, ge=0, le=86400,
                          description="持续时长（秒），0 表示手动停止")
    timeout: float = Field(default=0.9, ge=0.2, le=10)
    concurrency: int = Field(default=128, ge=8, le=512)


def _get_job(job_id: str) -> LongPingJob:
    job = _JOBS.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="长 Ping 任务不存在或已过期")
    return job


def _prune() -> None:
    if len(_JOBS) <= _MAX_KEEP:
        return
    ordered = sorted(_JOBS.values(), key=lambda j: j.started_at or 0)
    for job in ordered:
        if len(_JOBS) <= _MAX_KEEP:
            break
        if job.state in ("running", "stopping", "pending"):
            continue
        _JOBS.pop(job.id, None)
        _TASKS.pop(job.id, None)


@router.post("")
async def create_longping(payload: LongPingRequest) -> dict:
    for job in _JOBS.values():
        if job.state in ("running", "stopping"):
            raise HTTPException(
                status_code=409,
                detail=f"已有长 Ping 任务在运行（{job.id}），请先停止或等待结束")

    timeout = min(payload.timeout, payload.interval * 0.9)
    try:
        job = LongPingJob(
            payload.targets,
            payload.nic_ip,
            LongPingOptions(
                interval=payload.interval,
                duration=payload.duration,
                timeout=round(timeout, 2),
                concurrency=payload.concurrency,
            ),
        )
    except TargetError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    _JOBS[job.id] = job
    _TASKS[job.id] = asyncio.create_task(job.run())
    _prune()
    return {
        "id": job.id,
        "total": job.total,
        "interval": job.options.interval,
        "duration": job.options.duration,
        "timeout": job.options.timeout,
    }


@router.get("/recent")
async def recent() -> dict:
    items = []
    for job in sorted(_JOBS.values(), key=lambda j: j.started_at or 0,
                      reverse=True):
        items.append(job.snapshot())
    return {"items": items}


@router.get("/{job_id}")
async def status(job_id: str) -> dict:
    return _get_job(job_id).snapshot()


@router.get("/{job_id}/targets")
async def targets(
    job_id: str,
    sort: str = Query(default="ip", pattern="^(ip|loss|jitter|rtt)$"),
    page: int = Query(default=1, ge=1),
    size: int = Query(default=100, ge=1, le=500),
) -> dict:
    return _get_job(job_id).query(sort=sort, page=page, size=size)


@router.post("/{job_id}/stop")
async def stop(job_id: str) -> dict:
    job = _get_job(job_id)
    job.stop()
    return {"id": job_id, "state": job.state}


@router.get("/{job_id}/export.csv")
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
    filename = f"长Ping质量_{safe}_{stamp}.csv"
    return Response(
        content=body,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition":
                f"attachment; filename=\"longping_{stamp}.csv\"; "
                f"filename*=UTF-8''{quote(filename)}",
        },
    )
