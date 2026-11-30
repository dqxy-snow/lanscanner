"""路由追踪接口（job 模式，刷新可续）。"""
from __future__ import annotations

import asyncio
import uuid
from typing import Dict

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ..core import traceroute as tr

router = APIRouter(prefix="/api/traceroute", tags=["traceroute"])

_JOBS: Dict[str, dict] = {}
_TASKS: Dict[str, "asyncio.Task[None]"] = {}
_MAX_KEEP = 12


class TraceRequest(BaseModel):
    target: str = Field(..., description="目标 IP 或域名")
    max_hops: int = Field(default=20, ge=1, le=64)
    timeout_ms: int = Field(default=500, ge=100, le=5000)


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


async def _run(job_id: str, target: str, max_hops: int, timeout_ms: int) -> None:
    job = _JOBS[job_id]
    try:
        result = await asyncio.to_thread(tr.trace, target, max_hops, timeout_ms)
        job["hops"] = result.get("hops", [])
        if result.get("error"):
            job["error"] = result["error"]
        job["partial"] = bool(result.get("partial"))
        job["state"] = "done"
    except Exception as exc:
        job["state"] = "error"
        job["error"] = f"{type(exc).__name__}: {exc}"


@router.post("")
async def create(payload: TraceRequest) -> dict:
    target = (payload.target or "").strip()
    if not target:
        raise HTTPException(status_code=400, detail="请填写目标地址")

    job_id = uuid.uuid4().hex[:12]
    _JOBS[job_id] = {
        "id": job_id, "target": target, "state": "running",
        "hops": [], "partial": False, "error": "",
    }
    _TASKS[job_id] = asyncio.create_task(
        _run(job_id, target, payload.max_hops, payload.timeout_ms))
    _prune()
    return {"id": job_id, "target": target}


@router.get("/{job_id}")
async def status(job_id: str) -> dict:
    job = _JOBS.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="任务不存在或已过期")
    return job
