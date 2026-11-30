"""批量端口矩阵接口（job 模式，刷新可续）。"""
from __future__ import annotations

import asyncio
import re
import uuid
from typing import Dict, List

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .portcheck import _parse_ports, _probe, _split_host_port

router = APIRouter(prefix="/api/portmatrix", tags=["portmatrix"])

MAX_HOSTS = 50
MAX_COLS = 30
_JOBS: Dict[str, dict] = {}
_TASKS: Dict[str, "asyncio.Task[None]"] = {}
_MAX_KEEP = 12


class MatrixRequest(BaseModel):
    hosts: str = Field(..., description="多个目标，换行/逗号/空格分隔")
    ports: str = Field(..., description="端口，如 22,80,443")
    timeout: float = Field(default=1.5, ge=0.3, le=10)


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


async def _run(job_id: str, raw_hosts: List[str], base_ports: List[int],
               timeout: float) -> None:
    job = _JOBS[job_id]
    sem = asyncio.Semaphore(64)
    all_ports = set(base_ports)
    matrix: List[dict] = []
    try:
        for raw in raw_hosts:
            host, extra = _split_host_port(raw)
            ports = sorted(set(base_ports) | set(extra))
            all_ports.update(ports)
            results = await asyncio.gather(
                *(_probe(host, p, timeout, sem) for p in ports))
            matrix.append({
                "host": host,
                "cells": {str(r["port"]): r["state"] for r in results},
            })
            job["matrix"] = list(matrix)
            job["columns"] = sorted(all_ports)
            job["done"] = len(matrix)
        job["state"] = "done"
    except Exception as exc:
        job["state"] = "error"
        job["error"] = f"{type(exc).__name__}: {exc}"


@router.post("")
async def create(payload: MatrixRequest) -> dict:
    raw_hosts = [h for h in re.split(r"[\s,;]+", payload.hosts or "") if h]
    if not raw_hosts:
        raise HTTPException(status_code=400, detail="请填写目标地址")
    if len(raw_hosts) > MAX_HOSTS:
        raise HTTPException(
            status_code=400,
            detail=f"目标数 {len(raw_hosts)} 超过上限 {MAX_HOSTS}")
    try:
        base_ports = _parse_ports(payload.ports)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    if not base_ports:
        raise HTTPException(status_code=400, detail="请填写端口")
    if len(base_ports) > MAX_COLS:
        raise HTTPException(
            status_code=400,
            detail=f"端口列 {len(base_ports)} 超过上限 {MAX_COLS}")

    job_id = uuid.uuid4().hex[:12]
    _JOBS[job_id] = {
        "id": job_id, "state": "running", "columns": [],
        "matrix": [], "host_count": len(raw_hosts),
        "port_count": len(base_ports), "done": 0, "error": "",
    }
    _TASKS[job_id] = asyncio.create_task(
        _run(job_id, raw_hosts, base_ports, payload.timeout))
    _prune()
    return {"id": job_id, "host_count": len(raw_hosts),
            "port_count": len(base_ports)}


@router.get("/{job_id}")
async def status(job_id: str) -> dict:
    job = _JOBS.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="任务不存在或已过期")
    return job
