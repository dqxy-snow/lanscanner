"""扫描历史与差异对比接口。"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from ..core import history

router = APIRouter(prefix="/api/history", tags=["history"])


class SaveRequest(BaseModel):
    job_id: str


@router.post("")
async def save(payload: SaveRequest) -> dict:
    from .routes import _JOBS
    job = _JOBS.get(payload.job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="扫描任务不存在或已过期")
    rows = job.export_rows()
    hosts = [{
        "ip": r.get("IP 地址", ""),
        "mac": r.get("MAC 地址", ""),
        "status": r.get("状态", ""),
        "vendor": r.get("厂商", ""),
        "hostname": r.get("主机名", ""),
        "conflict": 1 if r.get("状态") == "IP 冲突" else 0,
    } for r in rows]
    sid = history.save_snapshot(getattr(job, "targets_text", ""), hosts)
    return {"id": sid, "host_count": len(hosts)}


@router.get("")
async def list_all() -> dict:
    return {"items": history.list_snapshots()}


@router.get("/diff")
async def diff(base: int = Query(...), target: int = Query(...)) -> dict:
    return history.diff(base, target)


@router.get("/{snapshot_id}")
async def get_one(snapshot_id: int) -> dict:
    snap = history.get_snapshot(snapshot_id)
    if snap is None:
        raise HTTPException(status_code=404, detail="快照不存在")
    return snap
