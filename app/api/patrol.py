"""定时巡检 + 告警接口。

按配置间隔自动扫描网段，设备上线/下线时推送到企业微信/钉钉 Webhook。
"""
from __future__ import annotations

import asyncio
import json
import time
import urllib.request
from typing import Dict, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api/patrol", tags=["patrol"])

_STATE: Dict = {
    "running": False, "targets": "", "interval": 300,
    "webhook": "", "nic_ip": None,
    "last_run": None, "last_online_count": 0, "scan_count": 0,
    "prev_online": None, "last_error": "", "alerts": [],
}
_TASK: Optional["asyncio.Task[None]"] = None
_MAX_ALERTS = 50


class PatrolConfig(BaseModel):
    targets: str = Field(..., description="要巡检的网段")
    interval: int = Field(default=300, ge=30, le=86400, description="间隔秒")
    webhook: str = ""
    nic_ip: Optional[str] = None


def _add_alert(kind: str, message: str) -> None:
    _STATE["alerts"].insert(0, {
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "kind": kind, "message": message,
    })
    del _STATE["alerts"][_MAX_ALERTS:]


def _send_webhook(url: str, content: str) -> None:
    if not url:
        return
    try:
        data = json.dumps(
            {"msgtype": "text", "text": {"content": content}}).encode("utf-8")
        req = urllib.request.Request(
            url, data=data, headers={"Content-Type": "application/json"})
        # 禁用系统代理，避免本机代理劫持 Webhook 请求
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        opener.open(req, timeout=8).read()
    except Exception as exc:
        _STATE["last_error"] = f"Webhook 发送失败: {exc}"


async def _run_once() -> None:
    from ..core.scanner import ScanJob, ScanOptions
    st = _STATE
    job = ScanJob(st["targets"], st["nic_ip"], ScanOptions(
        detect_conflict=False, resolve_hostname=False))
    await job.run()
    online = sorted(ip for ip, r in job.hosts.items() if r.status == "online")
    st["last_run"] = time.strftime("%Y-%m-%d %H:%M:%S")
    st["last_online_count"] = len(online)
    st["scan_count"] += 1

    prev = st.get("prev_online")
    if prev is not None:
        cur = set(online)
        old = set(prev)
        new = sorted(cur - old)
        gone = sorted(old - cur)
        if new or gone:
            lines = [f"【网络巡检】{st['targets']}"]
            if new:
                lines.append(f"新上线 {len(new)} 台: {', '.join(new[:12])}"
                             + ("…" if len(new) > 12 else ""))
            if gone:
                lines.append(f"已离线 {len(gone)} 台: {', '.join(gone[:12])}"
                             + ("…" if len(gone) > 12 else ""))
            msg = "\n".join(lines)
            _add_alert("change", msg)
            _send_webhook(st["webhook"], msg)
    st["prev_online"] = online


async def _loop() -> None:
    st = _STATE
    while st["running"]:
        try:
            await _run_once()
        except Exception as exc:
            st["last_error"] = f"{type(exc).__name__}: {exc}"
            _add_alert("error", f"巡检出错: {st['last_error']}")
        for _ in range(max(1, int(st["interval"]))):
            if not st["running"]:
                break
            await asyncio.sleep(1)


@router.get("/status")
async def status() -> dict:
    st = _STATE
    return {
        "running": st["running"], "targets": st["targets"],
        "interval": st["interval"], "webhook": bool(st["webhook"]),
        "last_run": st["last_run"],
        "last_online_count": st["last_online_count"],
        "scan_count": st["scan_count"], "last_error": st["last_error"],
        "alerts": st["alerts"][:20],
    }


@router.post("/config")
async def config(payload: PatrolConfig) -> dict:
    if _STATE["running"]:
        raise HTTPException(status_code=400, detail="请先停止巡检再修改配置")
    if not payload.targets.strip():
        raise HTTPException(status_code=400, detail="请填写巡检网段")
    _STATE.update({
        "targets": payload.targets.strip(),
        "interval": payload.interval,
        "webhook": payload.webhook.strip(),
        "nic_ip": payload.nic_ip,
    })
    return {"ok": True}


@router.post("/start")
async def start() -> dict:
    global _TASK
    if _STATE["running"]:
        raise HTTPException(status_code=400, detail="巡检已在运行")
    if not _STATE["targets"]:
        raise HTTPException(status_code=400, detail="请先配置巡检网段")
    _STATE["running"] = True
    _STATE["prev_online"] = None
    _STATE["last_error"] = ""
    _TASK = asyncio.create_task(_loop())
    return {"running": True}


@router.post("/stop")
async def stop() -> dict:
    global _TASK
    _STATE["running"] = False
    if _TASK is not None and not _TASK.done():
        _TASK.cancel()
    _TASK = None
    return {"running": False}


@router.get("/alerts")
async def alerts() -> dict:
    return {"items": _STATE["alerts"]}
