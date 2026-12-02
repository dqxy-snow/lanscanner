"""局域网扫描工具 · 服务入口。"""
from __future__ import annotations

import os
import socket
import sys
import threading
import webbrowser
from pathlib import Path

from fastapi import FastAPI, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .api.history import router as history_router
from .api.longping import router as longping_router
from .api.patrol import router as patrol_router
from .api.portcheck import router as portcheck_router
from .api.portmatrix import router as portmatrix_router
from .api.routes import router
from .api.traceroute import router as traceroute_router
from .config import settings

APP_NAME = "局域网扫描与 IP 冲突检测工具"
APP_VERSION = "1.1.2"


def _web_dir() -> Path:
    bundle = getattr(sys, "_MEIPASS", None)
    if bundle:
        return Path(bundle) / "web"
    return Path(__file__).resolve().parent.parent / "web"


WEB_DIR = _web_dir()

app = FastAPI(title=APP_NAME, version=APP_VERSION, docs_url="/docs",
              redoc_url=None)
app.include_router(router)
app.include_router(longping_router)
app.include_router(portcheck_router)
app.include_router(traceroute_router)
app.include_router(portmatrix_router)
app.include_router(history_router)
app.include_router(patrol_router)

if WEB_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")


@app.get("/")
async def index():
    page = WEB_DIR / "index.html"
    if not page.exists():
        return JSONResponse(
            status_code=500,
            content={"detail": f"前端文件缺失：{page}"},
        )
    return FileResponse(str(page), headers={"Cache-Control": "no-store"})


@app.get("/favicon.ico")
async def favicon():
    icon = WEB_DIR / "favicon.ico"
    if icon.exists():
        return FileResponse(str(icon))
    # 204 必须无响应体：用 JSONResponse(content=None) 会发送 b"null"，
    # uvicorn 会抛 "Response content longer than Content-Length"。
    return Response(status_code=204)


def _pick_port(preferred: int, host: str) -> int:
    for candidate in range(preferred, preferred + 20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((host, candidate))
                return candidate
            except OSError:
                continue
    return preferred


def main() -> None:
    import uvicorn

    port = _pick_port(settings.port, settings.host)
    url = f"http://{settings.host}:{port}"

    banner = [
        "",
        "=" * 58,
        f"  {APP_NAME}  v{APP_VERSION}",
        "=" * 58,
        f"  访问地址 : {url}",
        "  关闭窗口或按 Ctrl+C 结束服务",
        "=" * 58,
        "",
    ]
    print("\n".join(banner), flush=True)

    if settings.auto_open_browser:
        threading.Timer(1.3, lambda: webbrowser.open(url)).start()

    uvicorn.run(app, host=settings.host, port=port, log_level="warning",
                access_log=False)


if __name__ == "__main__":
    main()
