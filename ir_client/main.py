"""FastAPI 应用工厂：API 路由 + 前端静态资源。"""
from __future__ import annotations

import logging
import sys
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

# 确保未捕获异常的 traceback 必落盘（uvicorn 的 dictConfig 不会给 root logger 配 handler）
logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                    format="%(asctime)s %(levelname)s %(name)s %(message)s")

from .api.routes import router
from .api.ai import router as ai_router
from .api.actions import router as action_router
from .api.report import router as report_router
from .ssh.manager import manager as ssh_manager


def _web_dir() -> Path:
    """前端构建产物目录：源码形态在包内 web/；PyInstaller frozen 时在 sys._MEIPASS。"""
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent)) / "ir_client" / "web"
    return Path(__file__).resolve().parent / "web"


WEB_DIR = _web_dir()


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield
    await ssh_manager.close_all()


def create_app() -> FastAPI:
    app = FastAPI(title="IR-Client", version="0.2.0", lifespan=lifespan)
    # 开发期 vite dev server 跨域；生产同源无影响
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        allow_methods=["*"], allow_headers=["*"],
    )
    app.include_router(router)
    app.include_router(ai_router)
    app.include_router(action_router)
    app.include_router(report_router)

    if (WEB_DIR / "index.html").exists():
        app.mount("/assets", StaticFiles(directory=WEB_DIR / "assets"), name="assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        async def spa(full_path: str):
            target = WEB_DIR / full_path
            if full_path and target.is_file():
                return FileResponse(target)
            return FileResponse(WEB_DIR / "index.html")

    return app


app = create_app()
