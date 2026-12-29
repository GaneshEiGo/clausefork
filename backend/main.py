"""ClauseFork FastAPI application entrypoint (served on 0.0.0.0:8080)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from backend.config import Settings, load_settings
from backend.engine.orchestrator import ClauseForkOrchestrator
from backend.routes.api import build_api_router


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or load_settings()
    orch = ClauseForkOrchestrator(cfg)

    app = FastAPI(
        title="ClauseFork — Spec-to-Code Drift Auditor",
        version="1.0.0",
        docs_url="/api/docs",
    )
    app.add_middleware(GZipMiddleware, minimum_size=500)
    app.state.settings = cfg
    app.state.orchestrator = orch
    app.include_router(build_api_router(orch))

    frontend_dir = cfg.repo_root / "frontend"
    if frontend_dir.exists():
        app.mount("/static", StaticFiles(directory=str(frontend_dir)), name="static")

        @app.get("/", include_in_schema=False)
        async def serve_index() -> FileResponse:
            return FileResponse(frontend_dir / "index.html")

    return app


app = create_app()