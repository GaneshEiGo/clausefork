"""ClauseFork FastAPI application entrypoint (served on 0.0.0.0:8080)."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from backend.config import Settings, load_settings
from backend.engine.orchestrator import ClauseForkOrchestrator
from backend.routes.api import build_api_router


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or load_settings()
    orch = ClauseForkOrchestrator(cfg)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        await orch.http.aclose()

    app = FastAPI(
        title="ClauseFork — Zero-Secret Spec-to-Code Drift Auditor",
        version="2.0.0",
        docs_url="/api/docs",
        lifespan=lifespan,
    )
    app.add_middleware(GZipMiddleware, minimum_size=500)

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response: Response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
        if not request.url.path.startswith("/api/docs"):
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; "
                "script-src 'self'; "
                "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                "font-src 'self' https://fonts.gstatic.com data:; "
                "img-src 'self' data:; "
                "media-src 'self' blob:; "
                "connect-src 'self'; "
                "frame-ancestors 'none';",
            )
        if request.url.path == "/" or request.url.path.startswith(("/css/", "/js/")):
            response.headers.setdefault("Cache-Control", "no-cache")
        return response

    app.state.settings = cfg
    app.state.orchestrator = orch
    app.include_router(build_api_router(orch))

    frontend_dir = cfg.repo_root / "frontend"
    if frontend_dir.exists():
        css_dir = frontend_dir / "css"
        js_dir = frontend_dir / "js"
        if css_dir.exists():
            app.mount("/css", StaticFiles(directory=str(css_dir)), name="css")
        if js_dir.exists():
            app.mount("/js", StaticFiles(directory=str(js_dir)), name="js")
        app.mount("/static", StaticFiles(directory=str(frontend_dir)), name="static")

        @app.get("/favicon.ico", include_in_schema=False)
        async def serve_favicon() -> Response:
            return Response(status_code=204)

        @app.get("/", include_in_schema=False)
        async def serve_index() -> FileResponse:
            return FileResponse(frontend_dir / "index.html")

    return app


app = create_app()