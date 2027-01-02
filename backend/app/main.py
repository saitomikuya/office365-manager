import asyncio
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import AsyncGenerator, Dict

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api import auth, dashboard, orgs, self_register, settings as settings_api, tasks, users
from app.config import settings
from app.db.init_db import init_db
from app.services.graph_client import graph_client
from app.services.task_engine import task_engine
from app.services.registration_review import monitor_holds, recover_holds
from app.services.fleet import stop_scans


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    init_db()
    graph_client.restore_cooldowns()
    graph_client.start()
    recover_holds()
    monitor = asyncio.create_task(monitor_holds(), name="registration-review")
    try:
        yield
    finally:
        monitor.cancel()
        with suppress(asyncio.CancelledError):
            await monitor
        await stop_scans()
        await task_engine.shutdown()
        await graph_client.close()


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="统一的 Microsoft 365 / Office 365 多租户与批量运维管理平台",
    lifespan=lifespan,
)

app.add_middleware(GZipMiddleware, minimum_size=1000)


@app.middleware("http")
async def security_and_cache_headers(request: Request, call_next):
    if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get("sec-fetch-site") == "cross-site":
        return JSONResponse({"detail": "请在管理页面内操作"}, status_code=403)
    response = await call_next(request)
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "private, no-store"
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    path = request.url.path
    if path.startswith("/assets/") and response.status_code == 200:
        response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
    elif path == "/mark.svg" and response.status_code == 200:
        response.headers["Cache-Control"] = "public, max-age=86400"
    elif "text/html" in response.headers.get("content-type", "").lower():
        response.headers["Cache-Control"] = "no-cache"
    return response

# Register API routers
app.include_router(auth.router)
app.include_router(dashboard.router)
app.include_router(orgs.router)
app.include_router(users.router)
app.include_router(tasks.router)
app.include_router(self_register.router)
app.include_router(settings_api.router)


@app.get("/api/health", tags=["系统"])
def health_check() -> Dict[str, str]:
    return {"status": "ok", "version": settings.app_version}


# Serve compiled React SPA if present
_static_dir: Path = settings.static_dir
if _static_dir.exists() and (_static_dir / "assets").exists():
    app.mount("/assets", StaticFiles(directory=str(_static_dir / "assets")), name="assets")


@app.api_route("/{full_path:path}", methods=["GET", "HEAD"], include_in_schema=False)
def serve_spa(full_path: str):
    if full_path == "api" or full_path.startswith("api/"):
        raise HTTPException(status_code=404, detail="API endpoint not found")
    static_root = settings.static_dir
    if static_root.exists():
        resolved_root = static_root.resolve()
        candidate = (static_root / full_path).resolve()
        if full_path and candidate.is_relative_to(resolved_root) and candidate.is_file():
            return FileResponse(str(candidate))
        index_file = static_root / "index.html"
        if index_file.is_file():
            return FileResponse(str(index_file))
    return {"message": "Office365 Manager API is running. Build frontend into static/ or access /docs."}
