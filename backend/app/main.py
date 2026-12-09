"""FastAPI-приложение BastrVPN Manager."""
from __future__ import annotations

import logging
import mimetypes
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from sqlmodel import Session

from . import __version__, scheduler
from .config import config
from .db import engine, init_db
from .routers import auth, checks, deploy, marzban, notifications, rotation
from .routers import settings as settings_router
from .services import replace, settings_store

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)

# Windows-реестр и slim-образы не всегда знают эти типы: без явной регистрации
# манифест отдаётся как application/octet-stream, и браузер его игнорирует.
mimetypes.add_type("application/manifest+json", ".webmanifest")
mimetypes.add_type("image/svg+xml", ".svg")
mimetypes.add_type("image/x-icon", ".ico")


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    with Session(engine) as db:
        minutes = settings_store.get_int(db, "ping_interval_minutes", 5)
        probe_minutes = settings_store.get_int(db, "rf_probe_interval_minutes", 15)
        probe_on = settings_store.get_bool(db, "rf_probe_enabled")
    # Журнал замен живёт на диске: после рестарта незавершённые задачи видны
    # в UI как «прервано», а не как 404 «Задача не найдена».
    replace.load_jobs()
    scheduler.start(minutes, probe_minutes if probe_on else 0)
    yield
    scheduler.shutdown()


app = FastAPI(title="BastrVPN Manager", version=__version__, lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

for module in (auth, settings_router, deploy, checks, marzban, rotation, notifications):
    app.include_router(module.router)


@app.get("/api/health")
def health() -> dict:
    return {"ok": True, "version": __version__}


if config.frontend_dist.is_dir():
    from fastapi import HTTPException
    from fastapi.responses import FileResponse

    assets_dir = config.frontend_dist / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def spa(full_path: str) -> FileResponse:
        """Отдаём сборку Vite и index.html для клиентских роутов (React Router)."""
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="Not Found")
        candidate = (config.frontend_dist / full_path).resolve()
        root = config.frontend_dist.resolve()
        if full_path and candidate.is_file() and root in candidate.parents:
            return FileResponse(candidate)
        # index.html не кэшируем: иначе после обновления панели браузер держит
        # старые ссылки на бандлы и «новая вёрстка» не появляется.
        return FileResponse(root / "index.html", headers={"Cache-Control": "no-cache"})

