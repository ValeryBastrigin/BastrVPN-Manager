"""FastAPI-приложение BastrVPN Manager."""
from __future__ import annotations

import asyncio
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
from .services import replace, rotation_policy, settings_store

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)

# Windows-реестр и slim-образы не всегда знают эти типы: без явной регистрации
# манифест отдаётся как application/octet-stream, и браузер его игнорирует.
mimetypes.add_type("application/manifest+json", ".webmanifest")
mimetypes.add_type("image/svg+xml", ".svg")
mimetypes.add_type("image/x-icon", ".ico")


log = logging.getLogger("main")


async def sync_providers_once() -> dict:
    """Сверка «машина у провайдера → ServerNode → Marzban» (без падения панели)."""
    from .services import nodes_sync

    try:
        with Session(engine) as db:
            report = await nodes_sync.reconcile_providers(db)
    except Exception:  # noqa: BLE001
        log.exception("сверка с провайдерами не удалась")
        return {}
    changed = {key: report.get(key) or [] for key in ("created", "updated", "removed")}
    if any(changed.values()):
        log.info("сверка с провайдерами: +%s ~%s -%s",
                 len(changed["created"]), len(changed["updated"]),
                 len(changed["removed"]))
    return report


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    with Session(engine) as db:
        minutes = settings_store.get_int(db, "ping_interval_minutes", 5)
        probe_minutes = settings_store.get_int(db, "rf_probe_interval_minutes", 15)
        probe_on = settings_store.get_bool(db, "rf_probe_enabled")
    # Журнал замен живёт на диске. Прерванные рестартом задачи не «хороним»:
    # `resume_interrupted()` сверит домен, машину у провайдера и ноду в Marzban
    # и доведёт пайп до конца — иначе после обновления панели нода оставалась
    # без установки, а домен смотрел на удалённый адрес.
    replace.load_jobs()
    resume_task = asyncio.create_task(replace.resume_interrupted())
    # Свитчи, снятые прошлой версией, не были связаны с нодами: авторотация
    # приходила по IP и не видела «выключено». Чиним связь при каждом старте.
    with Session(engine) as db:
        rotation_policy.relink_targets(db)
    # Машину могли пересоздать (или купить руками) при выключенной панели:
    # без сверки `ServerNode` остаётся на удалённом сервере, а движок снова
    # «пересоздаёт» мёртвую ноду. Идёт в фоне, старт панели не тормозит.
    asyncio.create_task(sync_providers_once())
    scheduler.start(minutes, probe_minutes if probe_on else 0)
    try:
        yield
    finally:
        # Остановка панели не должна рвать замену на середине: даём активным
        # задачам до 4 минут, остальное подхватит resume при следующем старте.
        scheduler.shutdown()
        resume_task.cancel()
        left = await replace.drain(240.0)
        if left:
            logging.getLogger("main").warning(
                "замен не успели завершиться: %s — они продолжатся после старта", left)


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

