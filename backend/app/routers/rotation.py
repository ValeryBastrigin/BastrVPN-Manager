"""Модуль 3: авторотация (провайдеры, план, исполнение, журнал)."""
from __future__ import annotations

import asyncio
import json
import re
import socket

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlmodel import Session, select

from ..db import get_session
from ..deps import get_current_admin
from ..models import RotationLog, ServerNode
from ..services import checks
from ..services import notifications
from ..services import ownership
from ..services import replace as replace_service
from ..services import rfprobe
from ..services import rotation as rotation_service
from ..services import rotation_policy as policy
from ..services import settings_store
from ..services.logbus import bus
from ..services.providers.base import ProviderError
from ..services.providers.registry import describe, get_provider

router = APIRouter(prefix="/api/rotation", tags=["rotation"],
                   dependencies=[Depends(get_current_admin)])


class ExecuteIn(BaseModel):
    provider: str
    server_id: str
    strategy: str | None = None
    confirm: bool = False


@router.get("/providers")
def providers(db: Session = Depends(get_session)) -> dict:
    settings = settings_store.get_all(db)
    return {
        "providers": describe(settings),
        "strategy": settings.get("rotation_strategy", "auto"),
        "auto": settings_store.get_bool(db, "rotation_auto"),
    }


# ── свитчи нод, стратегии и статистика ──────────────────────────────────────

class TargetIn(BaseModel):
    address: str
    auto_rotation: bool
    strategy: str = ""


@router.get("/policy")
def policy_view(db: Session = Depends(get_session)) -> dict:
    """Кто и как ротируется: стратегии по провайдерам, пороги, авто-режим."""
    return {"policy": policy.policy_snapshot(db), "targets": policy.list_targets(db)}


@router.get("/targets")
def targets(db: Session = Depends(get_session)) -> dict:
    """Состояние свитчей «нода на авторотации» (выключенных может не быть)."""
    return {"targets": policy.list_targets(db)}


@router.post("/targets")
def set_target(payload: TargetIn, db: Session = Depends(get_session)) -> dict:
    """Снять ноду с авторотации или вернуть её: машина при этом работает.

    Событие пишется в ленту «Уведомления»: переключение — это изменение
    политики, о нём надо знать при разборе инцидента.
    """
    # Свитч в UI — это домен, а движок приходит по IP: связываем их резолвом,
    # иначе снятие с авторотации не находило ноду и не блокировало ротацию.
    node_ip = ""
    address = (payload.address or "").strip()
    if address and not re.fullmatch(r"[0-9.]+", address):
        try:
            node_ip = socket.gethostbyname(address)
        except OSError:
            node_ip = ""
    try:
        row = policy.set_enabled(db, address, payload.auto_rotation,
                                 payload.strategy, node_ip=node_ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    node = db.exec(select(ServerNode).where(ServerNode.ip == address)).first()
    if node is None and node_ip:
        node = db.exec(select(ServerNode).where(ServerNode.ip == node_ip)).first()
    state = "включена" if payload.auto_rotation else "снята"
    notifications.record(
        db, kind="info", severity="ok" if payload.auto_rotation else "warn",
        title=f"Авторотация {state}: {payload.address}",
        body="\n".join(filter(None, [
            (f"Нода: {node.name} · {node.provider} #{node.provider_server_id}"
             if node and node.provider else ""),
            "Движок сменит IP сам при серии провалов."
            if payload.auto_rotation else
            "Ротация этой ноды теперь только вручную (кнопка «Заменить»).",
        ])),
        details={"auto_rotation": payload.auto_rotation,
                 "strategy": row.get("strategy") or ""},
        address=payload.address,
        provider=node.provider if node else "",
        provider_server_id=str(node.provider_server_id) if node else "",
    )
    return {"target": row, "policy": policy.policy_snapshot(db)}


@router.get("/stats")
def stats(days: int = 30, db: Session = Depends(get_session)) -> dict:
    """Статистика авторотации: ротации, пропуски и их причины."""
    return {
        "stats": policy.stats(db, days),
        "policy": policy.policy_snapshot(db),
        "canary": rfprobe.canary_cached(db, 60 * 24),
    }


@router.post("/canary")
async def canary(db: Session = Depends(get_session)) -> dict:
    """Ручной контрольный замер: жив ли эталон глазами узлов РФ."""
    settings = settings_store.get_all(db)
    try:
        result = await rfprobe.canary_refresh(db, settings, force=True)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"контрольный замер: {exc}") from exc
    if result is None:
        raise HTTPException(status_code=400,
                            detail="контрольный замер выключен в настройках")
    return {"canary": result}


@router.get("/providers/{key}/servers")
async def provider_servers(key: str, db: Session = Depends(get_session)) -> dict:
    settings = settings_store.get_all(db)
    try:
        provider = get_provider(key, settings)
        servers = await provider.list_servers()
    except ProviderError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"{type(exc).__name__}: {exc}") from exc
    # При ручной ротации нужно понимать, какой сервер хостера соответствует
    # адресу в подписке: подписываем сервер доменом/IP из последних проверок.
    # В CheckResult лежит только адрес из подписки, поэтому резолвим его так же,
    # как это делает чекер (ownership.enrich), иначе IP сервера не с чем сравнить.
    checked = await ownership.enrich(db, settings, checks.latest_results(db).get("results") or [])
    by_ip: dict[str, str] = {}
    for row in checked:
        address = str(row.get("address") or "")
        for value in (row.get("resolved_ip"), address):
            if value and value not in by_ip:
                by_ip[str(value)] = address
    items = []
    for server in servers:
        item = server.as_dict()
        hits = [by_ip[value] for value in server.all_ips if value in by_ip]
        if hits:
            item["sub_address"] = hits[0]
        items.append(item)
    return {"servers": items}


@router.post("/plan")
async def plan(payload: ExecuteIn, db: Session = Depends(get_session)) -> dict:
    settings = settings_store.get_all(db)
    provider = get_provider(payload.provider, settings)
    preferred = getattr(provider, "replace_strategy", "change_ip")
    strategy = payload.strategy or (
        "recreate" if preferred == "recreate"
        else settings.get("rotation_strategy", "change_ip"))
    try:
        servers = await provider.list_servers()
    except ProviderError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    target = next((s for s in servers if s.id == payload.server_id), None)
    if not target:
        raise HTTPException(status_code=404, detail="Сервер не найден у провайдера")
    return {
        "provider": payload.provider,
        "server": target.as_dict(),
        "strategy": strategy,
        # UI подписывает кнопку: у этих хостеров адрес живой машины не поменять,
        # поэтому «замена» = удалить машину и заказать такую же новую.
        "replace_strategy": preferred,
        "steps": [
            f"cooldown сервера ({settings_store.get_int(db, 'rotation_cooldown_hours', 6)} ч) — "
            "ручную замену не блокирует",
            "смена IP у сервера" if strategy == "change_ip" else "удаление сервера + заказ нового",
            "обновление адреса ноды в Marzban" if strategy == "change_ip"
            else "дальше — модуль «Автонода» для развёртывания",
        ],
        "needs_confirm": not settings_store.get_bool(db, "rotation_auto"),
    }


@router.post("/execute")
async def execute(payload: ExecuteIn, db: Session = Depends(get_session)) -> dict:
    settings = settings_store.get_all(db)
    if not payload.confirm and not settings_store.get_bool(db, "rotation_auto"):
        raise HTTPException(
            status_code=428,
            detail="Требуется подтверждение: передайте confirm=true (операция платная/необратимая)",
        )
    try:
        return await rotation_service.execute(
            payload.provider, payload.server_id, db, settings, payload.strategy,
            manual=True,
        )
    except ProviderError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"{type(exc).__name__}: {exc}") from exc


@router.get("/limits")
def limits(db: Session = Depends(get_session)) -> dict:
    """Предполётная проверка кнопки «Заменить»: лимит суток и cooldown серверов.

    Денег не тратит и к провайдерам не ходит — только БД. UI по этому ответу
    блокирует кнопку и пишет причину, а не показывает «остановлено» на пятом
    шаге пайпа.
    """
    return rotation_service.guard_report(db)


@router.get("/logs")
def logs(db: Session = Depends(get_session)) -> dict:
    rows = db.exec(select(RotationLog).order_by(RotationLog.id.desc())).all()[:50]
    return {"logs": [row.model_dump() for row in rows]}


class BindIn(BaseModel):
    address: str = ""


@router.get("/blocked")
def blocked(db: Session = Depends(get_session)) -> dict:
    """IP, выпавшие по порогу провалов подряд: что и чем лечить."""
    return rotation_service.blocked_report(db)


@router.post("/bind")
async def bind(payload: BindIn | None = None,
               db: Session = Depends(get_session)) -> dict:
    """Привязать IP к серверу у провайдера (для нод вне «Автоноды»)."""
    settings = settings_store.get_all(db)
    addresses = [payload.address] if payload and payload.address else None
    try:
        return await rotation_service.bind_nodes(db, settings, addresses)
    except ProviderError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"{type(exc).__name__}: {exc}") from exc



@router.post("/hosts/repair")
async def repair_hosts(db: Session = Depends(get_session)) -> dict:
    """Перевесить хосты Marzban, застрявшие на старых IP после прошлых ротаций."""
    settings = settings_store.get_all(db)
    try:
        return await rotation_service.repair_hosts(db, settings)
    except ProviderError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"{type(exc).__name__}: {exc}") from exc


@router.post("/bind/marzban")
async def bind_marzban(db: Session = Depends(get_session)) -> dict:
    """Сопоставить записи «Автоноды» с нодами Marzban по IP."""
    settings = settings_store.get_all(db)
    return await rotation_service.bind_marzban_nodes(db, settings)


class ReplaceIn(BaseModel):
    address: str
    strategy: str = "change_ip"
    dry_run: bool = False


@router.post("/replace")
async def start_replace(payload: ReplaceIn,
                        db: Session = Depends(get_session)) -> dict:
    """Кнопка «Заменить»: провайдер → DNS → Marzban → проверка туннеля.

    Детекции блокировок здесь нет — только ручной запуск. Задача возвращается
    сразу, прогресс виден в журнале (SSE) и в GET /replace/{id}.

    Замены идут параллельно: блокируется только повторная замена той же ноды и
    превышение лимита «Замен одновременно» (настройка `replace_parallel_limit`).
    """
    address = (payload.address or "").strip()
    if not address:
        raise HTTPException(status_code=400, detail="Укажите IP или домен ноды")
    if not payload.dry_run:
        same = replace_service.running(address)
        if same:
            raise HTTPException(
                status_code=409,
                detail=f"Замена для {address} уже идёт — дождитесь завершения",
            )
        limit = settings_store.get_int(db, "replace_parallel_limit", 3)
        if limit > 0:
            active = replace_service.running_count()
            if active >= limit:
                raise HTTPException(
                    status_code=409,
                    detail=f"Уже идут {active} замены — параллельный лимит {limit}. "
                           "Дождитесь завершения одной из них или поднимите лимит "
                           "в «Настройки → Авторотация».",
                )
    job = replace_service.start(address, payload.strategy, payload.dry_run,
                                reason={"source": "manual"})
    return {"job": job.as_dict()}


@router.get("/replace/jobs")
def replace_jobs() -> dict:
    jobs = sorted(replace_service.JOBS.values(),
                  key=lambda job: job.started_at, reverse=True)[:20]
    return {"jobs": [job.as_dict() for job in jobs]}


@router.delete("/replace/{job_id}")
def drop_replace(job_id: str) -> dict:
    """Снять задачу: идущую — отменить, завершённую — убрать из журнала.

    «Скрыть» в UI прячет карточку только в браузере: после перезагрузки страницы
    задача возвращалась из журнала и висела снова. Здесь она убирается по-
    настоящему — из памяти и с диска.
    """
    job = replace_service.JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Задача не найдена")
    if job.status in {"pending", "running"}:
        replace_service.cancel(job_id)
        return {"job": job.as_dict(), "cancelled": True}
    replace_service.dismiss(job_id)
    return {"removed": True}


@router.get("/replace/{job_id}")
def replace_job(job_id: str) -> dict:
    job = replace_service.JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Задача не найдена")
    return {"job": job.as_dict(), "log": bus.history(job_id)}


@router.get("/replace/{job_id}/events")
async def replace_events(job_id: str, request: Request) -> StreamingResponse:
    if job_id not in replace_service.JOBS:
        raise HTTPException(status_code=404, detail="Задача не найдена")
    queue = bus.subscribe(job_id)

    async def stream():
        try:
            finished = False
            for line in bus.history(job_id):
                yield f"data: {json.dumps(line, ensure_ascii=False)}\n\n"
                if line == "__done__":
                    finished = True
            if finished:
                return
            while True:
                if await request.is_disconnected():
                    return
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=15)
                except asyncio.TimeoutError:
                    yield ": keep-alive\n\n"
                    continue
                yield f"data: {json.dumps(item, ensure_ascii=False)}\n\n"
                if item == "__done__":
                    return
        finally:
            bus.unsubscribe(job_id, queue)

    return StreamingResponse(
        stream(), media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


