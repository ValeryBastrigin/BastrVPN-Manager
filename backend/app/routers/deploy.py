"""Модуль 1: развёртывание ноды + список серверов + SSE-логи."""
from __future__ import annotations

import asyncio
import json
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlmodel import Session, select

from ..db import get_session
from ..deps import get_current_admin
from ..models import ServerNode
from ..services import nodes_sync, settings_store
from ..services.deploy import JOBS, DeployJob, marzban_client, run_deploy
from ..services.logbus import bus

router = APIRouter(prefix="/api", tags=["deploy"], dependencies=[Depends(get_current_admin)])


class DeployIn(BaseModel):
    ip: str
    username: str = "root"
    password: str = ""
    port: int = 22
    command: str = ""
    certificate: str = ""


@router.post("/deploy")
async def start_deploy(payload: DeployIn, db: Session = Depends(get_session)) -> dict:
    ip = (payload.ip or "").strip()
    if not ip:
        raise HTTPException(status_code=400, detail="Укажите IP-адрес сервера")
    username = (payload.username or "root").strip() or "root"
    if not payload.password.strip():
        # пароль не обязателен, если в настройках задан приватный SSH-ключ
        if not (settings_store.get_all(db).get("deploy_ssh_key") or "").strip():
            raise HTTPException(status_code=400, detail="Укажите пароль SSH (или ключ в «Настройках»)")
    job = DeployJob(
        id=uuid4().hex,
        host=ip,
        port=int(payload.port or 22),
        username=username,
        password=payload.password,
        name=f"node-{ip}",
        command=(payload.command or "").strip(),
        certificate=(payload.certificate or "").strip(),
    )
    JOBS[job.id] = job
    asyncio.create_task(run_deploy(job))
    return {"job": job.as_dict()}


@router.get("/deploy/jobs")
def list_jobs() -> dict:
    jobs = sorted(JOBS.values(), key=lambda j: j.started_at, reverse=True)[:30]
    return {"jobs": [job.as_dict() for job in jobs]}


@router.get("/deploy/{job_id}")
def get_job(job_id: str) -> dict:
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Задача не найдена")
    return {"job": job.as_dict(), "log": bus.history(job_id)}


@router.get("/deploy/{job_id}/events")
async def deploy_events(job_id: str, request: Request) -> StreamingResponse:
    if job_id not in JOBS:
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


@router.get("/servers")
async def list_servers(db: Session = Depends(get_session)) -> dict:
    # Сверка с Marzban при каждом открытии списка: ноды, удалённые в мастер-панели,
    # иначе висят «connected» и попадают в замеры детекции РФ.
    try:
        await nodes_sync.reconcile(db)
    except Exception:  # noqa: BLE001
        pass
    rows = db.exec(select(ServerNode).order_by(ServerNode.id.desc())).all()
    return {"servers": [row.model_dump() for row in rows]}


@router.delete("/servers/{server_id}")
async def delete_server(server_id: int, db: Session = Depends(get_session)) -> dict:
    row = db.get(ServerNode, server_id)
    if not row:
        raise HTTPException(status_code=404, detail="Сервер не найден")
    marzban_state = "пропущено"
    if row.marzban_node_id:
        try:
            await marzban_client(settings_store.get_all(db)).delete_node(row.marzban_node_id)
            marzban_state = "удалена из Marzban"
        except Exception as exc:  # noqa: BLE001
            marzban_state = f"ошибка Marzban: {exc}"
    db.delete(row)
    db.commit()
    return {"ok": True, "marzban": marzban_state}
