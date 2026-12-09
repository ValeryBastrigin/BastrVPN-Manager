"""Модуль 2: проверка IP из подписки + детекция доступности из РФ."""
from __future__ import annotations

import logging

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlmodel import Session

from ..db import get_session
from ..deps import get_current_admin
from ..services import checks, ownership, rfprobe, settings_store

log = logging.getLogger("checks.api")

router = APIRouter(prefix="/api/checks", tags=["checks"],
                   dependencies=[Depends(get_current_admin)])


async def _with_owner(db: Session, payload: dict) -> dict:
    """Подмешать хостинг к строкам: так таблица показывает, чья это машина."""
    try:
        payload["results"] = await ownership.enrich(
            db, settings_store.get_all(db), payload.get("results") or []
        )
    except Exception:  # noqa: BLE001
        log.exception("не удалось определить хостинг адресов")
    return payload



class MarkIn(BaseModel):
    address: str
    verdict: str
    comment: str = ""


class ProbeIn(BaseModel):
    # Пусто — прогон по всем адресам подписки; адрес — только эта строка.
    address: str = ""


@router.post("/run")
async def run_now(db: Session = Depends(get_session)) -> dict:
    try:
        payload = await checks.run_checks(db)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"подписка недоступна: {exc}") from exc
    return await _with_owner(db, payload)


@router.get("/results")
async def results(db: Session = Depends(get_session)) -> dict:
    return await _with_owner(db, checks.latest_results(db))


@router.get("/endpoints")
async def endpoints(url: str = "", db: Session = Depends(get_session)) -> dict:
    link = url.strip() or settings_store.get(db, "sub_link", "")
    if not link:
        raise HTTPException(status_code=400, detail="Не задана ссылка на подписку")
    try:
        parsed = await checks.preview_endpoints(link)
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return {"endpoints": parsed, "count": len(parsed)}


class SubscriptionIn(BaseModel):
    url: str = ""
    save: bool = False


@router.post("/subscription/refresh")
async def refresh_subscription(
    payload: SubscriptionIn | None = None, db: Session = Depends(get_session)
) -> dict:
    """Принудительно перечитать подписку (мимо кэша CDN) без запуска проверок."""
    url = (payload.url if payload else "").strip()
    if payload and payload.save and url:
        settings_store.set_many(db, {"sub_link": url})
    try:
        return await checks.subscription_snapshot(db, url or None)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"подписка недоступна: {exc}") from exc


@router.get("/probe")
def probe_results(db: Session = Depends(get_session)) -> dict:
    """Последний замер по каждому адресу: вердикт, источники, локации."""
    return rfprobe.latest(db)


@router.post("/probe/run")
async def probe_run(payload: ProbeIn | None = None,
                    db: Session = Depends(get_session)) -> dict:
    """Ручной прогон детекции: вся подписка или один адрес (кнопка «РФ»)."""
    try:
        return await rfprobe.run(db, (payload.address if payload else "").strip())
    except Exception as exc:  # noqa: BLE001
        log.exception("детекция РФ не удалась")
        raise HTTPException(status_code=502, detail=f"детекция РФ: {exc}") from exc


@router.post("/mark")
def mark(payload: MarkIn, db: Session = Depends(get_session)) -> dict:
    row = checks.mark_verdict(
        db, payload.address, payload.verdict,
        f"ручная отметка: {payload.comment}" if payload.comment else "",
    )
    if not row:
        raise HTTPException(status_code=404, detail="Сначала запустите проверку")
    return {"ok": True, "result": row.model_dump()}
