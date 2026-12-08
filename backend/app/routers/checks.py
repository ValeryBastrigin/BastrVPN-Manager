"""Модуль 2: проверка IP из подписки + второй уровень NeuroCat."""
from __future__ import annotations

import logging

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlmodel import Session

from ..db import get_session
from ..deps import get_current_admin
from ..services import checks, neurocat, ownership, settings_store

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



class ReputationIn(BaseModel):
    address: str
    port: int = 22


class MarkIn(BaseModel):
    address: str
    verdict: str
    comment: str = ""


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


@router.post("/reputation")
async def reputation(payload: ReputationIn, db: Session = Depends(get_session)) -> dict:
    settings = settings_store.get_all(db)
    if not settings_store.get_bool(db, "neurocat_enabled"):
        return {"verdict": "disabled", "detail": "второй уровень отключён в настройках"}
    return await neurocat.check_ip(
        settings.get("neurocat_url", ""), payload.address, payload.port
    )


@router.post("/mark")
def mark(payload: MarkIn, db: Session = Depends(get_session)) -> dict:
    row = checks.mark_verdict(
        db, payload.address, payload.verdict,
        f"ручная отметка: {payload.comment}" if payload.comment else "",
    )
    if not row:
        raise HTTPException(status_code=404, detail="Сначала запустите проверку")
    return {"ok": True, "result": row.model_dump()}
