"""API страницы «Уведомления»: лента, счётчик, отметки, очистка."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlmodel import Session

from ..db import get_session
from ..deps import get_current_admin
from ..services import notifications as service

router = APIRouter(prefix="/api/notifications", tags=["notifications"],
                   dependencies=[Depends(get_current_admin)])


class ReadIn(BaseModel):
    ids: list[int] = []


@router.get("")
def listing(limit: int = 60, kind: str = "", severity: str = "", unread: bool = False,
            q: str = "", before_id: int = 0,
            db: Session = Depends(get_session)) -> dict:
    """Лента событий: фильтры по типу/важности, поиск и подгрузка «старее»."""
    return service.listing(db, limit=limit, kind=kind, severity=severity,
                           only_unread=unread, q=q, before_id=before_id)


@router.get("/unread")
def unread(db: Session = Depends(get_session)) -> dict:
    """Счётчик для бейджа в боковом меню — лёгкий запрос без ленты."""
    return {"unread": service.unread_count(db)}


@router.post("/read")
def read(payload: ReadIn | None = None, db: Session = Depends(get_session)) -> dict:
    ids = (payload.ids if payload else []) or []
    return {"updated": service.mark_read(db, ids or None)}


@router.post("/{item_id}/read")
def read_one(item_id: int, db: Session = Depends(get_session)) -> dict:
    return {"updated": service.mark_read(db, [item_id])}


@router.delete("/{item_id}")
def drop(item_id: int, db: Session = Depends(get_session)) -> dict:
    return {"deleted": service.remove(db, [item_id])}


@router.delete("")
def clear(db: Session = Depends(get_session)) -> dict:
    return {"deleted": service.remove(db, None)}


@router.get("/{item_id}")
def one(item_id: int, db: Session = Depends(get_session)) -> dict:
    """Одно событие целиком — на случай перехода по ссылке из Telegram."""
    payload = service.listing(db, limit=200)
    item = next((row for row in payload["items"] if row["id"] == item_id), None)
    if not item:
        raise HTTPException(status_code=404, detail="Уведомление не найдено")
    return item
