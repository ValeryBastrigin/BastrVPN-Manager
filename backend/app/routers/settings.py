"""Настройки панели (формы рисуются из реестра)."""
from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlmodel import Session

from .. import scheduler
from ..deps import get_current_admin
from ..db import get_session
from ..services import settings_store, telegram
from ..services.deploy import marzban_client

router = APIRouter(
    prefix="/api/settings", tags=["settings"],
    dependencies=[Depends(get_current_admin)],
)


class SettingsIn(BaseModel):
    values: dict[str, str]


@router.get("")
def read_settings(db: Session = Depends(get_session)) -> dict:
    return settings_store.public_view(db)


@router.put("")
def update_settings(payload: SettingsIn, db: Session = Depends(get_session)) -> dict:
    settings_store.set_many(db, payload.values)
    scheduler.reschedule(settings_store.get_int(db, "ping_interval_minutes", 5))
    # Автопинг локаций: интервал 0 или выключенный тумблер снимают задачу.
    probe_on = settings_store.get_bool(db, "rf_probe_enabled")
    probe_minutes = settings_store.get_int(db, "rf_probe_interval_minutes", 15)
    scheduler.reschedule_probe(probe_minutes if probe_on else 0)
    return settings_store.public_view(db)


@router.post("/test/marzban")
async def test_marzban(db: Session = Depends(get_session)) -> dict:
    settings = settings_store.get_all(db)
    try:
        result = await marzban_client(settings).ping()
        return {"ok": True, **result}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}


@router.post("/test/telegram")
async def test_telegram(db: Session = Depends(get_session)) -> dict:
    settings = settings_store.get_all(db)
    ok = await telegram.notify(settings, "🔔 Тестовое уведомление BastrVPN Manager")
    return {
        "ok": ok,
        "detail": "" if ok else "проверьте токен, chat_id и что бот добавлен в чат",
    }
