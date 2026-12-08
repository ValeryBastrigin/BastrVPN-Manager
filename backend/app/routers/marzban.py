"""Прямые запросы к мастер-панели Marzban (диагностика + сертификат)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlmodel import Session

from ..db import get_session
from ..deps import get_current_admin
from ..services import settings_store
from ..services.deploy import marzban_client

router = APIRouter(prefix="/api/marzban", tags=["marzban"],
                   dependencies=[Depends(get_current_admin)])


@router.get("/nodes")
async def nodes(db: Session = Depends(get_session)) -> dict:
    settings = settings_store.get_all(db)
    try:
        data = await marzban_client(settings).list_nodes()
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return {"nodes": data}


@router.get("/certificate")
async def certificate(db: Session = Depends(get_session)) -> dict:
    settings = settings_store.get_all(db)
    try:
        cert = await marzban_client(settings).node_settings()
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return {"certificate": cert}


@router.post("/test")
async def test(db: Session = Depends(get_session)) -> dict:
    settings = settings_store.get_all(db)
    try:
        return {"ok": True, **await marzban_client(settings).ping()}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}
