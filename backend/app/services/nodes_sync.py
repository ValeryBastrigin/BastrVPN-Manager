"""Сверка локального списка нод (`ServerNode`) с мастер-панелью Marzban.

Зачем: таблица `servernode` — это история развёрнутых машин, и она не удаляется
сама, когда ноду убирают из Marzban. Со временем там остаются «фантомы»: status
`connected`, привязка к id, которого в Marzban уже нет, и старый IP у машины,
которой сменили адрес. Для IP-чекера это безобидно (адрес просто показывает fail),
но детекция РФ тратит на них квоту источников и рисует «ноду, которой нет».

Сверка идёт по `GET /api/nodes`:
  * нода есть в Marzban — подтягиваем актуальный адрес (кейс смены IP);
  * ноды нет — помечаем `removed`, чтобы она выпала из замеров;
  * Marzban недоступен или вернул пустой список — не меняем ничего (иначе одна
    сетевая ошибка пометила бы все ноды удалёнными).
"""
from __future__ import annotations

import logging

from sqlmodel import Session, select

from ..models import ServerNode, utcnow
from . import settings_store
from .deploy import marzban_client

log = logging.getLogger("nodes_sync")


async def reconcile(db: Session, settings: dict | None = None) -> dict:
    """Приводит `ServerNode` к состоянию Marzban. Ничего не делает при сбое."""
    settings = settings if settings is not None else settings_store.get_all(db)
    if not str(settings.get("marzban_base_url") or "").strip():
        return {"ok": False, "error": "Marzban не настроен"}

    try:
        live_nodes = await marzban_client(settings).list_nodes()
    except Exception as exc:  # noqa: BLE001
        log.warning("сверка нод: Marzban недоступен (%s)", exc)
        return {"ok": False, "error": str(exc)}

    live: dict[int, dict] = {}
    for node in live_nodes or []:
        try:
            live[int(node["id"])] = node
        except (KeyError, TypeError, ValueError):
            continue
    if not live:
        # Пустой ответ — почти всегда сбой авторизации или прокси, а не «удалили всё».
        log.warning("сверка нод: Marzban вернул пустой список — пропускаю")
        return {"ok": False, "error": "Marzban вернул пустой список нод"}

    rows = db.exec(
        select(ServerNode).where(ServerNode.marzban_node_id.is_not(None))
    ).all()

    dropped: list[str] = []
    moved: list[str] = []
    for row in rows:
        node = live.get(int(row.marzban_node_id))
        if node is None:
            if row.status != "removed":
                dropped.append(f"{row.ip} (нода #{row.marzban_node_id})")
                row.status = "removed"
                row.last_error = f"нода #{row.marzban_node_id} отсутствует в Marzban"
                row.updated_at = utcnow()
            continue

        address = str(node.get("address") or "").strip()
        if address and address != row.ip:
            moved.append(f"{row.ip} -> {address}")
            row.ip = address
            row.updated_at = utcnow()
        if str(node.get("status") or "") == "connected" and row.status != "connected":
            # Нода есть в Marzban и держит соединение: локальные «error»/«deploying»
            # устарели, а «removed» мог выставить прошлый прогон сверки.
            row.status = "connected"
            row.last_error = ""
            row.updated_at = utcnow()

    if dropped or moved:
        db.commit()
        if dropped:
            log.info("сверка нод: помечены удалёнными — %s", ", ".join(dropped))
        if moved:
            log.info("сверка нод: адреса обновлены — %s", ", ".join(moved))

    return {"ok": True, "checked": len(rows), "dropped": dropped,
            "moved": moved, "live": len(live)}
