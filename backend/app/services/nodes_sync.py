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
from .node_names import actual_name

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
            # Автоимя `node-<прежний IP>` переводим на новый адрес: после
            # пересоздания машины имя оставалось старым и путало (прод 10.12).
            row.name = actual_name(row.name, address) or row.name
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


async def reconcile_providers(db: Session, settings: dict | None = None) -> dict:
    """Сверка «машина у провайдера → ServerNode → нода Marzban».

    Зачем: `recreate` у хостера — это новый сервис с новым id и адресом. Панель
    узнаёт о нём только из своего журнала, и если запись не удалась (или машину
    заказали руками), `ServerNode` остаётся на удалённом сервере: движок снова
    «пересоздаёт» мёртвую ноду, а свитчи держат прежний id. Здесь база
    приводится к состоянию провайдера и Marzban без участия оператора.
    """
    from .providers.registry import REGISTRY, get_provider
    from . import rotation_policy as policy

    settings = settings if settings is not None else settings_store.get_all(db)
    report: dict = {"providers": {}, "created": [], "updated": [],
                    "removed": [], "linked": [], "renamed": []}
    client = marzban_client(settings)
    try:
        marzban_nodes = await client.list_nodes()
    except Exception as exc:  # noqa: BLE001
        marzban_nodes = []
        log.warning("сверка с провайдерами: Marzban недоступен (%s)", exc)
    by_address = {str(item.get("address") or "").strip(): item
                  for item in marzban_nodes or []}

    for provider_key in REGISTRY:
        provider = get_provider(provider_key, settings)
        if not provider.configured:
            continue
        try:
            servers = await provider.list_servers()
        except Exception as exc:  # noqa: BLE001
            report["providers"][provider_key] = {"ok": False, "error": str(exc)}
            continue
        if not servers:
            # Пустой ответ — почти всегда сбой ключа/квоты, а не «все удалили».
            report["providers"][provider_key] = {"ok": False, "error": "пустой список"}
            continue

        nodes = db.exec(select(ServerNode).where(
            ServerNode.provider == provider_key)).all()
        by_sid = {str(node.provider_server_id): node
                  for node in nodes if node.provider_server_id}
        by_ip = {str(node.ip or "").strip(): node for node in nodes if node.ip}
        live = {str(server.id) for server in servers}
        stats = {"ok": True, "servers": len(servers), "created": 0,
                 "updated": 0, "removed": 0}
        touched = False

        for server in servers:
            sid = str(server.id)
            ip = str(server.ip or "").strip()
            node = by_sid.get(sid) or by_ip.get(ip)
            marzban = by_address.get(ip) if ip else None
            if node is None:
                # Новая машина становится нодой, только если она уже есть в
                # Marzban: иначе в базу попадут панель и чужие сервисы.
                if not marzban:
                    continue
                node = ServerNode(name=str(server.name or marzban.get("name") or ""),
                                  ip=ip, provider=provider_key,
                                  provider_server_id=sid,
                                  marzban_node_id=marzban.get("id"),
                                  status="connected"
                                  if str(marzban.get("status")) == "connected"
                                  else "deploying")
                db.add(node)
                stats["created"] += 1
                touched = True
                report["created"].append(f"{provider_key}: {node.name} {sid[:8]} {ip}")
                continue

            changes: list[str] = []
            if node.provider_server_id != sid:
                changes.append(f"sid {str(node.provider_server_id)[:8]}→{sid[:8]}")
                node.provider_server_id = sid
                by_sid[sid] = node
            if ip and node.ip != ip:
                changes.append(f"ip {node.ip}→{ip}")
                node.ip = ip
                by_ip[ip] = node
            # Автоимя `node-<IP>` держим по актуальному адресу. Машину в ЛК
            # Aeza/Hostes переименовать нельзя, поэтому имя правим здесь — в
            # панели и в Marzban, иначе в списке нод виден IP, которого у
            # машины уже нет (прод 10.12: de1/de4).
            fresh_name = actual_name(node.name, ip) if ip else node.name
            if fresh_name and fresh_name != node.name:
                changes.append(f"имя {node.name}→{fresh_name}")
                node.name = fresh_name
                if node.marzban_node_id:
                    try:
                        await client.update_node(int(node.marzban_node_id),
                                                 name=fresh_name)
                    except Exception as exc:  # noqa: BLE001
                        # Marzban мог не ответить: имя в панели уже верное,
                        # переименуем в Marzban на следующей сверке.
                        log.warning("сверка: имя ноды #%s не обновлено (%s)",
                                    node.marzban_node_id, exc)
                    else:
                        report["renamed"].append(
                            f"#{node.marzban_node_id} → {fresh_name}")
            if marzban and node.marzban_node_id != marzban.get("id"):
                changes.append(f"marzban {node.marzban_node_id}→{marzban['id']}")
                node.marzban_node_id = marzban["id"]
                report["linked"].append(f"{node.name} → #{marzban['id']}")
            if marzban and str(marzban.get("status")) == "connected" \
                    and node.status != "connected":
                # Нода могла остаться в `deploying` после пересоздания: Marzban
                # уже видит её живой, и ротация обязана снова стать доступной.
                changes.append(f"status {node.status or '—'}→connected")
                node.status = "connected"
                node.last_error = ""
            if changes:
                node.updated_at = utcnow()
                db.add(node)
                stats["updated"] += 1
                touched = True
                report["updated"].append(f"{node.name or ip}: " + ", ".join(changes))

        for node in nodes:
            sid = str(node.provider_server_id or "")
            if sid and sid not in live and node.status != "removed":
                node.status = "removed"
                node.last_error = "сервиса нет у провайдера"
                node.updated_at = utcnow()
                db.add(node)
                stats["removed"] += 1
                touched = True
                report["removed"].append(f"{node.name} #{sid[:8]}")
        if touched:
            db.commit()
        report["providers"][provider_key] = stats

    # Фантомные дубли «Автоноды»: запись без провайдера на том же IP, что и
    # живая нода (прод 10.12: #50 `node-46.226.162.158` рядом с #51 federal-beige).
    # Такая запись перехватывает поиск ноды по IP, и ротация отвечает
    # «нода не найдена в Автоноде», хотя машина есть.
    rows = db.exec(select(ServerNode).where(ServerNode.status != "removed")).all()
    by_ip_rows: dict[str, list[ServerNode]] = {}
    for node in rows:
        if node.ip:
            by_ip_rows.setdefault(str(node.ip).strip(), []).append(node)
    for ip, group in by_ip_rows.items():
        if len(group) < 2:
            continue
        real = [node for node in group if node.provider and node.provider_server_id]
        if not real:
            continue
        keeper = sorted(real, key=lambda node: (node.status != "connected",
                                                node.id or 0))[0]
        for node in group:
            if node.provider and node.provider_server_id:
                continue
            node.status = "removed"
            node.last_error = f"дубль записи: нода {ip} уже есть под #{keeper.id}"
            node.updated_at = utcnow()
            db.add(node)
            report["removed"].append(f"{node.name or ip} (дубль #{keeper.id})")
    db.commit()

    if report["created"] or report["updated"] or report["removed"]:
        # Свитчи связаны с sid: после перепривязки нод их надо пересчитать,
        # иначе авторотация по-прежнему смотрит на удалённый сервер.
        policy.relink_targets(db)
    return report

