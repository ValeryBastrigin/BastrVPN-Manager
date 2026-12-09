"""Движок авторотации: change_ip (дешево) или recreate (удалить + купить новую)."""
from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import datetime, timedelta

from sqlmodel import Session, select

from ..models import RotationLog, ServerNode, Setting, utcnow
from .providers.base import ProviderError
from .providers.registry import get_provider
from . import notifications, ownership, rfprobe, settings_store, telegram
from . import rotation_policy as policy
from .deploy import marzban_client, panel_host  # noqa: F401

log = logging.getLogger("rotation")

# Кэш «уже предупредили про этот IP»: без него плановые прогоны каждые 5 минут
# превратятся в спам. Не ключ спеки, поэтому пишем в Setting напрямую.
ALERT_CACHE_KEY = "rotation_alert_cache"
ALERT_TTL_HOURS = 12


def _alert_cache(db: Session) -> dict[str, str]:
    row = db.get(Setting, ALERT_CACHE_KEY)
    if not row or not row.value:
        return {}
    try:
        data = json.loads(row.value)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _recent_alerts(db: Session) -> set[str]:
    now = datetime.utcnow()
    fresh: set[str] = set()
    for address, stamp in _alert_cache(db).items():
        try:
            when = datetime.fromisoformat(stamp)
        except ValueError:
            continue
        if now - when < timedelta(hours=ALERT_TTL_HOURS):
            fresh.add(address)
    return fresh


def _remember_alerts(db: Session, addresses: list[str]) -> None:
    if not addresses:
        return
    now = datetime.utcnow()
    cache = {
        address: stamp
        for address, stamp in _alert_cache(db).items()
        if _is_fresh(stamp, now)
    }
    for address in addresses:
        cache[address] = now.isoformat(timespec="seconds")
    row = db.get(Setting, ALERT_CACHE_KEY) or Setting(key=ALERT_CACHE_KEY, value="")
    row.value = json.dumps(cache, ensure_ascii=False)
    row.updated_at = utcnow()
    db.add(row)
    db.commit()


def _is_fresh(stamp: str, now: datetime) -> bool:
    try:
        return now - datetime.fromisoformat(stamp) < timedelta(hours=ALERT_TTL_HOURS)
    except ValueError:
        return False



def _guard(db: Session, settings: dict, provider: str, server_id: str) -> None:
    """Страховки перед сменой IP. `0` = ограничение выключено.

    Лимит и cooldown придуманы против «пайп ушёл в цикл и жжёт деньги», но
    ручные замены оператор может не ограничивать: обнулил в настройках —
    пайп не блокируется.
    """
    limit = settings_store.get_int(db, "rotation_daily_limit", 3)
    if limit > 0:
        # created_at — timezone-aware поле: naive datetime.utcnow() ломает SQL-биндинг
        # («Datetime values must have timezone information»).
        today = utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
        rows = db.exec(select(RotationLog).where(RotationLog.created_at >= today)).all()
        used = len([r for r in rows if r.status != "error"])
        # Параллельные замены проходят проверку одновременно и ещё не успевают
        # записать RotationLog, поэтому считаем и активные пайпы: иначе три
        # запуска при лимите 1 прошли бы все.
        from . import replace as replace_service  # локально: replace импортирует нас
        active = replace_service.running_count()
        if used + active > limit:
            raise ProviderError(
                f"дневной лимит ротаций исчерпан ({min(used + active, limit)} из {limit}); "
                "отключить — «Настройки → Авторотация → Лимит ротаций в сутки» = 0"
            )
    cooldown = settings_store.get_int(db, "rotation_cooldown_hours", 6)
    if cooldown <= 0:
        return
    since = utcnow() - timedelta(hours=cooldown)
    recent = db.exec(select(RotationLog).where(
        RotationLog.provider == provider,
        RotationLog.provider_server_id == server_id,
        RotationLog.created_at >= since,
        RotationLog.status != "error",
    )).all()
    if recent:
        raise ProviderError(
            f"cooldown: сервер уже ротировали менее {cooldown} ч назад; "
            "отключить — «Настройки → Авторотация → Cooldown на сервер» = 0"
        )


def _start_log(db: Session, provider: str, server_id: str, strategy: str, old_ip: str) -> RotationLog:
    entry = RotationLog(provider=provider, provider_server_id=server_id,
                        strategy=strategy, old_ip=old_ip, status="started")
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def _finish_log(db: Session, entry: RotationLog, status: str, new_ip: str = "",
                message: str = "") -> None:
    entry.status = status
    entry.new_ip = new_ip
    entry.message = message[:2000]
    db.add(entry)
    db.commit()
    # Адреса изменились — карта «IP → хостинг» в чекере устарела.
    ownership.invalidate()


def _node_for_ip(db: Session, ip: str) -> ServerNode | None:
    if not ip:
        return None
    return db.exec(select(ServerNode).where(ServerNode.ip == ip)).first()


def _record(db: Session, *, severity: str, title: str, body: str, address: str,
            provider: str, server_id: str, extra: dict | None = None) -> None:
    """Событие в ленту «Уведомления»: причина считается по чекеру и детекции РФ."""
    snapshot = notifications.diagnose(db, address)
    reason = notifications.reason_summary(snapshot)
    lines = [f"Причина: {reason}"] if reason else []
    if body:
        lines.append(body)
    notifications.record_safe(
        kind="rotation",
        severity=severity,
        title=title,
        body="\n".join(lines),
        details={"причина": reason, "diagnostics": snapshot, **(extra or {})},
        address=address,
        provider=provider,
        provider_server_id=server_id,
    )


async def rebind_stale_binding(db: Session, provider, node: ServerNode) -> str:
    """Освежить `provider_server_id`, если сервис в базе уже пересоздан.

    Провайдер может выдать тот же самый IP новой машине (Aeza отпускает адрес
    и возвращает его в пул), а в базе остаётся id удалённого сервиса. Тогда
    удаление падает с «Service is in an invalid status», хотя машина живая —
    панель просто смотрит не на тот сервис. Ищем активный сервис по IP.

    Возвращает текст для журнала ("" — привязка верна и трогать нечего).
    """
    server_id = str(node.provider_server_id or "")
    if not server_id or not node.ip:
        return ""
    details = getattr(provider, "server_details", None)
    if not callable(details):
        return ""
    state = ""
    try:
        data = await details(server_id)
        state = str((data or {}).get("status") or "").lower()
    except ProviderError as exc:
        log.info("%s #%s: карточка сервиса недоступна (%s)", provider.key, server_id, exc)
        return ""
    if state not in {"deleted", "removed"}:
        # Статус рабочий (active/installing/…) или пустой — привязка не наша забота.
        return ""
    fresh = await provider.find_server_by_ip(node.ip)
    if fresh is None:
        # Машины нет и адрес в аккаунте никому не принадлежит: ротация такой
        # ноды означала бы заказ новой машины «вслепую» — это решает оператор.
        raise ProviderError(
            f"{provider.label}: сервис #{server_id} в статусе «{state}», а активной "
            f"машины с IP {node.ip} в аккаунте нет — нода мертва. Пересоздайте её "
            "через «Автоноду» или удалите запись: ротация невозможна."
        )
    if fresh.id == server_id:
        return ""
    node.provider_server_id = fresh.id
    if node.status == "error":
        node.status = "connected"
    db.add(node)
    db.commit()
    log.warning("нода %s: привязка #%s (%s) → #%s по IP %s",
                node.name, server_id, state or "нет в аккаунте", fresh.id, node.ip)
    return (f"привязка обновлена: #{server_id} ({state or 'нет в аккаунте'}) → "
            f"#{fresh.id} по IP {node.ip}")


async def _wait_new_ip(provider, server_id: str, old_ip: str,
                       timeout: float = 180.0) -> str:
    """Провайдер меняет IP не мгновенно: ждём, пока в списке появится другой.

    Раньше здесь был один sleep(5) + один запрос, из-за чего change_ip часто
    возвращал старый адрес и ротация «не срабатывала». Aeza применяет смену за
    60–110 с, поэтому запас по времени обязателен.

    Hostes не меняет адрес, а покупает второй: у сервера остаются оба IP,
    поэтому сравниваем не «поле ip», а весь набор адресов (`all_ips`).
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        await asyncio.sleep(5)
        try:
            servers = await provider.list_servers()
        except Exception as exc:  # noqa: BLE001
            log.warning("%s: список серверов недоступен (%s)", provider.key, exc)
            continue
        current = next((item for item in servers if item.id == server_id), None)
        if not current:
            continue
        fresh = [ip for ip in current.all_ips if ip and ip != old_ip]
        if fresh:
            return fresh[0]
    return ""


def guard_report(db: Session) -> dict:
    """Что помешает запустить ротацию прямо сейчас.

    `_guard` бросает ошибку на шаге «смена IP» — это уже пятый этап пайпа:
    оператор видит зелёные «адрес/нода/домен», а потом красное «лимит
    исчерпан». Поэтому те же правила считаем заранее и отдаём в UI, чтобы
    кнопка «Заменить» была заблокирована с понятной причиной.
    """
    limit = settings_store.get_int(db, "rotation_daily_limit", 3)
    cooldown = settings_store.get_int(db, "rotation_cooldown_hours", 6)
    now = utcnow()
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    rows = db.exec(select(RotationLog).where(RotationLog.created_at >= today)).all()
    # Неудачные попытки (нет баланса, отказ API) лимит не расходуют — так же,
    # как в _guard.
    used = len([row for row in rows if row.status != "error"])

    servers: dict[str, dict] = {}
    since = now - timedelta(hours=cooldown)
    recent = [] if cooldown <= 0 else db.exec(select(RotationLog).where(
        RotationLog.created_at >= since,
        RotationLog.status != "error",
    )).all()
    for row in recent:
        key = f"{row.provider}:{row.provider_server_id}"
        last_at = row.created_at
        try:
            stamp = last_at if isinstance(last_at, datetime) else datetime.fromisoformat(str(last_at))
        except ValueError:
            continue
        until = stamp + timedelta(hours=cooldown)
        prev = servers.get(key)
        if prev and datetime.fromisoformat(prev["until"]) >= until:
            continue
        servers[key] = {
            "provider": row.provider,
            "server_id": row.provider_server_id,
            "last_at": stamp.isoformat(timespec="seconds"),
            "until": until.isoformat(timespec="seconds"),
        }

    return {
        "now": now.isoformat(timespec="seconds"),
        "daily_limit": limit,
        "used_today": used,
        "left_today": max(0, limit - used) if limit > 0 else None,
        "exhausted": limit > 0 and used >= limit,
        "cooldown_hours": cooldown,
        "servers": servers,
    }


async def execute(provider_key: str, server_id: str, db: Session, settings: dict,
                  strategy: str | None = None, notify: bool = True) -> dict:
    """Смена IP / пересоздание сервера.

    `notify=False` — вызов из пайпа «Заменить»: он пишет одно сводное событие
    с причиной и шагами, дубль в ленте не нужен.
    """
    provider = get_provider(provider_key, settings)
    # Стратегию определяет провайдер: Aeza и Hostes не меняют адрес живой
    # машине (recreate), Timeweb меняет floating IPv4 (change_ip). Настройка
    # «Стратегия ротации» работает как ручной форс для всех сразу.
    if not strategy:
        strategy = policy.provider_strategy(db, provider_key)
    if not provider.configured:
        raise ProviderError(f"{provider.label}: не задан API-ключ")
    _guard(db, settings, provider_key, server_id)

    servers = await provider.list_servers()
    current = next((s for s in servers if s.id == server_id), None)
    old_ip = current.ip if current else ""
    entry = _start_log(db, provider_key, server_id, strategy, old_ip)

    try:
        if strategy == "change_ip":
            result = await provider.change_ip(server_id)
            # Hostes отдаёт новый адрес самим ответом на покупку IP: ждать и
            # гадать по списку серверов не нужно (но фолбэк оставляем).
            new_ip = str(result.get("new_ip") or "") or \
                await _wait_new_ip(provider, server_id, old_ip) or old_ip

            node = _node_for_ip(db, old_ip)
            hosts: list[str] = []
            if new_ip and new_ip != old_ip:
                client = marzban_client(settings)
                if node and node.marzban_node_id:
                    await client.update_node(node.marzban_node_id, address=new_ip)
                    node.ip = new_ip
                    db.add(node)
                    db.commit()
                    # Без reconnect мастер остаётся на старой сессии и пишет error.
                    try:
                        await client.reattach(node.marzban_node_id)
                    except Exception as exc:  # noqa: BLE001
                        log.warning("нода %s не переподключилась: %s",
                                    node.marzban_node_id, exc)
                # Нода переехала, а хосты (адреса из подписки) остались на старом
                # IP — подписка отдавала бы мёртвый адрес. Перевешиваем.
                if settings_store.get_bool(db, "rotation_hosts_sync"):
                    try:
                        hosts = await client.sync_hosts_address(old_ip, new_ip)
                    except Exception as exc:  # noqa: BLE001
                        log.warning("хосты Marzban не перевешены: %s", exc)
            _finish_log(db, entry, "done", new_ip,
                        f"change_ip: {result}; хосты: {hosts or '—'}")
            if notify:
                _record(db, severity="ok",
                        title=f"Ротация: IP сменён {old_ip} → {new_ip or '—'}",
                        body=f"{provider.label} #{server_id} · хостов обновлено: {len(hosts)}",
                        address=old_ip, provider=provider_key, server_id=str(server_id),
                        extra={"old_ip": old_ip, "new_ip": new_ip, "hosts": hosts,
                               "strategy": "change_ip"})
            await telegram.notify(
                settings,
                f"🔄 <b>Ротация (смена IP)</b>\n{provider.label} #{server_id}\n"
                f"{old_ip} → {new_ip or '?'}\n"
                f"хостов обновлено: {len(hosts)}",
            )
            return {"status": "done", "old_ip": old_ip, "new_ip": new_ip,
                    "provider": provider_key, "hosts": hosts,
                    "details": {key: result.get(key) for key in
                                ("charged", "ips", "price_checked", "currency",
                                 "released", "kept_old")
                                if result.get(key) is not None}}

        # Заказ новой машины — платная операция, а удаление идёт первым: без
        # проверки цены и баланса нехватка денег оставила бы проект без сервера.
        node_for_rebind = _node_for_ip(db, old_ip)
        if node_for_rebind is not None:
            rebound = await rebind_stale_binding(db, provider, node_for_rebind)
            if rebound:
                log.info("ротация %s: %s", provider.key, rebound)
                server_id = node_for_rebind.provider_server_id or server_id
        config = None
        load_config = getattr(provider, "server_config", None)
        if callable(load_config):
            try:
                # Копируем продукт/ОС/тариф удаляемой машины: заказ «по настройке»
                # с productId из каталога часто оказывался пустышкой.
                config = await load_config(server_id)
            except Exception as exc:  # noqa: BLE001
                log.warning("конфиг сервера %s не прочитан: %s", server_id, exc)
        preview = getattr(provider, "order_preview", None)
        quote = {}
        if callable(preview) and config:
            quote = await preview(config)
        await provider.delete_server(server_id)
        created = await provider.create_server(config) if config else await provider.create_server()
        _finish_log(db, entry, "done", "", f"recreate: {created}; quote: {quote}")
        if notify:
            _record(db, severity="ok",
                    title=f"Ротация: сервер #{server_id} пересоздан",
                    body=f"{provider.label} · новый сервер: {created}",
                    address=old_ip, provider=provider_key, server_id=str(server_id),
                    extra={"old_ip": old_ip, "created": created, "strategy": "recreate"})
        await telegram.notify(
            settings,
            f"🔄 <b>Ротация (пересоздание)</b>\n{provider.label} #{server_id} удалён\n"
            f"новый сервер: {created}\nДальше — модуль «Автонода» для развёртывания.",
        )
        return {"status": "created", "old_ip": old_ip, "provider": provider_key,
                "created": created, "next": "разверните ноду через модуль «Автонода»"}
    except Exception as exc:
        _finish_log(db, entry, "error", "", f"{type(exc).__name__}: {exc}")
        if notify:
            _record(db, severity="err",
                    title=f"Ротация не удалась: {provider.label} #{server_id}",
                    body=f"{type(exc).__name__}: {exc}",
                    address=old_ip, provider=provider_key, server_id=str(server_id),
                    extra={"old_ip": old_ip, "strategy": strategy})
        await telegram.notify(
            settings, f"⚠️ <b>Ротация не удалась</b>\n{provider.label} #{server_id}\n{exc}"
        )
        raise


# --- реакция на блокировки (по данным IP-чекера) -----------------------------
async def resolve_node_by_ip(db: Session, settings: dict, address: str) -> ServerNode | None:
    """Нода не заводилась через «Автоноду» — ищем владельца IP у провайдеров.

    Без этой привязки авто-ротация не может сменить IP: панель не знает, какой
    сервер у хостера соответствует выпавшему адресу.
    """
    from .providers.registry import REGISTRY

    for key in REGISTRY:
        provider = get_provider(key, settings)
        if not provider.configured:
            continue
        try:
            servers = await provider.list_servers()
        except Exception as exc:  # noqa: BLE001
            log.warning("%s: список серверов недоступен (%s)", key, exc)
            continue
        match = next((item for item in servers
                      if address in item.all_ips), None)
        if not match:
            continue
        # У Hostes после «замены» на сервере остаются оба IP: поиск по старому
        # адресу нашёл бы тот же сервер и наплодил дублей ServerNode.
        known = db.exec(select(ServerNode).where(
            ServerNode.provider == key,
            ServerNode.provider_server_id == match.id,
        )).first()
        if known:
            return known
        node = ServerNode(name=match.name or address, ip=address, provider=key,
                          provider_server_id=match.id, status="connected")
        db.add(node)
        db.commit()
        db.refresh(node)
        log.info("нода привязана по IP: %s → %s #%s", address, key, match.id)
        return node
    return None


async def bind_nodes(db: Session, settings: dict, addresses: list[str] | None = None) -> dict:
    """Привязка «IP → сервер у провайдера» для уже работающих нод."""
    targets = addresses or [
        node.ip for node in db.exec(select(ServerNode)).all() if node.ip
    ]
    if not targets:
        targets = list(blocked_report(db)["items_addresses"])
    bound: list[dict] = []
    missing: list[str] = []
    for address in targets:
        if not address:
            continue
        node = _node_for_ip(db, address)
        if node and node.provider and node.provider_server_id:
            continue
        node = await resolve_node_by_ip(db, settings, address)
        if node:
            bound.append({"address": address, "provider": node.provider,
                          "provider_server_id": node.provider_server_id,
                          "name": node.name})
        else:
            missing.append(address)
    return {"bound": bound, "missing": missing}


def blocked_report(db: Session) -> dict:
    """Что «сгорело» прямо сейчас — для UI и для автоматики."""
    from .checks import failing_addresses  # локальный импорт: checks зовёт нас

    threshold = settings_store.get_int(db, "ping_fail_threshold", 3)
    items = []
    for address, info in sorted(failing_addresses(db, threshold).items()):
        node = _node_for_ip(db, address)
        items.append({
            **info,
            "node_name": node.name if node else "",
            "provider": node.provider if node else "",
            "provider_server_id": node.provider_server_id if node else "",
            "rotatable": bool(node and node.provider and node.provider_server_id),
            # Свитч и стратегия — чтобы в «Диагностике» было видно, тронет ли
            # движок эту ноду и каким способом.
            "auto_rotation": policy.is_enabled(db, address),
            "strategy": (policy.strategy_for_address(db, address, node.provider)
                         if node and node.provider else ""),
        })
    return {
        "threshold": threshold,
        "auto": settings_store.get_bool(db, "rotation_auto"),
        "hosts_sync": settings_store.get_bool(db, "rotation_hosts_sync"),
        "items": items,
        "items_addresses": [item["address"] for item in items],
    }


async def link_marzban_node(db: Session, settings: dict, node: ServerNode) -> dict | None:
    """Сопоставить запись ServerNode с нодой в Marzban по её адресу.

    Ноды, развёрнутые до появления «Автоноды», лежат в базе без marzban_node_id.
    Без этой привязки пайп замены IP не может обновить Node.address, и мастер
    продолжает стучаться на старый адрес.
    """
    if not (settings.get("marzban_base_url") or "").strip() or not node.ip:
        return None
    try:
        nodes = await marzban_client(settings).list_nodes()
    except Exception as exc:  # noqa: BLE001
        log.warning("Marzban: список нод недоступен (%s)", exc)
        return None
    match = next((item for item in nodes
                  if str(item.get("address", "")).strip() == node.ip), None)
    if not match:
        return None
    node_id = match.get("id")
    if node_id is not None and node.marzban_node_id != node_id:
        node.marzban_node_id = int(node_id)
        db.add(node)
        db.commit()
        log.info("нода %s привязана к Marzban #%s", node.ip, node_id)
    return {"ip": node.ip, "marzban_node_id": node.marzban_node_id,
            "marzban_name": match.get("name", "")}


async def bind_marzban_nodes(db: Session, settings: dict) -> dict:
    """Массовое сопоставление: все ServerNode ↔ ноды Marzban по адресу."""
    if not (settings.get("marzban_base_url") or "").strip():
        return {"linked": [], "unmatched": [], "nodes": 0,
                "error": "не задан URL мастер-панели Marzban"}
    try:
        nodes = await marzban_client(settings).list_nodes()
    except Exception as exc:  # noqa: BLE001
        return {"linked": [], "unmatched": [], "nodes": 0, "error": str(exc)}

    by_ip = {str(item.get("address", "")).strip(): item for item in nodes}
    linked: list[dict] = []
    unmatched: list[str] = []
    for node in db.exec(select(ServerNode)).all():
        match = by_ip.get(node.ip)
        if not match:
            unmatched.append(node.ip)
            continue
        node_id = match.get("id")
        if node_id is not None and node.marzban_node_id != node_id:
            node.marzban_node_id = int(node_id)
            db.add(node)
            db.commit()
        linked.append({"ip": node.ip, "marzban_node_id": node.marzban_node_id,
                       "marzban_name": match.get("name", "")})
    return {"linked": linked, "unmatched": unmatched, "nodes": len(nodes)}


async def repair_hosts(db: Session, settings: dict) -> dict:
    """Ремонт подписки: хосты, застрявшие на старых IP после прошлых ротаций."""
    live_ips = {node.ip for node in db.exec(select(ServerNode)).all() if node.ip}
    pairs: dict[str, str] = {}
    for row in db.exec(select(RotationLog).where(RotationLog.status == "done")).all():
        if row.old_ip and row.new_ip and row.new_ip in live_ips:
            pairs[row.old_ip] = row.new_ip
    if not pairs:
        return {"updated": [], "pairs": {}}

    client = marzban_client(settings)
    updated: list[str] = []
    for old_ip, new_ip in pairs.items():
        try:
            updated.extend(await client.sync_hosts_address(old_ip, new_ip))
        except Exception as exc:  # noqa: BLE001
            raise ProviderError(f"Marzban: {exc}") from exc
    return {"updated": updated, "pairs": pairs}


def _record_block(db: Session, address: str, fails: int, detail: str,
                  node: ServerNode | None) -> None:
    """Предупреждение «IP выпал» с причиной: сколько провалов и что видят контуры."""
    snapshot = notifications.diagnose(db, address)
    reason = notifications.reason_summary(snapshot)
    lines = [f"{fails} прогонов подряд без ответа"]
    if reason:
        lines.append(f"Детали: {reason}")
    if node and node.provider:
        lines.append(f"Нода: {node.name or address} · {node.provider} "
                     f"#{node.provider_server_id}")
    elif node is None:
        lines.append("Ноды нет в «Автоноде» — авто-ротация невозможна, нужна ручная")
    notifications.record_safe(
        kind="block",
        severity="warn",
        title=f"IP выпал: {address}",
        body="\n".join(lines),
        details={"причина": reason, "fails": fails, "detail": detail,
                 "diagnostics": snapshot},
        address=address,
        provider=node.provider if node else "",
        provider_server_id=node.provider_server_id if node else "",
    )


async def handle_blocks(db: Session, settings: dict) -> dict:
    """Серия провалов IP → уведомление, а в авторежиме — смена IP.

    Решение принимают два триггера: туннель из панели (чекер) и контуры РФ
    (Москва/СПб). Порядок проверок перед ротацией важен:

      1. свитч ноды — выключенную ноду движок не трогает;
      2. контрольный замер — если эталон из тех же узлов РФ тоже не отвечает,
         глушат сеть (белые списки), а не IP, и менять адрес бессмысленно;
      3. подтверждение из РФ — провал туннеля без него ждёт оператора.

    Каждое решение (включая пропуск) пишется в статистику авторотации.
    """
    from .checks import failing_addresses, mark_verdict

    threshold = settings_store.get_int(db, "ping_fail_threshold", 3)
    rf_threshold = settings_store.get_int(db, "rf_probe_block_threshold", 2)
    rf_on = settings_store.get_bool(db, "rf_probe_enabled")
    failing = failing_addresses(db, threshold)
    rf_failing = rfprobe.failing_series(db, rf_threshold) if rf_on else {}
    if not failing and not rf_failing:
        return {"blocked": 0, "rotated": [], "alerted": [], "skipped": []}

    auto = settings_store.get_bool(db, "rotation_auto")
    require_rf = settings_store.get_bool(db, "rotation_require_rf")
    already = _recent_alerts(db)
    rotated: list[dict] = []
    alerted: list[str] = []
    skipped: list[dict] = []
    blackout_hits: list[str] = []

    # Один контрольный замер на прогон (из кэша, если он молод): квота
    # источников тратится только когда триггер уже сработал.
    canary = await rfprobe.canary_refresh(db, settings)
    blackout = bool(canary and canary.get("status") == "down")
    canary_name = str((canary or {}).get("status") or "")

    for address in sorted(set(failing) | set(rf_failing)):
        info = failing.get(address) or {}
        rf = rf_failing.get(address) or {}
        fails = int(info.get("fails") or 0)
        rf_fails = int(rf.get("rf_fails") or 0)
        verdict = str(rf.get("verdict") or "")
        detail = str(info.get("detail") or rf.get("detail") or "без деталей")[:160]
        trigger = "checker" if info else "rf"
        seen = address in already

        node = _node_for_ip(db, address)
        if not (node and node.provider and node.provider_server_id) and not seen:
            # Первый раз видим этот IP выпавшим — пробуем опознать сервер у хостера
            # (ноды, развёрнутые до появления «Автоноды», в базе отсутствуют).
            node = await resolve_node_by_ip(db, settings, address) or node

        if not (node and node.provider and node.provider_server_id):
            skipped.append({"address": address,
                            "reason": "нода не найдена в «Автоноде» — менять IP нечем"})
            policy.record(db, address=address, status="skipped", reason="no_provider",
                          trigger=trigger, detail=detail, verdict=verdict,
                          canary=canary_name, fails=fails, rf_fails=rf_fails)
            if not seen:
                alerted.append(address)
                _record_block(db, address, fails or rf_fails, detail, None)
                await telegram.notify(
                    settings,
                    f"⚠️ <b>IP выпал</b>\n{address} — {fails or rf_fails} прогонов подряд\n"
                    f"{detail}\nНоды нет в «Автоноде»: ротация только вручную.",
                )
            continue

        base = dict(address=address, provider=node.provider,
                    provider_server_id=str(node.provider_server_id),
                    strategy=policy.strategy_for_address(db, address, node.provider),
                    trigger=trigger, detail=detail, verdict=verdict,
                    canary=canary_name, fails=fails, rf_fails=rf_fails)

        # 1. Свитч ноды: снятую с авторотации машину движок не трогает.
        if not policy.is_enabled(db, address):
            skipped.append({"address": address, "reason": "нода снята с авторотации"})
            policy.record(db, status="skipped", reason="auto_off", **base)
            if not seen:
                alerted.append(address)
                notifications.record_safe(
                    kind="block", severity="info",
                    title=f"Ротация пропущена: {address}",
                    body="\n".join([
                        f"{fails or rf_fails} прогонов без ответа, но нода снята "
                        "с авторотации — IP не меняем.",
                        f"Нода: {node.name or address} · {node.provider} "
                        f"#{node.provider_server_id}",
                        "Включить обратно: свитч в карточке ноды («IP-чекер»).",
                    ]),
                    details={"reason": "auto_off", "fails": fails,
                             "rf_fails": rf_fails, "verdict": verdict},
                    address=address, provider=node.provider,
                    provider_server_id=str(node.provider_server_id),
                )
            continue

        # 2. Контрольный замер: сеть/белые списки лежат целиком — это не IP.
        if blackout:
            blackout_hits.append(address)
            policy.record(db, status="skipped", reason="local_blackout", **base)
            continue

        # 3. Ротация по провалу туннеля требует подтверждения из РФ: иначе
        # белые списки в Москве/СПб выглядели бы как мёртвая нода.
        if (require_rf and rf_on and trigger == "checker" and not rf
                and verdict not in {"down", "suspected_block", "local_blackout"}):
            skipped.append({"address": address, "reason": "нет подтверждения из РФ"})
            policy.record(db, status="skipped", reason="rf_unconfirmed", **base)
            if not seen:
                alerted.append(address)
                notifications.record_safe(
                    kind="block", severity="warn",
                    title=f"Ротация на паузе: {address}",
                    body="\n".join([
                        f"{fails} прогонов туннеля без ответа, но контуры РФ "
                        "блокировку не подтвердили — ждём следующий замер.",
                        "Порог РФ: «Настройки → Детекция РФ → Провалов подряд до ротации».",
                        "Ротировать вручную можно кнопкой «Заменить» в «IP-чекере».",
                    ]),
                    details={"reason": "rf_unconfirmed", "fails": fails,
                             "verdict": verdict, "canary": canary},
                    address=address, provider=node.provider,
                    provider_server_id=str(node.provider_server_id),
                )
            continue

        if not auto:
            skipped.append({"address": address, "reason": "авторежим выключен"})
            policy.record(db, status="skipped", reason="auto_mode_off", **base)
            if not seen:
                alerted.append(address)
                _record_block(db, address, fails or rf_fails, detail, node)
                await telegram.notify(
                    settings,
                    f"⚠️ <b>IP выпал</b>\n{address} — {fails or rf_fails} прогонов подряд\n"
                    f"{detail}\n{node.name} ({node.provider} #{node.provider_server_id})\n"
                    "Авторежим выключен — смена IP ждёт подтверждения.",
                )
            continue

        started = time.time()
        try:
            result = await execute(node.provider, node.provider_server_id, db, settings,
                                   base["strategy"])
            mark_verdict(db, address, "blocked_by_rkn",
                         f"авторотация: {fails or rf_fails} провалов")
            rotated.append({"address": address, **result})
            policy.record(
                db,
                status="rotated",
                reason="rf_block" if trigger == "rf" else "checker_fails",
                duration_ms=int((time.time() - started) * 1000), **base)
        except ProviderError as exc:
            skipped.append({"address": address, "reason": str(exc)})
            policy.record(db, status="error", reason="guard",
                          duration_ms=int((time.time() - started) * 1000),
                          **{**base, "detail": str(exc)})
            if not seen:
                alerted.append(address)
                _record(db, severity="err",
                        title=f"Ротация не выполнена: {address}",
                        body=f"{fails or rf_fails} провалов подряд · {exc}",
                        address=address, provider=node.provider,
                        server_id=str(node.provider_server_id),
                        extra={"fails": fails, "detail": detail})
                await telegram.notify(
                    settings, f"⚠️ <b>Ротация не выполнена</b>\n{address}\n{exc}"
                )
        except Exception as exc:  # noqa: BLE001
            log.exception("ротация %s не удалась", address)
            skipped.append({"address": address, "reason": f"{type(exc).__name__}: {exc}"})
            policy.record(db, status="error", reason="error",
                          duration_ms=int((time.time() - started) * 1000),
                          **{**base, "detail": f"{type(exc).__name__}: {exc}"})
            if not seen:
                alerted.append(address)
                _record(db, severity="err",
                        title=f"Ротация упала: {address}",
                        body=f"{type(exc).__name__}: {exc}",
                        address=address, provider=node.provider,
                        server_id=str(node.provider_server_id),
                        extra={"fails": fails, "detail": detail})

    # Белые списки — одно сводное событие на прогон: иначе при глушении сети
    # в ленте появляется по строке на каждый адрес.
    if blackout_hits:
        notifications.record_safe(
            kind="block", severity="warn",
            title=f"Похоже на белые списки: {len(blackout_hits)} IP без ротации",
            body="\n".join([
                f"Контрольный замер {canary.get('target')}: не отвечает "
                f"({canary.get('ok')}/{canary.get('total')}) — сеть глушат локально.",
                f"Адреса: {', '.join(blackout_hits[:6])}"
                + (" …" if len(blackout_hits) > 6 else ""),
                "Ротация отменена: смена IP не вернёт доступ, пока фильтр включён.",
                "Если это ошибка — выключите «Детекция РФ → Контрольный замер».",
            ]),
            details={"canary": canary, "addresses": blackout_hits},
        )
        await telegram.notify(
            settings,
            f"🛡 <b>Похоже на белые списки</b>\nэталон {canary.get('target')} "
            f"недоступен из РФ ({canary.get('ok')}/{canary.get('total')})\n"
            f"без ротации: {len(blackout_hits)} IP",
        )

    _remember_alerts(db, alerted)
    log.info("блокировки: %s выпало, РФ %s, ротаций %s, уведомлений %s, белый список %s",
             len(failing), len(rf_failing), len(rotated), len(alerted),
             len(blackout_hits))
    return {"blocked": len(set(failing) | set(rf_failing)), "rotated": rotated,
            "alerted": alerted, "skipped": skipped,
            "canary": canary, "blackout": blackout_hits}

