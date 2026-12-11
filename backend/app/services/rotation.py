"""Движок авторотации: change_ip (дешево) или recreate (удалить + купить новую)."""
from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import datetime, timedelta

from sqlmodel import Session, select

from ..models import RotationLog, RotationTarget, ServerNode, Setting, utcnow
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



def _guard(db: Session, settings: dict, provider: str, server_id: str,
           manual: bool = False) -> None:
    """Страховка перед сменой IP: cooldown на сервер. `0` = выключено.

    Дневного лимита ротаций нет: он считал все замены за сутки и после серии
    ручных работ запрещал починку ноды до полуночи (прод 10.12: «замены 9/3»).
    От «пайпа, ушедшего в цикл» защищают cooldown, `REORDER_GUARD` и строгий
    гейт детекции РФ (ротация только по свежей красной серии текущего IP).

    `manual=True` — запуск человеком (кнопка «Заменить»): cooldown его не
    блокирует, это ограничение автоматики. От случайного дубля ручную замену
    защищает `replace.running(address)`.
    """
    if manual:
        return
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
    """Живая нода по адресу, а не первая попавшаяся запись.

    На один IP в базе бывает несколько строк: нормальная (с хостером и id
    сервиса) и фантом от «Автоноды» — `node-<ip>` без провайдера, часто уже
    `removed`. `first()` брал фантом, и движок отвечал «нода не найдена —
    менять IP нечем», хотя машина жива (прод 10.12: pl1 31.58.235.212 —
    вторая запись #41 без хостера перекрывала #47).
    """
    if not ip:
        return None
    rows = db.exec(select(ServerNode).where(ServerNode.ip == ip)).all()
    if not rows:
        return None

    def rank(node: ServerNode) -> tuple:
        return (
            (node.status or "") == "removed",
            not (node.provider and node.provider_server_id),
            (node.status or "") != "connected",
            node.id or 0,
        )

    return sorted(rows, key=rank)[0]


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
    """Что помешает запустить **автоматическую** ротацию прямо сейчас.

    `_guard` бросает ошибку на шаге «смена IP» — это уже пятый этап пайпа:
    оператор видит зелёные «адрес/нода/домен», а потом красное «cooldown».
    Поэтому то же правило считаем заранее и отдаём в UI, чтобы было видно
    состояние авторежима.

    Дневного лимита ротаций нет: он блокировал починку нод после серии
    ручных замен. Ручная кнопка «Заменить» не блокируется и cooldown'ом
    (`rotation.execute(manual=True)`), поэтому UI показывает предупреждение,
    а не запрещает запуск.
    """
    cooldown = settings_store.get_int(db, "rotation_cooldown_hours", 6)
    now = utcnow()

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
        # Ручная замена не блокируется cooldown'ом: это ограничение авторежима.
        "manual_allowed": True,
        "cooldown_hours": cooldown,
        "servers": servers,
    }


def _is_capacity_limit(text: str) -> bool:
    """Отказ из-за занятой ёмкости аккаунта — лечится ожиданием.

    Aeza отвечает по-разному: `Service limit exceeded` (5/5 сервисов),
    `shared-vds: available 0` (нет свободных машин в пуле), нехватка IPv4.
    Все они проходят через `_describe_http` и содержат «лимит»/`limit`.
    А вот дневной лимит смен IP (`Account.configuration.ip.daily`) повтором не
    лечится — счётчик суточный, поэтому такие ошибки не ретраим.
    """
    low = (text or "").lower()
    if any(stop in low for stop in ("смен ip", "configuration.ip", "ip.daily")):
        return False
    return any(marker in low for marker in
               ("лимит", "limit", "available 0", "resources", "ресурс"))


def _created_service(created: dict | None) -> tuple[str, str]:
    """id и IP новой машины из ответа провайдера на заказ.

    Hostes отвечает `{"service": {"id", "ip"}}`, Aeza — вложенным ответом
    `/services/orders`. Без этого id пересозданная машина оставалась «ничьей»:
    нода продолжала смотреть на удалённый сервер, и следующий прогон падал с
    «сервер уже удалён» (прод 10.12, de1/pl1).
    """
    if not isinstance(created, dict):
        return "", ""
    holders: list[dict] = []

    def push(value) -> None:
        if isinstance(value, dict) and value not in holders:
            holders.append(value)

    push(created.get("service"))
    push(created)
    response = created.get("response")
    push(response)
    if isinstance(response, dict):
        push(response.get("data"))
        items = response.get("items") or response.get("services") or []
        if isinstance(items, list) and items:
            push(items[0])
    for holder in holders:
        new_id = str(holder.get("id") or holder.get("serviceId") or "").strip()
        new_ip = str(holder.get("ip") or holder.get("ipv4") or "").strip()
        if new_id:
            return new_id, new_ip
    return "", ""


def _node_by_server_id(db: Session, provider_key: str, server_id: str) -> ServerNode | None:
    return db.exec(select(ServerNode).where(
        ServerNode.provider == provider_key,
        ServerNode.provider_server_id == str(server_id))).first()


# Окно защиты от двойной покупки: если заказ уже прошёл, а провайдер не вернул
# id новой машины, нода остаётся на старом sid. Без этого окна следующий тик
# (10 минут) купил бы ещё одну машину.
REORDER_GUARD = timedelta(hours=2)


def _recent_recreate(db: Session, provider_key: str, server_id: str) -> RotationLog | None:
    cutoff = utcnow() - REORDER_GUARD
    rows = db.exec(select(RotationLog).where(
        RotationLog.provider == provider_key,
        RotationLog.provider_server_id == str(server_id),
        RotationLog.strategy == "recreate",
        RotationLog.status == "done")).all()
    return next((row for row in rows
                 if row.created_at and row.created_at >= cutoff), None)


async def _relink_after_recreate(db: Session, settings: dict, provider, old_server_id: str,
                                 old_ip: str, new_id: str, new_ip: str) -> dict:
    """Перевесить ноду на новую машину: ServerNode, свитчи, Marzban, DNS.

    Пересоздание — это новый сервер, а не новый адрес у старого. Пока привязки
    не переписаны, панель продолжала считать ноду мёртвой и каждый прогон
    пыталась «пересоздать» уже удалённый сервер.
    """
    report: dict = {"new_id": new_id, "new_ip": new_ip, "node": "",
                    "targets": 0, "marzban": "", "dns": []}
    if db is None:  # ручной вызов без базы (тесты/CLI) — нечего перевязывать
        return report
    node = _node_by_server_id(db, provider.key, old_server_id)
    # По удалённому серверу IP из списка не приходит (`current is None`) — берём
    # адрес ноды, иначе DNS, хосты Marzban и свитч по IP остались бы на мёртвой
    # машине.
    old_ip = (old_ip or "").strip() or (str(node.ip or "").strip() if node else "")
    if node is not None:
        if new_id:
            node.provider_server_id = str(new_id)
        if new_ip:
            node.ip = new_ip
        node.status = "deploying"
        node.updated_at = utcnow()
        db.add(node)
        db.commit()
        db.refresh(node)
        report["node"] = node.name or ""

    rows = db.exec(select(RotationTarget).where(
        RotationTarget.provider_server_id == str(old_server_id))).all()
    for row in rows:
        if new_id:
            row.provider_server_id = str(new_id)
            row.provider = row.provider or provider.key
            row.updated_at = utcnow()
            db.add(row)
            report["targets"] += 1
    if old_ip and new_ip and old_ip != new_ip:
        legacy = db.get(RotationTarget, old_ip)
        if legacy is not None:
            fresh = db.get(RotationTarget, new_ip)
            if fresh is None:
                fresh = RotationTarget(address=new_ip,
                                       auto_rotation=legacy.auto_rotation,
                                       strategy=legacy.strategy or "",
                                       provider=legacy.provider or provider.key,
                                       provider_server_id=str(new_id or ""),
                                       note=legacy.note or "")
                db.add(fresh)
            else:
                fresh.provider_server_id = str(new_id or fresh.provider_server_id)
            db.delete(legacy)
            report["targets"] += 1
    db.commit()

    # Marzban: адрес ноды и хосты указывали на удалённую машину.
    if node is not None and node.marzban_node_id and new_ip:
        try:
            client = marzban_client(settings)
            await client.update_node(node.marzban_node_id, address=new_ip)
            try:
                await client.reattach(node.marzban_node_id)
                report["marzban"] = "reattached"
            except Exception as exc:  # noqa: BLE001
                report["marzban"] = f"адрес обновлён, reattach: {exc}"
            if settings_store.get_bool(db, "rotation_hosts_sync") and old_ip:
                try:
                    hosts = await client.sync_hosts_address(old_ip, new_ip)
                    report["marzban"] += f", хостов {len(hosts)}"
                except Exception as exc:  # noqa: BLE001
                    log.warning("хосты Marzban не перевешены: %s", exc)
        except Exception as exc:  # noqa: BLE001
            log.warning("нода Marzban не перевешена на %s: %s", new_ip, exc)
            report["marzban"] = f"ошибка: {exc}"

    # DNS: домен из подписки должен указывать на новую машину.
    if old_ip and new_ip and old_ip != new_ip:
        from . import dns  # локально: модуль нужен только на этом шаге
        resolver = dns.dns_client(settings)
        if resolver.configured:
            try:
                for name in await resolver.names_for_ip(old_ip):
                    try:
                        await resolver.upsert(name, new_ip)
                        report["dns"].append(name)
                    except Exception as exc:  # noqa: BLE001
                        log.warning("DNS %s не перевешен на %s: %s", name, new_ip, exc)
            except Exception as exc:  # noqa: BLE001
                log.warning("DNS: список записей для %s недоступен: %s", old_ip, exc)
    return report


async def _replace_missing(db: Session, settings: dict, provider, server_id: str,
                           old_ip: str) -> dict:
    """Сервер удалён, а замены нет: привязать уже заказанную или купить новую.

    Раньше здесь была ошибка «пересоздавать нечего, нужен ручной заказ»: движок
    останавливался и ждал оператора. Для отказоустойчивости панель закрывает
    дыру сама — но без дублей заказов, поэтому сначала ищет готовую машину с
    тем же именем, которая ещё ни к какой ноде не привязана.
    """
    node = _node_by_server_id(db, provider.key, server_id) if db is not None else None
    name = (node.name or "").strip() if node else ""
    servers = await provider.list_servers()
    if str(server_id) in {str(item.id) for item in servers}:
        raise ProviderError(
            f"{provider.label}: сервер #{server_id} снова в списке аккаунта — "
            f"повторите ротацию")
    bound = {str(item.provider_server_id)
             for item in (db.exec(select(ServerNode)).all() if db is not None else [])
             if item.provider == provider.key and item.provider_server_id}
    spare = next((item for item in servers
                  if name and str(item.name or "").strip().lower() == name.lower()
                  and str(item.id) not in bound), None)
    if spare is not None:
        link = await _relink_after_recreate(db, settings, provider, server_id, old_ip,
                                           str(spare.id), str(spare.ip or ""))
        log.info("%s: сервер #%s уже заказан заново (%s, %s) — привязал без заказа",
                 provider.key, server_id, spare.id, spare.ip)
        return {"status": "relinked", "old_ip": old_ip, "provider": provider.key,
                "new_ip": spare.ip, "new_id": str(spare.id),
                "created": {"service": {"id": spare.id, "ip": spare.ip}},
                "link": link, "next": "разверните ноду через модуль «Автонода»"}

    if not getattr(provider, "order_without_config", False):
        raise ProviderError(
            f"{provider.label}: сервер #{server_id} уже удалён, конфигурацию для "
            f"повторного заказа прочитать негде — нужен ручной заказ")
    recent = _recent_recreate(db, provider.key, server_id)
    if recent is not None:
        raise ProviderError(
            f"{provider.label}: сервер #{server_id} уже заказан заново "
            f"({recent.created_at:%d.%m %H:%M} UTC), но провайдер не вернул id/IP — "
            f"привязку сделать нечем. Повторный заказ не делаю "
            f"(защита {int(REORDER_GUARD.total_seconds() // 3600)} ч)")
    config = {"name": name} if name else None
    created = await _order_with_limit_retry(provider, config)
    new_id, new_ip = _created_service(created)
    link = await _relink_after_recreate(db, settings, provider, server_id, old_ip,
                                       new_id, new_ip)
    log.info("%s: сервер #%s удалён — заказан новый #%s (%s)",
             provider.key, server_id, new_id or "?", new_ip or "ip ещё не выдан")
    return {"status": "created", "old_ip": old_ip, "provider": provider.key,
            "new_ip": new_ip, "new_id": new_id, "created": created, "link": link,
            "next": "разверните ноду через модуль «Автонода»"}


async def _order_with_limit_retry(provider, config: dict | None, attempts: int = 30,
                                  pause: float = 20.0) -> dict:
    """Заказ новой машины после удаления — с ожиданием свободного места.

    Провайдер (Aeza) считает удалённый сервис в квоте, пока его карточка не
    исчезнет из аккаунта, поэтому заказ сразу после `delete_server` падает с
    `Service limit exceeded`. Нода в этот момент уже без машины, откатиться
    некуда — поэтому не хороним её, а ждём освобождения слота и повторяем
    (на проде слот освободился через ~4 минуты). Остальные ошибки (баланс,
    валидация заказа, дневной лимит смен IP) не ретраятся: они не исчезнут.
    """
    order = provider.create_server
    last: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            return await order(config) if config else await order()
        except ProviderError as exc:
            if not _is_capacity_limit(str(exc)):
                raise
            last = exc
            log.warning("заказ %s: %s — попытка %s/%s, пауза %.0f с",
                        provider.key, exc, attempt, attempts, pause)
            if attempt < attempts:
                await asyncio.sleep(pause)
    raise ProviderError(
        f"{provider.key}: заказ не прошёл — лимит провайдера не освободился за "
        f"{int(attempts * pause / 60)} мин ({last}). Сервер удалён, нужен ручной заказ"
    )


async def execute(provider_key: str, server_id: str, db: Session, settings: dict,
                  strategy: str | None = None, notify: bool = True,
                  manual: bool = False) -> dict:
    """Смена IP / пересоздание сервера напрямую, без пайпа шагов.

    Используется только ручным API (`POST /rotation/execute`) и служебными
    вызовами: авто-ротация теперь запускает тот же пайп, что кнопка
    «Заменить» (`replace.start`), — с установкой ноды, Marzban и DNS.

    `manual=True` — запуск человеком: cooldown сервера не проверяется, это
    страховка автоматики.
    """
    provider = get_provider(provider_key, settings)
    # Стратегию определяет провайдер: Aeza и Hostes не меняют адрес живой
    # машине (recreate), Timeweb меняет floating IPv4 (change_ip). Настройка
    # «Стратегия ротации» работает как ручной форс для всех сразу.
    if not strategy:
        strategy = policy.provider_strategy(db, provider_key)
    if not provider.configured:
        raise ProviderError(f"{provider.label}: не задан API-ключ")
    _guard(db, settings, provider_key, server_id, manual=manual)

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
                                 "released", "kept_old", "guest_applied",
                                 "api_only", "note")
                                if result.get(key) is not None}}

        # Заказ новой машины — платная операция, а удаление идёт первым: без
        # проверки цены и баланса нехватка денег оставила бы проект без сервера.
        if current is None:
            # Провайдер уже не показывает сервис в списке. Если карточка лежит
            # в `deleted` (Aeza держит её после удаления), пересоздавать нечего:
            # иначе каждый тик авторотации упирался в «сервер в недопустимом
            # статусе» и слал ошибку, хотя машины давно нет.
            details = getattr(provider, "server_details", None)
            card = {}
            if callable(details):
                try:
                    card = await details(server_id) or {}
                except Exception as exc:  # noqa: BLE001
                    log.warning("карточка %s/%s не прочитана: %s",
                                provider_key, server_id, exc)
            if str(card.get("status") or "").lower() in {"deleted", "destroyed"}:
                # Машины нет, но нода жива: закрываем дыру сами — привязываем
                # уже заказанную замену или покупаем новую (Hostes умеет
                # заказывать из настроек почасовки). Раньше здесь была ошибка
                # «пересоздавать нечего», и каждая нода ждала оператора.
                missing = await _replace_missing(db, settings, provider, server_id, old_ip)
                _finish_log(db, entry, "done", str(missing.get("new_ip") or ""),
                            f"missing: {missing}")
                if notify:
                    _record(db, severity="ok",
                            title=f"Ротация: сервер #{server_id} пересоздан",
                            body=f"{provider.label} · новый сервер: "
                                 f"{missing.get('new_id') or '?'} "
                                 f"({missing.get('new_ip') or 'ip ещё не выдан'})",
                            address=old_ip, provider=provider_key,
                            server_id=str(server_id),
                            extra={"old_ip": old_ip, "strategy": "recreate",
                                   "new_id": missing.get("new_id"),
                                   "link": missing.get("link")})
                await telegram.notify(
                    settings,
                    f"🔄 <b>Ротация (пересоздание)</b>\n{provider.label} #{server_id}\n"
                    f"новый сервер: {missing.get('new_id') or '?'} "
                    f"({missing.get('new_ip') or 'ip ещё не выдан'})\n"
                    "Дальше — модуль «Автонода» для развёртывания."
                )
                return missing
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
        # Удаление необратимо: если не знаем, что заказывать вместо машины,
        # лучше отменить ротацию, чем остаться без сервера (прод 10.12: nl1
        # удалили, а заказ ушёл пустышкой `aeza_order_payload`).
        if callable(load_config) and not config:
            raise ProviderError(
                f"{provider.label}: не удалось прочитать конфигурацию #{server_id} "
                f"для повторного заказа. Сервер не удалён, ротация отменена"
            )
        await provider.delete_server(server_id)

        # Место в лимите провайдера освобождается не мгновенно: у Aeza карточка
        # удалённого сервиса ещё числится в квоте (5/5 у Shared), и заказ сразу
        # после удаления падает с `Service limit exceeded` — а машины уже нет.
        # Прод 10.12: так остался без сервера nl1 (#2090217), деньги не списались,
        # но нода умерла. Ждём исчезновения сервиса и повторяем заказ.
        gone = getattr(provider, "wait_gone", None)
        if callable(gone):
            try:
                if not await gone(server_id):
                    log.warning("сервис %s не исчез из аккаунта %s за отведённое время",
                                server_id, provider_key)
            except Exception as exc:  # noqa: BLE001
                log.warning("ожидание удаления %s: %s", server_id, exc)
        created = await _order_with_limit_retry(provider, config)
        new_id, new_ip = _created_service(created)
        link = await _relink_after_recreate(db, settings, provider, server_id, old_ip,
                                           new_id, new_ip)
        _finish_log(db, entry, "done", new_ip,
                    f"recreate: {created}; quote: {quote}; new_id: {new_id}; link: {link}")
        if notify:
            _record(db, severity="ok",
                    title=f"Ротация: сервер #{server_id} пересоздан",
                    body=f"{provider.label} · новый сервер: {new_id or created} "
                         f"({new_ip or 'ip ещё не выдан'})",
                    address=old_ip, provider=provider_key, server_id=str(server_id),
                    extra={"old_ip": old_ip, "created": created, "strategy": "recreate",
                           "new_id": new_id, "new_ip": new_ip, "link": link})
        await telegram.notify(
            settings,
            f"🔄 <b>Ротация (пересоздание)</b>\n{provider.label} #{server_id} удалён\n"
            f"новый сервер: {new_id or '?'} ({new_ip or 'ip ещё не выдан'})\n"
            "Дальше — модуль «Автонода» для развёртывания.",
        )
        return {"status": "created", "old_ip": old_ip, "provider": provider_key,
                "created": created, "new_id": new_id, "new_ip": new_ip,
                "link": link, "next": "разверните ноду через модуль «Автонода»"}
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
        # Запись могла появиться без привязки (ноду завели вручную или она
        # потеряла провайдера): дозаполняем её, иначе на каждый поиск плодится
        # дубль ServerNode, а пайп замены видит «provider пуст».
        orphan = db.exec(select(ServerNode).where(
            ServerNode.ip == address)).first()
        if orphan is not None and not orphan.provider:
            orphan.provider = key
            orphan.provider_server_id = match.id
            orphan.name = orphan.name or match.name or address
            db.add(orphan)
            db.commit()
            db.refresh(orphan)
            log.info("нода %s привязана к %s #%s (запись дозаполнена)",
                     address, key, match.id)
            return orphan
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
            "auto_rotation": policy.is_enabled(db, address, node),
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


async def _handle_blocks(db: Session, settings: dict) -> dict:
    """Серия провалов IP → уведомление, а в авторежиме — полный цикл замены.

    Решение принимают два триггера: туннель из панели (чекер) и контуры РФ
    (Москва/СПб). Порядок проверок перед ротацией важен:

      1. свитч ноды — выключенную ноду движок не трогает;
      2. контрольный замер — если эталон из тех же узлов РФ тоже не отвечает,
         глушат сеть (белые списки), а не IP, и менять адрес бессмысленно;
      3. подтверждение из РФ — провал туннеля без него ждёт оператора;
      4. лимит одновременных замен и cooldown сервера — страховки авторежима.

    Дальше запускается ТОТ ЖЕ пайп, что у кнопки «Заменить» (`replace.start`):
    удаление → заказ → ожидание машины → установка ноды → Marzban → DNS.
    Пайпы не ждут друг друга: блокировки одной группы локаций ротируются
    параллельно (до `replace_parallel_limit`), а шаги видны в UI.

    Каждое решение (включая пропуск) пишется в статистику авторотации.
    """
    from .checks import failing_addresses, mark_verdict

    threshold = settings_store.get_int(db, "ping_fail_threshold", 3)
    rf_threshold = settings_store.get_int(db, "rf_probe_block_threshold", 2)
    rf_min_nodes = max(1, settings_store.get_int(db, "rf_probe_min_nodes", 2))
    rf_on = settings_store.get_bool(db, "rf_probe_enabled")
    failing = failing_addresses(db, threshold)
    rf_failing = rfprobe.failing_series(db, rf_threshold) if rf_on else {}
    if not failing and not rf_failing:
        return {"blocked": 0, "rotated": [], "alerted": [], "skipped": []}

    auto = settings_store.get_bool(db, "rotation_auto")
    already = _recent_alerts(db)
    rotated: list[dict] = []
    rotated_servers: set[str] = set()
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
        if node is None:
            # Адрес прогона — обычно домен подписки (`nl1.bastrvpn.site`), а в
            # «Автоноде» нода хранится по IP: без резолва движок не находил
            # машину и писал «менять IP нечем», хотя сервер есть у хостера.
            node = _node_for_ip(db, policy.resolve_host(address))
        if not (node and node.provider and node.provider_server_id):
            # Первый раз видим этот IP выпавшим — пробуем опознать сервер у хостера
            # (ноды, развёрнутые до появления «Автоноды», в базе отсутствуют).
            # Именно IP, иначе перебор провайдеров сравнивал бы домен с их IP.
            lookup = (node.ip if node and node.ip else policy.resolve_host(address)) or address
            node = await resolve_node_by_ip(db, settings, lookup) or node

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

        # Один сервер = несколько адресов: домен подписки (`de1.bastrvpn.site`) и
        # его IP в целях авторотации. Без защёлки прогон по четырём адресам
        # пересоздавал машину дважды: второй заход уже после удаления падал с
        # «сервер уже удалён — пересоздавать нечего» и слал ложное «Ротация не
        # выполнена» (прод 10.12, de1/pl1). Второй адрес того же сервера в этом
        # прогоне только фиксируем в статистике.
        server_key = f"{node.provider}:{node.provider_server_id}"
        if server_key in rotated_servers:
            skipped.append({"address": address,
                            "reason": "сервер уже ротирован в этом прогоне"})
            policy.record(db, status="skipped", reason="same_server", **base)
            continue
        rotated_servers.add(server_key)

        # 0. Ноды уже нет в Marzban: клиентов на ней нет, менять ей адрес
        # бессмысленно — только деньги на пересоздание. Без этого фильтра
        # движок каждые 10 минут «ротировал» мёртвую ноду и упирался в лимит
        # провайдера (на проде — Aeza, 5 сервисов: `Service limit exceeded`).
        if (node.status or "") == "removed":
            skipped.append({"address": address,
                            "reason": "нода удалена из Marzban — ротация не нужна"})
            policy.record(db, status="skipped", reason="orphan", **base)
            continue

        # 1. Свитч ноды: снятую с авторотации машину движок не трогает.
        # Проверяем по всем именам ноды (домен, IP, имя у провайдера): свитч,
        # снятый на домене, обязан выключать и ротацию по IP — иначе движок
        # удаляет машину, хотя в UI нода «выключена».
        if not policy.is_enabled(db, address, node):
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

        # 3. Ротация разрешена только при подтверждении из РФ по ТЕКУЩЕМУ IP.
        # Прод 10.12: после ручной смены адреса de1 движок удалил только что
        # купленную машину — серия провалов относилась к прежнему IP, а новая
        # машина ещё не была развёрнута. Без свежего красного замера узлов РФ
        # покупки быть не должно: нет уверенности — нет ротации.
        if not rf_on:
            skipped.append({"address": address,
                            "reason": "детекция РФ выключена — блокировку не подтвердить"})
            policy.record(db, status="skipped", reason="rf_disabled", **base)
            if not seen:
                alerted.append(address)
                notifications.record_safe(
                    kind="block", severity="warn",
                    title=f"Ротация на паузе: {address}",
                    body="\n".join([
                        "Детекция РФ выключена, поэтому подтвердить блокировку IP нечем.",
                        "Включите «Детекция РФ» или меняйте IP вручную кнопкой «Заменить».",
                    ]),
                    details={"reason": "rf_disabled", "fails": fails},
                    address=address, provider=node.provider,
                    provider_server_id=str(node.provider_server_id),
                )
            continue
        if not rf:
            skipped.append({"address": address, "reason": "нет свежей красной серии из РФ"})
            policy.record(db, status="skipped", reason="rf_unconfirmed", **base)
            if not seen:
                alerted.append(address)
                notifications.record_safe(
                    kind="block", severity="warn",
                    title=f"Ротация на паузе: {address}",
                    body="\n".join([
                        f"{fails} прогонов туннеля без ответа, но замеры РФ блокировку "
                        "не подтвердили — ждём следующий замер.",
                        "Нужна свежая серия провалов по текущему IP "
                        "(«Настройки → Детекция РФ»).",
                    ]),
                    details={"reason": "rf_unconfirmed", "fails": fails,
                             "verdict": verdict, "canary": canary},
                    address=address, provider=node.provider,
                    provider_server_id=str(node.provider_server_id),
                )
            continue
        if verdict and verdict not in {"down", "suspected_block"}:
            skipped.append({"address": address,
                            "reason": f"из РФ вердикт «{verdict}» — блокировка не подтверждена"})
            policy.record(db, status="skipped", reason="rf_not_confirmed", **base)
            continue
        rf_ip = str(rf.get("ip") or "").strip()
        if rf_ip and node.ip and rf_ip != str(node.ip).strip():
            skipped.append({"address": address,
                            "reason": f"замер был по прежнему IP {rf_ip} — нужен новый"})
            policy.record(db, status="skipped", reason="stale_probe", **base)
            continue
        probes_total = int(rf.get("probes_total") or 0)
        if probes_total and probes_total < rf_min_nodes:
            skipped.append({"address": address,
                            "reason": f"в замере {probes_total} узл. РФ (нужно {rf_min_nodes})"})
            policy.record(db, status="skipped", reason="rf_no_data", **base)
            continue
        if (node.status or "") in {"deploying", "error"}:
            skipped.append({"address": address,
                            "reason": "нода не развёрнута — ротация отложена до запуска"})
            policy.record(db, status="skipped", reason="not_deployed", **base)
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

        # Авто-ротация идёт ТЕМ ЖЕ пайпом, что кнопка «Заменить»: удаление →
        # заказ → ожидание новой машины → установка ноды (SSH + marzban-node) →
        # подключение к Marzban → замена A-записи в Cloudflare → проверка
        # туннеля. Раньше здесь вызывался `rotation.execute`: он не ждал новую
        # машину, не ставил ноду и не перевязывал Marzban/DNS, поэтому после
        # «успешной» авто-ротации нода оставалась мёртвой (прод 10.12:
        # de4/fr4/uk1 — машины куплены, ноды не подняты). Шаги пайпа видны в
        # UI так же, как у ручной замены.
        from . import replace as replace_svc  # локально: replace импортирует нас

        busy = replace_svc.running(address)
        if busy is not None:
            skipped.append({"address": address,
                            "reason": f"замена уже идёт (шаг: {busy.step or 'старт'})"})
            policy.record(db, status="skipped", reason="already_running", **base)
            continue

        # Лимит «Замен одновременно» общий для кнопки и авторежима: без него
        # пачка блокировок поднимала бы сразу десяток заказов у провайдера.
        limit = settings_store.get_int(db, "replace_parallel_limit", 3)
        if limit > 0:
            active = replace_svc.running_count()
            if active >= limit:
                skipped.append({"address": address,
                                "reason": f"лимит параллельных замен: {active}/{limit}"})
                policy.record(db, status="skipped", reason="parallel_limit", **base)
                continue

        # Cooldown сервера — единственный тормоз авторежима (ручную замену он не
        # блокирует, см. `_guard(manual=True)`).
        try:
            _guard(db, settings, node.provider, str(node.provider_server_id))
        except ProviderError as exc:
            skipped.append({"address": address, "reason": str(exc)[:200]})
            policy.record(db, status="skipped", reason="cooldown",
                          **{**base, "detail": str(exc)})
            continue

        job = replace_svc.start(
            address,
            strategy=base["strategy"],
            reason={"source": "auto", "trigger": trigger,
                    "fails": fails, "rf_fails": rf_fails,
                    "verdict": verdict, "detail": detail,
                    "canary": canary_name, "probes": probes_total,
                    "provider": node.provider,
                    "provider_server_id": str(node.provider_server_id)},
        )
        mark_verdict(db, address, "blocked_by_rkn",
                     f"авторотация: {fails or rf_fails} провалов")
        # В статистику итог пишет сам пайп (`replace._close_rotation_log`), когда
        # закончит: статус «rotated» на старте был бы ложью, если заказ упадёт.
        rotated.append({"address": address, "job": job.id,
                        "strategy": base["strategy"],
                        "provider": node.provider,
                        "provider_server_id": str(node.provider_server_id),
                        "status": "started"})
        log.info("авто-ротация: пайп %s для %s (%s #%s), активных замен %s/%s",
                 job.id[:8], address, node.provider, node.provider_server_id,
                 replace_svc.running_count(), limit or "без лимита")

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


# Разбор блокировок теперь запускают два планировщика: обычные проверки
# (каждые 10 минут) и детекция РФ (каждые 20, сразу после замера). Без защёлки
# они накладывались бы друг на друга и могли дважды дёрнуть один и тот же
# сервер: ротация Aeza идёт до 10 минут, второй прогон увидел бы тот же
# «выпавший» адрес и заказал ещё один сервер.
_BLOCK_LOCK = asyncio.Lock()


async def handle_blocks(db: Session, settings: dict) -> dict:
    """Публичная точка входа: один разбор блокировок за раз.

    Параллельный вызов не ждёт в очереди (иначе тик проверок зависнет на время
    чужой ротации), а сразу возвращает пустой результат — следующий прогон
    всё равно увидит актуальные серии.
    """
    if _BLOCK_LOCK.locked():
        log.info("разбор блокировок уже идёт — второй прогон пропущен")
        return {"blocked": 0, "rotated": [], "alerted": [], "skipped": [],
                "canary": None, "blackout": [], "busy": True}
    async with _BLOCK_LOCK:
        return await _handle_blocks(db, settings)

