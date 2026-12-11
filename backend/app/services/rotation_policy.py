"""Политика авторотации: свитч ноды, стратегия провайдера и статистика.

Раньше тумблер «нода активна» в чекере был меткой в localStorage: бэкенд его
не видел, и авто-ротация меняла IP даже выключенным нодам. Теперь решение
живёт в одном месте — здесь: включена ли нода, какой стратегией её менять
(Aeza/Hostes — пересоздание, Timeweb — смена адреса) и как записать итог в
статистику, чтобы через месяц было видно, где движок ошибался.
"""
from __future__ import annotations

import ipaddress
import logging
import socket
from datetime import timedelta

from sqlmodel import Session, desc, select

from ..models import RotationStat, RotationTarget, ServerNode, utcnow
from . import settings_store
from .providers.registry import REGISTRY

log = logging.getLogger("rotation.policy")

STRATEGIES = ("change_ip", "recreate")
# Примета служебной записи-адреса, которую сверка заводит для текущего IP ноды.
# Такие записи наследуют флаг у имён ноды, поэтому их можно пересчитывать: в
# отличие от ручного снятия по IP, они не выражают решение пользователя.
INHERITED_NOTE = "добавлено сверкой"
# Причины пропуска, которые надо отличать в статистике: «не ротировали, потому
# что сеть лежит целиком» — это не ошибка движка, а правильное решение.
REASONS = {
    "checker_fails": "серия провалов чекера",
    "rf_block": "блокировка подтверждена из РФ",
    "auto_off": "нода снята с авторотации",
    "local_blackout": "локальное глушение/белые списки — ротация не нужна",
    "rf_unconfirmed": "нет подтверждения из РФ",
    "no_provider": "нода не найдена в «Автоноде»",
    "guard": "страховка (лимит/cooldown)",
    "error": "ошибка ротации",
    "manual": "ручной запуск",
    # Авто-ротация идёт общим пайпом: эти причины появились вместе с ней и нужны,
    # чтобы в статистике было видно, почему движок НЕ начал замену.
    "cooldown": "cooldown: сервер ротировали недавно",
    "already_running": "замена этой ноды уже идёт",
    "parallel_limit": "лимит одновременных замен занят",
    "auto_mode_off": "авторежим выключен в настройках",
    "same_server": "сервер уже ротирован в этом прогоне",
    "rf_disabled": "детекция РФ выключена",
    "rf_no_data": "мало узлов РФ в замере",
    "rf_not_confirmed": "вердикт детекции не подтвердил блокировку",
    "stale_probe": "замер был по прежнему IP",
    "not_deployed": "нода не развёрнута — ротация отложена",
    "limit": "лимит провайдера",
    "provider": "отказ провайдера",
}


def provider_strategy(db: Session, provider_key: str) -> str:
    """Стратегия по умолчанию для провайдера: recreate или change_ip.

    У известного хостера флаг жёсткий, потому что он про возможности API: у Aeza
    и Hostes адрес живой машины не поменять, там «замена» = удалить и заказать
    новую. Настройка «Стратегия ротации» остаётся значением по умолчанию для
    провайдеров без своего флага (`auto` — не вмешиваться); форсировать
    recreate/change_ip поверх возможностей хостера нельзя — пайп упадёт на
    «IP не изменился».
    """
    cls = REGISTRY.get(provider_key or "")
    if cls is not None:
        value = getattr(cls, "replace_strategy", "change_ip")
        return value if value in STRATEGIES else "change_ip"
    forced = (settings_store.get(db, "rotation_strategy", "auto") or "auto").strip()
    return forced if forced in STRATEGIES else "change_ip"


def effective_strategy(db: Session, provider_key: str, explicit: str = "") -> str:
    """Стратегия конкретной операции: явный аргумент → настройка → провайдер."""
    value = (explicit or "").strip()
    if value in STRATEGIES:
        return value
    return provider_strategy(db, provider_key)


def list_targets(db: Session) -> dict[str, dict]:
    """Состояние свитчей: адрес → политика (по умолчанию нода включена)."""
    rows = db.exec(select(RotationTarget)).all()
    return {row.address: _public(row) for row in rows}


def _public(row: RotationTarget) -> dict:
    return {
        "address": row.address,
        "auto_rotation": bool(row.auto_rotation),
        "strategy": row.strategy or "",
        "provider": row.provider or "",
        "provider_server_id": row.provider_server_id or "",
        "note": row.note or "",
        "updated_at": row.updated_at.isoformat(timespec="seconds")
        if row.updated_at else "",
    }


def resolve_host(address: str) -> str:
    """IP для адреса из цикла: сам адрес, если это IP, иначе A-запись домена.

    Прогон детекции отдаёт адрес из подписки (`nl1.bastrvpn.site`), а нода в
    «Автоноде» хранится по IP. Без этого перевода движок не находил машину и
    писал «нода не найдена — менять IP нечем», хотя сервер есть у хостера.
    """
    value = (address or "").strip()
    if not value:
        return ""
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        pass
    try:
        return socket.gethostbyname(value)
    except OSError:
        return ""


def target(db: Session, address: str) -> RotationTarget | None:
    address = (address or "").strip()
    if not address:
        return None
    return db.get(RotationTarget, address)


def _is_ip(value: str) -> bool:
    """IP-адрес это или имя/домен: снятие по адресу живёт ровно одну машину."""
    try:
        ipaddress.ip_address((value or "").strip())
        return True
    except ValueError:
        return False


def _stale_address(address: str, requested: str, node: ServerNode | None) -> bool:
    """Адрес машины, которой у ноды уже нет: её пересоздали с другим IP.

    Прод 10.12: pl1 заменили, но снятие с авторотации осталось на старом IP
    `31.59.116.48` — сверка унаследовала флаг на новую машину
    `31.58.235.212`, и ротация по РФ блокировалась как «нода снята». Снятие по
    IP — про конкретную машину; домены и имена нод так не устаревают, поэтому
    фильтруются только IP-записи, не равные текущему адресу ноды.
    """
    value = (address or "").strip()
    if not value or not _is_ip(value):
        return False
    if value == (requested or "").strip():
        return False
    if node is None:
        return False
    return value != (node.ip or "").strip()


def _names_enabled(db: Session, node: ServerNode) -> bool:
    """Флаг по именам ноды (домен, имя) — без адресов её машин."""
    server_id = str(node.provider_server_id or "").strip()
    if not server_id:
        return True
    rows = db.exec(select(RotationTarget)
                   .where(RotationTarget.provider_server_id == server_id)).all()
    names = [row for row in rows if not _is_ip(row.address)]
    if not names:
        return True
    return all(bool(row.auto_rotation) for row in names)


def aliases(db: Session, address: str, node: ServerNode | None = None) -> set[str]:
    """Все имена одной ноды: адрес из цикла, домен, IP, id у провайдера.

    Инцидент 10.12: свитчи были выключены для доменов (`de4.bastrvpn.site`), а
    авторотация пришла по IP-адресу `103.229.31.220` — записи для него не было,
    поэтому `is_enabled` вернул «включено» и движок удалил машину. Нода должна
    узнаваться под любым своим именем.
    """
    keys = {(address or "").strip()}
    if node is not None:
        keys.add((node.ip or "").strip())
        keys.add((node.name or "").strip())
        server_id = str(node.provider_server_id or "").strip()
        if server_id:
            # Домены, привязанные к тому же серверу у провайдера.
            for row in db.exec(select(RotationTarget).where(
                    RotationTarget.provider_server_id == server_id)).all():
                keys.add(row.address)
    return {key for key in keys if key}


def is_enabled(db: Session, address: str, node: ServerNode | None = None) -> bool:
    """Включена ли нода в авторотацию — с учётом всех её имён.

    Дефолт `True` остаётся (новая нода сразу на авторотации), но выключение
    побеждает: если свитч снят под любым именем ноды — IP, домен, имя у
    провайдера — движок её не трогает.

    Исключение — старые адреса машины: пересоздание меняет IP, и снятие по
    прежнему адресу не должно выключать уже другую машину.
    """
    keys = aliases(db, address, node)
    if not keys:
        return True
    rows = db.exec(select(RotationTarget)
                   .where(RotationTarget.address.in_(keys))).all()
    if node is not None:
        names_ok: bool | None = None
        kept: list[RotationTarget] = []
        for row in rows:
            if _stale_address(row.address, address, node):
                continue
            # Служебная запись-адрес, которая лишь унаследовала снятие со
            # старого IP: пока имена ноды (домен, имя) включены — не голосует.
            if (not row.auto_rotation and _is_ip(row.address)
                    and (row.note or "").startswith(INHERITED_NOTE)):
                if names_ok is None:
                    names_ok = _names_enabled(db, node)
                if names_ok:
                    continue
            kept.append(row)
        rows = kept
    if not rows:
        return True
    return all(bool(row.auto_rotation) for row in rows)


def relink_targets(db: Session) -> int:
    """Связать старые свитчи с нодами и закрепить снятие на IP.

    Записи, сделанные прошлой версией UI, пришли без `provider_server_id`:
    по ним нельзя понять, какая нода выключена. На старте панели подтягиваем
    связь (по IP, по резолву домена, по имени ноды) и дублируем флаг «снята»
    на IP машины, чтобы авторотация по адресу уже не прошла мимо свитча.
    """
    nodes = db.exec(select(ServerNode)).all()
    by_ip = {str(node.ip).strip(): node for node in nodes if node.ip}
    by_name = {(node.name or "").strip().lower(): node
               for node in nodes if node.name}
    # Живая нода по имени: после пересоздания старый sid уже мёртв, а имя
    # (DE1/PL1) осталось тем же — по нему и находим замену.
    live_by_name: dict[str, ServerNode] = {}
    for node in nodes:
        if (node.status or "") != "removed" and node.name:
            live_by_name.setdefault(node.name.strip().lower(), node)
    by_sid_all = {str(node.provider_server_id): node
                  for node in nodes if node.provider_server_id}
    fixed = 0
    added: dict[str, RotationTarget] = {}
    for row in db.exec(select(RotationTarget)).all():
        node = by_ip.get(row.address.strip())
        if node is None:
            try:
                resolved = socket.gethostbyname(row.address.strip())
            except OSError:
                resolved = ""
            node = by_ip.get(resolved) if resolved else None
        if node is None:
            label = row.address.split(".")[0].strip().lower()
            node = by_name.get(label)
        if node is None or (node.status or "") == "removed":
            # Свитч остался на мёртвом sid: ищем живую ноду с тем же именем,
            # что была у прежней машины (прод 10.12: de1/pl1 пересозданы).
            previous = by_sid_all.get(str(row.provider_server_id or ""))
            replacement = (live_by_name.get((previous.name or "").strip().lower())
                           if previous is not None else None)
            if replacement is not None:
                node = replacement
        if node is None or not node.provider_server_id:
            continue
        expected = str(node.provider_server_id)
        if row.provider_server_id != expected:
            # Неверный id (машину пересоздали) опаснее пустого: движок
            # обратился бы к уже удалённому серверу.
            row.provider = node.provider or row.provider
            row.provider_server_id = expected
            row.updated_at = utcnow()
            db.add(row)
            fixed += 1
        if (not row.auto_rotation and node.ip and node.ip != row.address
                and not _stale_address(row.address, node.ip, node)):
            # Снятие с авторотации должно действовать и на IP машины: движок
            # приходит именно по нему, а не по домену. Но только если снятие
            # сделано по имени ноды: снятие по старому IP машины к новой
            # машине не относится (иначе pl1 сам себя выключает после замены).
            ip_row = added.get(node.ip) or db.get(RotationTarget, node.ip)
            if ip_row is None:
                ip_row = RotationTarget(address=node.ip, auto_rotation=False,
                                        provider=node.provider or "",
                                        provider_server_id=str(node.provider_server_id))
                added[node.ip] = ip_row
            elif ip_row.auto_rotation:
                ip_row.auto_rotation = False
                ip_row.updated_at = utcnow()
            ip_row.provider = node.provider or ip_row.provider
            ip_row.provider_server_id = str(node.provider_server_id)
            ip_row.updated_at = utcnow()
            db.add(ip_row)
            fixed += 1
    # Адрес, которого нет в списке свитчей, выключить нельзя: движок приходит
    # по IP, а переключатель в UI — по домену. Заводим запись для текущего IP
    # каждой живой ноды и наследуем флаг у остальных её имён.
    rows_now = db.exec(select(RotationTarget)).all()
    existing = {row.address for row in rows_now} | set(added)
    by_sid: dict[str, list[RotationTarget]] = {}
    for row in rows_now:
        if row.provider_server_id:
            by_sid.setdefault(str(row.provider_server_id), []).append(row)
    for node in nodes:
        ip = (node.ip or "").strip()
        if not ip or ip in existing or (node.status or "") == "removed":
            continue
        sid = str(node.provider_server_id or "")
        # Старые адреса этой же машины не голосуют: после замены IP они уже
        # не про неё, и наследовать их снятие нельзя.
        related = [row for row in by_sid.get(sid, [])
                   if not _stale_address(row.address, ip, node)]
        enabled = all(bool(row.auto_rotation) for row in related) if related else True
        db.add(RotationTarget(address=ip, auto_rotation=enabled,
                              provider=node.provider or "",
                              provider_server_id=sid,
                              note=f"{INHERITED_NOTE}: новый адрес машины"))
        existing.add(ip)
        fixed += 1
    # Служебные записи-адреса могли унаследовать снятие со старого IP машины
    # (прод 10.12: pl1 — флаг приехал с 31.59.116.48 на новый 31.58.235.212,
    # и авторотация блокировалась как «нода снята»). Такие записи пересчитываем
    # по именам ноды: домен и имя пользователь не трогал.
    for node in nodes:
        ip = (node.ip or "").strip()
        if not ip or (node.status or "") == "removed":
            continue
        row = db.get(RotationTarget, ip)
        if row is None or row.auto_rotation:
            continue
        if not (row.note or "").startswith(INHERITED_NOTE):
            continue
        if not _names_enabled(db, node):
            continue
        row.auto_rotation = True
        row.note = "включено сверкой: снятие стояло на старом IP машины"
        row.updated_at = utcnow()
        db.add(row)
        fixed += 1
    if fixed:
        db.commit()
        log.info("свитчи: связано записей с нодами — %s", fixed)
    return fixed


def set_enabled(db: Session, address: str, enabled: bool,
                strategy: str = "", note: str = "", node_ip: str = "") -> dict:
    """Снять ноду с авторотации или вернуть её — по любому её имени.

    Сама машина и нода продолжают работать: выключается только автоматическая
    ротация. Запись создаётся и для IP машины, иначе ротация по IP снова пройдёт
    мимо выключенного домена (ровно это и случилось ночью).
    """
    address = (address or "").strip()
    if not address:
        raise ValueError("пустой адрес")
    node = db.exec(select(ServerNode).where(ServerNode.ip == address)).first()
    if node is None and node_ip.strip():
        # Домен из UI: связь с нодой даёт резолв адреса, а не имя сервера в ЛК.
        node = db.exec(select(ServerNode)
                       .where(ServerNode.ip == node_ip.strip())).first()
    if node is None:
        node = db.exec(select(ServerNode).where(ServerNode.name == address)).first()
    keys = aliases(db, address, node)
    # Для IP создаём запись, для остальных имён (имя сервера в ЛК) — нет:
    # это не адрес, в списке свитчей он выглядел бы мусором.
    wanted = {address}
    if node is not None and node.ip:
        wanted.add(node.ip.strip())

    rows = {row.address: row for row in db.exec(
        select(RotationTarget).where(RotationTarget.address.in_(keys))).all()}
    if address not in rows:
        rows[address] = RotationTarget(address=address)
    for key in wanted:
        if key and key not in rows:
            rows[key] = RotationTarget(address=key)

    for key, row in rows.items():
        # Флаг выставляем всем именам ноды, чтобы «включить» нельзя было
        # наполовину: иначе IP остался бы снятым с авторотации.
        if key in wanted:
            row.auto_rotation = bool(enabled)
        if strategy in STRATEGIES or strategy == "":
            row.strategy = strategy
        if node is not None:
            row.provider = node.provider or row.provider
            row.provider_server_id = str(node.provider_server_id
                                         or row.provider_server_id)
        if note:
            row.note = note[:2000]
        row.updated_at = utcnow()
        db.add(row)
    db.commit()
    row = rows[address]
    db.refresh(row)
    return _public(row)


def strategy_for_address(db: Session, address: str, provider_key: str = "") -> str:
    """Стратегия для адреса: переопределение из свитча важнее флага провайдера."""
    row = target(db, address)
    if row and row.strategy in STRATEGIES:
        return row.strategy
    provider = provider_key or (row.provider if row else "")
    return provider_strategy(db, provider)


def record(db: Session, *, address: str, status: str, reason: str, trigger: str = "checker",
           provider: str = "", provider_server_id: str = "", strategy: str = "",
           detail: str = "", verdict: str = "", canary: str = "", fails: int = 0,
           rf_fails: int = 0, duration_ms: int = 0) -> RotationStat:
    """Записать решение движка (в том числе пропуск) в статистику."""
    row = RotationStat(
        address=(address or "")[:200],
        provider=(provider or "")[:60],
        provider_server_id=str(provider_server_id or "")[:60],
        strategy=(strategy or "")[:20],
        trigger=trigger if trigger in {"checker", "rf", "manual"} else "checker",
        status=status if status in {"rotated", "skipped", "error"} else "skipped",
        reason=(reason or "")[:60],
        detail=(detail or "")[:2000],
        verdict=(verdict or "")[:40],
        canary=(canary or "")[:20],
        fails=int(fails or 0),
        rf_fails=int(rf_fails or 0),
        duration_ms=int(duration_ms or 0),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def record_safe(**kwargs) -> None:
    """То же, но не ломает ротацию, если запись статистики упала."""
    try:
        from sqlmodel import Session as _Session

        from ..db import engine

        with _Session(engine) as db:
            record(db, **kwargs)
    except Exception:  # noqa: BLE001
        log.exception("не удалось записать статистику ротации")


def stats(db: Session, days: int = 30) -> dict:
    """Сводка авторотации: сколько ротировали, сколько пожалели и почему."""
    days = max(1, min(int(days or 30), 180))
    since = utcnow() - timedelta(days=days)
    rows = db.exec(
        select(RotationStat).where(RotationStat.created_at >= since)
        .order_by(desc(RotationStat.id))
    ).all()

    rotated = [row for row in rows if row.status == "rotated"]
    skipped = [row for row in rows if row.status == "skipped"]
    errors = [row for row in rows if row.status == "error"]

    def bucket(key: str) -> dict[str, int]:
        result: dict[str, int] = {}
        for row in rows:
            value = str(getattr(row, key) or "—")
            result[value] = result.get(value, 0) + 1
        return dict(sorted(result.items(), key=lambda item: item[1], reverse=True))

    daily: dict[str, dict[str, int]] = {}
    for row in rows:
        stamp = row.created_at.strftime("%Y-%m-%d") if row.created_at else "—"
        item = daily.setdefault(stamp, {"rotated": 0, "skipped": 0, "error": 0})
        item[row.status] = item.get(row.status, 0) + 1

    durations = [row.duration_ms for row in rotated if row.duration_ms]
    reasons = bucket("reason")
    return {
        "days": days,
        "since": since.isoformat(timespec="seconds"),
        "totals": {
            "decisions": len(rows),
            "rotated": len(rotated),
            "skipped": len(skipped),
            "errors": len(errors),
            "whitelist_skips": len([row for row in skipped
                                    if row.reason == "local_blackout"]),
            "avg_rotation_ms": round(sum(durations) / len(durations)) if durations else 0,
        },
        "by_strategy": bucket("strategy"),
        "by_provider": bucket("provider"),
        "by_trigger": bucket("trigger"),
        "by_reason": reasons,
        "reasons": {key: REASONS.get(key, key) for key in reasons},
        "daily": [{"date": stamp, **value} for stamp, value in sorted(daily.items())][-14:],
        "recent": [
            {
                "id": row.id,
                "address": row.address,
                "provider": row.provider,
                "strategy": row.strategy,
                "trigger": row.trigger,
                "status": row.status,
                "reason": row.reason,
                "detail": row.detail,
                "verdict": row.verdict,
                "canary": row.canary,
                "duration_ms": row.duration_ms,
                "created_at": row.created_at.isoformat(timespec="seconds")
                if row.created_at else "",
            }
            for row in rows[:15]
        ],
    }


def policy_snapshot(db: Session) -> dict:
    """Что панель считает правильным прямо сейчас — для UI и для отладки."""
    forced = (settings_store.get(db, "rotation_strategy", "auto") or "auto").strip()
    return {
        "providers": {key: getattr(cls, "replace_strategy", "change_ip")
                      for key, cls in REGISTRY.items()},
        "strategy": forced,
        "strategies": {key: provider_strategy(db, key) for key in REGISTRY},
        "auto": settings_store.get_bool(db, "rotation_auto"),
        "threshold": settings_store.get_int(db, "ping_fail_threshold", 3),
        "rf_threshold": settings_store.get_int(db, "rf_probe_block_threshold", 2),
        "require_rf": settings_store.get_bool(db, "rotation_require_rf"),
        "cooldown_hours": settings_store.get_int(db, "rotation_cooldown_hours", 6),
    }

