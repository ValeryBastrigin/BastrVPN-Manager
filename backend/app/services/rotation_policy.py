"""Политика авторотации: свитч ноды, стратегия провайдера и статистика.

Раньше тумблер «нода активна» в чекере был меткой в localStorage: бэкенд его
не видел, и авто-ротация меняла IP даже выключенным нодам. Теперь решение
живёт в одном месте — здесь: включена ли нода, какой стратегией её менять
(Aeza/Hostes — пересоздание, Timeweb — смена адреса) и как записать итог в
статистику, чтобы через месяц было видно, где движок ошибался.
"""
from __future__ import annotations

import logging
from datetime import timedelta

from sqlmodel import Session, desc, select

from ..models import RotationStat, RotationTarget, ServerNode, utcnow
from . import settings_store
from .providers.registry import REGISTRY

log = logging.getLogger("rotation.policy")

STRATEGIES = ("change_ip", "recreate")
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


def target(db: Session, address: str) -> RotationTarget | None:
    address = (address or "").strip()
    if not address:
        return None
    return db.get(RotationTarget, address)


def is_enabled(db: Session, address: str) -> bool:
    """Выключенных адресов в базе нет — значит нода на авторотации.

    Дефолт `True` сохраняет прежнее поведение UI (новые ноды сразу включены),
    но решение теперь принимает сервер, а не браузер.
    """
    row = target(db, address)
    return True if row is None else bool(row.auto_rotation)


def set_enabled(db: Session, address: str, enabled: bool,
                strategy: str = "", note: str = "") -> dict:
    """Переключить свитч и записать событие в ленту «Уведомления»."""
    address = (address or "").strip()
    if not address:
        raise ValueError("пустой адрес")
    row = db.get(RotationTarget, address) or RotationTarget(address=address)
    node = db.exec(select(ServerNode).where(ServerNode.ip == address)).first()
    row.auto_rotation = bool(enabled)
    if strategy in STRATEGIES or strategy == "":
        row.strategy = strategy
    if node is not None:
        row.provider = node.provider or row.provider
        row.provider_server_id = str(node.provider_server_id or row.provider_server_id)
    if note:
        row.note = note[:2000]
    row.updated_at = utcnow()
    db.add(row)
    db.commit()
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
        "daily_limit": settings_store.get_int(db, "rotation_daily_limit", 3),
    }

