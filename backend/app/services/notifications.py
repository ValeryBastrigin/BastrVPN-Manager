"""Лента событий панели: запись, чтение, отметки и «почему меняем IP».

Уведомление — не лог: у него есть тип, важность, короткий заголовок и
раскрываемые детали. Пишется там, где происходит важное действие (замена IP,
серия провалов в чекере, развёртывание ноды), поэтому страница «Уведомления»
показывает, что случилось с нодами, без чтения `docker logs`.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta
from typing import Any

from sqlmodel import Session, func, or_, select

from ..db import engine
from ..models import CheckResult, Notification, ProbeResult, utcnow

log = logging.getLogger("notifications")

KINDS = ("rotation", "block", "deploy", "error", "info")
SEVERITIES = ("ok", "warn", "err", "info")
# Журнал не должен расти бесконечно: страница показывает последние события,
# а старые разбираются по RotationLog/логам контейнера.
KEEP_ROWS = 500


def _public(row: Notification) -> dict:
    details: Any = {}
    if row.details:
        try:
            details = json.loads(row.details)
        except ValueError:
            details = {"text": row.details}
    return {
        "id": row.id,
        "kind": row.kind,
        "severity": row.severity,
        "title": row.title,
        "body": row.body,
        "details": details if isinstance(details, dict) else {"text": str(details)},
        "address": row.address,
        "provider": row.provider,
        "provider_server_id": row.provider_server_id,
        "job_id": row.job_id,
        "created_at": row.created_at.isoformat(timespec="seconds") if row.created_at else "",
        "read": row.read_at is not None,
        "read_at": row.read_at.isoformat(timespec="seconds") if row.read_at else None,
    }


def record(db: Session, *, kind: str, severity: str, title: str, body: str = "",
           details: dict | None = None, address: str = "", provider: str = "",
           provider_server_id: str = "", job_id: str = "") -> Notification:
    entry = Notification(
        kind=kind if kind in KINDS else "info",
        severity=severity if severity in SEVERITIES else "info",
        title=(title or "")[:300],
        body=(body or "")[:4000],
        details=json.dumps(details, ensure_ascii=False, default=str) if details else "",
        address=(address or "")[:200],
        provider=(provider or "")[:60],
        provider_server_id=str(provider_server_id or "")[:60],
        job_id=(job_id or "")[:60],
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def record_safe(*, kind: str, severity: str, title: str, body: str = "",
                details: dict | None = None, address: str = "", provider: str = "",
                provider_server_id: str = "", job_id: str = "") -> int:
    """Записать событие из задачи, где сессии уже нет.

    Уведомление не должно ломать пайп: любая ошибка записи уходит только в лог.
    """
    try:
        with Session(engine) as db:
            entry = record(db, kind=kind, severity=severity, title=title, body=body,
                           details=details, address=address, provider=provider,
                           provider_server_id=provider_server_id, job_id=job_id)
            prune(db)
            return int(entry.id or 0)
    except Exception:  # noqa: BLE001
        log.exception("не удалось записать уведомление: %s", title)
        return 0


def unread_count(db: Session) -> int:
    return int(db.scalar(
        select(func.count()).select_from(Notification)
        .where(Notification.read_at.is_(None))
    ) or 0)


def stats(db: Session) -> dict:
    """Счётчики для шапки: всего, непрочитанных и «за сутки»."""
    total = int(db.scalar(select(func.count()).select_from(Notification)) or 0)
    since = utcnow() - timedelta(hours=24)
    recent = db.exec(select(Notification).where(Notification.created_at >= since)).all()
    return {
        "total": total,
        "unread": unread_count(db),
        "day_total": len(recent),
        "day_errors": len([row for row in recent if row.severity == "err"]),
        "day_rotations": len([row for row in recent if row.kind == "rotation"]),
        "day_blocks": len([row for row in recent if row.kind == "block"]),
    }


def listing(db: Session, *, limit: int = 60, kind: str = "", severity: str = "",
            only_unread: bool = False, q: str = "", before_id: int = 0) -> dict:
    """Страница ленты: фильтры по типу/важности, поиск, подгрузка «старее»."""
    limit = max(1, min(int(limit or 60), 200))
    stmt = select(Notification)
    if kind:
        stmt = stmt.where(Notification.kind == kind)
    if severity:
        stmt = stmt.where(Notification.severity == severity)
    if only_unread:
        stmt = stmt.where(Notification.read_at.is_(None))
    if before_id:
        stmt = stmt.where(Notification.id < int(before_id))
    needle = (q or "").strip()
    if needle:
        like = f"%{needle}%"
        stmt = stmt.where(or_(
            Notification.title.ilike(like),
            Notification.body.ilike(like),
            Notification.address.ilike(like),
            Notification.provider.ilike(like),
        ))
    rows = db.exec(stmt.order_by(Notification.id.desc()).limit(limit)).all()
    return {
        "items": [_public(row) for row in rows],
        "stats": stats(db),
        "kinds": list(KINDS),
        "severities": list(SEVERITIES),
        "has_more": len(rows) == limit,
    }


def mark_read(db: Session, ids: list[int] | None = None) -> int:
    stmt = select(Notification).where(Notification.read_at.is_(None))
    if ids:
        stmt = stmt.where(Notification.id.in_([int(item) for item in ids]))
    rows = db.exec(stmt).all()
    now = utcnow()
    for row in rows:
        row.read_at = now
        db.add(row)
    db.commit()
    return len(rows)


def remove(db: Session, ids: list[int] | None = None) -> int:
    stmt = select(Notification)
    if ids:
        stmt = stmt.where(Notification.id.in_([int(item) for item in ids]))
    rows = db.exec(stmt).all()
    for row in rows:
        db.delete(row)
    db.commit()
    return len(rows)


def prune(db: Session, keep: int = KEEP_ROWS) -> int:
    """Оставить последние `keep` событий: остальное уже есть в журналах."""
    total = int(db.scalar(select(func.count()).select_from(Notification)) or 0)
    if total <= keep:
        return 0
    extra = db.exec(
        select(Notification).order_by(Notification.id.asc()).limit(total - keep)
    ).all()
    for row in extra:
        db.delete(row)
    db.commit()
    return len(extra)


# --- почему меняем IP --------------------------------------------------------

def diagnose(db: Session, address: str, threshold: int = 0) -> dict:
    """Снимок «почему»: последняя проверка, контуры РФ и провалы подряд.

    Собирается перед заменой IP и при блокировке — из него получается и текст
    причины в уведомлении, и раскрывающиеся детали для разбора инцидента.
    """
    address = (address or "").strip()
    snapshot: dict[str, Any] = {"address": address}
    if not address:
        return snapshot

    row = db.exec(
        select(CheckResult).where(CheckResult.address == address)
        .order_by(CheckResult.id.desc())
    ).first()
    if row:
        snapshot["check"] = {
            "status": row.status,
            "latency_ms": row.latency_ms,
            "jitter_ms": row.jitter_ms,
            "loss_pct": row.loss_pct,
            "mode": row.mode,
            "remark": row.remark,
            "detail": row.detail,
            "checked_at": row.created_at.isoformat(timespec="seconds")
            if row.created_at else "",
        }

    probe = db.exec(
        select(ProbeResult).where(ProbeResult.address == address)
        .order_by(ProbeResult.id.desc())
    ).first()
    if probe:
        rows = db.exec(select(ProbeResult).where(
            ProbeResult.batch_id == probe.batch_id,
            ProbeResult.address == address,
        )).all()
        contours: dict[str, dict] = {}
        red = 0
        for item in rows:
            total = int(item.probes_total or 0)
            ok = int(item.probes_ok or 0)
            red += max(0, total - ok)
            contours[item.kind] = {
                "source": item.source,
                "status": item.status,
                "ok": ok,
                "total": total,
                "latency_ms": item.latency_ms,
                "locations": item.locations,
                "detail": item.detail,
            }
        snapshot["contours"] = contours
        snapshot["red_contours"] = red
        snapshot["probe_verdict"] = probe.verdict
        snapshot["probe_at"] = probe.created_at.isoformat(timespec="seconds") \
            if probe.created_at else ""

    try:
        from .checks import failing_addresses
        from .rfprobe import canary_cached
        from .settings_store import get_int

        limit = int(threshold or get_int(db, "ping_fail_threshold", 3) or 3)
        info = (failing_addresses(db, limit) or {}).get(address) or {}
        snapshot["fails"] = int(info.get("fails") or 0)
        snapshot["threshold"] = limit
        # Контрольный замер: он объясняет, почему падение не всегда вина IP.
        canary = canary_cached(db, 60)
        if canary:
            snapshot["canary"] = canary
    except Exception:  # noqa: BLE001
        log.warning("диагностика %s: не удалось посчитать провалы", address)

    return snapshot


def reason_summary(snapshot: dict) -> str:
    """Человеческая причина: «5 прогонов подряд · красных контуров: 5 · вердикт…»."""
    parts: list[str] = []
    fails = int(snapshot.get("fails") or 0)
    if fails:
        parts.append(f"{fails} прогонов подряд без ответа")

    contours = snapshot.get("contours") or {}
    if not isinstance(contours, dict):
        contours = {}
    red = int(snapshot.get("red_contours") or 0)
    triples = []
    for kind, item in contours.items():
        if not isinstance(item, dict):
            continue
        total = int(item.get("total") or 0)
        if not total:
            continue
        triples.append(f"{str(kind).upper()} {int(item.get('ok') or 0)}/{total}")
    if red:
        suffix = f" ({', '.join(triples)})" if triples else ""
        parts.append(f"красных контуров: {red}{suffix}")

    verdict = str(snapshot.get("probe_verdict") or "")
    if verdict and verdict not in {"available", "unknown"}:
        parts.append(f"вердикт детекции: {verdict}")

    canary = snapshot.get("canary") or {}
    if isinstance(canary, str):
        # Авторежим кладёт в снимок «почему меняем» только имя статуса
        # (`canary: "ok"`), а диагностика — словарь с целью и деталями.
        # Без нормализации `canary.get` падал AttributeError на первом же шаге
        # пайпа: замена обрывалась до удаления машины (прод 10.12, de3/nl1).
        canary = {"status": canary}
    if isinstance(canary, dict) and canary.get("status") == "down":
        parts.append(f"эталон {canary.get('target') or 'контрольный адрес'} недоступен "
                     "из РФ — похоже на белые списки, а не на смерть IP")

    check = snapshot.get("check") or {}
    if not isinstance(check, dict):
        check = {}
    if check.get("detail"):
        parts.append(str(check["detail"])[:160])
    elif check.get("status") and check["status"] != "ok":
        parts.append(f"проверка: {check['status']}")
    return " · ".join(parts)


def parse_when(value: str) -> datetime | None:
    """Мягкий разбор ISO-строки (для фильтров и тестов)."""
    try:
        return datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
