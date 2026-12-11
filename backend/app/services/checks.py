"""Прогон проверок подписки и сохранение результатов."""
from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

import httpx
from sqlmodel import Session, select

from ..config import config
from ..models import CheckResult, ProbeResult
from . import settings_store
from .subparser import parse_subscription
from .xray_check import Checker

log = logging.getLogger("checks")

# Хосты-заглушки подписки (сайт, бот, поддержка) живут на адресе вроде 1.1.1.1:
# туннеля там нет, и без исключения они каждый прогон выглядят «выпавшими».
SKIP_DEFAULT = "1.1.1.1"


def skip_addresses(db: Session) -> set[str]:
    raw = settings_store.get(db, "checks_skip_addresses", SKIP_DEFAULT)
    values = {part.strip() for part in str(raw).replace(";", ",").split(",")}
    return {value for value in values if value}


def _flag(settings: dict, key: str, default: bool = False) -> bool:
    raw = str(settings.get(key, "true" if default else "false")).strip().lower()
    return raw in {"1", "true", "yes", "on"}


def _number(settings: dict, key: str, fallback: int) -> int:
    try:
        return int(float(str(settings.get(key) or fallback).replace(",", ".")))
    except (TypeError, ValueError):
        return fallback


# Подписка может отдаваться через CDN/прокси: просим свежую копию.
_NO_CACHE_HEADERS = {
    "Cache-Control": "no-cache, no-store, max-age=0",
    "Pragma": "no-cache",
    "User-Agent": "BastrVPN-Manager/0.1 (+subscription-refresh)",
}


async def fetch_subscription(link: str) -> str:
    link = (link or "").strip()
    if not link:
        raise ValueError("не задана ссылка на подписку")
    async with httpx.AsyncClient(
        timeout=30, follow_redirects=True, headers=_NO_CACHE_HEADERS
    ) as client:
        resp = await client.get(link, params={"_": int(time.time())})
        resp.raise_for_status()
        return resp.text


async def preview_endpoints(link: str) -> list[dict]:
    endpoints = parse_subscription(await fetch_subscription(link))
    return [
        {"address": ep["address"], "port": ep["port"],
         "protocol": ep["protocol"], "remark": ep["remark"],
         "security": ep.get("security", ""), "network": ep.get("network", "")}
        for ep in endpoints
    ]


def mask_link(link: str) -> str:
    """Ссылку на подписку нельзя показывать целиком: в ней токен доступа."""
    parts = urlsplit(link.strip())
    if not parts.scheme or not parts.netloc:
        return "…"
    tail = parts.path.rstrip("/").rsplit("/", 1)[-1]
    if len(tail) <= 12:
        # короткий путь — это не токен (например /sub.txt), показываем как есть
        return f"{parts.scheme}://{parts.netloc}{parts.path}"
    return f"{parts.scheme}://{parts.netloc}/…{tail[:2]}…{tail[-3:]}"


async def subscription_snapshot(db: Session, link: str | None = None) -> dict:
    """Перечитывает подписку и возвращает то, что в ней сейчас лежит.

    Используется кнопкой «Обновить подписку»: без запуска проверок и без записи
    в историю, только сверка адресов.
    """
    saved = (settings_store.get_all(db).get("sub_link") or "").strip()
    used = (link or "").strip() or saved
    if not used:
        raise ValueError("не задана ссылка на подписку")

    endpoints = parse_subscription(await fetch_subscription(used))
    if not endpoints:
        raise ValueError("в подписке не найдено валидных конфигураций")

    # Один IP = одна запись: транспорты одного адреса не размножают список.
    unique: dict[str, dict] = {}
    transports: dict[str, set[str]] = {}
    for ep in endpoints:
        address = ep["address"]
        transports.setdefault(address, set()).add(ep.get("network") or ep["protocol"])
        unique.setdefault(address, ep)

    listed = [
        {
            "address": ep["address"],
            "port": ep["port"],
            "protocol": ep["protocol"],
            "remark": ep.get("remark", ""),
            "security": ep.get("security", ""),
            "network": ep.get("network", ""),
            "transports": sorted(transports.get(ep["address"], set())),
        }
        for ep in unique.values()
    ]
    return {
        "count": len(listed),
        "configs": len(endpoints),
        "endpoints": listed,
        "link": mask_link(used),
        "fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "from_settings": not bool(link and link.strip()),
    }


def _make_checker(settings: dict) -> Checker:
    return Checker(
        xray_bin=config.xray_bin,
        probe_url=settings.get("ping_probe_url") or "https://cp.cloudflare.com/generate_204",
        timeout=float(settings.get("ping_timeout_seconds") or 8),
        attempts=int(settings.get("ping_attempts") or 3),
        concurrency=int(settings.get("check_concurrency") or 8),
    )


def mark_verdict(db: Session, address: str, verdict: str, comment: str = "") -> CheckResult | None:
    """Ставит отметку (ручную или автоматическую) на последний результат адреса."""
    if not address:
        return None
    row = db.exec(
        select(CheckResult)
        .where(CheckResult.address == address)
        .order_by(CheckResult.id.desc())
    ).first()
    if not row:
        return None
    row.verdict = verdict
    if comment:
        row.detail = f"{row.detail} | {comment}"[:500]
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def failing_addresses(db: Session, threshold: int = 3) -> dict[str, dict]:
    """Адреса, провалившие `threshold` прогонов подряд.

    Считаем именно батчи (прогоны), а не строки: несколько транспортов одного
    IP или несколько попыток внутри прогона не должны приближать блокировку.
    """
    threshold = max(1, int(threshold))
    rows = db.exec(
        select(CheckResult).order_by(CheckResult.id.desc()).limit(max(200, threshold * 60))
    ).all()

    batches: dict[str, list[CheckResult]] = {}
    for row in rows:
        if row.batch_id in batches:
            batches[row.batch_id].append(row)
        elif len(batches) < threshold:
            batches[row.batch_id] = [row]
        else:
            break  # новее уже набрали
    if len(batches) < threshold:
        return {}

    latest = next(iter(batches.values()))
    failing: dict[str, dict] = {}
    skip = skip_addresses(db)
    for address in {row.address for row in latest if row.address}:
        if address in skip:
            continue

        chain: list[CheckResult] = []
        for batch in batches.values():
            row = next((item for item in batch if item.address == address), None)
            if row is None:
                chain = []
                break
            chain.append(row)
        if len(chain) < threshold or any(row.status == "ok" for row in chain):
            continue
        head = chain[0]
        failing[address] = {
            "address": address,
            "fails": len(chain),
            "port": head.port,
            "protocol": head.protocol,
            "remark": head.remark,
            "detail": head.detail,
            "verdict": head.verdict,
            "batch_id": head.batch_id,
            "checked_at": head.created_at.isoformat(timespec="seconds")
            if head.created_at else "",
        }
    return failing


async def _probe_suspects(db: Session, settings: dict) -> list[str]:
    """Догоняющий замер РФ по адресам, где чекер уже видит серию провалов.

    Плановый тик детекции идёт раз в `rf_probe_interval_minutes` (на проде 20
    минут). Ждать его, когда туннель стабильно падает, — держать ноду в бане
    лишние 20–40 минут. Поэтому подозрительный адрес меряем сразу: один адрес
    — это две локации по два сэмпла, а не весь список, квота почти не тратится.
    """
    if not _flag(settings, "rf_probe_enabled", False):
        return []
    if not _flag(settings, "rf_probe_event_probe", True):
        return []

    failing = failing_addresses(db, max(1, _number(settings, "ping_fail_threshold", 3)))
    if not failing:
        return []
    cooldown = max(1, _number(settings, "rf_probe_event_cooldown_min", 5))
    limit = max(1, min(5, _number(settings, "rf_probe_event_max", 3)))

    since = datetime.now(timezone.utc) - timedelta(minutes=cooldown)
    recent = {row.address for row in db.exec(
        select(ProbeResult).where(ProbeResult.created_at >= since)).all()}

    from . import rfprobe  # локально: rfprobe тянет адаптеры источников

    probed: list[str] = []
    for address in failing:
        if len(probed) >= limit:
            break
        if address in recent:
            continue  # замер был только что — второй раз квоту не тратим
        try:
            result = await rfprobe.run(db, address)
        except Exception:  # noqa: BLE001
            log.exception("догоняющий замер РФ %s не удался", address)
            continue
        if result.get("skipped"):
            log.info("догоняющий замер РФ %s пропущен: %s", address, result["skipped"])
            continue
        probed.append(address)
    if probed:
        log.info("догоняющий замер РФ по подозрению чекера: %s", ", ".join(probed))
    return probed


async def run_checks(db: Session, link: str | None = None) -> dict:
    settings = settings_store.get_all(db)
    link = link or settings.get("sub_link", "")
    text = await fetch_subscription(link)
    endpoints = parse_subscription(text)
    if not endpoints:
        raise ValueError("в подписке не найдено валидных конфигураций")
    skip = skip_addresses(db)
    if skip:
        endpoints = [ep for ep in endpoints if ep.get("address") not in skip]
        if not endpoints:
            raise ValueError(
                "в подписке остались только служебные адреса — проверьте "
                "«IP-чекер → Служебные адреса»")


    checker = _make_checker(settings)
    # Проверка идёт по IP: транспорты одного адреса — запасные пути, а не
    # отдельные строки. Поэтому в истории одна запись на IP.
    results = await checker.check_ips(endpoints)

    batch_id = time.strftime("%Y%m%d-%H%M%S")
    grouped: dict[str, list[dict]] = {}
    for ep in endpoints:
        grouped.setdefault(ep["address"], []).append(ep)

    saved: list[CheckResult] = []
    for address, group in grouped.items():
        res = results.get(address)
        if not res:
            # IP есть только с транспортом, который проверка не умеет поднимать.
            continue
        first = group[0]
        row = CheckResult(
            batch_id=batch_id,
            address=address,
            port=int(res.get("port") or first["port"]),
            remark=res.get("remark") or first.get("remark", ""),
            protocol=res.get("protocol") or first.get("protocol", ""),
            mode=res["mode"],
            status=res["status"],
            latency_ms=res.get("latency_ms"),
            jitter_ms=res.get("jitter_ms"),
            loss_pct=res.get("loss_pct"),
            detail=res.get("detail", ""),
        )
        db.add(row)
        saved.append(row)
    db.commit()

    # После commit() объекты «истекают», а model_dump() у table-моделей читает __dict__
    # и вернул бы пустые словари — забираем строки из БД.
    rows = db.exec(
        select(CheckResult)
        .where(CheckResult.batch_id == batch_id)
        .order_by(CheckResult.id)
    ).all()

    mode = rows[0].mode if rows else ""
    log.info("проверка завершена: %s адресов, режим %s", len(rows), mode)
    payload = {
        "batch_id": batch_id,
        "mode": mode,
        "results": [row.model_dump() for row in rows],
    }

    # Догоняющий замер РФ: подозрительный адрес проверяем сразу, не ожидая
    # планового тика (20 минут). Результат попадёт в разбор блокировок ниже,
    # поэтому подтверждённая блокировка запускает ротацию в этом же прогоне.
    try:
        payload["rf_probe"] = await _probe_suspects(db, settings)
    except Exception:  # noqa: BLE001
        log.exception("догоняющий замер РФ не удался")

    # Реакция на блокировки: серия провалов → уведомление (или ротация, если
    # включён авторежим). Ротация не должна ломать сам прогон проверок.
    try:
        from . import rotation  # локально: rotation тянет провайдеров и deploy

        payload["blocks"] = await rotation.handle_blocks(db, settings)
    except Exception:  # noqa: BLE001
        log.exception("реакция на блокировки не удалась")
    return payload


_STATUS_RANK = {"ok": 2, "degraded": 1}


def _status_rank(status: str) -> int:
    return _STATUS_RANK.get(status, 0)


def latest_results(db: Session) -> dict:
    last = db.exec(select(CheckResult).order_by(CheckResult.id.desc())).first()
    if not last:
        return {"batch_id": "", "mode": "", "results": []}
    rows = db.exec(
        select(CheckResult)
        .where(CheckResult.batch_id == last.batch_id)
        .order_by(CheckResult.address)
    ).all()
    # Прогоны, сделанные до перехода на проверку по IP, содержат по строке на
    # транспорт. Схлопываем такие дубли: у адреса остаётся лучший результат.
    skip = skip_addresses(db)
    best: dict[str, CheckResult] = {}
    for row in rows:
        if row.address in skip:
            continue
        current = best.get(row.address)
        if current is None or _status_rank(row.status) > _status_rank(current.status):
            best[row.address] = row
    merged = sorted(best.values(), key=lambda row: row.address)
    return {
        "batch_id": last.batch_id,
        "mode": merged[0].mode if merged else "",
        "created_at": last.created_at,
        "results": [row.model_dump() for row in merged],
    }
