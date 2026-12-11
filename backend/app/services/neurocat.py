"""Арбитраж спорных замеров через NeuroCat (neurocat.pro).

Зачем: детекция РФ сама видит «2 из 5 узлов» и не умеет отличить частичную
блокировку от шумного узла check-host. NeuroCat опрашивает 22 точки (11 РФ +
11 зарубежных), считает кворум и отдаёт машиночитаемый код: AVAILABLE,
BLOCKED_RU_PARTIAL, BLOCKED_RU_BAN, BLOCKED_RU_RESET, DEGRADED, HOST_OFFLINE,
PORT_CLOSED. Поэтому спорные адреса (доля ниже `rf_probe_min_share`, но часть
узлов отвечает) проверяем им: блокировка → ротация подтверждена; AVAILABLE,
когда все узлы РФ видят адрес → ротация отменяется и уходит уведомление.

Ограничения сервиса (из его openapi и ответа 429): не более 5 разных целей в
час с одного IP, отчёт кэшируется на час. Кэш и счётчик вызовов храним в
настройках, поэтому один адрес не тратит лимит дважды.
"""
from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timezone

import httpx
from sqlmodel import Session

from ..models import Setting, utcnow

log = logging.getLogger("neurocat")

CACHE_KEY = "rf_neurocat_cache"
CALLS_KEY = "rf_neurocat_calls"
CACHE_TTL = 3600  # сервис кэширует отчёт на час — дольше держать нет смысла

# Коды, которыми сервис говорит «из РФ адрес не работает» — это подтверждение
# блокировки, ротацию можно запускать.
BLOCKING_CODES = {
    "BLOCKED_RU_BAN",
    "BLOCKED_RU_RESET",
    "BLOCKED_RU_PARTIAL",
    "GEO_BLOCKED_TIMEOUT",
    "GEO_BLOCKED_RESET",
    "RU_REJECT_DE_TIMEOUT",
    "RU_TIMEOUT_DE_REJECT",
    "BLOCKED_DPI_SNI",
    "BLOCKED_DPI_HOST",
    "BLOCKED_DPI_SSH",
}
AVAILABLE_CODE = "AVAILABLE"
DOWN_CODES = {"HOST_OFFLINE"}
PORT_CLOSED_CODE = "PORT_CLOSED"
DEGRADED_CODE = "DEGRADED"


def _load(db: Session, key: str) -> dict:
    row = db.get(Setting, key)
    if not row or not row.value:
        return {}
    try:
        data = json.loads(row.value)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _store(db: Session, key: str, payload: dict) -> None:
    row = db.get(Setting, key) or Setting(key=key, value="")
    row.value = json.dumps(payload, ensure_ascii=False)
    row.updated_at = utcnow()
    db.add(row)
    db.commit()


def _calls(db: Session) -> list[float]:
    """Метки времени вызовов за последний час (лимит сервиса — на IP)."""
    now = time.time()
    raw = _load(db, CALLS_KEY).get("calls") or []
    return [float(item) for item in raw if isinstance(item, (int, float))
            and now - float(item) < CACHE_TTL]


def _add_call(db: Session) -> None:
    _store(db, CALLS_KEY, {"calls": (_calls(db) + [time.time()])[-50:]})


def _int(settings: dict, key: str, fallback: int) -> int:
    try:
        return int(float(str(settings.get(key, fallback)).replace(",", ".")))
    except (TypeError, ValueError):
        return fallback


def _hourly_limit(settings: dict) -> int:
    return max(1, min(20, _int(settings, "rf_probe_neurocat_hourly", 5)))


def should_consult(ok: int, total: int, min_share: float) -> bool:
    """Спорный ли замер: часть узлов РФ видит адрес, но кворума нет.

    Ноль ответивших сюда не попадает — это уже `down`, арбитраж не нужен.
    """
    if total <= 0 or ok <= 0:
        return False
    need = max(1, int(-(-total * min_share // 1)))  # ceil
    return ok < need


def _enabled(settings: dict) -> bool:
    raw = str(settings.get("rf_probe_neurocat", "true")).strip().lower()
    return raw in {"1", "true", "yes", "on"}


def cached(db: Session, address: str, port: int, max_age: int = CACHE_TTL) -> dict | None:
    """Прошлый ответ по этому адресу, если он не старше `max_age` секунд."""
    data = _load(db, CACHE_KEY).get(f"{address}:{port}")
    if not isinstance(data, dict):
        return None
    try:
        when = float(data.get("ts") or 0)
    except (TypeError, ValueError):
        return None
    if time.time() - when > max(60, max_age):
        return None
    result = dict(data)
    result["status"] = "cached"
    return result


def _remember(db: Session, address: str, port: int, result: dict) -> None:
    now = time.time()
    cache = _load(db, CACHE_KEY)
    cache = {key: value for key, value in cache.items()
             if isinstance(value, dict) and now - float(value.get("ts") or 0) < CACHE_TTL}
    cache[f"{address}:{port}"] = {**result, "ts": now}
    _store(db, CACHE_KEY, cache)


async def check(db: Session, client: httpx.AsyncClient, settings: dict,
                address: str, port: int) -> dict:
    """Спросить сервис про адрес. Возвращает разобранный отчёт или статус ошибки."""
    if not _enabled(settings):
        return {"status": "off", "detail": "арбитраж NeuroCat выключен"}
    hit = cached(db, address, port)
    if hit:
        hit["detail"] = f"из кэша: {hit.get('detail') or ''}"[:300]
        return hit
    if len(_calls(db)) >= _hourly_limit(settings):
        return {"status": "rate_limited",
                "detail": f"лимит NeuroCat: {_hourly_limit(settings)} адресов в час"}

    base = str(settings.get("rf_probe_neurocat_url") or "https://neurocat.pro").strip().rstrip("/")
    payload = {"target": address, "port": int(port),
               "force_refresh": False, "mode": "extended"}
    timeout = httpx.Timeout(max(15, min(180, _int(settings, "rf_probe_neurocat_timeout", 75))),
                            connect=15.0)
    checked_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        _add_call(db)
        resp = await client.post(f"{base}/api/check", json=payload, timeout=timeout,
                                 headers={"Accept": "application/json",
                                          "User-Agent": "Mozilla/5.0 (BastrVPN Manager)"})
    except Exception as exc:  # noqa: BLE001
        log.warning("нейрокот %s:%s — ошибка запроса: %s", address, port, exc)
        return {"status": "error", "detail": f"ошибка запроса: {exc}"[:300],
                "checked_at": checked_at}

    if resp.status_code == 429:
        try:
            detail = str((resp.json() or {}).get("detail") or "")
        except ValueError:
            detail = resp.text
        return {"status": "rate_limited", "detail": detail[:300], "checked_at": checked_at}
    if resp.status_code >= 400:
        return {"status": "error", "detail": f"HTTP {resp.status_code}: {resp.text[:200]}",
                "checked_at": checked_at}
    try:
        report = resp.json()
    except ValueError:
        return {"status": "error", "detail": "ответ не JSON", "checked_at": checked_at}

    ru = report.get("summary_ru") or {}
    abroad = report.get("summary_abroad") or {}
    result = {
        "status": "ok",
        "code": str(report.get("verdict_code") or ""),
        "title": str(report.get("verdict_title") or "")[:160],
        "detail": str(report.get("verdict_description") or "")[:300],
        "ru_ok": int(ru.get("online_nodes") or 0),
        "ru_total": int(ru.get("total_nodes") or 0),
        "ru_status": str(ru.get("status_label") or ""),
        "abroad_ok": int(abroad.get("online_nodes") or 0),
        "abroad_total": int(abroad.get("total_nodes") or 0),
        "resolved_ip": str(report.get("resolved_ip") or ""),
        "checked_at": str(report.get("timestamp") or checked_at),
        "is_cached": bool(report.get("is_cached")),
    }
    _remember(db, address, port, result)
    return result


def arbitrate(result: dict, ok: int, total: int) -> tuple[str, str] | None:
    """Менять ли вердикт по ответу сервиса. None — оставить как посчитали сами."""
    if str(result.get("status") or "") not in {"ok", "cached"}:
        return None
    code = str(result.get("code") or "").upper()
    ru_ok = int(result.get("ru_ok") or 0)
    ru_total = int(result.get("ru_total") or 0)
    own = f"наш замер {ok}/{total}"
    ru_text = f"{ru_ok}/{ru_total} узлов РФ" if ru_total else "без данных по РФ"
    title = result.get("title") or code

    if code in BLOCKING_CODES:
        return ("suspected_block",
                f"NeuroCat: {title} ({ru_text}, {own}) — блокировка подтверждена, "
                "ротация разрешена")
    if code == AVAILABLE_CODE:
        return ("available",
                f"NeuroCat: {title} ({ru_text}) — блокировки нет, хотя {own}; "
                "ротация отменена")
    if code in DOWN_CODES:
        return ("down", f"NeuroCat: {title} ({ru_text}) — хост не отвечает")
    if code == PORT_CLOSED_CODE:
        return ("unknown",
                f"NeuroCat: порт закрыт на самом сервере ({ru_text}) — это не блокировка, "
                "смена IP не поможет")
    if code == DEGRADED_CODE:
        return ("suspected_block",
                f"NeuroCat: деградация ({ru_text}, {own}) — фильтрация на маршруте")
    return None
