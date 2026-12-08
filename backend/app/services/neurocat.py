"""Второй уровень проверки: доступность IP из РФ по узлам (NeuroCat).

Публичного API у сервиса нет, поэтому адаптер best-effort: пробуем форму,
а при неудаче возвращаем verdict=unknown и предлагаем ручную отметку в UI
(лимит сервиса ~5 проверок в час — ручной режим тут уместен).
"""
from __future__ import annotations

import logging
import re

import httpx

log = logging.getLogger("neurocat")

BLOCKED_MARKERS = ("недоступ", "заблок", "блокиров", "таймаут", "timeout", "не отвечает")
OK_MARKERS = ("доступ", "открыт", "ok", "available")


def _verdict_from_text(text: str) -> tuple[str, str]:
    low = (text or "").lower()
    blocked = sum(1 for marker in BLOCKED_MARKERS if marker in low)
    ok = sum(1 for marker in OK_MARKERS if marker in low)
    if blocked and not ok:
        return "blocked_by_rkn", "найдены признаки блокировки с РФ-узлов"
    if ok and not blocked:
        return "available", "признаков блокировки не найдено"
    if blocked and ok:
        return "unknown", "смешанные признаки в ответе сервиса"
    return "unknown", "сервис не вернул распознаваемый результат"


async def check_ip(url: str, ip: str, port: int = 22, timeout: float = 30.0) -> dict:
    if not url:
        return {"verdict": "unknown", "source": "neurocat", "detail": "URL сервиса не задан"}
    result = {"verdict": "unknown", "source": "neurocat", "ip": ip, "port": port}
    try:
        async with httpx.AsyncClient(
            timeout=timeout, follow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (BastrVPN Manager)"},
        ) as client:
            resp = await client.post(url, data={"ip": ip, "port": port, "host": ip})
            text = resp.text
            if resp.status_code >= 400:
                resp = await client.get(url, params={"ip": ip, "port": port})
                text = resp.text
        verdict, detail = _verdict_from_text(text)
        # точный адрес в ответе — хороший маркер, что форма реально сработала
        found_ip = bool(re.search(re.escape(ip), text))
        result.update({
            "verdict": verdict,
            "detail": detail if found_ip else f"{detail} (IP в ответе не найден — вероятно, нужна ручная проверка)",
            "status_code": resp.status_code,
            "found_ip": found_ip,
            "snippet": re.sub(r"\s+", " ", text)[:400],
        })
        return result
    except Exception as exc:  # noqa: BLE001
        log.warning("neurocat: %s", exc)
        result["detail"] = f"ошибка запроса: {exc}"
        return result
