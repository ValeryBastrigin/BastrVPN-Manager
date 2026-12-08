"""Уведомления в Telegram (aiogram не нужен — хватает Bot API)."""
from __future__ import annotations

import logging

import httpx

log = logging.getLogger("telegram")


async def send_message(token: str, chat_id: str, text: str) -> bool:
    if not token or not chat_id:
        return False
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = {
        "chat_id": chat_id,
        "text": text[:4000],
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.post(url, json=payload)
        if resp.status_code != 200:
            log.warning("telegram: HTTP %s %s", resp.status_code, resp.text[:200])
            return False
        return True
    except Exception as exc:  # noqa: BLE001
        log.warning("telegram: %s", exc)
        return False


async def notify(settings: dict, text: str) -> bool:
    if str(settings.get("telegram_enabled", "")).lower() not in {"1", "true", "yes", "on"}:
        return False
    return await send_message(
        settings.get("telegram_bot_token", ""),
        settings.get("telegram_chat_id", ""),
        text,
    )
