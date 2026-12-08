"""Периодические проверки подписки (APScheduler)."""
from __future__ import annotations

import logging

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from sqlmodel import Session

from .db import engine
from .services import checks, settings_store

log = logging.getLogger("scheduler")
scheduler = AsyncIOScheduler()
JOB_ID = "periodic-checks"


async def _tick() -> None:
    with Session(engine) as db:
        link = settings_store.get(db, "sub_link", "")
    if not link:
        return
    try:
        with Session(engine) as db:
            result = await checks.run_checks(db, link)
        log.info("плановый прогон: %s адресов", len(result.get("results", [])))
    except Exception:  # noqa: BLE001
        log.exception("плановый прогон проверок упал")


def start(minutes: int = 5) -> None:
    if not scheduler.running:
        scheduler.start()
    schedule(minutes)


def schedule(minutes: int) -> None:
    minutes = max(1, int(minutes or 5))
    scheduler.add_job(
        _tick, "interval", minutes=minutes, id=JOB_ID,
        replace_existing=True, max_instances=1, coalesce=True,
    )
    log.info("проверки запланированы каждые %s мин", minutes)


def reschedule(minutes: int) -> None:
    if scheduler.running:
        schedule(minutes)


def shutdown() -> None:
    if scheduler.running:
        scheduler.shutdown(wait=False)
