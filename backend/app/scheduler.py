"""Периодические проверки подписки (APScheduler)."""
from __future__ import annotations

import contextlib
import logging

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from sqlmodel import Session

from .db import engine
from .services import checks, rfprobe, settings_store

log = logging.getLogger("scheduler")
scheduler = AsyncIOScheduler()
JOB_ID = "periodic-checks"
PROBE_JOB_ID = "rf-probe"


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


async def _probe_tick() -> None:
    """Автопинг локаций: замер доступности адресов с узлов РФ."""
    try:
        with Session(engine) as db:
            result = await rfprobe.run(db)
        if result.get("skipped"):
            log.info("детекция РФ пропущена: %s", result["skipped"])
        else:
            log.info("детекция РФ: %s адресов", result.get("count", 0))
    except Exception:  # noqa: BLE001
        log.exception("детекция РФ упала")


def start(minutes: int = 5, probe_minutes: int = 0) -> None:
    if not scheduler.running:
        scheduler.start()
    schedule(minutes)
    if probe_minutes > 0:
        schedule_probe(probe_minutes)


def schedule(minutes: int) -> None:
    minutes = max(1, int(minutes or 5))
    scheduler.add_job(
        _tick, "interval", minutes=minutes, id=JOB_ID,
        replace_existing=True, max_instances=1, coalesce=True,
    )
    log.info("проверки запланированы каждые %s мин", minutes)


def schedule_probe(minutes: int) -> None:
    minutes = max(1, int(minutes or 15))
    scheduler.add_job(
        _probe_tick, "interval", minutes=minutes, id=PROBE_JOB_ID,
        replace_existing=True, max_instances=1, coalesce=True,
    )
    log.info("детекция РФ запланирована каждые %s мин", minutes)


def reschedule(minutes: int) -> None:
    if scheduler.running:
        schedule(minutes)


def reschedule_probe(minutes: int) -> None:
    """0 минут — выключить автопинг (кнопка «РФ» в чекере продолжит работать)."""
    if not scheduler.running:
        return
    if minutes <= 0:
        stop_probe()
        return
    schedule_probe(minutes)


def stop_probe() -> None:
    with contextlib.suppress(Exception):
        scheduler.remove_job(PROBE_JOB_ID)


def shutdown() -> None:
    if scheduler.running:
        scheduler.shutdown(wait=False)
