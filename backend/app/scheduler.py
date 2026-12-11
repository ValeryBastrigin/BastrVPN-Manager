"""Периодические проверки подписки (APScheduler)."""
from __future__ import annotations

import contextlib
import logging
from datetime import datetime, timedelta, timezone

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from sqlalchemy import func
from sqlmodel import Session, select

from .db import engine
from .models import ProbeResult
from .services import checks, rfprobe, settings_store

log = logging.getLogger("scheduler")
scheduler = AsyncIOScheduler()
JOB_ID = "periodic-checks"
PROBE_JOB_ID = "rf-probe"
SYNC_JOB_ID = "providers-sync"
# Сверка с провайдерами: чаще, чем замер РФ, но не в ущерб квотам ЛК.
SYNC_INTERVAL_MIN = 15
# Первый автозамер после старта панели ждём недолго: контейнер только поднялся.
PROBE_START_DELAY = timedelta(seconds=45)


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


async def _react_to_blocks() -> None:
    """Разобрать блокировки сразу после замера РФ.

    Раньше реакция жила только в 10-минутном тике: серия из РФ добирала порог
    в 12:27, а ротация начиналась в 12:37 — лишние 10 минут мёртвой ноды.
    """
    from .services import rotation  # локально: rotation тянет провайдеров и deploy
    with Session(engine) as db:
        settings = settings_store.get_all(db)
        result = await rotation.handle_blocks(db, settings)
    rotated = result.get("rotated") or []
    if rotated:
        log.info("детекция РФ: ротаций сейчас %s", len(rotated))
    elif result.get("busy"):
        log.info("детекция РФ: разбор блокировок уже шёл — пропущен")


async def _probe_tick() -> None:
    """Автопинг локаций: замер доступности адресов с узлов РФ."""
    try:
        with Session(engine) as db:
            result = await rfprobe.run(db)
        if result.get("skipped"):
            log.info("детекция РФ пропущена: %s", result["skipped"])
            return
        log.info("детекция РФ: %s адресов", result.get("count", 0))
    except Exception:  # noqa: BLE001
        log.exception("детекция РФ упала")
        return
    try:
        await _react_to_blocks()
    except Exception:  # noqa: BLE001
        log.exception("реакция на блокировки после замера РФ не удалась")


def start(minutes: int = 5, probe_minutes: int = 0) -> None:
    if not scheduler.running:
        scheduler.start()
    schedule(minutes)
    schedule_providers()
    if probe_minutes > 0:
        schedule_probe(probe_minutes)


def schedule(minutes: int) -> None:
    minutes = max(1, int(minutes or 5))
    scheduler.add_job(
        _tick, "interval", minutes=minutes, id=JOB_ID,
        replace_existing=True, max_instances=1, coalesce=True,
    )
    log.info("проверки запланированы каждые %s мин", minutes)


def _last_probe_at() -> datetime | None:
    """Время последнего замера РФ по базе (None — замеров ещё не было)."""
    try:
        with Session(engine) as db:
            return db.exec(select(func.max(ProbeResult.created_at))).one()
    except Exception:  # noqa: BLE001
        log.warning("не удалось прочитать время последнего замера РФ", exc_info=True)
        return None


def _next_probe_run(now: datetime, last: datetime | None, minutes: int) -> datetime:
    """Когда делать первый автозамер после (пере)запуска планировщика.

    Интервальный триггер APScheduler отсчитывает время от момента add_job, то
    есть от старта контейнера. Из-за этого каждый деплой сдвигал замер: снимок
    11:44 → следующий в 12:14 вместо 12:04, и бейдж «РФ» успевал пожелтеть.
    Считаем от последнего замера в базе: ритм переживает рестарты, а если данные
    уже устарели — догоняем почти сразу, не выжидая полный интервал.
    """
    interval = timedelta(minutes=max(1, int(minutes or 15)))
    if last is None:
        return now + PROBE_START_DELAY
    if last.tzinfo is None:
        last = last.replace(tzinfo=timezone.utc)
    due = last + interval
    return due if due > now else now + PROBE_START_DELAY


def schedule_probe(minutes: int, first_run: datetime | None = None) -> None:
    minutes = max(1, int(minutes or 15))
    if first_run is None:
        first_run = _next_probe_run(datetime.now(timezone.utc), _last_probe_at(), minutes)
    scheduler.add_job(
        _probe_tick, "interval", minutes=minutes, id=PROBE_JOB_ID,
        replace_existing=True, max_instances=1, coalesce=True,
        next_run_time=first_run,
    )
    log.info(
        "детекция РФ запланирована каждые %s мин, первый замер %s",
        minutes, first_run.isoformat(timespec="seconds"),
    )


async def _sync_providers() -> None:
    """Сверка `ServerNode` с машинами провайдеров и нодами Marzban.

    Ротация и ручные заказы меняют id и адрес машины. Если панель об этом не
    узнала (сбой записи, заказ через ЛК), движок снова идёт «пересоздавать»
    удалённый сервер. Сверка безопасна: только чтение провайдера + правка кэша.
    """
    from .services import nodes_sync  # локально: тянет провайдеров и deploy

    try:
        with Session(engine) as db:
            report = await nodes_sync.reconcile_providers(db)
    except Exception:  # noqa: BLE001
        log.exception("сверка с провайдерами упала")
        return
    if report.get("created") or report.get("updated") or report.get("removed"):
        log.info("сверка с провайдерами: +%s ~%s -%s",
                 len(report.get("created") or []),
                 len(report.get("updated") or []),
                 len(report.get("removed") or []))


def schedule_providers(minutes: int = SYNC_INTERVAL_MIN) -> None:
    minutes = max(5, int(minutes or SYNC_INTERVAL_MIN))
    scheduler.add_job(
        _sync_providers, "interval", minutes=minutes, id=SYNC_JOB_ID,
        replace_existing=True, max_instances=1, coalesce=True,
    )
    log.info("сверка с провайдерами запланирована каждые %s мин", minutes)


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
