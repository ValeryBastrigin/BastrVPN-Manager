"""Замена IP по кнопке: провайдер → Cloudflare → Marzban → проверка туннеля.

Детекции здесь нет: пайп запускается только вручную (кнопка «Заменить»), потому
что «выпал / не выпал» человек пока решает сам. Автоматика подключится позже,
когда этот же пайп будет отточен.

Порядок шагов выбран так, чтобы клиенты не оставались на мёртвом адресе:
сначала провайдер выдаёт новый IP, затем перевешивается A-запись домена,
затем служебный адрес ноды в Marzban, и только потом проверяется туннель.
Каждый шаг виден в SSE-журнале задачи.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import threading
import time
from dataclasses import dataclass, field
from uuid import uuid4

from sqlmodel import Session, select

from ..config import config
from ..db import engine
from ..models import RotationLog, ServerNode
from . import checks, dns, settings_store
from . import notifications
from . import rotation, rotation_policy
from .logbus import bus
from .node_names import name_for_ip
from .providers.base import ProviderError
from .providers.registry import get_provider
from .subparser import parse_subscription

JOBS: dict[str, ReplaceJob] = {}
# Журнал пишется из нескольких задач сразу (замены идут параллельно), поэтому
# снимок на диск делаем под локом и через временный файл: иначе два потока
# перетирали друг другу JSON и он мог остаться обрезанным.
_SAVE_LOCK = threading.Lock()
# Заказ у провайдера — операция «удалить + заказать»: у Aeza лимит 5 машин в
# аккаунте, у Hostes кабинет занят провижинингом, поэтому эти шаги выполняются
# по одному на провайдера. Деплой ноды при этом идёт параллельно.
_ORDER_LOCKS: dict[str, asyncio.Lock] = {}
# Шаги уходят и в SSE (UI), и в обычный лог: `docker logs -f bastrvpn-panel`
# показывает тот же прогресс, когда панель открыта без браузера.
logger = logging.getLogger("replace")

# Задачи живут в памяти, и рестарт панели (обновление, падение) их убивал:
# оператор видел «Задача не найдена» и не понимал, на каком шаге всё встало.
# Поэтому журнал складываем на диск и при старте поднимаем с пометкой «прервано».
JOBS_FILE = config.data_dir / "replace_jobs.json"


@dataclass
class ReplaceJob:
    id: str
    address: str
    strategy: str = "change_ip"
    dry_run: bool = False
    status: str = "pending"  # pending | running | done | error
    step: str = ""
    steps: list[dict] = field(default_factory=list)
    old_ip: str = ""
    new_ip: str = ""
    domain: str = ""
    message: str = ""
    # Снимок «почему меняем»: провалы подряд, контуры РФ, вердикт детекции.
    # Заполняется в run() и уходит в уведомление вместе с шагами пайпа.
    reason: dict = field(default_factory=dict)
    # Машинно-читаемое состояние пайпа. Нужно, чтобы после рестарта панели
    # (обновление, падение, OOM) задачу можно было не «хоронить», а продолжить:
    # по этим полям видно, успели ли удалить машину и что заказали взамен.
    provider: str = ""
    server_id: str = ""
    # Запись в журнале «Ротации» (RotationLog): по ней работает cooldown
    # авторежима, и она видна оператору. Раньше её вёл только старый путь
    # `rotation.execute`, а пайпы (кнопка и авто) в журнал не попадали.
    log_id: int = 0
    phase: str = ""  # "" | resolved | deleted | ordered | deployed | done
    attempts: int = 0
    # «Снять» нажимается, пока пайп жив: флаг проверяется перед необратимыми
    # шагами (удаление машины, заказ), чтобы отмена не превращалась в «скрыть».
    cancelled: bool = False
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None

    def as_dict(self) -> dict:
        return {
            "id": self.id, "address": self.address, "strategy": self.strategy,
            "dry_run": self.dry_run, "status": self.status, "step": self.step,
            "steps": self.steps, "old_ip": self.old_ip, "new_ip": self.new_ip,
            "domain": self.domain, "message": self.message,
            "reason": self.reason, "provider": self.provider,
            "server_id": self.server_id, "phase": self.phase,
            "attempts": self.attempts, "cancelled": self.cancelled,
            "started_at": self.started_at, "finished_at": self.finished_at,
        }


def _is_manual(job: "ReplaceJob") -> bool:
    """Замена запущена человеком, а не авторежимом.

    Кнопка «Заменить» передаёт `reason={"source": "manual"}`, авто-ротация —
    `{"source": "auto"}`. Признак нужен для заголовков в ленте и для того,
    чтобы отличить ручное решение оператора от решения движка.
    """
    return str(job.reason.get("source") or "manual") == "manual"


def _check_cancel(job: ReplaceJob) -> None:
    if job.cancelled:
        raise ProviderError("отменено оператором — дальше не иду")


def cancel(job_id: str) -> ReplaceJob | None:
    """Попросить пайп остановиться на ближайшей безопасной точке.

    Мгновенно прервать нельзя: между «удалить машину» и «заказать новую» нет
    безопасной паузы — если остановиться там, нода останется без машины.
    Поэтому флаг проверяется до удаления и до заказа, а не в середине.
    """
    job = JOBS.get(job_id)
    if job is None:
        return None
    if job.status in {"pending", "running"}:
        job.cancelled = True
        job.message = "отмена запрошена оператором"
        log(job, "отмена: остановлюсь перед следующим необратимым шагом")
        save_jobs()
    return job


def dismiss(job_id: str) -> bool:
    """Убрать завершённую задачу из журнала — и с экрана, и с диска."""
    job = JOBS.get(job_id)
    if job is None:
        return False
    if job.status in {"pending", "running"}:
        raise ProviderError("замена ещё идёт — сначала отмените её")
    JOBS.pop(job_id, None)
    save_jobs()
    return True


def save_jobs() -> None:
    """Снимок журнала на диск: 20 последних задач вполне хватает.

    Замены идут параллельно, поэтому пишем под локом и через временный файл:
    запись «в лоб» из двух задач оставляла на диске перетёртый JSON, и после
    рестарта журнал не поднимался.
    """
    try:
        config.data_dir.mkdir(parents=True, exist_ok=True)
        with _SAVE_LOCK:
            snapshot = {key: job.as_dict()
                        for key, job in list(JOBS.items())[-20:]}
            payload = json.dumps(snapshot, ensure_ascii=False)
            tmp = JOBS_FILE.with_suffix(".tmp")
            tmp.write_text(payload, encoding="utf-8")
            tmp.replace(JOBS_FILE)
    except OSError as exc:  # noqa: BLE001
        log_line = f"replace: не удалось сохранить журнал задач ({exc})"
        print(log_line)


def load_jobs() -> None:
    """Поднять журнал с диска, не теряя начатые замены.

    Рестарт панели (обновление, падение, OOM) убивает корутину пайпа. Раньше
    такая задача помечалась «прервано» и на этом всё заканчивалось: машина уже
    удалена, новая заказана, а нода на ней так и не развёрнута — сервис лежал
    до ручного вмешательства.

    Теперь задача помечается `interrupted` и попадает в очередь восстановления:
    `resume_interrupted()` сверяет факты (домен → IP → машина → нода → туннель)
    и продолжает пайп с того места, где он реально остановился.
    """
    if not JOBS_FILE.exists():
        return
    try:
        raw = json.loads(JOBS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    if not isinstance(raw, dict):
        return
    for key, item in raw.items():
        if not isinstance(item, dict):
            continue
        job = ReplaceJob(
            id=str(item.get("id") or key),
            address=str(item.get("address") or ""),
            strategy=str(item.get("strategy") or "change_ip"),
            dry_run=bool(item.get("dry_run")),
            status=str(item.get("status") or "pending"),
            step=str(item.get("step") or ""),
            steps=item.get("steps") if isinstance(item.get("steps"), list) else [],
            old_ip=str(item.get("old_ip") or ""),
            new_ip=str(item.get("new_ip") or ""),
            domain=str(item.get("domain") or ""),
            message=str(item.get("message") or ""),
            reason=item.get("reason") if isinstance(item.get("reason"), dict) else {},
            provider=str(item.get("provider") or ""),
            server_id=str(item.get("server_id") or ""),
            phase=str(item.get("phase") or ""),
            attempts=int(item.get("attempts") or 0),
            cancelled=bool(item.get("cancelled")),
            started_at=float(item.get("started_at") or time.time()),
            finished_at=item.get("finished_at"),
        )
        if job.status in {"pending", "running"}:
            interrupted_now = True
        else:
            # Задачи, которые старый код уже успел «похоронить» строкой
            # «панель перезапускалась…», тоже поднимаем: машина могла быть уже
            # заказана, а нода так и не установлена.
            interrupted_now = (job.status == "error"
                               and "панель перезапускалась" in (job.message or ""))
        if interrupted_now:
            if not job.phase and job.new_ip and job.new_ip != job.old_ip:
                # Адрес уже сменился — значит машину пересоздали до рестарта.
                job.phase = "ordered"
            job.status = "interrupted"
            job.step = "возобновление"
            job.finished_at = None
            job.message = (
                "панель перезапустилась во время замены — задача продолжится "
                "автоматически: панель сверит домен, машину у провайдера и ноду "
                "в Marzban и доведёт пайп до конца"
            )
            job.steps = [*job.steps, {"name": "возобновление", "status": "warn",
                                      "detail": job.message,
                                      "at": time.strftime("%H:%M:%S")}]
        JOBS[job.id] = job

    # Мусор прошлых версий: если по этому адресу позже была успешная замена,
    # прерванную задачу не показываем в UI и не возобновляем — иначе карточка
    # «прервано» висит вечно, хотя нода уже работает на новом адресе.
    latest_done: dict[str, float] = {}
    for job in JOBS.values():
        if job.status == "done":
            latest_done[job.address] = max(latest_done.get(job.address, 0.0),
                                           job.started_at)
    stale = [job.id for job in JOBS.values()
             if job.status == "interrupted"
             and latest_done.get(job.address, 0.0) > job.started_at]
    for job_id in stale:
        JOBS.pop(job_id, None)
    if stale:
        save_jobs()


def log(job: ReplaceJob, text: str) -> None:
    stamp = time.strftime("%H:%M:%S")
    for line in str(text).splitlines() or [""]:
        bus.publish(job.id, f"[{stamp}] {line.rstrip()}")


def mark(job: ReplaceJob, name: str, status: str, detail: str = "") -> None:
    """status: ok | warn | skip | error."""
    job.step = name
    job.steps.append({"name": name, "status": status, "detail": detail,
                      "at": time.strftime("%H:%M:%S")})
    icon = {"ok": "✓", "warn": "!", "skip": "–", "error": "✗"}.get(status, "•")
    log(job, f"{icon} {name}" + (f": {detail}" if detail else ""))
    logger.info("замена %s · %s %s%s", job.address, icon, name,
                f": {detail}" if detail else "")
    save_jobs()


def is_ipv4(text: str) -> bool:
    parts = (text or "").strip().split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)



async def resolve_address(address: str) -> tuple[str, str]:
    """Строка чекера → (IP, домен). В подписке адрес ноды — домен, это норма."""
    address = (address or "").strip()
    if is_ipv4(address):
        return address, ""
    answers = await asyncio.to_thread(dns.doh_lookup, address)
    for ips in answers.values():
        for ip in ips:
            if is_ipv4(ip):
                return ip, address
    raise ProviderError(f"{address}: домен не резолвится, менять нечего")


async def _node_for(db: Session, settings: dict, ip: str) -> ServerNode | None:
    # Выбор живой записи общий с движком ротации: на одном IP бывает фантом
    # без хостера, и `first()` возвращал именно его.
    node = rotation._node_for_ip(db, ip)  # noqa: SLF001
    if node and node.provider and node.provider_server_id:
        return node
    return await rotation.resolve_node_by_ip(db, settings, ip) or node


async def _wait_dns(name: str, expect_ip: str, timeout: float = 180.0) -> dict:
    """DoH-резолверы отдают новый адрес не сразу: TTL 60 плюс кэши провайдеров."""
    deadline = time.time() + timeout
    result = await asyncio.to_thread(dns.doh_verify, name, expect_ip)
    while not result["ok"] and time.time() < deadline:
        await asyncio.sleep(15)
        result = await asyncio.to_thread(dns.doh_verify, name, expect_ip)
    return result


async def verify_tunnel(settings: dict, new_ip: str, old_ip: str, domain: str,
                        attempts: int = 3, pause: float = 10.0) -> tuple[bool, str]:
    """Туннель проверяем по новому IP, а не по домену.

    Так результат не зависит от кэша DNS на самой панели: если нода встала и
    слушает, туннель ответит сразу, ещё до истечения TTL записи.
    """
    link = (settings.get("sub_link") or "").strip()
    if not link:
        return False, "не задана ссылка на подписку — проверить нечем"
    endpoints = parse_subscription(await checks.fetch_subscription(link))
    targets = {value for value in (old_ip, domain) if value}
    picks = [ep for ep in endpoints if ep.get("address") in targets][:8]
    if not picks:
        return False, f"в подписке нет конфигов для {domain or old_ip}"
    clones = [{**ep, "address": new_ip} for ep in picks]
    checker = checks._make_checker(settings)
    detail = "нет ответа"
    for attempt in range(attempts):
        results = await checker.check_ips(clones)
        res = results.get(new_ip) or {}
        if res.get("status") == "ok":
            latency = int(res.get("latency_ms") or 0)
            return True, f"{new_ip} отвечает, {latency} мс"
        detail = str(res.get("detail") or res.get("status") or "нет ответа")[:180]
        if attempt + 1 < attempts:
            await asyncio.sleep(pause)
    return False, f"{new_ip} не отвечает: {detail}"


async def _pipeline(job: ReplaceJob, db: Session, settings: dict) -> None:
    old_ip, domain = await resolve_address(job.address)
    job.old_ip = old_ip
    job.phase = job.phase or "resolved"
    save_jobs()
    mark(job, "адрес", "ok",
         f"{job.address} → {old_ip}" + (f", домен {domain}" if domain else ""))

    node = await _node_for(db, settings, old_ip)
    if not (node and node.provider and node.provider_server_id):
        raise ProviderError(
            f"IP {old_ip} не привязан ни к одному серверу у провайдеров: "
            "проверьте API-ключи («Настройки → Хостинги») или привяжите ноду "
            "в «Автоноде»"
        )
    # Привязка нужна восстановлению: после рестарта панели задача ищет машину
    # по провайдеру и id, а не по домену (он уже может смотреть на мёртвый IP).
    job.provider = node.provider
    job.server_id = str(node.provider_server_id)
    save_jobs()
    mark(job, "нода", "ok",
         f"{node.name or old_ip} · {node.provider} #{node.provider_server_id}")

    # Способ замены определяет сам провайдер: у Aeza адрес живой машины не
    # поменять (лимит account.ip.daily), поэтому «Заменить» = удалить и заказать
    # такую же новую; Timeweb меняет floating IPv4 без пересоздания машины.
    provider = get_provider(node.provider, settings)
    recreate = (getattr(provider, "replace_strategy", "change_ip") == "recreate"
                or (job.strategy or "") == "recreate")

    # Ноды, заведённые до «Автоноды», лежат без marzban_node_id — без него мастер
    # не узнает про новый адрес. Ищем по текущему IP до смены адреса.
    if node.marzban_node_id:
        mark(job, "Marzban", "ok",
             f"нода #{node.marzban_node_id} — адрес обновится после смены IP")
    else:
        try:
            linked = await rotation.link_marzban_node(db, settings, node)
        except Exception as exc:  # noqa: BLE001
            linked = None
            mark(job, "Marzban", "warn", f"не удалось сопоставить ноду: {exc}")
        if linked:
            mark(job, "Marzban", "ok",
                 f"нода сопоставлена: #{linked['marzban_node_id']} "
                 f"({linked['marzban_name']})")
        elif (settings.get("marzban_base_url") or "").strip():
            mark(job, "Marzban", "warn",
                 "нода не сопоставлена с Marzban по IP — адрес в мастере "
                 "останется старым (Настройки → «Проверить Marzban»)")

    client = dns.dns_client(settings)
    names: list[str] = []
    if domain:
        names = [domain]
    elif client.configured:
        try:
            names = await client.names_for_ip(old_ip)
        except dns.DnsError as exc:
            mark(job, "DNS", "warn", str(exc))
    if not names:
        template = (settings.get("dns_template") or "").strip()
        # Имя сервера у провайдера («Germany2», «Poland2») — ещё не домен ноды:
        # создавать по нему A-запись значит плодить мусор в зоне. Шаблон
        # применяем только к «normal» именам вроде massive-amber или de5.
        label = (node.name or "").strip()
        if template and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,30}", label):
            names = [template.replace("{node}", label)]
    if names:
        job.domain = names[0]
        mark(job, "домен", "ok", ", ".join(names))
    else:
        names = []
        mark(job, "домен", "warn",
             f"для {old_ip} нет A-записи — DNS не трогаю; адреса в подписке "
             f"обновятся через хосты Marzban")

    # Провайдер спишет деньги сразу, а домен без токена останется на старом IP:
    # такую ротацию нельзя даже начинать.
    if names and settings_store.get_bool(db, "dns_enabled") and not client.configured:
        raise dns.DnsError(
            "не задан Cloudflare API-токен: домен останется на старом адресе, "
            "поэтому смену IP не запускаю. Настройки → «DNS нод»"
        )

    if job.dry_run:
        mark(job, "пересоздание" if recreate else "смена IP", "skip",
             "пробный прогон: ни удаления, ни заказа не было" if recreate
             else "пробный прогон: провайдер не вызывался")
        job.new_ip = old_ip
        return

    if recreate:
        # Журнал «Ротации» для пересоздания: его читает cooldown авторежима
        # (`rotation._guard`) и страница «Ротации». У change_ip запись ведёт
        # сам `rotation.execute` — дублировать её здесь нельзя, иначе на одну
        # замену появлялись бы две строки.
        if not job.dry_run:
            try:
                job.log_id = rotation._start_log(
                    db, node.provider, str(node.provider_server_id),
                    "recreate", old_ip).id
            except Exception as exc:  # noqa: BLE001
                logger.warning("журнал ротации не открыт: %s", exc)
        # Провайдер не меняет адрес существующей машине: «замена» = пересоздание
        # (удалить → заказать новую), об этом же говорит план в панели.
        job.strategy = "recreate"
        new_ip = await _recreate(job, db, settings, node, old_ip, provider)
    else:
        _check_cancel(job)
        # `manual=True` — не «нажал человек», а «страховки уже проверены
        # вызывающей стороной»: авто-ротация проверяет cooldown до старта пайпа
        # (`rotation._handle_blocks`), ручная кнопка им не ограничена. Внутри
        # `execute` проверка была бы второй и блокировала бы пайп его же
        # записью в журнале.
        result = await rotation.execute(node.provider, node.provider_server_id,
                                        db, settings, job.strategy, notify=False,
                                        manual=True)
        new_ip = str(result.get("new_ip") or "")
        job.new_ip = new_ip
        if not new_ip or new_ip == old_ip:
            raise ProviderError(
                f"провайдер не выдал новый IP (остался {old_ip}). "
                "Проверьте, что у сервера доступна смена IP."
            )
        mark(job, "смена IP", "ok", f"{old_ip} → {new_ip}")
        details = result.get("details") or {}
        if details.get("guest_applied"):
            mark(job, "ОС машины", "ok",
                 f"адрес {new_ip} прописан на интерфейсе и сохранён в systemd — "
                 "переживёт перезагрузку")
        elif details.get("api_only"):
            mark(job, "ОС машины", "ok",
                 f"адрес {new_ip} подхвачен машиной без входа по SSH — "
                 "смена сделана по API провайдера")
        if len(details.get("ips") or []) > 1:
            # Hostes не переносит адрес, а покупает второй: старый остаётся жить.
            mark(job, "старый IP", "warn",
                 f"{old_ip} остался на сервере ({', '.join(details['ips'])}); "
                 "убрать его можно только в панели провайдера")
        elif details.get("released"):
            mark(job, "старый IP", "ok",
                 f"{', '.join(details['released'])} снят с аккаунта — "
                 "платить за два адреса не нужно")
        if details.get("charged"):
            mark(job, "оплата", "ok",
                 f"списано {details['charged']} {details.get('currency') or ''}".strip())
        # БД должна знать новый адрес: следующая замена ищет ноду по её текущему IP.
        if node.ip != new_ip:
            # Автоимя `node-<старый IP>` переводим на новый адрес: иначе в
            # панели и в подписи ноды остаётся IP, которого у машины уже нет.
            node.name = name_for_ip(node.name, old_ip, new_ip) or node.name
            node.ip = new_ip
            db.add(node)
            db.commit()

    if not names:
        mark(job, "DNS", "skip", "A-запись не найдена — править нечего")
    elif not settings_store.get_bool(db, "dns_enabled"):
        mark(job, "DNS", "skip", "обновление DNS выключено в настройках")
    else:
        if not client.configured:
            raise dns.DnsError(
                "не заданы Cloudflare API-токен и/или зона — домен остался на "
                f"старом IP {old_ip}. Настройки → «DNS нод»"
            )
        changes: list[str] = []
        for name in names:
            res = await client.upsert(name, new_ip)
            changes.append(f"{name} → {new_ip} ({res['action']})")
        mark(job, "DNS", "ok", "; ".join(changes))
        verification = await _wait_dns(names[0], new_ip)
        summary = ", ".join(f"{k}: {'да' if new_ip in v else (', '.join(v) or 'нет')}"
                            for k, v in verification["answers"].items())
        mark(job, "DNS-проверка", "ok" if verification["ok"] else "warn",
             f"{names[0]} → {new_ip} ({summary})")

    if recreate:
        # Ноду на новой машине уже поднял деплой (ensure_node: строка Marzban
        # переиспользуется по имени), поэтому здесь остаётся перевесить хосты,
        # если в подписке были IP, и добить переподключение.
        try:
            client_m = _marzban(settings)
            moved = await client_m.sync_hosts_address(old_ip, new_ip)
            if moved:
                mark(job, "хосты Marzban", "ok",
                     f"перевешено {len(moved)}: " + "; ".join(moved[:3]))
            else:
                mark(job, "хосты Marzban", "skip",
                     "адреса в подписке — домены: они уже смотрят на новый IP через DNS")
        except Exception as exc:  # noqa: BLE001
            mark(job, "хосты Marzban", "warn", f"не обновлены: {exc}")
        if node.marzban_node_id:
            try:
                state = await _marzban(settings).reattach(node.marzban_node_id)
                mark(job, "Marzban", "ok",
                     f"нода #{node.marzban_node_id} → {new_ip}, {state.get('status')}")
            except Exception as exc:  # noqa: BLE001
                mark(job, "Marzban", "warn",
                     f"нода #{node.marzban_node_id} на {new_ip}, но не "
                     f"переподключилась: {exc}")
    elif node.marzban_node_id:
        try:
            client_m = _marzban(settings)
            await client_m.update_node(node.marzban_node_id, address=new_ip)
            synced = await client_m.sync_hosts_address(old_ip, new_ip)
            # Мастер держит открытую сессию со старым адресом: без reconnect нода
            # висит в error («Connection timed out») при живых портах.
            try:
                state = await client_m.reattach(node.marzban_node_id)
                reattached = f", нода {state.get('status')}"
            except Exception as exc:  # noqa: BLE001
                reattached = f", нода не переподключилась: {exc}"
            mark(job, "Marzban", "ok",
                 f"нода #{node.marzban_node_id} → {new_ip}; хостов перевешено: "
                 f"{len(synced)}{reattached}")
        except Exception as exc:  # noqa: BLE001
            mark(job, "Marzban", "warn", f"не обновлён: {exc}")
    else:
        mark(job, "Marzban", "skip", "нода не привязана к Marzban (node_id пуст)")

    ok, detail = await verify_tunnel(settings, new_ip, old_ip, job.domain)
    mark(job, "проверка туннеля", "ok" if ok else "warn", detail)
    if not ok:
        job.message = f"IP сменён на {new_ip}, но туннель не ответил: {detail}"



def _config_summary(config: dict, fallback_id: str = "") -> str:
    """Строка «что за машина» для журнала: у провайдеров разные поля."""
    parts = [f"#{config.get('server_id') or fallback_id or '—'}"]
    if config.get("product_name"):
        parts.append(str(config["product_name"]))
    elif config.get("preset_id"):
        parts.append(f"тариф {config['preset_id']}")
    conf = config.get("configuration") or {}
    if conf.get("cpu") or conf.get("ram"):
        parts.append(f"{conf.get('cpu') or '?'} CPU / {conf.get('ram') or '?'} МБ / "
                     f"{conf.get('disk') or '?'} МБ")
    if config.get("location"):
        parts.append(str(config["location"]))
    os_name = config.get("os_name") or config.get("os")
    if os_name:
        parts.append(f"ОС {os_name}")
    if config.get("term"):
        parts.append(f"тариф {config['term']}")
    return " · ".join(parts)


def _quote_summary(quote: dict, config: dict) -> str:
    """Цена новой машины: у почасовых хостеров показываем и час, и месяц."""
    currency = str(quote.get("currency") or "")
    hourly = quote.get("hourly")
    monthly = quote.get("price") or quote.get("monthly")
    if hourly:
        text = f"≈{hourly} {currency}/час"
        if monthly:
            text += f" (≈{monthly} {currency}/мес)"
    elif monthly is not None:
        text = f"{monthly} {currency}/{config.get('term') or 'период'}"
    else:
        text = "цена не определена — решает ответ API"
    balance = quote.get("balance")
    if balance is not None:
        text += f", на балансе {balance} {currency}"
    return text


async def _recreate(job: ReplaceJob, db: Session, settings: dict, node: ServerNode,
                    old_ip: str, provider) -> str:
    """Удалить машину и заказать такую же новую — иначе адрес не поменять.

    Так работают провайдеры с `replace_strategy = "recreate"`: у Aeza смена IP
    упирается в лимит `account.ip.daily` (3 в сутки на аккаунт) и стоит 2 ₽, у
    Timeweb основной IPv4 нельзя ни удалить, ни заменить у живой машины.
    Сценарий панели: снять конфигурацию живой машины, удалить её, заказать такую
    же новую (у неё сразу чистый IP) и развернуть на ней ноду через «Автоноду».
    """
    label = getattr(provider, "label", node.provider) or node.provider

    # Привязка могла устареть: провайдер пересоздал машину под тем же IP, и в
    # базе остался id удалённого сервиса (Aeza отвечает «invalid status»).
    rebound = await rotation.rebind_stale_binding(db, provider, node)
    if rebound:
        mark(job, "привязка", "warn", rebound)

    config = await provider.server_config(node.provider_server_id)
    mark(job, "конфигурация", "ok", _config_summary(config, node.provider_server_id))

    # Цена проверяется до удаления: если баланса не хватает, пайп встанет здесь,
    # а машина останется живой.
    quote = await provider.order_preview(config)
    mark(job, "цена", "ok", _quote_summary(quote, config))

    # Заказы у провайдера — по одному: у Aeza в аккаунте лимит 5 машин (две
    # параллельные замены дали бы 6 и отказ), у Hostes кабинет занят
    # провижинингом. Остальные шаги (DNS, Marzban, деплой ноды) идут параллельно.
    async with _order_lock(provider.key):
        # Отмена имеет смысл только до удаления: после него нода останется без
        # машины, поэтому пайп обязан довести заказ до конца.
        _check_cancel(job)
        known = {item.id for item in await provider.list_servers()}

        await provider.delete_server(node.provider_server_id)
        if not await provider.wait_gone(node.provider_server_id):
            raise ProviderError(
                f"{label}: сервер #{node.provider_server_id} не исчез из аккаунта — "
                "заказ новой машины может упереться в лимит, поэтому пайп остановлен. "
                f"Проверьте сервис в ЛК {label}"
            )
        # Точка невозврата: машины больше нет. Фиксируем на диске, чтобы после
        # рестарта панели задача знала, что старый адрес уже отпущен.
        job.phase = "deleted"
        save_jobs()
        mark(job, "удаление машины", "ok",
             f"#{node.provider_server_id} удалён — старый адрес {old_ip} отпущен")

        await provider.create_server(
            config, name=node.name or config.get("name") or f"node-{old_ip}")
    fresh = await provider.wait_new_server(known, on_tick=lambda text: log(job, text))
    if not fresh:
        raise ProviderError(
            f"{label}: заказ отправлен, но новая машина не появилась за 20 минут. "
            f"Старая уже удалена — проверьте заказ в ЛК {label} "
            "(он мог встать в очередь)"
        )
    mark(job, "заказ новой", "ok",
         f"сервер #{fresh['id']} ({fresh['name']}) создан")
    new_ip = str(fresh["ip"])
    job.new_ip = new_ip
    job.server_id = str(fresh["id"])
    job.phase = "ordered"
    save_jobs()
    mark(job, "новый адрес", "ok", f"{old_ip} → {new_ip}")

    # Имя ноды — по актуальному адресу: хостеру имя уходило до заказа (нового
    # IP ещё не было), поэтому машина называлась по прежнему. В панели, в
    # уведомлениях и в Marzban держим имя текущего IP: иначе кажется, что
    # машины с таким адресом в аккаунте нет.
    new_name = name_for_ip(node.name, old_ip, new_ip) or node.name
    deployed = await _deploy_node(job, settings, node, fresh, new_ip, new_name)
    job.phase = "deployed"
    save_jobs()
    old_node_id = node.marzban_node_id
    node.ip = new_ip
    node.name = new_name
    # ID сервиса тоже новый: следующая замена ищет машину по нему, и со старым
    # значением она упала бы на «сервис не найден».
    node.provider_server_id = str(fresh["id"])
    node.marzban_node_id = deployed.get("node_id") or old_node_id
    node.status = "connected"
    db.add(node)
    db.commit()
    # «Автонода» сохранила сервер отдельной записью (по новому IP) — это дубль:
    # в чекере одна нода должна соответствовать одной строке. Сначала собираем
    # список, потом удаляем: иначе `db.delete` внутри итерации ломает выборку,
    # и мёртвая запись остаётся в базе.
    duplicates = db.exec(select(ServerNode).where(ServerNode.ip == new_ip)).all()
    for row in duplicates:
        if row.id != node.id:
            db.delete(row)
    db.commit()
    if old_node_id and old_node_id != node.marzban_node_id:
        mark(job, "старая нода", "warn",
             f"нода #{old_node_id} осталась в Marzban без машины — удалите её "
             "в панели Marzban (хосты-домены при этом не пострадают)")
    return new_ip


async def _deploy_node(job: ReplaceJob, settings: dict, node: ServerNode,
                       fresh: dict, new_ip: str, name: str = "") -> dict:
    """Развернуть ноду на новой машине: SSH → marzban-node → нода в Marzban."""
    from .deploy import JOBS, DeployJob, run_deploy, setup_node_command
    from .logbus import bus as log_bus

    password = str(fresh.get("password") or "")
    if not password:
        raise ProviderError(
            f"машина #{fresh.get('id')} ({new_ip}) создана, но root-пароль не "
            f"пришёл в API {node.provider}. Возьмите его в ЛК провайдера и "
            f"запустите «Автоноду» вручную для {new_ip}"
        )
    deploy_job = DeployJob(
        id=uuid4().hex,
        host=new_ip,
        port=22,
        username="root",
        password=password,
        # Имя ноды в Marzban: актуальный адрес, а не прежний IP машины.
        name=(name or node.name or fresh.get("name") or f"node-{new_ip}")[:40],
        location=str(node.location or ""),
        # Ставим ноду скриптом setup-node.sh: firewall (INPUT DROP, блок SMTP,
        # BitTorrent и приватных сетей) применяется до Docker и marzban-node,
        # поэтому машина не светит исходящими соединениями в первые минуты —
        # именно за это хостеры присылают abuse-тикеты.
        command=setup_node_command(),
        # Хосты в подписке — домены (uk1.bastrvpn.site и т.п.): они уже есть,
        # новая нода должна их подхватить, а не наплодить дублей с IP.
        add_host=False,
        # Сводное уведомление пишет пайп замены: без дубля «нода развёрнута».
        notify=False,
    )
    log(job, f"установка ноды на {new_ip}: SSH root + marzban-node (5–15 минут)")
    # Задача попадает в «Автоноду»: прогресс установки видно отдельной строкой,
    # а не только в журнале замены.
    JOBS[deploy_job.id] = deploy_job
    await run_deploy(deploy_job)
    for line in log_bus.history(deploy_job.id):
        if line != "__done__":
            log(job, line)
    if deploy_job.status != "done":
        raise ProviderError(
            "нода не установилась на новой машине: "
            f"{deploy_job.error or 'смотрите журнал «Автоноды»'}. Машина {new_ip} "
            "жива — повторите развёртывание через «Автоноду»"
        )
    mark(job, "установка ноды", "ok",
         f"marzban-node поднят, нода #{deploy_job.node_id} подключена к Marzban")
    return {"node_id": deploy_job.node_id, "public_ip": deploy_job.public_ip}


def _marzban(settings: dict):
    from .deploy import marzban_client  # локально: deploy тянет asyncssh

    return marzban_client(settings)


def start(address: str, strategy: str = "change_ip",
          dry_run: bool = False, reason: dict | None = None) -> ReplaceJob:
    """Создаёт задачу и запускает пайп (вызывается из роутера).

    `reason` — откуда пришла замена (кнопка, авторежим). Диагностику «почему»
    пайп собирает сам из чекера и детекции РФ, поэтому в уведомлении видно и
    причину, и результат.
    """
    job = ReplaceJob(id=uuid4().hex, address=(address or "").strip(),
                     strategy=strategy or "change_ip", dry_run=bool(dry_run),
                     reason=dict(reason or {}))
    # Вторая замена того же адреса одновременно — это два заказа и потеря
    # машины: пайп идёт 10–20 минут, а авторежим и кнопка могут совпасть.
    existing = running(job.address)
    if existing is not None:
        return existing
    JOBS[job.id] = job
    save_jobs()
    asyncio.create_task(run(job))
    return job


def running(address: str = "") -> ReplaceJob | None:
    """Активная задача: с `address` — только по этой ноде, без — любая."""
    for job in JOBS.values():
        if job.status in ("pending", "running"):
            if not address or job.address == address:
                return job
    return None


def running_count() -> int:
    """Сколько замен идёт прямо сейчас — для лимита «Замен одновременно»."""
    return sum(1 for job in JOBS.values() if job.status in ("pending", "running"))


def interrupted() -> list[ReplaceJob]:
    """Задачи, оборванные рестартом панели и ждущие восстановления."""
    return [job for job in JOBS.values() if job.status == "interrupted"]


async def _port_open(host: str, port: int = 62050, timeout: float = 5.0) -> bool:
    """Слушает ли нода свой порт — проверка без подписки (её может не быть)."""
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout)
    except (OSError, asyncio.TimeoutError):
        return False
    writer.close()
    try:
        await writer.wait_closed()
    except (OSError, asyncio.TimeoutError):
        pass
    return True


def _deep_password(payload: object, depth: int = 0) -> str:
    """root-пароль из карточки сервиса: у провайдеров он лежит в разных полях."""
    if depth > 4:
        return ""
    if isinstance(payload, dict):
        for key in ("rootPassword", "password", "root_pass", "rootPasswordPlain"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        for value in payload.values():
            found = _deep_password(value, depth + 1)
            if found:
                return found
    elif isinstance(payload, list):
        for item in payload:
            found = _deep_password(item, depth + 1)
            if found:
                return found
    return ""


async def _root_password(provider, server_id: str) -> str:
    """Пароль root из API провайдера: без него ноду после рестарта не поднять."""
    details = getattr(provider, "server_details", None)
    if not callable(details) or not server_id:
        return ""
    try:
        data = await details(server_id)
    except ProviderError:
        return ""
    return _deep_password(data)

async def _find_machine(settings: dict, job: ReplaceJob,
                        ips: list[str]) -> tuple[object | None, str, str]:
    """Найти машину задачи у провайдера по новому или старому адресу.

    Порядок важен: после пересоздания старый IP уже отпущен и может принадлежать
    чужой машине, поэтому сначала смотрим адрес, который пайп успел записать.
    """
    keys: list[str] = []
    if job.provider:
        keys.append(job.provider)
    keys += [key for key in ("hostes", "timeweb", "aeza") if key not in keys]

    # Сначала по id из журнала: провайдер может выдать адрес, отличный от того,
    # что пришёл в ответе заказа (в инциденте de1 в задаче был .203, а машина
    # поднялась на .204) — поиск только по IP такую машину не находит.
    if job.server_id:
        for key in keys:
            provider = get_provider(key, settings)
            if not provider.configured:
                continue
            try:
                servers = await provider.list_servers()
            except ProviderError:
                continue
            for item in servers:
                if str(item.id) == job.server_id and item.ip:
                    return provider, str(item.ip), str(item.id)

    # Затем по имени из домена: если адрес в журнале устарел и id не сохранился,
    # живая машина всё равно узнаётся по имени («de1.bastrvpn.site» → «DE1»).
    label = (job.address or "").split(".")[0].strip().lower()
    if label:
        for key in keys:
            provider = get_provider(key, settings)
            if not provider.configured:
                continue
            try:
                servers = await provider.list_servers()
            except ProviderError:
                continue
            hits = [item for item in servers
                    if (item.name or "").strip().lower() == label and item.ip]
            if len(hits) == 1:
                return provider, str(hits[0].ip), str(hits[0].id)

    for ip in [value for value in ips if value]:
        for key in keys:
            provider = get_provider(key, settings)
            if not provider.configured:
                continue
            try:
                found = await provider.find_server_by_ip(ip)
            except ProviderError:
                continue
            if found is not None:
                return provider, str(found.ip or ip), str(found.id)
    return None, "", ""


async def _recover(job: ReplaceJob, db: Session, settings: dict) -> None:
    """Довести прерванную замену до конца по фактическому состоянию.

    Ничего не заказывает вслепую: сначала смотрит, что реально есть — машина у
    провайдера, DNS, нода в Marzban, открытый порт ноды. Заказ новой машины
    остаётся только для случая, когда старую ещё не удаляли.
    """
    old_ip, domain = await resolve_address(job.address)
    job.old_ip = job.old_ip or old_ip
    if domain:
        job.domain = job.domain or domain
    mark(job, "сверка", "ok",
         f"{job.address} → {old_ip} · шаг пайпа: {job.phase or 'начало'}")

    ips = ([job.new_ip] if job.new_ip else []) + [old_ip]
    provider, machine_ip, machine_id = await _find_machine(settings, job, ips)
    if provider is None or not machine_ip:
        if job.phase in {"", "resolved"}:
            mark(job, "сверка", "warn",
                 "машина на месте по старому адресу — повторяю замену целиком")
            job.phase = ""
            await _pipeline(job, db, settings)
            job.status = "done"
            job.phase = "done"
            return
        raise ProviderError(
            f"{job.address}: панель перезапустилась уже после удаления машины "
            f"(шаг «{job.phase}»), а новой машины у провайдера нет. Домен "
            f"по-прежнему смотрит на мёртвый {old_ip}. Нужна свободная машина: "
            "пополните баланс или освободите лимит сервисов и запустите замену "
            "вручную — автоматически заказывать «вслепую» панель не будет."
        )

    job.provider = getattr(provider, "key", job.provider)
    job.server_id = machine_id
    job.new_ip = machine_ip
    save_jobs()
    mark(job, "машина", "ok",
         f"{getattr(provider, 'label', job.provider)} #{machine_id} · {machine_ip}")

    node = await _node_for(db, settings, machine_ip)
    if node is None:
        node = db.exec(select(ServerNode).where(
            ServerNode.provider == job.provider,
            ServerNode.provider_server_id == machine_id)).first()
    if node is None:
        node = ServerNode(name=f"node-{machine_ip}", ip=machine_ip,
                          provider=job.provider, provider_server_id=machine_id,
                          status="deploying")
        mark(job, "нода", "warn",
             f"записи не было — заведена по машине {machine_ip}")
    else:
        node.name = name_for_ip(node.name, job.old_ip or old_ip, machine_ip) or node.name
        node.ip = machine_ip
        node.provider = job.provider
        node.provider_server_id = machine_id
        mark(job, "нода", "ok", f"#{node.id} {node.name or machine_ip}")
    db.add(node)
    db.commit()
    db.refresh(node)

    client = dns.dns_client(settings)
    if job.domain and client.configured:
        try:
            await client.upsert(job.domain, machine_ip)
            mark(job, "DNS", "ok", f"{job.domain} → {machine_ip}")
        except dns.DnsError as exc:
            mark(job, "DNS", "warn", str(exc))

    if node.marzban_node_id:
        try:
            await _marzban(settings).update_node(node.marzban_node_id,
                                                 address=machine_ip)
            mark(job, "Marzban", "ok",
                 f"нода #{node.marzban_node_id} → {machine_ip}")
        except Exception as exc:  # noqa: BLE001
            mark(job, "Marzban", "warn", f"адрес ноды не обновлён: {exc}")
    else:
        try:
            linked = await rotation.link_marzban_node(db, settings, node)
        except Exception as exc:  # noqa: BLE001
            linked = None
            mark(job, "Marzban", "warn", f"не удалось сопоставить ноду: {exc}")
        if linked:
            mark(job, "Marzban", "ok",
                 f"нода сопоставлена: #{linked['marzban_node_id']}")

    alive, detail = False, "проверить нечем"
    if (settings.get("sub_link") or "").strip():
        alive, detail = await verify_tunnel(settings, machine_ip,
                                            job.old_ip or old_ip, job.domain)
    if not alive and await _port_open(machine_ip):
        alive, detail = True, f"{machine_ip}:62050 отвечает — нода работает"
    if alive:
        mark(job, "проверка туннеля", "ok", detail)
        node.status = "connected"
        db.add(node)
        db.commit()
        job.message = f"восстановлено после рестарта панели: {detail}"
        job.status = "done"
        job.phase = "done"
        return

    mark(job, "проверка туннеля", "warn", detail)
    password = await _root_password(provider, machine_id)
    if not password:
        raise ProviderError(
            f"{getattr(provider, 'label', job.provider)} #{machine_id}: машина "
            f"жива ({machine_ip}), но нода не отвечает, а root-пароль в API "
            "провайдера недоступен. Разверните ноду вручную: «Автонода» → "
            f"{machine_ip}"
        )
    await _deploy_node(job, settings, node, {
        "id": machine_id, "name": node.name or "", "ip": machine_ip,
        "password": password,
    }, machine_ip, node.name or "")
    node.ip = machine_ip
    node.provider = job.provider
    node.provider_server_id = machine_id
    node.status = "connected"
    db.add(node)
    db.commit()
    job.message = "нода развёрнута заново после рестарта панели"
    mark(job, "итог", "ok", job.message)
    job.status = "done"
    job.phase = "done"


async def resume(job: ReplaceJob) -> None:
    """Продолжить прерванную задачу (вызывается при старте панели)."""
    job.status = "running"
    job.attempts += 1
    save_jobs()
    log(job, f"возобновление после рестарта панели (попытка {job.attempts})")
    try:
        with Session(engine) as db:
            settings = settings_store.get_all(db)
            await _recover(job, db, settings)
    except (ProviderError, dns.DnsError) as exc:
        job.status = "error"
        job.message = str(exc)
        mark(job, "остановлено", "error", str(exc)[:300])
    except Exception as exc:  # noqa: BLE001
        job.status = "error"
        job.message = f"{type(exc).__name__}: {exc}"
        mark(job, "остановлено", "error", job.message[:300])
    finally:
        job.finished_at = time.time()
        save_jobs()
        bus.publish(job.id, "__done__")
        _close_rotation_log(job)
        _notify_finished(job)


async def resume_interrupted() -> int:
    """Поднять все задачи, оборванные рестартом (по одной, без гонки за заказ)."""
    pending = sorted(interrupted(), key=lambda job: job.started_at)
    done = 0
    for job in pending:
        if job.dry_run:
            job.status = "done"
            job.phase = "done"
            job.message = "пробный прогон прерван рестартом — повтор не нужен"
            save_jobs()
            continue
        try:
            await resume(job)
            done += 1
        except Exception as exc:  # noqa: BLE001
            logger.exception("возобновление %s упало: %s", job.address, exc)
        await asyncio.sleep(2)
    if done:
        logger.info("replace: возобновлено задач после рестарта — %s", done)
    return done


async def drain(timeout: float = 240.0) -> int:
    """Дать активным заменам завершиться перед остановкой панели.

    Вызывается из shutdown-хука: деплой и перезапуск контейнера больше не рвут
    пайп на середине. Возвращает число задач, которые не успели.
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        active = running_count()
        if not active:
            return 0
        await asyncio.sleep(2)
    return running_count()


def _order_lock(provider_key: str) -> asyncio.Lock:
    """Лок на заказ у провайдера: удаление и покупка — по одной за раз.

    Параллельные замены разных нод ускоряются за счёт деплоя, но сами заказы
    остаются последовательными: у Aeza лимит 5 машин в аккаунте (две замены
    сразу = 6 машин и отказ), у Hostes кабинет отвечает 503, пока занят
    предыдущим провижинингом.
    """
    lock = _ORDER_LOCKS.get(provider_key)
    if lock is None:
        lock = asyncio.Lock()
        _ORDER_LOCKS[provider_key] = lock
    return lock


def _reason_text(reason: dict) -> str:
    """Текст причины для шага и ленты — без права уронить пайп.

    Снимок «почему меняем» приходит из двух источников: диагностика панели
    (словари) и авторежим (`rotation._handle_blocks` кладёт `canary` строкой).
    Любая ошибка форматирования не должна отменять замену: раньше AttributeError
    здесь останавливал пайп до удаления машины (прод 10.12, de3/nl1).
    """
    if not isinstance(reason, dict):
        return ""
    try:
        return notifications.reason_summary(reason)
    except Exception as exc:  # noqa: BLE001
        logger.warning("причина замены не собрана: %s", exc)
        return ""


def _notify_finished(job: ReplaceJob) -> None:
    """Событие в ленту «Уведомления»: что было, почему и чем закончилось.

    Telegram отправляют сервисы ротации/деплоя, здесь — только запись в БД,
    чтобы страница показывала историю с причиной и шагами пайпа.
    """
    if job.dry_run:
        return
    duration = int((job.finished_at or time.time()) - job.started_at)
    reason_text = _reason_text(job.reason)
    auto = not _is_manual(job)
    tunnel = next((step for step in reversed(job.steps)
                   if step.get("name") in {"проверка туннеля", "итог"}), None)
    lines: list[str] = []
    if reason_text:
        lines.append(f"Причина: {reason_text}")
    if job.status == "done":
        if job.new_ip:
            lines.append(f"Новый адрес: {job.new_ip}"
                         + (f" · домен {job.domain}" if job.domain else ""))
        if tunnel and tunnel.get("detail"):
            lines.append(f"{tunnel.get('name')}: {tunnel['detail']}")
        if job.message:
            lines.append(job.message)
        lines.append(f"Заняло {duration} с · {len(job.steps)} шагов")
        title = (f"Авторотация: {job.old_ip or job.address} → {job.new_ip or '—'}"
                 if auto else
                 f"IP заменён: {job.old_ip or job.address} → {job.new_ip or '—'}")
        severity = "warn" if job.message else "ok"
    else:
        lines.append(job.message or "причина не указана")
        if job.new_ip:
            lines.append(f"Адрес уже сменился на {job.new_ip} — проверьте ноду")
        lines.append(f"Остановлено на шаге: {job.step or '—'}")
        title = (f"Авторотация не удалась: {job.address}" if auto
                 else f"Замена IP не удалась: {job.address}")
        severity = "err"

    notifications.record_safe(
        kind="rotation",
        severity=severity,
        title=title,
        body="\n".join(lines),
        details={
            "причина": reason_text,
            "source": job.reason.get("source") or "manual",
            "diagnostics": job.reason,
            "steps": job.steps,
            "old_ip": job.old_ip,
            "new_ip": job.new_ip,
            "domain": job.domain,
            "strategy": job.strategy,
            "duration_s": duration,
            "status": job.status,
        },
        address=job.old_ip or job.address,
        job_id=job.id,
    )


async def run(job: ReplaceJob) -> None:
    job.status = "running"
    header = f"замена IP для {job.address}"
    log(job, header + (" (пробный прогон)" if job.dry_run else ""))
    logger.info("%s: старт задачи %s%s", header, job.id[:8],
                " (dry-run)" if job.dry_run else "")
    try:
        with Session(engine) as db:
            settings = settings_store.get_all(db)
            # Почему меняем: серия провалов в чекере + глазами узлов РФ. Снимок
            # попадает и в журнал задачи, и в уведомление — инцидент разбирается
            # по одному экрану, без переключения на «IP-чекер».
            if not job.reason:
                job.reason = notifications.diagnose(db, job.address)
            summary = _reason_text(job.reason)
            if summary:
                mark(job, "причина", "warn", summary)
            await _pipeline(job, db, settings)
        job.status = "done"
        job.phase = "done"
        save_jobs()
        tail = f"готово: {job.old_ip} → {job.new_ip or '—'}"
        if job.message:
            tail = job.message
        log(job, tail)
        mark(job, "итог", "ok" if not job.message else "warn", tail)
    except ProviderError as exc:
        job.status = "error"
        job.message = str(exc)
        mark(job, "остановлено", "error", str(exc)[:300])
    except dns.DnsError as exc:
        job.status = "error"
        job.message = str(exc)
        mark(job, "остановлено", "error", str(exc)[:300])
    except Exception as exc:  # noqa: BLE001
        job.status = "error"
        job.message = f"{type(exc).__name__}: {exc}"
        mark(job, "остановлено", "error", job.message[:300])
    finally:
        job.finished_at = time.time()
        save_jobs()
        bus.publish(job.id, "__done__")
        _close_rotation_log(job)
        _notify_finished(job)


def _close_rotation_log(job: ReplaceJob) -> None:
    """Закрыть запись журнала ротаций и записать итог в статистику.

    Cooldown авторежима (`rotation._guard`) смотрит RotationLog, а страница
    «Статистика» — RotationStat. Пайп общий для кнопки и авторежима, поэтому
    итог пишется здесь: иначе авто-замены не видны ни в истории ротаций, ни в
    статистике, а cooldown по ним не срабатывает.
    """
    if job.dry_run:
        return
    ok = job.status == "done"
    if job.log_id:
        try:
            with Session(engine) as db:
                entry = db.get(RotationLog, job.log_id)
                if entry is not None:
                    entry.status = "done" if ok else "error"
                    entry.new_ip = job.new_ip or ""
                    entry.message = (job.message or "")[:2000]
                    db.add(entry)
                    db.commit()
        except Exception as exc:  # noqa: BLE001
            logger.warning("журнал ротации #%s не закрыт: %s", job.log_id, exc)

    source = str(job.reason.get("source") or "manual")
    trigger = str(job.reason.get("trigger") or "")
    if trigger not in {"checker", "rf", "manual"}:
        trigger = "manual" if source == "manual" else "checker"
    if ok:
        reason = "manual" if source == "manual" else (
            "rf_block" if trigger == "rf" else "checker_fails")
    else:
        reason = "error"
    rotation_policy.record_safe(
        address=job.address,
        status="rotated" if ok else "error",
        reason=reason,
        trigger=trigger,
        provider=job.provider,
        provider_server_id=job.server_id,
        strategy=job.strategy,
        detail=(job.message or " ".join(
            filter(None, [str(job.reason.get("detail") or ""),
                          job.step])))[:2000],
        verdict=str(job.reason.get("verdict") or ""),
        canary=str(job.reason.get("canary") or ""),
        fails=int(job.reason.get("fails") or 0),
        rf_fails=int(job.reason.get("rf_fails") or 0),
        duration_ms=int(((job.finished_at or time.time()) - job.started_at) * 1000),
    )
