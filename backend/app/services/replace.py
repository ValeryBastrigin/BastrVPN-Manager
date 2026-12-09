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
from ..models import ServerNode
from . import checks, dns, settings_store
from . import notifications
from . import rotation
from .logbus import bus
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
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None

    def as_dict(self) -> dict:
        return {
            "id": self.id, "address": self.address, "strategy": self.strategy,
            "dry_run": self.dry_run, "status": self.status, "step": self.step,
            "steps": self.steps, "old_ip": self.old_ip, "new_ip": self.new_ip,
            "domain": self.domain, "message": self.message,
            "reason": self.reason,
            "started_at": self.started_at, "finished_at": self.finished_at,
        }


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
    """Поднять журнал с диска. Незавершённые задачи помечаем «прервано».

    Без этого после рестарта панели UI получал 404 «Задача не найдена» и
    продолжал ждать замену, которая уже никем не выполняется.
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
            started_at=float(item.get("started_at") or time.time()),
            finished_at=item.get("finished_at"),
        )
        if job.status in {"pending", "running"}:
            job.status = "error"
            job.step = "прервано"
            job.finished_at = time.time()
            job.message = (
                "панель перезапускалась во время замены — задача прервана. "
                "Проверьте в провайдере, сменился ли IP, и при необходимости "
                "повторите замену."
            )
            job.steps = [*job.steps, {"name": "прервано", "status": "error",
                                      "detail": job.message,
                                      "at": time.strftime("%H:%M:%S")}]
        JOBS[job.id] = job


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
    node = db.exec(select(ServerNode).where(ServerNode.ip == ip)).first()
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
    mark(job, "адрес", "ok",
         f"{job.address} → {old_ip}" + (f", домен {domain}" if domain else ""))

    node = await _node_for(db, settings, old_ip)
    if not (node and node.provider and node.provider_server_id):
        raise ProviderError(
            f"IP {old_ip} не привязан ни к одному серверу у провайдеров: "
            "проверьте API-ключи («Настройки → Хостинги») или привяжите ноду "
            "в «Автоноде»"
        )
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
        # Провайдер не меняет адрес существующей машине: «замена» = пересоздание
        # (удалить → заказать новую), об этом же говорит план в панели.
        job.strategy = "recreate"
        new_ip = await _recreate(job, db, settings, node, old_ip, provider)
    else:
        result = await rotation.execute(node.provider, node.provider_server_id,
                                        db, settings, job.strategy, notify=False)
        new_ip = str(result.get("new_ip") or "")
        job.new_ip = new_ip
        if not new_ip or new_ip == old_ip:
            raise ProviderError(
                f"провайдер не выдал новый IP (остался {old_ip}). "
                "Проверьте, что у сервера доступна смена IP."
            )
        mark(job, "смена IP", "ok", f"{old_ip} → {new_ip}")
        details = result.get("details") or {}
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
        known = {item.id for item in await provider.list_servers()}

        await provider.delete_server(node.provider_server_id)
        if not await provider.wait_gone(node.provider_server_id):
            raise ProviderError(
                f"{label}: сервер #{node.provider_server_id} не исчез из аккаунта — "
                "заказ новой машины может упереться в лимит, поэтому пайп остановлен. "
                f"Проверьте сервис в ЛК {label}"
            )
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
    mark(job, "новый адрес", "ok", f"{old_ip} → {new_ip}")

    deployed = await _deploy_node(job, settings, node, fresh, new_ip)
    old_node_id = node.marzban_node_id
    node.ip = new_ip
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
                       fresh: dict, new_ip: str) -> dict:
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
        name=(node.name or fresh.get("name") or f"node-{new_ip}")[:40],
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


def _notify_finished(job: ReplaceJob) -> None:
    """Событие в ленту «Уведомления»: что было, почему и чем закончилось.

    Telegram отправляют сервисы ротации/деплоя, здесь — только запись в БД,
    чтобы страница показывала историю с причиной и шагами пайпа.
    """
    if job.dry_run:
        return
    duration = int((job.finished_at or time.time()) - job.started_at)
    reason_text = notifications.reason_summary(job.reason)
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
        title = f"IP заменён: {job.old_ip or job.address} → {job.new_ip or '—'}"
        severity = "warn" if job.message else "ok"
    else:
        lines.append(job.message or "причина не указана")
        if job.new_ip:
            lines.append(f"Адрес уже сменился на {job.new_ip} — проверьте ноду")
        lines.append(f"Остановлено на шаге: {job.step or '—'}")
        title = f"Замена IP не удалась: {job.address}"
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
            summary = notifications.reason_summary(job.reason)
            if summary:
                mark(job, "причина", "warn", summary)
            await _pipeline(job, db, settings)
        job.status = "done"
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
        _notify_finished(job)
