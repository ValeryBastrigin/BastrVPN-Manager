"""Детекция доступности нод из РФ: Globalping (основной) + check-host (резерв).

Зачем модуль: туннельная проверка из панели отвечает на вопрос «жив ли
транспорт», но не на вопрос «видно ли эту ноду из России». Панель стоит в
Европе, поэтому блокировка по IP/SNI на стороне ТСПУ локальную проверку не
ломает — адрес выглядит рабочим, пока клиенты из РФ уже не подключаются.

Модуль смотрит на ноду глазами чужих узлов в РФ:

  * Globalping (jsDelivr) — REST без ключа, 250 измерений в час, пробы в
    Москве, СПб и других городах: TCP-пинг порта и HTTPS-запрос к домену;
  * check-host.net — резерв: пять своих узлов в РФ (ru1…ru5), TCP и HTTP.

Ни один из сервисов не поднимает VLESS/Reality-туннель, поэтому Reality-специфика
(active probing, блок по ключу) видна только как «TCP прошёл, TLS не ответил».
Для Reality-fallback (Яндекс отдаёт 406) TLS-хендшейк считается пройденным:
406 — это ответ сервера, а не блокировка.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import math
import socket
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import delete
from sqlmodel import Session, select

from ..models import CheckResult, ProbeResult, ServerNode, Setting, utcnow
from . import settings_store

log = logging.getLogger("rfprobe")

GLOBALPING_API = "https://api.globalping.io/v1"
CHECKHOST_API = "https://check-host.net"

# Порты, на которых ожидается TLS: только там HTTP-замер имеет смысл
# (Reality при неверном хендшейке отдаёт fallback, и это видно как HTTP-код).
TLS_PORTS = {443, 8443, 2053, 2083, 2087, 2096}

DEFAULT_LOCATIONS = "Moscow,Saint Petersburg"
DEFAULT_CHECKHOST_NODES = "ru1,ru2,ru5,ru3,ru4"

# География узлов check-host: в API она есть, но лишний запрос на каждый замер
# ни к чему — список меняется раз в годы.
CHECKHOST_CITIES = {
    "ru1": "Москва", "ru2": "Москва", "ru5": "Москва",
    "ru3": "СПб", "ru4": "СПб",
}

class ProbeError(RuntimeError):
    """Источник замера недоступен: сеть, лимит или ошибка API."""


class QuotaExceeded(ProbeError):
    """Квота Globalping исчерпана — до конца прогона идём в резервный источник."""


@dataclass
class Answer:
    """Итог одного замера (тип × источник)."""

    kind: str
    source: str
    ok: int = 0
    total: int = 0
    latency_ms: float | None = None
    locations: str = ""
    detail: str = ""

    @property
    def status(self) -> str:
        if self.total <= 0:
            return "unknown"
        return "ok" if self.ok else "fail"


# ── настройки ────────────────────────────────────────────────────────────────

def _aware(value: datetime | None) -> datetime:
    """SQLite теряет tzinfo: приводим к UTC, иначе сравнение падает."""
    if value is None:
        return datetime.min.replace(tzinfo=timezone.utc)
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def parse_locations(raw: str) -> list[dict]:
    """«Moscow,Saint Petersburg» → [{city: …}], «RU,FI» → [{country: …}]."""
    parts = str(raw or "").replace(";", ",").split(",")
    locations: list[dict] = []
    for part in parts:
        item = part.strip()
        if not item:
            continue
        if len(item) == 2 and item.isalpha():
            locations.append({"country": item.upper()})
        else:
            locations.append({"city": item})
    return locations or [{"country": "RU"}]


def parse_nodes(raw: str) -> list[str]:
    """«ru1,ru2» → полные имена узлов check-host."""
    nodes: list[str] = []
    for part in str(raw or "").replace(";", ",").split(","):
        item = part.strip()
        if not item:
            continue
        nodes.append(item if item.endswith(".node.check-host.net")
                     else f"{item}.node.check-host.net")
    return nodes


def _int(settings: dict, key: str, fallback: int) -> int:
    try:
        return int(float(str(settings.get(key, "") or fallback)))
    except (TypeError, ValueError):
        return fallback


def _bool(settings: dict, key: str, fallback: bool = True) -> bool:
    raw = str(settings.get(key, "")).strip().lower()
    if not raw:
        return fallback
    return raw in {"1", "true", "yes", "on"}


# ── Globalping ───────────────────────────────────────────────────────────────

def _globalping_headers(token: str) -> dict:
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "BastrVPN-Manager/0.1 (+rf-probe)",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _globalping_payload(kind: str, target: str, port: int,
                        locations: list[dict], limit: int) -> dict:
    if kind == "http":
        return {
            "type": "http", "target": target, "locations": locations, "limit": limit,
            "measurementOptions": {"protocol": "HTTPS", "port": port,
                                   "request": {"path": "/"}},
        }
    return {
        "type": "ping", "target": target, "locations": locations, "limit": limit,
        "measurementOptions": {"protocol": "TCP", "port": port, "packets": 3},
    }


def _error_text(resp: httpx.Response) -> str:
    try:
        data = resp.json()
    except ValueError:
        return resp.text[:160]
    error = data.get("error") if isinstance(data, dict) else None
    if isinstance(error, dict):
        params = error.get("params") or {}
        detail = "; ".join(f"{key}: {value}" for key, value in params.items())
        return f"{error.get('message', '')} {detail}".strip()[:200]


def _packet_loss_ok(result: dict) -> tuple[bool, float | None]:
    """Считает TCP-пинг по stats, не разбирая текст: rcv → loss → rawOutput."""
    stats = result.get("stats") or {}
    received = stats.get("rcv")
    if received is None:
        loss = stats.get("loss")
        if loss is not None:
            try:
                received = 0 if float(loss) >= 100 else 1
            except (TypeError, ValueError):
                received = None
    if received is None:
        raw = str(result.get("rawOutput") or "")
        received = 1 if " 0% packet loss" in raw else 0
    try:
        received = int(received)
    except (TypeError, ValueError):
        received = 0
    latency = stats.get("avg")
    if latency is None:
        rtts = [float(item["rtt"]) for item in (result.get("timings") or [])
                if isinstance(item, dict) and item.get("rtt") is not None]
        latency = sum(rtts) / len(rtts) if rtts else None
    return received > 0, (float(latency) if latency is not None else None)


def _summarize_globalping(kind: str, data: dict, remaining: str | None) -> Answer:
    answer = Answer(kind=kind, source="globalping")
    cities: list[str] = []
    latencies: list[float] = []
    errors: list[str] = []
    for item in data.get("results") or []:
        probe = item.get("probe") or {}
        result = item.get("result") or {}
        city = str(probe.get("city") or probe.get("country") or "?")
        if city not in cities:
            cities.append(city)
        answer.total += 1
        if kind == "http":
            code = result.get("statusCode")
            spent = (result.get("timings") or {}).get("total")
            if isinstance(code, int):
                answer.ok += 1
                if spent:
                    latencies.append(float(spent))
            else:
                errors.append(f"{city}: TLS/HTTP не ответил")
            continue
        passed, latency = _packet_loss_ok(result)
        if passed:
            answer.ok += 1
            if latency is not None:
                latencies.append(latency)
        else:
            network = probe.get("network") or ""
            errors.append(f"{city}{f' ({network})' if network else ''}: TCP без ответа")
    answer.latency_ms = round(sum(latencies) / len(latencies), 1) if latencies else None
    answer.locations = ", ".join(cities)
    bits = [f"{answer.ok}/{answer.total} проб ответили"]
    if errors:
        bits.append("; ".join(errors[:3]))
    if remaining is not None:
        bits.append(f"квота Globalping: {remaining}")
    answer.detail = "; ".join(bits)
    return answer


async def globalping(client: httpx.AsyncClient, kind: str, target: str, port: int,
                     locations: list[dict], limit: int, token: str,
                     timeout: float = 30.0) -> Answer:
    """TCP-пинг или HTTPS-запрос с проб в РФ через Globalping."""
    resp = await client.post(
        f"{GLOBALPING_API}/measurements",
        json=_globalping_payload(kind, target, port, locations, limit),
        headers=_globalping_headers(token),
    )
    if resp.status_code == 429:
        raise QuotaExceeded("Globalping: квота измерений исчерпана (250/час без токена)")
    if resp.status_code >= 400:
        raise ProbeError(f"Globalping: HTTP {resp.status_code} {_error_text(resp)}")
    remaining = resp.headers.get("x-ratelimit-remaining")
    if remaining == "0":
        log.warning("Globalping: квота на этот час исчерпана — идёт резервный источник")
    measurement = str((resp.json() or {}).get("id") or "")
    if not measurement:
        raise ProbeError("Globalping: ответ без id измерения")

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        await asyncio.sleep(1.2)
        got = await client.get(f"{GLOBALPING_API}/measurements/{measurement}",
                               headers=_globalping_headers(token))
        if got.status_code >= 400:
            continue
        data = got.json() or {}
        if data.get("status") == "finished":
            return _summarize_globalping(kind, data, remaining)
    raise ProbeError("Globalping: измерение не завершилось за отведённое время")



# ── check-host.net ───────────────────────────────────────────────────────────

def _checkhost_cities(nodes: list[str]) -> str:
    names: list[str] = []
    for node in nodes:
        code = node.split(".", 1)[0]
        city = CHECKHOST_CITIES.get(code, code)
        if city not in names:
            names.append(city)
    return ", ".join(names)


def _summarize_checkhost(kind: str, data: dict, nodes: list[str]) -> Answer:
    """Разбирает ответ check-result: TCP отдаёт dict'ы, HTTP — массивы."""
    answer = Answer(kind=kind, source="check-host")
    answer.locations = _checkhost_cities(nodes)
    latencies: list[float] = []
    errors: list[str] = []
    for node in nodes:
        code = node.split(".", 1)[0]
        entries = data.get(node)
        if entries is None:
            errors.append(f"{code}: узел не отчитался")
            continue
        attempts = entries if isinstance(entries, list) else [entries]
        answer.total += 1
        passed = False
        for attempt in attempts:
            if isinstance(attempt, dict):
                if attempt.get("error"):
                    errors.append(f"{code}: {attempt['error']}")
                    continue
                if attempt.get("time") is not None:
                    passed = True
                    latencies.append(float(attempt["time"]) * 1000)
                    break
            elif isinstance(attempt, (list, tuple)):
                # HTTP-замер отдаёт массив: [попытка, секунды, текст, код, ip].
                # Код есть (даже 406 от Reality-fallback) — значит TCP и TLS прошли.
                http_code = attempt[3] if len(attempt) > 3 else None
                spent = attempt[1] if len(attempt) > 1 else None
                message = str(attempt[2] or "")
                if http_code is not None:
                    passed = True
                    if spent:
                        latencies.append(float(spent) * 1000)
                    break
                if message:
                    errors.append(f"{code}: {message}")
        if passed:
            answer.ok += 1
    answer.latency_ms = round(sum(latencies) / len(latencies), 1) if latencies else None
    bits = [f"{answer.ok}/{answer.total} узлов ответили"]
    unique = list(dict.fromkeys(errors))
    if unique:
        bits.append("; ".join(unique)[:300])
    answer.detail = "; ".join(bits)
    return answer


async def checkhost(client: httpx.AsyncClient, kind: str, target: str, port: int,
                    nodes: list[str], timeout: float = 20.0) -> Answer:
    """Резервный источник: пять узлов check-host в Москве и СПб."""
    path = "check-tcp" if kind == "tcp" else "check-http"
    host = f"{target}:{port}" if kind == "tcp" else f"https://{target}:{port}/"
    params: list[tuple[str, str]] = [("host", host)]
    params.extend(("node", node) for node in nodes)
    headers = {"Accept": "application/json",
               "User-Agent": "BastrVPN-Manager/0.1 (+rf-probe)"}
    resp = await client.get(f"{CHECKHOST_API}/{path}", params=params, headers=headers)
    if resp.status_code >= 400:
        raise ProbeError(f"check-host: HTTP {resp.status_code}")
    request_id = str((resp.json() or {}).get("request_id") or "")
    if not request_id:
        raise ProbeError("check-host: ответ без request_id")

    data: dict = {}
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        await asyncio.sleep(1.5)
        got = await client.get(f"{CHECKHOST_API}/check-result/{request_id}",
                               headers=headers)
        if got.status_code >= 400:
            continue
        data = got.json() or {}
        if all(data.get(node) is not None for node in nodes):
            break
    if not data:
        raise ProbeError("check-host: результат не получен")
    return _summarize_checkhost(kind, data, nodes)



# ── выбор источника и вердикт ────────────────────────────────────────────────

def _merge(answers: list[Answer], kind: str) -> Answer | None:
    """Склеивает ответы основного и резервного источников в один замер.

    Числа берутся у **худшего** источника, а не суммой. «2/2 у Globalping» и
    «2/5 у check-host» — это два разных набора узлов, сумма «4 из 7» прятала
    провал резерва за успехом основного: на проде нода с TLS 2/5 показывала
    зелёное «2/2», потому что в бейдж попадал TCP. Детали обоих источников
    остаются в `detail`, чтобы было видно, кто именно провалился.
    """
    if not answers:
        return None
    if len(answers) == 1:
        return answers[0]

    def share(answer: Answer) -> float:
        return answer.ok / answer.total if answer.total else -1.0

    worst = min(answers, key=share)
    merged = Answer(kind=kind, source=worst.source, ok=worst.ok, total=worst.total)
    latencies = [answer.latency_ms for answer in answers if answer.latency_ms is not None]
    merged.latency_ms = round(sum(latencies) / len(latencies), 1) if latencies else None
    merged.locations = ", ".join(dict.fromkeys(
        part.strip() for answer in answers for part in answer.locations.split(",")
        if part.strip()
    ))
    parts: list[str] = []
    for answer in answers:
        head = f"{answer.ok}/{answer.total}"
        body = answer.detail or ""
        parts.append(f"{answer.source}: {body}" if body.startswith(head)
                     else f"{answer.source}: {head}" + (f" — {body}" if body else ""))
    merged.detail = " · ".join(parts)[:400]
    return merged


async def measure(client: httpx.AsyncClient, kind: str, target: str, port: int,
                  settings: dict, locations: list[dict], nodes: list[str],
                  samples: int, state: dict | None = None) -> Answer | None:
    """Один замер: основной источник, при провале — подтверждение резервным.

    Резерв не дёргается, когда основной источник ответил «всё хорошо»: чужие
    лимиты надо беречь, а подтверждать успех нечем — он и так виден.
    """
    primary = str(settings.get("rf_probe_primary", "globalping") or "globalping").strip()
    reserve = _bool(settings, "rf_probe_reserve", True)
    token = str(settings.get("rf_probe_globalping_token", "") or "")
    order = (["check-host", "globalping"] if primary == "check-host"
             else ["globalping", "check-host"])
    state = state if state is not None else {}

    answers: list[Answer] = []
    for source in order:
        if answers and not reserve:
            break
        # Квота кончилась на предыдущем адресе — не тратим запросы впустую.
        if source == "globalping" and state.get("globalping_exhausted"):
            continue
        try:
            if source == "globalping":
                answer = await globalping(client, kind, target, port, locations,
                                          samples, token)
            else:
                if not nodes:
                    continue
                answer = await checkhost(client, kind, target, port, nodes)
        except QuotaExceeded as exc:
            state["globalping_exhausted"] = True
            log.warning("детекция %s %s: %s", kind, target, exc)
            if source == "globalping":
                answers.append(Answer(kind=kind, source="globalping",
                                      detail=f"источник недоступен: {exc}"[:300]))
            continue
        except (ProbeError, httpx.HTTPError, ValueError) as exc:
            log.warning("детекция %s %s (%s): %s", kind, target, source, exc)
            if source == "globalping":
                # Источник упал — это не провал ноды: помечаем unknown и идём
                # в резерв, иначе одна сетевая ошибка выглядела бы блокировкой.
                answers.append(Answer(kind=kind, source="globalping",
                                      detail=f"источник недоступен: {exc}"[:300]))
            continue
        answers.append(answer)
        # Успех основного источника — это не «хоть один узел ответил», а доля
        # не ниже кворума: при 2 из 5 резерв обязан подтвердить (или опровергнуть),
        # иначе частичная фильтрация снова выглядела бы рабочей нодой.
        if _quorum(int(answer.ok), int(answer.total), _share_setting(settings)):
            break
    real = [answer for answer in answers if answer.status != "unknown"]
    return _merge(real, kind)


def _share_setting(settings: dict) -> float:
    """Доля узлов РФ, достаточная для вердикта «доступно» (0.1…1.0)."""
    raw = _int(settings, "rf_probe_min_share", 80)
    return max(0.1, min(1.0, raw / 100.0))


def _quorum(ok: int, total: int, min_share: float) -> bool:
    """Ответила ли достаточная доля узлов, а не один-два из пяти."""
    if total <= 0 or ok <= 0:
        return False
    need = max(1, math.ceil(total * min_share - 1e-9))
    return ok >= need


def decide(tcp: Answer | None, http: Answer | None, port: int,
           blackout: bool = False, min_share: float = 0.8) -> tuple[str, str]:
    """Вердикт по двум замерам: available / suspected_block / down / unknown.

    `blackout` — контрольный замер эталона с тех же узлов РФ не прошёл. Тогда
    «нода не отвечает» означает «сеть не пускает», а не «IP умер»: ротация
    такого адреса только сожгла бы деньги.

    `min_share` — какая доля узлов РФ должна ответить, чтобы адрес считался
    доступным. Раньше хватало одного ответившего узла (`ok > 0`), и нода с
    результатом «2 из 5» горела зелёной, хотя из России она уже почти не
    открывалась (check-host показывает это как «RU 4 из 11»). По умолчанию
    требуется 80 %: 4 из 5 — норма, 3/5 и ниже — `suspected_block`, который
    дальше проверяет арбитраж NeuroCat.
    """
    if tcp is None and http is None:
        return "unknown", "замеры не выполнены"
    if blackout and tcp is not None and tcp.total and tcp.ok == 0:
        return "local_blackout", ("эталон тоже недоступен из РФ — локальное глушение "
                                  "(белые списки), адрес не при чём")
    if (blackout and tcp is not None and tcp.ok and http is not None
            and not _quorum(int(http.ok), int(http.total), min_share)):
        return "local_blackout", ("TCP проходит, эталон и TLS не отвечают — "
                                  "похоже на фильтрацию канала, а не блокировку IP")
    if tcp is not None and tcp.total and tcp.ok == 0:
        return "down", "TCP-порт не отвечает ни с одного узла РФ"
    if http is not None and http.total and http.ok == 0 and tcp is not None and tcp.ok:
        return "suspected_block", ("TCP проходит, TLS/HTTP из РФ не отвечает — "
                                   "похоже на блокировку/DPI")

    tcp_ok = int(tcp.ok) if tcp is not None else 0
    tcp_total = int(tcp.total) if tcp is not None else 0
    http_ok = int(http.ok) if http is not None else 0
    http_total = int(http.total) if http is not None else 0
    tcp_pass = _quorum(tcp_ok, tcp_total, min_share)
    http_pass = _quorum(http_ok, http_total, min_share)
    if tcp_pass and http_pass:
        return "available", (f"TCP и TLS/HTTP из РФ проходят "
                             f"({tcp_ok}/{tcp_total} и {http_ok}/{http_total} узлов)")
    if tcp_pass and http_total and not http_pass:
        # Порт открыт (SYN доходит), а TLS/HTTP из РФ — нет: ровно так выглядит
        # DPI, рвущий рукопожатие. Раньше здесь возвращалось «доступна» по
        # одному TCP, и нода с TLS 2/5 горела зелёным «2/2», хотя из Москвы и
        # СПб она уже не открывалась — блокировку видел только тот, кто
        # развернул подсказку.
        return "suspected_block", (
            f"TCP-порт открыт ({tcp_ok}/{tcp_total}), а TLS/HTTP из РФ — "
            f"только {http_ok}/{http_total} (нужно ≥{round(min_share * 100)}%): "
            "похоже на блокировку/DPI на TLS — у клиентов в РФ соединение рвётся"
        )
    if tcp_pass:
        return "available", f"TCP из РФ проходит ({tcp_ok}/{tcp_total} узлов)"
    if http_pass:
        return "available", f"TLS/HTTP из РФ проходит ({http_ok}/{http_total} узлов)"
    if tcp_ok or http_ok:
        parts: list[str] = []
        if tcp_total:
            parts.append(f"TCP {tcp_ok}/{tcp_total}")
        if http_total:
            parts.append(f"TLS/HTTP {http_ok}/{http_total}")
        return "suspected_block", (
            "из РФ доходит только часть узлов (" + ", ".join(parts) +
            f"; нужно ≥{round(min_share * 100)}%) — региональная фильтрация/DPI, "
            "нода выглядит живой из панели, но у клиентов в РФ почти не работает"
        )
    if port not in TLS_PORTS:
        return "unknown", f"порт {port} не TLS — HTTP-замер не проводился"
    return "unknown", "источники не вернули результат"



# ── контрольный замер: белые списки и локальное глушение ─────────────────────

# Эталон для проверки «а сеть-то вообще жива?». Если из Москвы и СПб не
# открывается ни один нейтральный адрес, значит глушат канал/включили белые
# списки, а не умер IP ноды: менять адрес в такой ситуации бессмысленно и
# дорого.
DEFAULT_CANARY = "1.1.1.1:443"
CANARY_KEY = "rf_canary_state"


def _canary_saved(db: Session) -> dict | None:
    row = db.get(Setting, CANARY_KEY)
    if not row or not row.value:
        return None
    try:
        data = json.loads(row.value)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def canary_cached(db: Session, max_age_minutes: int = 15) -> dict | None:
    """Последний контрольный замер, если он не старше `max_age_minutes`."""
    data = _canary_saved(db)
    if not data:
        return None
    try:
        when = datetime.fromisoformat(str(data.get("checked_at") or ""))
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    if datetime.now(timezone.utc) - when > timedelta(minutes=max(1, max_age_minutes)):
        return None
    return data


def _save_canary(db: Session, payload: dict) -> None:
    row = db.get(Setting, CANARY_KEY) or Setting(key=CANARY_KEY, value="")
    row.value = json.dumps(payload, ensure_ascii=False)
    row.updated_at = utcnow()
    db.add(row)
    db.commit()


async def canary_probe(client: httpx.AsyncClient, settings: dict,
                       locations: list[dict] | None = None,
                       nodes: list[str] | None = None, samples: int = 1,
                       state: dict | None = None) -> dict:
    """Замер эталона с тех же узлов РФ: «сеть жива или лежит целиком»."""
    raw = str(settings.get("rf_probe_canary_target") or DEFAULT_CANARY).strip()
    host, _, port_text = raw.partition(":")
    host = host.strip()
    port = int(port_text) if port_text.isdigit() else 443
    checked_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if not host:
        return {"status": "unknown", "target": raw, "checked_at": checked_at,
                "ok": 0, "total": 0, "source": "",
                "detail": "эталон не задан — контрольный замер пропущен",
                "locations": ""}
    locations = locations if locations is not None else parse_locations(
        settings.get("rf_probe_locations", DEFAULT_LOCATIONS))
    nodes = nodes if nodes is not None else parse_nodes(
        settings.get("rf_probe_checkhost_nodes", DEFAULT_CHECKHOST_NODES))
    try:
        answer = await measure(client, "tcp", host, port, settings, locations,
                               nodes, max(1, min(3, samples)), state)
    except Exception as exc:  # noqa: BLE001
        log.warning("контрольный замер %s: %s", raw, exc)
        return {"status": "unknown", "target": raw, "checked_at": checked_at,
                "ok": 0, "total": 0, "source": "",
                "detail": f"замер не выполнен: {exc}"[:300], "locations": ""}
    if answer is None or not answer.total:
        return {"status": "unknown", "target": raw, "checked_at": checked_at,
                "ok": 0, "total": 0, "source": answer.source if answer else "",
                "detail": (answer.detail if answer else "источники не ответили")[:300],
                "locations": answer.locations if answer else ""}
    status = "ok" if answer.ok else "down"
    return {
        "status": status,
        "target": raw,
        "checked_at": checked_at,
        "ok": answer.ok,
        "total": answer.total,
        "source": answer.source,
        "detail": (answer.detail or "")[:300],
        "locations": (answer.locations or "")[:120],
    }


async def canary_refresh(db: Session, settings: dict,
                         max_age_minutes: int = 15, force: bool = False) -> dict | None:
    """Свежий контрольный замер (из кэша, если он молод). None — выключено."""
    if not _bool(settings, "rf_probe_canary", True):
        return None
    if not force:
        cached = canary_cached(db, max_age_minutes)
        if cached is not None:
            return cached
    async with httpx.AsyncClient(timeout=httpx.Timeout(30.0, connect=15.0),
                                 follow_redirects=True) as client:
        fresh = await canary_probe(
            client, settings,
            samples=max(1, min(3, _int(settings, "rf_probe_samples", 2))),
        )
    _save_canary(db, fresh)
    log.info("контрольный замер %s: %s (%s/%s)", fresh.get("target"),
             fresh.get("status"), fresh.get("ok"), fresh.get("total"))
    return fresh


def _target_ip(address: str) -> str:
    """Какой IP стоит за адресом прямо сейчас — для сверки с замером."""
    value = (address or "").strip()
    if not value:
        return ""
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        pass
    try:
        return socket.gethostbyname(value)
    except OSError:
        return ""


NEUROCAT_BLOCK_MARK = "блокировка подтверждена"


def neurocat_blocked(row: ProbeResult) -> bool:
    """Запись, в которой арбитраж уже подтвердил блокировку.

    `neurocat.arbitrate` пишет такой detail только для блокирующих кодов
    (BLOCKED_RU_*, GEO_BLOCKED_*, DPI) и для деградации. Это независимое
    подтверждение двадцатью двумя узлами сервиса, поэтому второй прогон ради
    порога не нужен: иначе нода висит в бане лишние 20 минут.
    """
    detail = row.detail or ""
    return (detail.startswith("NeuroCat:")
            and NEUROCAT_BLOCK_MARK in detail
            and row.verdict in {"suspected_block", "down"})


def failing_series(db: Session, threshold: int = 2) -> dict[str, dict]:
    """Адреса, провалившие `threshold` прогонов детекции РФ подряд.

    Второй триггер авторотации: туннель из панели может быть живым, а из
    Москвы/СПб адрес уже не открывается — это блокировка снаружи.

    Ротация по этой серии разрешена только при **уверенности**, что в блоке
    именно текущий IP (прод 10.12: после ручной смены адреса de1 движок удалил
    только что купленную машину). Поэтому серия отдаётся, только если:

      * все замеры серии сделаны по тому же IP, что стоит за адресом сейчас
        (`ProbeResult.ip`); записи без отметки IP не считаются — это старые
        данные, они относятся к прежнему адресу;
      * замеры свежие: последний не старше `rf_probe_confirm_ttl_min` минут;
      * последний замер — именно «красный» (`down`/`suspected_block`) и провал
        подтверждён кворумом минимум `rf_probe_min_nodes` узлов РФ;
      * `local_blackout` (глушат сеть/белые списки) в серию не идёт — ротация
        там бессмысленна.

    В серии учитываются **оба** замера: TCP-порт может быть открыт, пока DPI
    рвёт рукопожатие (прод: nl1 — TCP 2/2, TLS 2/5).
    """
    threshold = max(1, int(threshold))
    settings = settings_store.get_all(db)
    ttl_min = max(1, _int(settings, "rf_probe_confirm_ttl_min", 45))
    min_nodes = max(1, _int(settings, "rf_probe_min_nodes", 2))
    fresh_after = utcnow() - timedelta(minutes=ttl_min)
    rows = db.exec(
        select(ProbeResult).order_by(ProbeResult.id.desc()).limit(max(300, threshold * 200))
    ).all()
    if not rows:
        return {}

    # Группируем по батчам, но серию считаем **по адресу**: догоняющий замер
    # одного адреса создаёт отдельный батч и иначе вытесняет плановый из окна,
    # обнуляя серию у остальных (прод 10.12: USA1 «suspected_block» не попал в
    # серию после точечного замера nl2, хотя два его замера были красными).
    per_batch: dict[str, dict[str, list[ProbeResult]]] = {}
    for row in rows:
        per_batch.setdefault(row.batch_id, {}).setdefault(row.address, []).append(row)

    chains: dict[str, list[list[ProbeResult]]] = {}
    for batch in per_batch.values():
        for address, rows_here in batch.items():
            chain = chains.setdefault(address, [])
            if len(chain) >= threshold:
                continue
            filtered = [item for item in rows_here if item.kind in {"tcp", "http"}]
            if not any(item.kind == "tcp" for item in filtered):
                continue
            chain.append(filtered)

    confirmed_anywhere = (_bool(settings, "rf_probe_neurocat_confirm", True)
                          and any(neurocat_blocked(row)
                                  for batch in per_batch.values()
                                  for rows_here in batch.values()
                                  for row in rows_here))
    if all(len(chain) < threshold for chain in chains.values()) and not confirmed_anywhere:
        return {}

    failing: dict[str, dict] = {}
    skip = skip_addresses(db)
    min_share = _share_setting(settings)
    for address, chain in chains.items():
        if address in skip:
            continue
        current_ip = _target_ip(address)
        if not current_ip:
            continue
        # Цепочка рвётся на первом батче, который мерил другой IP или устарел:
        # серия должна быть непрерывной и относиться к текущей машине.
        cleaned: list[list[ProbeResult]] = []
        for rows_here in chain:
            rows_here = [item for item in rows_here if (item.ip or "") == current_ip]
            if not any(item.kind == "tcp" for item in rows_here):
                break
            if any(item.created_at and item.created_at < fresh_after
                   for item in rows_here):
                break
            cleaned.append(rows_here)
        chain = cleaned
        if not chain:
            continue
        # Подтверждение арбитража закрывает порог: серия из одного замера уже
        # достаточна, если NeuroCat сказал «блокировка».
        confirmed = (_bool(settings, "rf_probe_neurocat_confirm", True)
                     and any(neurocat_blocked(row) for row in chain[0]))
        if len(chain) < (1 if confirmed else threshold):
            continue

        # Последний замер обязан быть «красным» и подтверждённым кворумом:
        # «available» или «нет данных» — это не повод покупать машину.
        # Исключение — вердикт арбитража: он и есть подтверждение блокировки,
        # даже если наши 2–5 проб прошли (прод 10.12: nl3 «available» 2/2,
        # а NeuroCat видел блокировку 5/11 узлов РФ).
        head_rows = chain[0]
        head_red = [row for row in head_rows
                    if neurocat_blocked(row)
                    or (row.verdict in {"down", "suspected_block"}
                        and int(row.probes_total or 0) >= min_nodes
                        and not _quorum(int(row.probes_ok or 0),
                                        int(row.probes_total or 0), min_share))]
        if not head_red:
            continue

        bad: list[ProbeResult] = []
        released = False
        for rows_here in chain:
            # Арбитраж сказал «доступно» (все узлы РФ видят адрес) или «порт
            # закрыт на сервере»: менять IP бессмысленно — серия обрывается.
            if any((row.detail or "").startswith("NeuroCat:")
                   and row.verdict in {"available", "unknown"} for row in rows_here):
                released = True
                break
            worst: ProbeResult | None = None
            for row in rows_here:
                total = int(row.probes_total or 0)
                ok = int(row.probes_ok or 0)
                if row.verdict in {"down", "suspected_block"}:
                    failed = True
                elif row.verdict == "local_blackout":
                    # Глушат сеть/белые списки: ротация не поможет.
                    failed = False
                else:
                    # «available» при частичном проходе — это тот же провал,
                    # просто записанный старым кодом (или шумным источником).
                    failed = bool(total) and not _quorum(ok, total, min_share)
                if not failed:
                    continue
                share = ok / total if total else -1.0
                worst_share = (worst.probes_ok / worst.probes_total
                               if worst is not None and worst.probes_total else -1.0)
                if worst is None or share < worst_share:
                    worst = row
            if worst is None:
                break
            bad.append(worst)
        if released or len(bad) < (1 if confirmed else threshold):
            continue

        head = bad[0]
        failing[address] = {
            "address": address,
            "ip": current_ip,
            "rf_fails": len(bad),
            "rf_threshold": threshold,
            "confirmed_by": "neurocat" if confirmed else "series",
            "verdict": head.verdict or "unknown",
            "detail": head.detail,
            "port": head.port,
            "probes_ok": int(head.probes_ok or 0),
            "probes_total": int(head.probes_total or 0),
            "checked_at": head.created_at.isoformat(timespec="seconds")
            if head.created_at else "",
        }
    return failing


# ── адреса и прогон ──────────────────────────────────────────────────────────

def skip_addresses(db: Session) -> set[str]:
    raw = settings_store.get(db, "checks_skip_addresses", "1.1.1.1")
    values = {part.strip() for part in str(raw).replace(";", ",").split(",")}
    return {value for value in values if value}


def targets(db: Session, address: str = "") -> list[dict]:
    """Что замерять: адреса последнего прогона чекера + IP развёрнутых нод."""
    if address:
        row = db.exec(
            select(CheckResult).where(CheckResult.address == address)
            .order_by(CheckResult.id.desc())
        ).first()
        return [{"address": address, "port": int(row.port) if row else 443}]

    skip = skip_addresses(db)
    found: dict[str, dict] = {}
    last = db.exec(select(CheckResult).order_by(CheckResult.id.desc())).first()
    if last:
        rows = db.exec(
            select(CheckResult).where(CheckResult.batch_id == last.batch_id)
        ).all()
        for row in rows:
            if not row.address or row.address in skip:
                continue
            found.setdefault(row.address, {"address": row.address,
                                           "port": int(row.port or 443)})
    # Домен из подписки и IP ноды — одна и та же машина: замерять оба значит
    # платить квотой дважды (прод 10.12: 19 адресов вместо 10 и 76 проб на
    # прогон вместо 40). IP добавляем только если своего домена у ноды нет.
    # Резолвим адреса подписки один раз: иначе на каждую ноду уходит свой DNS.
    resolved: dict[str, str] = {}
    for address in found:
        ip = _target_ip(address)
        if ip:
            resolved.setdefault(ip, address)
    for node in db.exec(select(ServerNode)).all():
        if not node.ip or node.status == "removed" or node.ip in skip:
            continue
        # Только ноды, реально подключённые к Marzban: IP старых машин в замерах
        # не нужны — они всегда «down» и зря тратят квоту источников.
        if node.status != "connected" or node.marzban_node_id is None:
            continue
        if node.ip in resolved:
            continue
        found.setdefault(node.ip, {"address": node.ip, "port": 443})
    return list(found.values())


def _oldest_first(db: Session, items: list[dict], limit: int) -> list[dict]:
    """При обрезке списка первыми идут адреса с самым старым замером.

    Иначе при 24 адресах подписки и лимите 20 четыре последних в списке не
    проверялись бы никогда.
    """
    if len(items) <= limit:
        return items
    seen: dict[str, datetime] = {}
    rows = db.exec(select(ProbeResult).order_by(ProbeResult.id.desc()).limit(600)).all()
    epoch = _aware(None)
    for row in rows:
        seen.setdefault(row.address, _aware(row.created_at))
    ordered = sorted(items, key=lambda item: seen.get(item["address"], epoch))
    return ordered[:limit]


def _prune(db: Session, known: set[str], keep_batches: int = 30) -> None:
    """История не должна расти вечно, а адреса вне подписки — висеть в отчёте.

    Строки старше `keep_batches` прогонов (и записи адресов, которых больше нет
    ни в подписке, ни в нодах) удаляются: иначе таблица замедляет `latest` и
    показывает вердикты для машин, которых уже нет.
    """
    batch_ids = [
        row for row in db.exec(
            select(ProbeResult.batch_id).order_by(ProbeResult.id.desc()).limit(4000)
        ).all()
    ]
    unique: list[str] = []
    for batch in batch_ids:
        if batch not in unique:
            unique.append(batch)
    stale = unique[keep_batches:]
    if stale:
        db.execute(delete(ProbeResult).where(ProbeResult.batch_id.in_(stale)))
    if known:
        db.execute(delete(ProbeResult).where(ProbeResult.address.notin_(known)))
    db.commit()


async def _notify_arbitration(settings: dict, result: dict, report: dict,
                              *, title: str, severity: str, reason: str) -> None:
    """Событие «почему IP не меняем» (или «менять бесполезно») в ленту и Telegram."""
    from . import notifications, telegram

    address = str(result.get("address") or "")
    body = "\n".join([
        f"{address}:{result.get('port')} — {result.get('reason', '')}",
        f"Узлы РФ: {report.get('ru_ok')}/{report.get('ru_total')} · "
        f"зарубеж: {report.get('abroad_ok')}/{report.get('abroad_total')}",
        f"Вердикт NeuroCat: {report.get('code') or '—'}",
        f"Вывод: {reason}",
    ])
    notifications.record_safe(
        kind="block", severity=severity, title=f"{title}: {address}", body=body,
        details={"neurocat": report, "verdict": result.get("verdict", "")},
        address=address,
    )
    await telegram.notify(
        settings,
        f"<b>{title}</b>\n{address} — {reason}\n"
        f"РФ: {report.get('ru_ok')}/{report.get('ru_total')} · "
        f"{report.get('code') or ''}",
    )


async def run(db: Session, address: str = "") -> dict:
    """Один прогон детекции. Возвращает сводку и сохраняет замеры в историю."""
    settings = settings_store.get_all(db)
    if not settings_store.get_bool(db, "rf_probe_enabled"):
        return {"skipped": "детекция РФ выключена в настройках", "count": 0, "items": []}

    if not address:
        # Таблица `servernode` хранит историю развёрнутых машин и не знает, что
        # ноду убрали из Marzban. Без сверки детекция меряет IP машин, которых
        # уже нет, и показывает их как «недоступные».
        from . import nodes_sync  # локально: deploy тянет asyncssh

        try:
            await nodes_sync.reconcile(db, settings)
        except Exception:  # noqa: BLE001
            log.exception("детекция РФ: не удалось сверить ноды с Marzban")

    items = targets(db, address)
    if not items:
        return {"skipped": "нет адресов для детекции", "count": 0, "items": []}

    locations = parse_locations(settings.get("rf_probe_locations", DEFAULT_LOCATIONS))
    nodes = parse_nodes(settings.get("rf_probe_checkhost_nodes", DEFAULT_CHECKHOST_NODES))
    samples = max(1, min(10, _int(settings, "rf_probe_samples", 2)))
    concurrency = max(1, min(10, _int(settings, "rf_probe_concurrency", 3)))
    check_http = _bool(settings, "rf_probe_http", True)
    # Кворум узлов РФ: доля, ниже которой адрес считается частично блокированным.
    min_share = _share_setting(settings)
    # Квота источников считается пробами, поэтому список адресов ограничен:
    # иначе один прогон съедает 250 проб Globalping целиком.
    items = _oldest_first(db, items, max(1, min(50, _int(settings, "rf_probe_max_addresses", 20))))

    batch_id = time.strftime("%Y%m%d-%H%M%S")
    semaphore = asyncio.Semaphore(concurrency)
    # Общий на прогон: как только Globalping ответил 429, остальные адреса
    # сразу идут в резерв и не ждут отказа на каждом запросе.
    state: dict = {}

    async with httpx.AsyncClient(timeout=httpx.Timeout(30.0, connect=15.0),
                                 follow_redirects=True) as client:

        # Контрольный замер до всего остального: если эталон с тех же узлов РФ
        # не открывается, провалы адресов — это глушение сети (белые списки), а
        # не смерть IP. Признак передаём в decide() и в уведомления.
        canary: dict | None = None
        if _bool(settings, "rf_probe_canary", True):
            canary = await canary_probe(client, settings, locations, nodes,
                                        max(1, min(3, samples)), state)
            _save_canary(db, canary)
        blackout = bool(canary and canary.get("status") == "down")

        async def one(item: dict) -> dict:
            target, port = item["address"], int(item["port"])
            async with semaphore:
                tcp = await measure(client, "tcp", target, port, settings,
                                    locations, nodes, samples, state)
                http = None
                # TLS идёт поверх TCP: если порт не отвечает, HTTP-замер заведомо
                # провальный и только тянет время (20–40 секунд на адрес).
                if check_http and port in TLS_PORTS and tcp is not None and tcp.ok:
                    http = await measure(client, "http", target, port, settings,
                                         locations, nodes, min(2, samples), state)
            verdict, reason = decide(tcp, http, port, blackout, min_share)
            return {"address": target, "port": port, "verdict": verdict,
                    "reason": reason, "tcp": tcp, "http": http}

        gathered = await asyncio.gather(*(one(item) for item in items),
                                        return_exceptions=True)

        # Арбитраж спорных замеров: доля ниже кворума, но часть узлов РФ адрес
        # видит. Одна доля тут не решает: «2 из 5» — это либо частичная
        # блокировка, либо шумный узел check-host. NeuroCat опрашивает 22 точки
        # (11 РФ + 11 зарубежных) и отдаёт код: блокировка → ротация разрешена,
        # «доступно» → ротация отменяется и уходит уведомление.
        if _bool(settings, "rf_probe_neurocat", True):
            from . import checks, neurocat

            disputed = [outcome for outcome in gathered
                        if not isinstance(outcome, Exception)
                        and outcome.get("tcp") is not None
                        and neurocat.should_consult(int(outcome["tcp"].ok),
                                                    int(outcome["tcp"].total),
                                                    min_share)]
            # Обратное расхождение: наши пробы прошли, а туннель из панели по
            # этому адресу стабильно падает. 2–5 проб мало, чтобы отличить
            # «бан на части маршрутов» от «удачного замера»: прод 10.12 — nl3
            # «available» 2/2, при этом NeuroCat видел блокировку (5/11).
            watched: set[str] = set()
            try:
                watched = set(checks.failing_addresses(
                    db, _int(settings, "ping_fail_threshold", 3)))
            except Exception:  # noqa: BLE001
                log.exception("детекция РФ: не удалось взять серию провалов чекера")
            if watched:
                disputed.extend(
                    outcome for outcome in gathered
                    if not isinstance(outcome, Exception)
                    and outcome.get("address") in watched
                    and outcome.get("verdict") == "available"
                    and outcome.get("tcp") is not None
                    and not neurocat.should_consult(int(outcome["tcp"].ok),
                                                    int(outcome["tcp"].total),
                                                    min_share))
            # Сначала самые «мёртвые»: лимит сервиса — 5 адресов в час.
            disputed.sort(key=lambda item: item["tcp"].ok / max(1, item["tcp"].total))
            for outcome in disputed[:8]:
                answer = outcome["tcp"]
                report = await neurocat.check(db, client, settings,
                                              outcome["address"], int(outcome["port"]))
                change = neurocat.arbitrate(report, int(answer.ok), int(answer.total))
                if change is None:
                    if report.get("status") in {"rate_limited", "error"}:
                        log.info("нейрокот %s: %s", outcome["address"],
                                 str(report.get("detail") or "")[:160])
                    continue
                outcome["verdict"], outcome["reason"] = change
                outcome["neurocat"] = report

    results: list[dict] = []
    for item, outcome in zip(items, gathered):
        if isinstance(outcome, Exception):
            log.warning("детекция %s не удалась: %s", item["address"], outcome)
            results.append({"address": item["address"], "port": int(item["port"]),
                            "verdict": "unknown", "reason": str(outcome)[:300],
                            "tcp": None, "http": None})
        else:
            results.append(outcome)

    saved: list[ProbeResult] = []
    ip_map = {item["address"]: _target_ip(item["address"]) for item in items}
    for result in results:
        for kind in ("tcp", "http"):
            answer: Answer | None = result.get(kind)
            if answer is None:
                continue
            saved.append(ProbeResult(
                batch_id=batch_id,
                address=result["address"],
                ip=ip_map.get(result["address"], ""),
                port=int(result["port"]),
                kind=kind,
                source=answer.source,
                status=answer.status,
                verdict=result["verdict"],
                probes_ok=answer.ok,
                probes_total=answer.total,
                latency_ms=answer.latency_ms,
                locations=(answer.locations or "")[:120],
                detail="; ".join(part for part in (
                    result.get("reason", "") if result.get("neurocat") else "",
                    answer.detail or "",
                ) if part)[:400],
            ))
    if saved:
        db.add_all(saved)
        db.commit()
        # Мусор от старых прогонов (адреса, которых уже нет в подписке) чистим
        # сразу: в отчёте он выглядит как «мёртвая нода», хотя машины нет.
        known = {item["address"] for item in targets(db)} | {item["address"] for item in items}
        try:
            _prune(db, known)
        except Exception:  # noqa: BLE001
            log.exception("не удалось почистить историю детекции РФ")

    log.info("детекция РФ: %s адресов — %s", len(results),
             ", ".join(f"{item['address']}={item['verdict']}" for item in results)[:400])
    # Арбитраж сказал «доступно» или «порт закрыт» — событие в ленту: оператор
    # должен видеть, почему IP не меняем (или почему менять бесполезно).
    for result in results:
        report = result.get("neurocat") or {}
        if report.get("status") != "ok":
            continue
        if result.get("verdict") == "available":
            await _notify_arbitration(settings, result, report,
                                      title="Ротация отменена: из РФ адрес доступен",
                                      severity="ok", reason="блокировки нет")
        elif str(report.get("code") or "") == "PORT_CLOSED":
            await _notify_arbitration(settings, result, report,
                                      title="Смена IP не поможет: порт закрыт на сервере",
                                      severity="warn",
                                      reason="фильтрации нет, сервис не слушает порт")
    if blackout:
        log.warning("детекция РФ: контрольный замер не прошёл — похоже на локальное "
                    "глушение/белые списки (%s)", (canary or {}).get("detail", "")[:160])
    return {
        "batch_id": batch_id,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "count": len(results),
        "canary": canary,
        "blackout": blackout,
        "items": [_public(item) for item in results],
    }


def _public(result: dict) -> dict:
    """Сводка для API: без dataclass-объектов, только JSON-совместимые поля."""
    payload = {
        "address": result["address"],
        "port": int(result["port"]),
        "verdict": result["verdict"],
        "reason": result.get("reason", ""),
        "tcp": None,
        "http": None,
    }
    for kind in ("tcp", "http"):
        answer: Answer | None = result.get(kind)
        if answer is None:
            continue
        payload[kind] = {
            "source": answer.source, "status": answer.status,
            "ok": answer.ok, "total": answer.total,
            "latency_ms": answer.latency_ms, "locations": answer.locations,
            "detail": answer.detail,
        }
    return payload


def latest(db: Session, limit: int = 600) -> dict:
    """Последний замер по каждому адресу — то, что показывает IP-чекер."""
    rows = db.exec(select(ProbeResult).order_by(ProbeResult.id.desc()).limit(limit)).all()
    if not rows:
        return {"batch_id": "", "created_at": "", "items": []}

    # Свежий прогон пишет строки на все адреса, но кнопка «РФ» в строке —
    # только на один. Поэтому «последний» считаем по каждому адресу отдельно.
    batches: dict[str, str] = {}
    for row in rows:
        batches.setdefault(row.address, row.batch_id)

    items: dict[str, dict] = {}
    for row in rows:
        if batches.get(row.address) != row.batch_id:
            continue
        item = items.setdefault(row.address, {
            "address": row.address,
            "port": row.port,
            "verdict": row.verdict or "unknown",
            "batch_id": row.batch_id,
            "checked_at": row.created_at.isoformat(timespec="seconds")
            if row.created_at else "",
            "tcp": None,
            "http": None,
        })
        item[row.kind] = {
            "source": row.source, "status": row.status,
            "ok": row.probes_ok, "total": row.probes_total,
            "latency_ms": row.latency_ms, "locations": row.locations,
            "detail": row.detail,
        }

    return {
        "batch_id": rows[0].batch_id,
        "created_at": rows[0].created_at.isoformat(timespec="seconds")
        if rows[0].created_at else "",
        "items": sorted(items.values(), key=lambda entry: entry["address"]),
    }

    return str(error or data)[:200]
