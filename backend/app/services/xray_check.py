"""Проверка доступности серверов по реальному трафику.

Основной режим — поднимаем xray-core с socks-inbound на каждый сервер и меряем
HTTP-запрос через туннель (это и есть «проверка как в HAPP», а не ping).
Если xray/curl недоступны — деградируем до TCP/TLS-коннекта с пометкой mode=tcp.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import re
import shutil
import socket
import tempfile
import time
from statistics import median

from .subparser import b64decode

log = logging.getLogger("check")

# Транспорты, которые умеет поднимать встроенный xray. Всё остальное
# (hysteria2, tuic, экзотический shadowsocks) проверкой не покрывается —
# такие конфиги в IP-чекере не участвуют, иначе IP получал бы fail из ниоткуда.
_XRAY_PROTOCOLS = {"vless", "vmess", "trojan", "shadowsocks"}


def _free_base_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def supported_endpoint(ep: dict) -> bool:
    return (ep.get("protocol") or ep.get("scheme") or "").lower() in _XRAY_PROTOCOLS


def group_by_address(endpoints: list[dict]) -> dict[str, list[dict]]:
    """{ip: [endpoint, ...]} — один IP = одна проверка, транспорты идут как запасные."""
    grouped: dict[str, list[dict]] = {}
    for ep in endpoints:
        address = str(ep.get("address") or "")
        if address:
            grouped.setdefault(address, []).append(ep)
    return grouped


def _transport_key(ep: dict) -> str:
    return f"{ep['address']}:{ep['port']}"


def _address_key(ep: dict) -> str:
    return str(ep["address"])


def _stream_settings(ep: dict) -> dict:
    network = (ep.get("network") or "tcp").lower()
    security = (ep.get("security") or "none").lower()
    stream: dict = {"network": network, "security": "none"}
    if security == "reality":
        stream["security"] = "reality"
        reality = {
            "serverName": ep.get("sni") or "",
            "publicKey": ep.get("pbk") or "",
            "shortId": ep.get("sid") or "",
            "fingerprint": ep.get("fingerprint") or "chrome",
        }
        # spiderX и ML-DSA-ключ сервера (mldsa65Verify) есть только в новых ссылках.
        if ep.get("spx"):
            reality["spiderX"] = ep["spx"]
        if ep.get("pqv"):
            reality["mldsa65Verify"] = ep["pqv"]
        stream["realitySettings"] = reality
    elif security == "tls":
        stream["security"] = "tls"
        stream["tlsSettings"] = {
            "serverName": ep.get("sni") or ep.get("host") or "",
            "allowInsecure": False,
            "fingerprint": ep.get("fingerprint") or "chrome",
        }
    if network == "ws":
        stream["wsSettings"] = {
            "path": ep.get("path") or "/",
            "headers": {"Host": ep.get("host") or ep.get("sni") or ""},
        }
    elif network == "grpc":
        grpc = {"serviceName": ep.get("service_name") or ""}
        if ep.get("authority"):
            grpc["authority"] = ep["authority"]
        stream["grpcSettings"] = grpc
    elif network in {"xhttp", "splithttp"}:
        # Xray >= 24.9: path/host/mode/extra берутся из ссылки; без них сервер
        # часть подписок не принимает и проверка ложно показывает fail.
        xhttp = {
            "path": ep.get("path") or "/",
            "host": ep.get("host") or ep.get("sni") or "",
        }
        mode = (ep.get("mode") or "").lower()
        if mode in {"auto", "packet-up", "stream-up", "stream-one"}:
            xhttp["mode"] = mode
        extra = _json_obj(ep.get("extra"))
        if extra:
            xhttp["extra"] = extra
        stream["xhttpSettings"] = xhttp
    elif network == "httpupgrade":
        stream["httpupgradeSettings"] = {
            "path": ep.get("path") or "/",
            "host": ep.get("host") or ep.get("sni") or "",
        }
    return stream


def _json_obj(raw: str | dict) -> dict:
    """`extra` в ссылке — JSON-строка; поддерживаем и base64-вариант, и готовый dict."""
    if isinstance(raw, dict):
        return raw
    text = (raw or "").strip()
    if not text:
        return {}
    if not text.startswith("{"):
        text = b64decode(text) or text
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}



def build_outbound(ep: dict, tag: str) -> dict | None:
    scheme = (ep.get("protocol") or ep.get("scheme") or "").lower()
    address, port = ep["address"], int(ep["port"])
    if scheme == "vless":
        user: dict = {"id": ep.get("uuid", ""), "encryption": "none"}
        if ep.get("flow"):
            user["flow"] = ep["flow"]
        return {"tag": tag, "protocol": "vless",
                "settings": {"vnext": [{"address": address, "port": port, "users": [user]}]},
                "streamSettings": _stream_settings(ep)}
    if scheme == "vmess":
        user = {"id": ep.get("uuid", ""), "security": "auto", "alterId": 0}
        return {"tag": tag, "protocol": "vmess",
                "settings": {"vnext": [{"address": address, "port": port, "users": [user]}]},
                "streamSettings": _stream_settings(ep)}
    if scheme == "trojan":
        return {"tag": tag, "protocol": "trojan",
                "settings": {"servers": [{"address": address, "port": port,
                                          "password": ep.get("uuid", "")}]},
                "streamSettings": _stream_settings(ep)}
    if scheme == "shadowsocks":
        return {"tag": tag, "protocol": "shadowsocks",
                "settings": {"servers": [{"address": address, "port": port,
                                          "method": ep.get("method") or "aes-256-gcm",
                                          "password": ep.get("password", "")}]}}
    return None


def build_config(endpoints: list[dict]) -> tuple[dict, list[dict]]:
    inbounds: list[dict] = []
    outbounds: list[dict] = []
    rules: list[dict] = []
    mapping: list[dict] = []
    base = _free_base_port()
    for index, ep in enumerate(endpoints):
        tag_in, tag_out = f"in-{index}", f"out-{index}"
        outbound = build_outbound(ep, tag_out)
        if not outbound:
            continue
        port = base + index
        inbounds.append({"tag": tag_in, "listen": "127.0.0.1", "port": port,
                         "protocol": "socks", "settings": {"auth": "noauth", "udp": False}})
        outbounds.append(outbound)
        rules.append({"type": "field", "inboundTag": [tag_in], "outboundTag": tag_out})
        mapping.append({"endpoint": ep, "socks_port": port, "tag": tag_out})
    config = {
        "log": {"loglevel": "info"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }
    return config, mapping


_DETOUR_RE = re.compile(
    r"\[(?:Info|Debug|Warning|Error)\] \[(\d+)\] app/dispatcher: taking detour \[(out-\d+)\]"
)
_ERROR_RE = re.compile(r"\[(?:Error|Warning)\] \[(\d+)\] (.+)$")

# Тексты xray-core → причина, понятная человеку в таблице результатов.
_REASON_HINTS: tuple[tuple[str, str], ...] = (
    ("received real certificate",
     "reality: сервер вернул настоящий сертификат — pbk/shortId/sni не совпадают с сервером"),
    ("processed invalid connection",
     "reality: сервер отклонил соединение — ключ или shortId не совпадают"),
    ("Cannot dial gRPC", "grpc: сервер не принял gRPC-соединение"),
    ("connection refused", "порт закрыт (connection refused)"),
    ("context deadline exceeded", "таймаут соединения"),
    ("i/o timeout", "таймаут соединения"),
    ("no route to host", "нет маршрута до сервера"),
    ("connection reset by peer", "соединение сброшено сервером"),
)


def _human_reason(message: str) -> str:
    lowered = message.lower()
    for needle, reason in _REASON_HINTS:
        if needle.lower() in lowered:
            return reason
    return ""


def xray_failure_reasons(text: str) -> dict[str, str]:
    """Разбирает stderr xray и возвращает {out-tag: причина сбоя}.

    Строки лога содержат id соединения: по `taking detour [out-N]` находим
    outbound, по сообщениям с тем же id — что именно сломалось. Это позволяет
    писать в результат «reality: сервер вернул настоящий сертификат» вместо
    бесполезного `http=000`.
    """
    out_by_id: dict[str, str] = {}
    errors: dict[str, list[str]] = {}
    for line in text.splitlines():
        detour = _DETOUR_RE.search(line)
        if detour:
            out_by_id[detour.group(1)] = detour.group(2)
            continue
        error = _ERROR_RE.search(line)
        if error:
            errors.setdefault(error.group(1), []).append(error.group(2).strip())

    reasons: dict[str, str] = {}
    for conn_id, tag in out_by_id.items():
        if tag in reasons:
            continue
        for message in errors.get(conn_id, []):
            reason = _human_reason(message)
            if reason:
                reasons[tag] = reason
                break
    return reasons


def aggregate(mode: str, attempts: list[tuple[bool, float, str]]) -> dict:
    ok = [a for a in attempts if a[0]]
    latency = [a[1] for a in ok]
    loss = 100.0 * (len(attempts) - len(ok)) / max(1, len(attempts))
    med = median(latency) if latency else None
    jitter = (max(latency) - min(latency)) if len(latency) > 1 else 0.0
    if not ok:
        status = "fail"
    elif loss > 0 or (med is not None and med > 2000):
        status = "degraded"
    else:
        status = "ok"
    detail = ""
    if not ok:
        detail = attempts[-1][2] if attempts else "нет ответа"
    return {
        "mode": mode,
        "status": status,
        "latency_ms": round(med, 1) if med is not None else None,
        "jitter_ms": round(jitter, 1),
        "loss_pct": round(loss, 1),
        "detail": detail[:300],
        "attempts": len(attempts),
        "ok_attempts": len(ok),
    }


class Checker:
    """Проверяет endpoint'ы: `check_ips` — по IP (основной режим), `check_many` — по конфигам."""

    def __init__(self, xray_bin: str = "", probe_url: str = "https://cp.cloudflare.com/generate_204",
                 timeout: float = 8.0, attempts: int = 3, concurrency: int = 8) -> None:
        self.xray_bin = (xray_bin or "").strip()
        self.probe_url = probe_url
        self.timeout = timeout
        self.attempts = max(1, attempts)
        self.semaphore = asyncio.Semaphore(max(1, concurrency))

    # --- публичный вход ----------------------------------------------------
    async def check_many(self, endpoints: list[dict]) -> dict[str, dict]:
        unique: dict[str, dict] = {}
        for ep in endpoints:
            unique.setdefault(f"{ep['address']}:{ep['port']}", ep)
        if not unique:
            return {}
        if self._xray_available():
            try:
                return await self._check_xray(list(unique.values()))
            except Exception as exc:  # noqa: BLE001
                log.warning("туннельная проверка не удалась (%s) — перехожу на TCP", exc)
        return await self._check_tcp(list(unique.values()))

    async def check_ips(self, endpoints: list[dict]) -> dict[str, dict]:
        """Проверка «жив ли IP»: один результат на адрес, без дублей по транспортам.

        Транспорты одного и того же IP — это запасные пути: проверка идёт по
        очереди, пока какой-нибудь не ответит. Непроверяемые транспорты
        (hysteria2/tuic/…) отбрасываются: их нельзя поднять в xray.
        """
        groups = group_by_address([ep for ep in endpoints if supported_endpoint(ep)])
        if not groups:
            return {}
        if self._xray_available():
            try:
                return await self._check_ips_xray(groups)
            except Exception as exc:  # noqa: BLE001
                log.warning("туннельная проверка по IP не удалась (%s) — перехожу на TCP", exc)
        return await self._check_ips_tcp(groups)

    def _xray_available(self) -> bool:
        return bool(self.xray_bin) and os.path.isfile(self.xray_bin) and bool(shutil.which("curl"))

    # --- режим 1: настоящий туннель ---------------------------------------
    @contextlib.asynccontextmanager
    async def _xray(self, config: dict):
        """Поднимает xray с готовым конфигом и отдаёт путь к логу (для разбора причин)."""
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8"
        )
        json.dump(config, handle, ensure_ascii=False)
        handle.close()
        # stderr xray разбираем после прогона: там настоящая причина сбоя
        # (например, REALITY-fallback), а не просто пустой http-код.
        log_path = f"{handle.name}.log"
        log_file = open(log_path, "w", encoding="utf-8")
        proc = await asyncio.create_subprocess_exec(
            self.xray_bin, "run", "-c", handle.name,
            stdout=log_file, stderr=log_file,
        )
        try:
            await asyncio.sleep(1.2)
            yield log_path
        finally:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=5)
            except asyncio.TimeoutError:  # pragma: no cover
                proc.kill()
            log_file.close()
            try:
                os.unlink(handle.name)
            except OSError:  # pragma: no cover
                pass

    async def _check_xray(self, endpoints: list[dict]) -> dict[str, dict]:
        config, mapping = build_config(endpoints)
        if not mapping:
            raise RuntimeError("не удалось собрать ни одного outbound'а из подписки")
        results: dict[str, dict] = {}
        async with self._xray(config) as log_path:
            tasks = [self._probe_socks(item) for item in mapping]
            gathered = await asyncio.gather(*tasks, return_exceptions=True)
            for item, outcome in zip(mapping, gathered):
                ep = item["endpoint"]
                key = _transport_key(ep)
                if isinstance(outcome, Exception):
                    results[key] = aggregate("tunnel", [(False, 0.0, str(outcome))])
                else:
                    results[key] = outcome
            self._apply_reasons(results, mapping, log_path)
            try:
                os.unlink(log_path)
            except OSError:  # pragma: no cover
                pass
        return results

    async def _check_ips_xray(self, groups: dict[str, list[dict]]) -> dict[str, dict]:
        """Один результат на IP: транспорты перебираются до первого ответа."""
        config, mapping = build_config([ep for items in groups.values() for ep in items])
        if not mapping:
            raise RuntimeError("не удалось собрать ни одного outbound'а из подписки")
        by_address: dict[str, list[dict]] = {}
        for item in mapping:
            by_address.setdefault(str(item["endpoint"]["address"]), []).append(item)

        results: dict[str, dict] = {}
        async with self._xray(config) as log_path:
            gathered = await asyncio.gather(
                *(self._probe_ip(items) for items in by_address.values()),
                return_exceptions=True,
            )
            for address, outcome in zip(by_address, gathered):
                if isinstance(outcome, Exception):
                    results[address] = aggregate("tunnel", [(False, 0.0, str(outcome))])
                else:
                    results[address] = outcome
            self._apply_reasons(results, mapping, log_path, key_of=_address_key)
            try:
                os.unlink(log_path)
            except OSError:  # pragma: no cover
                pass
        return results

    async def _probe_ip(self, items: list[dict]) -> dict:
        """Жив ли IP: транспорты пробуются по очереди, метрики считаем по победителю.

        Провалы «мёртвых» транспортов в статистику не попадают — иначе рабочий
        IP получал бы статус degraded из-за соседнего конфига в подписке.
        Опрос последовательный: узлы отбивают пачку одновременных коннектов
        с одного адреса панели, а мёртвый транспорт падает быстро.
        """
        failures: list[tuple[bool, float, str]] = []
        winner: dict | None = None
        winner_attempts: list[tuple[bool, float, str]] = []
        for item in items:
            async with self.semaphore:
                attempt = await self._curl_once(item["socks_port"])
            if attempt[0]:
                winner, winner_attempts = item, [attempt]
                break
            failures.append(attempt)

        if winner is not None:
            for _ in range(self.attempts - 1):
                async with self.semaphore:
                    winner_attempts.append(await self._curl_once(winner["socks_port"]))
            result = aggregate("tunnel", winner_attempts)
        else:
            result = aggregate("tunnel", failures)

        ep = (winner or items[-1])["endpoint"]
        result.update({
            "port": int(ep["port"]),
            "protocol": ep.get("protocol", ""),
            "network": ep.get("network", ""),
            "remark": ep.get("remark", ""),
            # tag нужен, чтобы причину сбоя брать именно у этого транспорта,
            # а не у соседнего (мёртвого) конфига того же IP.
            "tag": (winner or items[-1]).get("tag", ""),
        })
        return result

    def _apply_reasons(self, results: dict[str, dict], mapping: list[dict], path: str,
                       key_of=_transport_key) -> None:
        """Подставляет в упавшие результаты причину из лога xray."""
        try:
            with open(path, encoding="utf-8", errors="ignore") as handle:
                reasons = xray_failure_reasons(handle.read())
        except OSError:
            return
        if not reasons:
            return
        for item in mapping:
            reason = reasons.get(item.get("tag", ""))
            if not reason:
                continue
            ep = item["endpoint"]
            result = results.get(key_of(ep))
            if not result or result.get("status") == "ok":
                continue
            # В IP-режиме у результата записан tag сработавшего транспорта:
            # чужую причину (от другого конфига того же IP) не подмешиваем.
            if result.get("tag") and result["tag"] != item.get("tag"):
                continue
            result["detail"] = reason[:300]


    async def _probe_socks(self, item: dict) -> dict:
        port = item["socks_port"]
        attempts: list[tuple[bool, float, str]] = []
        for _ in range(self.attempts):
            async with self.semaphore:
                attempts.append(await self._curl_once(port))
            if attempts[-1][0] is False and len(attempts) == 1:
                continue
        return aggregate("tunnel", attempts)

    async def _curl_once(self, socks_port: int) -> tuple[bool, float, str]:
        cmd = [
            "curl", "-s", "-o", os.devnull, "-w", "%{http_code} %{time_total}",
            "--socks5-hostname", f"127.0.0.1:{socks_port}",
            "--max-time", str(int(self.timeout)), self.probe_url,
        ]
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            out, err = await proc.communicate()
            parts = out.decode(errors="ignore").strip().split()
            if len(parts) == 2:
                code, seconds = parts[0], float(parts[1])
                return code in {"200", "204"}, seconds * 1000, f"http={code}"
            return False, 0.0, (err.decode(errors="ignore").strip() or "curl: пустой ответ")[:200]
        except asyncio.CancelledError:
            # Параллельный опрос транспортов: проигравшую проверку отменяем
            # вместе с её curl, чтобы процесс не висел до --max-time.
            if proc is not None and proc.returncode is None:
                proc.kill()
            raise
        except Exception as exc:  # noqa: BLE001
            return False, 0.0, str(exc)

    # --- режим 2: прямой TCP ----------------------------------------------
    async def _check_ips_tcp(self, groups: dict[str, list[dict]]) -> dict[str, dict]:
        """Фолбэк без xray: один TCP-коннект на IP (порт берём из первого конфига)."""

        async def one(address: str, items: list[dict]) -> tuple[str, dict]:
            ep = items[0]
            attempts: list[tuple[bool, float, str]] = []
            for _ in range(self.attempts):
                async with self.semaphore:
                    attempts.append(await self._tcp_once(address, int(ep["port"])))
            result = aggregate("tcp", attempts)
            result.update({
                "port": int(ep["port"]),
                "protocol": ep.get("protocol", ""),
                "network": ep.get("network", ""),
                "remark": ep.get("remark", ""),
            })
            return address, result

        pairs = await asyncio.gather(
            *(one(address, items) for address, items in groups.items())
        )
        return dict(pairs)

    async def _check_tcp(self, endpoints: list[dict]) -> dict[str, dict]:
        async def one(ep: dict) -> tuple[str, dict]:
            key = f"{ep['address']}:{ep['port']}"
            attempts: list[tuple[bool, float, str]] = []
            for _ in range(self.attempts):
                async with self.semaphore:
                    attempts.append(await self._tcp_once(ep["address"], int(ep["port"])))
            return key, aggregate("tcp", attempts)

        pairs = await asyncio.gather(*(one(ep) for ep in endpoints))
        return dict(pairs)

    async def _tcp_once(self, address: str, port: int) -> tuple[bool, float, str]:
        started = time.perf_counter()
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(address, port), timeout=self.timeout
            )
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass
            return True, (time.perf_counter() - started) * 1000, "tcp ok"
        except Exception as exc:  # noqa: BLE001
            return False, 0.0, f"tcp: {exc}"
