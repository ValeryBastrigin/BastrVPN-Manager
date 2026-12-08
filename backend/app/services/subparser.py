"""Разбор подписки Marzban: base64 → список v2ray-ссылок → нормализованные endpoint'ы."""
from __future__ import annotations

import base64
import json
from urllib.parse import parse_qs, unquote, urlsplit

SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://")


def b64decode(data: str) -> str:
    cleaned = (data or "").strip().replace("\n", "").replace("\r", "")
    if not cleaned:
        return ""
    cleaned += "=" * (-len(cleaned) % 4)
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            return decoder(cleaned).decode("utf-8", "ignore")
        except Exception:  # noqa: BLE001
            continue
    return ""


def decode_subscription(text: str) -> list[str]:
    """Возвращает список v2ray-ссылок из тела подписки (plain или base64)."""
    text = (text or "").strip()
    if not text:
        return []
    if any(scheme in text for scheme in SCHEMES):
        return [line.strip() for line in text.splitlines() if line.strip().startswith(SCHEMES)]
    decoded = b64decode(text)
    if decoded and any(scheme in decoded for scheme in SCHEMES):
        return [line.strip() for line in decoded.splitlines() if line.strip().startswith(SCHEMES)]
    return []


def _host_port(netloc: str) -> tuple[str, int]:
    netloc = netloc.rsplit("@", 1)[-1]
    if netloc.startswith("["):
        host, _, rest = netloc[1:].partition("]")
        port = int(rest.lstrip(":") or 443)
        return host, port
    if ":" in netloc:
        host, _, port = netloc.rpartition(":")
        try:
            return host, int(port)
        except ValueError:
            return netloc, 443
    return netloc, 443


def parse_link(link: str) -> dict | None:
    link = link.strip()
    try:
        if link.startswith("vmess://"):
            payload = json.loads(b64decode(link[len("vmess://"):]) or "{}")
            address = str(payload.get("add", ""))
            if not address:
                return None
            tls = str(payload.get("tls", ""))
            return {
                "scheme": "vmess",
                "protocol": "vmess",
                "address": address,
                "port": int(payload.get("port", 443) or 443),
                "remark": str(payload.get("ps", "")),
                "uuid": str(payload.get("id", "")),
                "security": "tls" if tls in ("tls", "reality") else "none",
                "sni": str(payload.get("sni", "") or payload.get("host", "")),
                "network": str(payload.get("net", "tcp") or "tcp"),
                "path": str(payload.get("path", "")),
                "host": str(payload.get("host", "")),
                "flow": "",
                "pbk": "",
                "sid": "",
                "fingerprint": str(payload.get("fp", "")),
                "mode": "",
                "extra": "",
                "authority": "",
                "spx": "",
                "pqv": "",
                "raw": link,
            }

        parts = urlsplit(link)
        scheme = parts.scheme.replace("hy2", "hysteria2")
        query = parse_qs(parts.query)
        address, port = _host_port(parts.netloc)
        if not address:
            return None

        def q(name: str, default: str = "") -> str:
            return (query.get(name) or [default])[0]

        security = q("security", "none")
        return {
            "scheme": scheme,
            "protocol": scheme,
            "address": address,
            "port": port,
            "remark": unquote(parts.fragment or ""),
            "uuid": unquote(parts.username or ""),
            "security": security,
            "sni": q("sni") or q("peer"),
            "network": q("type", "tcp") or "tcp",
            "path": q("path"),
            "host": q("host"),
            "service_name": q("serviceName"),
            "flow": q("flow"),
            "pbk": q("pbk"),
            "sid": q("sid"),
            "fingerprint": q("fp"),
            # Транспортные детали, без которых часть ссылок не поднимается:
            # mode — режим xhttp (auto/packet-up/stream-up/stream-one),
            # extra — JSON-настройки xhttp, authority — :authority для gRPC,
            # spx — spiderX для REALITY, pqv — публичный ключ ML-DSA (mldsa65Verify).
            "mode": q("mode"),
            "extra": q("extra"),
            "authority": q("authority"),
            "spx": q("spx"),
            "pqv": q("pqv"),
            "raw": link,
        }
    except (ValueError, json.JSONDecodeError):
        return None


def parse_subscription(text: str) -> list[dict]:
    endpoints: list[dict] = []
    seen: set[tuple[str, int, str]] = set()
    for link in decode_subscription(text):
        parsed = parse_link(link)
        if not parsed:
            continue
        key = (parsed["address"], parsed["port"], parsed["protocol"])
        if key in seen:
            continue
        seen.add(key)
        endpoints.append(parsed)
    return endpoints


def group_by_location(endpoints: list[dict]) -> list[dict]:
    """Схлопывает несколько ссылок на один сервер в одну «локацию»."""
    grouped: dict[str, dict] = {}
    for ep in endpoints:
        key = f"{ep['address']}:{ep['port']}"
        item = grouped.setdefault(key, {
            "address": ep["address"],
            "port": ep["port"],
            "remarks": [],
            "protocols": [],
            "endpoints": [],
        })
        if ep["remark"] and ep["remark"] not in item["remarks"]:
            item["remarks"].append(ep["remark"])
        if ep["protocol"] not in item["protocols"]:
            item["protocols"].append(ep["protocol"])
        item["endpoints"].append(ep)
    return list(grouped.values())
