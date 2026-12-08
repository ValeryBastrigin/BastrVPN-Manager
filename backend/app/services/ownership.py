"""Кому принадлежит адрес из подписки: хостинг и конкретный сервер.

Зачем: в таблице результатов чекера рядом с адресом нужно видеть хостера —
по нему понятно, у кого менять IP и что это за машина.

Источники, по приоритету:
1. ноды панели (ServerNode) — они уже знают provider/provider_server_id,
   отдаются мгновенно и без сети;
2. списки серверов провайдеров с API-ключом (Aeza, Hostes, OneDash) — по кэшу.

Домены из подписки сначала резолвятся в IP через DoH (системный резолвер как
запасной: при включённом VPN он отдаёт fake-ip из 198.18.0.0/15).
Если имя не резолвится либо IP не найден ни у одного хостера, поля остаются
пустыми: панель не должна придумывать владельца. Отдельно есть мягкая догадка
по подсети /24 («≈ Hostes»): почасовые машины Hostes в Public API не видны.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
import time

from sqlmodel import Session, select

from ..models import ServerNode
from .dns import doh_lookup
from .providers.registry import REGISTRY

log = logging.getLogger("ownership")

SERVERS_TTL = 300.0      # как часто перечитывать списки провайдеров, сек
DNS_TTL = 600.0          # кэш A-записей доменов подписки, сек
PROVIDERS_TIMEOUT = 6.0  # один хостинг не должен задерживать выдачу таблицы

_servers_cache: dict = {"until": 0.0, "by_ip": {}, "by_net": {}}
_servers_lock = asyncio.Lock()
_dns_cache: dict[str, tuple[float, list[str]]] = {}


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(str(value or "").strip())
        return True
    except ValueError:
        return False


def net24(ip: str) -> str:
    try:
        return str(ipaddress.ip_network(f"{ip}/24", strict=False))
    except ValueError:
        return ""


# Диапазон fake-ip у Clash/sing-box: такой адрес ничего не говорит о машине.
_FAKE_NET = ipaddress.ip_network("198.18.0.0/15")


def is_fake(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in _FAKE_NET
    except ValueError:
        return False


async def resolve(name: str) -> list[str]:
    """A-записи имени: сначала DoH, при неудаче — системный резолвер.

    Именно DoH первым: когда на машине включён VPN/Clash в режиме fake-ip,
    системный резолвер отдаёт адреса из 198.18.0.0/15, и настоящего хозяина
    по ним не найти.
    """
    name = (name or "").strip().lower()
    if not name:
        return []
    now = time.time()
    cached = _dns_cache.get(name)
    if cached and cached[0] > now:
        return cached[1]

    ips: list[str] = []
    try:
        answers = await asyncio.wait_for(
            asyncio.to_thread(doh_lookup, name, 5.0), timeout=7
        )
        for values in answers.values():
            for ip in values:
                if ip not in ips:
                    ips.append(ip)
    except Exception as exc:  # noqa: BLE001
        log.warning("DoH %s: %s", name, exc)
    if not ips:
        try:
            infos = await asyncio.wait_for(
                asyncio.to_thread(socket.getaddrinfo, name, None, socket.AF_INET),
                timeout=5,
            )
            ips = sorted({info[4][0] for info in infos if info[4]})
            # Даже фолбэк не должен приносить fake-ip: по нему хостинг не найти.
            ips = [ip for ip in ips if not is_fake(ip)]
        except Exception:  # noqa: BLE001
            ips = []
    _dns_cache[name] = (now + DNS_TTL, ips)
    return ips


async def provider_servers(settings: dict, refresh: bool = False) -> dict[str, dict]:
    """{ip: {provider, label, provider_server_id, provider_server_name}}."""
    now = time.time()
    if not refresh and _servers_cache["until"] > now:
        return _servers_cache["by_ip"]

    async with _servers_lock:
        if not refresh and _servers_cache["until"] > time.time():
            return _servers_cache["by_ip"]

        tasks: dict[str, asyncio.Task] = {}
        for key, cls in REGISTRY.items():
            provider = cls(settings)
            if not provider.configured:
                continue
            tasks[key] = asyncio.ensure_future(
                asyncio.wait_for(provider.list_servers(), timeout=PROVIDERS_TIMEOUT)
            )

        by_ip: dict[str, dict] = {}
        by_net: dict[str, dict] = {}
        for key, task in tasks.items():
            try:
                servers = await task
            except Exception as exc:  # noqa: BLE001
                # Ключ есть, но API молчит: таблицу не роняем — эти адреса
                # просто останутся без хостинга до следующего обновления кэша.
                log.warning("%s: список серверов недоступен (%s)", key, exc)
                continue
            label = REGISTRY[key].label
            for server in servers:
                for ip in server.all_ips:
                    info = {
                        "provider": key,
                        "label": label,
                        "provider_server_id": server.id,
                        "provider_server_name": server.name,
                    }
                    by_ip.setdefault(ip, info)
                    net = net24(ip)
                    if net:
                        by_net.setdefault(net, info)

        _servers_cache["until"] = time.time() + SERVERS_TTL
        _servers_cache["by_ip"] = by_ip
        _servers_cache["by_net"] = by_net
        return by_ip


def approx_owner(ip: str) -> dict | None:
    """Догадка по подсети /24: у Hostes почасовые машины в Public API не видны.

    Точного совпадения нет, но соседний адрес из той же /24 принадлежит
    провайдеру — в UI такой ответ помечается «≈».
    """
    net = net24(ip)
    return _servers_cache["by_net"].get(net) if net else None


def _owner_from_node(node: ServerNode) -> dict | None:
    """Хостинг из ноды панели — или None, если нода его не знает.

    Ноды без провайдера (ручной деплой по IP, остатки неудачных прогонов с
    именем `node-<ip>`) не должны затенять списки хостеров: иначе адрес
    помечается «не найден у провайдеров», хотя он есть в API Aeza/OneDash.
    """
    if not node.provider:
        return None
    label = REGISTRY[node.provider].label if node.provider in REGISTRY else node.provider
    return {
        "provider": node.provider,
        "label": label,
        "provider_server_id": node.provider_server_id,
        "provider_server_name": node.name,
    }


async def enrich(db: Session, settings: dict, rows: list[dict]) -> list[dict]:
    """Дописывает в строки результатов хостинг (provider/provider_label) и IP."""
    if not rows:
        return rows

    nodes: dict[str, ServerNode] = {}
    for node in db.exec(select(ServerNode)).all():
        if not node.ip:
            continue
        current = nodes.get(node.ip)
        # Дубли по адресу (повторный деплой оставляет `node-<ip>` рядом с
        # нормальной нодой): предпочитаем запись, которая знает хостера.
        if current is None or (not current.provider and node.provider):
            nodes[node.ip] = node

    resolved: dict[str, list[str]] = {}
    lookups: list[str] = []
    for address in {str(row.get("address") or "") for row in rows}:
        if not address:
            continue
        if is_ip(address):
            resolved[address] = [address]
        else:
            lookups.append(address)
    if lookups:
        found = await asyncio.gather(*(resolve(name) for name in lookups))
        for name, ips in zip(lookups, found):
            resolved[name] = ips

    # Списки хостеров нужны и для нод без провайдера: как раз они чаще всего
    # «потеряны» после ручного деплоя, хотя адрес есть в API провайдера.
    unknown = {
        ip for ips in resolved.values() for ip in ips
        if (node := nodes.get(ip)) is None or not node.provider
    }
    registry = await provider_servers(settings) if unknown else {}

    for row in rows:
        address = str(row.get("address") or "")
        ips = resolved.get(address) or []
        owner: dict | None = None
        approx = False

        if address in nodes:
            owner = _owner_from_node(nodes[address])
        if owner is None:
            for ip in ips:
                node = nodes.get(ip)
                owner = _owner_from_node(node) if node else None
                if owner is not None:
                    break
                if ip in registry:
                    owner = registry[ip]
                    break
        if owner is None:
            # Точного совпадения нет — пробуем подсеть (почасовые Hostes,
            # машины из другого аккаунта). В UI это «≈».
            for ip in ips:
                guess = approx_owner(ip)
                if guess:
                    # Сервер из этой подсети — не тот же самый: id и имя
                    # не подставляем, иначе их скопируют в ротацию.
                    owner = {**guess, "provider_server_id": "", "provider_server_name": ""}
                    approx = True
                    row["provider_net"] = net24(ip)
                    break

        row["resolved_ip"] = ips[0] if ips else ""
        row["provider"] = owner.get("provider", "") if owner else ""
        row["provider_label"] = owner.get("label", "") if owner else ""
        row["provider_server_id"] = str(owner.get("provider_server_id") or "") if owner else ""
        row["provider_server_name"] = owner.get("provider_server_name", "") if owner else ""
        row["provider_approx"] = approx
        row.setdefault("provider_net", "")
    return rows


def invalidate() -> None:
    """Сбросить кэш: после ротации адреса меняются и карта устаревает."""
    _servers_cache["until"] = 0.0
    _servers_cache["by_ip"] = {}
    _servers_cache["by_net"] = {}
