"""DNS-записи нод (Cloudflare) + независимая проверка через DoH.

Зачем модуль: в подписке адрес ноды — домен. Пока A-запись указывает на старый
IP, «смена IP» ничего не меняет для клиентов. Поэтому пайп замены IP обязан
перевесить запись и убедиться, что резолверы уже отдают новый адрес.
"""
from __future__ import annotations

import asyncio
import logging

import httpx

log = logging.getLogger("dns")

CF_API = "https://api.cloudflare.com/client/v4"

# Два независимых DoH-резолвера: одного мало (кэш NXDOMAIN живёт минутами).
DOH = {
    "google": ("https://dns.google/resolve", {}),
    "cloudflare": ("https://cloudflare-dns.com/dns-query",
                   {"accept": "application/dns-json"}),
}


class DnsError(RuntimeError):
    pass


def ttl_value(raw, fallback: int = 60) -> int:
    try:
        value = int(float(raw))
    except (TypeError, ValueError):
        return fallback
    return max(60, value)


def doh_lookup(name: str, timeout: float = 10.0) -> dict[str, list[str]]:
    """A-записи имени по каждому резолверу: {резолвер: [ip, …]}."""
    answers: dict[str, list[str]] = {}
    for label, (endpoint, headers) in DOH.items():
        ips: list[str] = []
        try:
            resp = httpx.get(endpoint, params={"name": name, "type": "A"},
                             headers=headers, timeout=timeout, trust_env=False)
            for item in resp.json().get("Answer") or []:
                if item.get("type") == 1 and item.get("data"):
                    ips.append(str(item["data"]))
        except Exception as exc:  # noqa: BLE001
            log.warning("DoH %s %s: %s", label, name, exc)
        answers[label] = ips
    return answers


def doh_verify(name: str, expect_ip: str) -> dict:
    answers = doh_lookup(name)
    matched = [label for label, ips in answers.items() if expect_ip in ips]
    return {
        "name": name,
        "expect": expect_ip,
        "answers": answers,
        "ok": bool(answers) and len(matched) == len(answers),
        "matched": matched,
    }



class CloudflareDns:
    """Минимальный клиент: список A-записей, поиск по IP, upsert."""

    def __init__(self, token: str, zone: str, ttl: int = 60, timeout: float = 20.0) -> None:
        self.token = (token or "").strip()
        self.zone_name = (zone or "").strip()
        self.ttl = ttl_value(ttl)
        self.timeout = timeout
        self._zone_id = ""

    @property
    def configured(self) -> bool:
        return bool(self.token and self.zone_name)

    def _client(self) -> httpx.AsyncClient:
        if not self.configured:
            raise DnsError("Cloudflare: не заданы API-токен и/или зона")
        return httpx.AsyncClient(
            base_url=CF_API,
            timeout=self.timeout,
            trust_env=False,
            headers={"Authorization": f"Bearer {self.token}",
                     "Content-Type": "application/json"},
        )

    @staticmethod
    def _body(resp: httpx.Response, action: str) -> dict:
        try:
            data = resp.json()
        except ValueError:
            data = {}
        if resp.status_code >= 400 or not data.get("success", False):
            errors = data.get("errors") or []
            detail = "; ".join(str(item.get("message", item)) for item in errors) \
                or resp.text[:200]
            raise DnsError(f"Cloudflare: {action} HTTP {resp.status_code} {detail}")
        return data

    async def _send(self, client: httpx.AsyncClient, method: str, path: str,
                    **kwargs) -> httpx.Response:
        """Запрос к Cloudflare с повтором при сетевом сбое.

        Docker-DNS на рабочей машине изредка теряет внешний резолв
        (`No address associated with hostname`) — из-за одного такого сбоя
        смена IP падала уже после успешной установки ноды.
        """
        attempts = 3
        for attempt in range(1, attempts + 1):
            try:
                return await client.request(method, path, **kwargs)
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout) as exc:
                if attempt == attempts:
                    raise DnsError(
                        f"Cloudflare недоступен ({exc}) — проверьте сеть панели"
                    ) from exc
                await asyncio.sleep(2 * attempt)
        raise DnsError("Cloudflare: пустой ответ")

    async def zone_id(self, client: httpx.AsyncClient | None = None) -> str:
        if self._zone_id:
            return self._zone_id
        owned = client is None
        client = client or self._client()
        try:
            resp = await self._send(client, "GET", "/zones",
                                    params={"name": self.zone_name, "per_page": 1})
            result = self._body(resp, "поиск зоны").get("result") or []
            if not result:
                raise DnsError(f"Cloudflare: зона {self.zone_name} не найдена в токене")
            self._zone_id = str(result[0]["id"])
            return self._zone_id
        finally:
            if owned:
                await client.aclose()


    async def list_a(self) -> list[dict]:
        async with self._client() as client:
            zone = await self.zone_id(client)
            records: list[dict] = []
            page = 1
            while True:
                resp = await self._send(
                    client, "GET", f"/zones/{zone}/dns_records",
                    params={"type": "A", "per_page": 100, "page": page},
                )
                body = self._body(resp, "список A-записей")
                records.extend(body.get("result") or [])
                info = body.get("result_info") or {}
                if page >= int(info.get("total_pages", 1) or 1):
                    return records
                page += 1

    async def names_for_ip(self, ip: str) -> list[str]:
        """Какие имена указывают на этот IP — так пайп узнаёт домен ноды."""
        names = [str(record.get("name")) for record in await self.list_a()
                 if str(record.get("content", "")).strip() == ip]
        return sorted(set(names))

    async def upsert(self, name: str, ip: str, proxied: bool = False) -> dict:
        async with self._client() as client:
            zone = await self.zone_id(client)
            listing = await self._send(
                client, "GET", f"/zones/{zone}/dns_records",
                params={"type": "A", "name": name, "per_page": 1},
            )
            found = self._body(listing, "поиск записи").get("result") or []
            payload = {"type": "A", "name": name, "content": ip,
                       "ttl": self.ttl, "proxied": proxied}
            if found:
                record_id = str(found[0]["id"])
                if str(found[0].get("content")) == ip \
                        and int(found[0].get("ttl") or 0) == self.ttl:
                    return {"action": "unchanged", "name": name, "ip": ip,
                            "id": record_id}
                resp = await self._send(client, "PATCH",
                                        f"/zones/{zone}/dns_records/{record_id}",
                                        json=payload)
                body = self._body(resp, "обновление записи")
                return {"action": "updated", "name": name, "ip": ip,
                        "id": str((body.get("result") or {}).get("id", record_id))}
            resp = await self._send(client, "POST", f"/zones/{zone}/dns_records",
                                    json=payload)
            body = self._body(resp, "создание записи")
            return {"action": "created", "name": name, "ip": ip,
                    "id": str((body.get("result") or {}).get("id", ""))}


def dns_client(settings: dict) -> CloudflareDns:
    return CloudflareDns(
        token=settings.get("dns_api_token", ""),
        zone=settings.get("dns_zone", ""),
        ttl=ttl_value(settings.get("dns_ttl", "60")),
    )
