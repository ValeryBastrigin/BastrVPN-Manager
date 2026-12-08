"""Timeweb Cloud Public API (api.timeweb.cloud/api/v1).

Единственный из наших хостеров с настоящей почасовой тарификацией: у
`POST /servers` нет поля «период» — машина просто списывает деньги с баланса
за каждый час работы (`/account/finances` отдаёт `hourly_cost`). Поэтому
стратегия «заменить» (удалить → заказать новую) стоит примерно час работы
машины, а не месяц вперёд, как у Hostes и 4vps.

Смена адреса: `POST /servers/{id}/ips {"type": "ipv4"}` выдаёт дополнительный
публичный IPv4 и сразу возвращает его в `server_ip.ip`. Основной адрес Timeweb
удалять не даёт (`is_main`), поэтому «смена IP» работает как у Hostes: покупаем
новый адрес и переключаем ноду на него. Дополнительные адреса прошлых ротаций
при этом снимаем, чтобы они не копились и не тарифицировались.

Документации в открытом виде нет (Redoc на сайте закрыт), схема сверена с
официальным CLI `timeweb-cloud/twc` (`twc/api/client.py`, `commands/server.py`)
и Terraform-провайдером `twc_server`.
"""
from __future__ import annotations

import asyncio
import json
import time

from .base import HostProvider, ProviderError, ProviderServer

# Статусы Timeweb Cloud: машина уже принимает SSH.
_READY = {"on"}
# Машина уже удаляется или её отключили за неоплату.
_DEAD = {"removing", "removed", "permanent_blocked", "blocked", "no_paid"}
# У Timeweb цена в каталоге — за месяц; столько часов в месяце для оценки /час.
_HOURS_IN_MONTH = 720.0


def _money(value) -> float:
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def _int(value) -> int:
    try:
        return int(float(value or 0))
    except (TypeError, ValueError):
        return 0


class TimewebProvider(HostProvider):
    key = "timeweb"
    label = "Timeweb"

    # ── низкий уровень ──────────────────────────────────────────────────
    def _base(self) -> str:
        return (self.s.get("timeweb_base_url")
                or "https://api.timeweb.cloud/api/v1").strip()

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json"}

    @staticmethod
    def _describe(action: str, status: int, text: str) -> str:
        """Причина отказа Timeweb одной строкой.

        API отвечает на ошибки пустым телом (проверено: 400/403/404 без JSON),
        поэтому основную подсказку даём по коду ответа, а тело прикладываем,
        если оно вдруг есть.
        """
        hints = {
            400: "запрос отклонён — проверьте тариф, ОС и локацию",
            401: "ключ не принят — проверьте Timeweb: API-ключ",
            402: "на балансе Timeweb не хватает денег",
            403: "у токена нет прав на это действие (или включён режим только-чтение)",
            404: "объект не найден — возможно, он уже удалён",
            405: "метод недоступен для этого объекта",
            429: "слишком много запросов, повторите позже",
        }
        body = (text or "").strip()
        message = ""
        if body:
            try:
                data = json.loads(body)
            except (TypeError, ValueError):
                data = None
            if isinstance(data, dict):
                message = str(data.get("message") or data.get("error") or "").strip()
        detail = message or (body[:200] if body else hints.get(status, ""))
        return f"Timeweb: {action} — HTTP {status}" + (f": {detail}" if detail else "")

    def _check(self, resp, action: str) -> dict:
        if resp.status_code >= 400:
            raise ProviderError(self._describe(action, resp.status_code, resp.text))
        if not resp.content:
            return {}
        try:
            data = resp.json()
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}

    def _int_setting(self, key: str, default: int = 0) -> int:
        value = _int(self.s.get(key))
        return value if value else default

    def _bool_setting(self, key: str, default: bool = False) -> bool:
        raw = self.s.get(key)
        if raw is None or str(raw).strip() == "":
            return default
        return str(raw).strip().lower() in {"1", "true", "yes", "on"}

    # ── чтение ──────────────────────────────────────────────────────────
    @staticmethod
    def _to_server(item: dict) -> ProviderServer:
        main = str(item.get("main_ipv4") or "").strip()
        ips: list[str] = []
        for net in item.get("networks") or []:
            if not isinstance(net, dict):
                continue
            for addr in net.get("ips") or []:
                value = str((addr or {}).get("ip") or "").strip()
                # IPv6 ноде не нужен, а find_ip в таких списках путается.
                if value and ":" not in value and value not in ips:
                    ips.append(value)
        return ProviderServer(
            id=str(item.get("id", "")),
            name=str(item.get("name") or f"server-{item.get('id')}"),
            ip=main or (ips[0] if ips else ""),
            status=str(item.get("status") or ""),
            raw=item,
            ips=ips,
        )

    async def list_servers(self) -> list[ProviderServer]:
        if not self.configured:
            raise ProviderError("Timeweb: не задан API-ключ")
        items: list[dict] = []
        offset = 0
        async with self.client(self._base(), self._headers()) as client:
            while True:
                resp = await client.get("/servers", params={"limit": 100, "offset": offset})
                data = self._check(resp, "список серверов")
                page = [row for row in (data.get("servers") or []) if isinstance(row, dict)]
                items.extend(page)
                total = (data.get("meta") or {}).get("total")
                if not page or (isinstance(total, int) and len(items) >= total):
                    break
                offset += len(page)
        return [self._to_server(row) for row in items]

    async def server_details(self, server_id: str) -> dict:
        """Сырая карточка сервера (нужна для конфига замены и root-пароля)."""
        if not self.configured:
            raise ProviderError("Timeweb: не задан API-ключ")
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.get(f"/servers/{server_id}")
        data = self._check(resp, "карточка сервера")
        server = data.get("server")
        return server if isinstance(server, dict) else data

    async def server_ips(self, server_id: str) -> list[dict]:
        if not self.configured:
            raise ProviderError("Timeweb: не задан API-ключ")
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.get(f"/servers/{server_id}/ips")
        data = self._check(resp, "список IP сервера")
        return [row for row in (data.get("server_ips") or []) if isinstance(row, dict)]

    async def balance(self) -> dict:
        if not self.configured:
            raise ProviderError("Timeweb: не задан API-ключ")
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.get("/account/finances")
        data = self._check(resp, "баланс")
        fin = data.get("finances") or {}
        return {
            "balance": _money(fin.get("balance")),
            "currency": str(fin.get("currency") or "RUB"),
            # hourly_cost — фактическая стоимость активных машин в час: по ней
            # видно, что тарификация почасовая, а не помесячная.
            "hourly": _money(fin.get("hourly_cost")),
            "monthly": _money(fin.get("monthly_cost")),
            "hours_left": fin.get("hours_left"),
            "raw": fin,
        }

    async def presets(self) -> list[dict]:
        """Каталог тарифов: id, location, cpu, ram (МБ), disk (МБ), price (₽/мес)."""
        if not self.configured:
            raise ProviderError("Timeweb: не задан API-ключ")
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.get("/presets/servers")
        data = self._check(resp, "каталог тарифов")
        return [row for row in (data.get("server_presets") or []) if isinstance(row, dict)]

    # ── конфиг замены и цена ────────────────────────────────────────────
    async def server_config(self, server_id: str) -> dict:
        """Что заказывать вместо удаляемой машины.

        `preset_id` в карточке не возвращается, зато есть `configurator_id`,
        cpu/ram и системный диск — этого достаточно, чтобы `POST /servers`
        принял заказ по `configuration` и новая машина была не слабее.
        """
        server = await self.server_details(server_id)
        if not server:
            raise ProviderError(f"Timeweb: карточка сервера {server_id} пуста")
        os_list = [row for row in (server.get("os") or []) if isinstance(row, dict)]
        disks = [row for row in (server.get("disks") or []) if isinstance(row, dict)]
        system = next((row for row in disks if row.get("is_system")),
                      disks[0] if disks else {})
        public: dict = {}
        for net in server.get("networks") or []:
            if isinstance(net, dict) and str(net.get("type") or "public") == "public":
                public = net
                break
        return {
            "server_id": str(server.get("id") or server_id),
            "name": str(server.get("name") or ""),
            "os_id": _int((os_list[0] if os_list else {}).get("id")),
            "configuration": {
                "configurator_id": _int(server.get("configurator_id")),
                "cpu": _int(server.get("cpu")),
                "ram": _int(server.get("ram")),
                "disk": _int(system.get("size")),
            },
            "location": str(server.get("location") or ""),
            "bandwidth": _int(public.get("bandwidth")),
            "is_ddos_guard": bool(public.get("is_ddos_guard")),
        }

    @staticmethod
    def _match_preset(presets: list[dict], *, preset_id: int = 0, cpu: int = 0,
                      ram: int = 0, disk: int = 0, location: str = "") -> dict:
        if preset_id:
            for row in presets:
                if _int(row.get("id")) == preset_id:
                    return row
            return {}
        for row in presets:
            if location and str(row.get("location") or "") != location:
                continue
            if cpu and _int(row.get("cpu")) != cpu:
                continue
            if ram and _int(row.get("ram")) != ram:
                continue
            if disk and _int(row.get("disk")) != disk:
                continue
            return row
        return {}

    async def order_preview(self, config: dict | None = None) -> dict:
        """Тариф и сверка баланса до заказа.

        Почасовка списывается с баланса сразу после создания, а «замена»
        удаляет старую машину первой — без этой проверки нулевой баланс
        оставил бы проект без ноды. Требуем запас хотя бы на сутки.
        """
        if not self.configured:
            raise ProviderError("Timeweb: не задан API-ключ")
        cfg = dict(config or {})
        configuration = cfg.get("configuration") or {}
        presets = await self.presets()
        preset = self._match_preset(
            presets,
            preset_id=_int(cfg.get("preset_id")) or self._int_setting("timeweb_preset_id"),
            cpu=_int(configuration.get("cpu")),
            ram=_int(configuration.get("ram")),
            disk=_int(configuration.get("disk")),
            location=str(cfg.get("location") or ""),
        )
        monthly = _money(preset.get("price"))
        hourly = round(monthly / _HOURS_IN_MONTH, 2) if monthly else 0.0
        money = await self.balance()
        balance = money["balance"]
        currency = money["currency"]
        preview = {
            "preset_id": _int(preset.get("id")),
            "location": str(preset.get("location") or cfg.get("location") or ""),
            "monthly": monthly,
            "hourly": hourly,
            "balance": balance,
            "currency": currency,
            "hours_left": round(balance / hourly, 1) if hourly else None,
            "billing": "hourly",
        }
        if not hourly:
            # Каталог не отдал цену (например, тариф снят с продажи) — не
            # блокируем: окончательное слово за ответом API.
            return preview
        need = max(hourly * 24, hourly)
        if balance + 0.001 < need:
            raise ProviderError(
                f"Timeweb: на балансе {balance:.2f} {currency}, а машина "
                f"{preview['location'] or ''} обходится ≈{hourly:.2f} {currency}/час "
                f"(≈{monthly:.0f} {currency}/мес). Нужен запас хотя бы на сутки — "
                f"{need:.2f} {currency}. Машина удаляется первой, поэтому заказ "
                "без денег оставил бы проект без ноды: пополните баланс Timeweb."
            )
        return preview

    # ── запись ──────────────────────────────────────────────────────────
    async def _order_payload(self, config: dict, name: str) -> dict:
        """Тело `POST /servers`.

        Ключевое отличие от Hostes/4vps: поля «период» не существует. Сервер
        создаётся бессрочно и списывает деньги с баланса за каждый час.
        `network.floating_ip = "create_ip"` — официальный способ попросить
        публичный IPv4 сразу при создании (без него машина будет без адреса).
        """
        cfg = dict(config or {})
        configuration = cfg.get("configuration") or {}
        if configuration and not _int(configuration.get("configurator_id")):
            configuration = {}
        preset_id = _int(cfg.get("preset_id")) or self._int_setting("timeweb_preset_id")
        if not preset_id and not configuration:
            raise ProviderError(
                "Timeweb: не выбран тариф — заполните «Timeweb: id тарифа» "
                "(список id: GET /presets/servers, например 6803 = Cloud NL-15) "
                "или укажите JSON заказа."
            )
        os_id = _int(cfg.get("os_id")) or self._int_setting("timeweb_os_id", 99)
        if not os_id:
            raise ProviderError(
                "Timeweb: не выбран образ ОС — заполните «Timeweb: id ОС» "
                "(99 = Ubuntu 24.04, 95 = Debian 12)."
            )
        bandwidth = _int(cfg.get("bandwidth")) or self._int_setting("timeweb_bandwidth")
        if not bandwidth and preset_id:
            preset = self._match_preset(await self.presets(), preset_id=preset_id)
            bandwidth = _int(preset.get("bandwidth"))
        body: dict = {
            "name": ((name or cfg.get("name") or "node").strip() or "node")[:63],
            "os_id": os_id,
            "bandwidth": bandwidth or 200,
            "is_ddos_guard": bool(cfg["is_ddos_guard"]) if "is_ddos_guard" in cfg
            else self._bool_setting("timeweb_is_ddos_guard"),
            "network": {"floating_ip": "create_ip"},
            # Без root-пароля машину не поставить по SSH из панели.
            "is_root_password_required": True,
            "comment": (self.s.get("timeweb_comment") or "BastrVPN").strip(),
        }
        if preset_id:
            body["preset_id"] = preset_id
        else:
            body["configuration"] = {
                "configurator_id": _int(configuration.get("configurator_id")),
                "cpu": _int(configuration.get("cpu")),
                "ram": _int(configuration.get("ram")),
                "disk": _int(configuration.get("disk")),
            }
        override = (self.s.get("timeweb_order_payload") or "").strip()
        if override:
            try:
                extra = json.loads(override)
            except json.JSONDecodeError as exc:
                raise ProviderError(f"Timeweb: некорректный JSON заказа: {exc}") from exc
            if isinstance(extra, dict):
                body.update(extra)
        return body

    async def create_server(self, config: dict | None = None,
                            name: str = "") -> dict:
        if not self.configured:
            raise ProviderError("Timeweb: не задан API-ключ")
        payload = await self._order_payload(dict(config or {}), name)
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.post("/servers", json=payload)
        data = self._check(resp, "создание сервера")
        server = data.get("server") if isinstance(data.get("server"), dict) else {}
        return {
            "status": resp.status_code,
            "id": str(server.get("id") or ""),
            "ip": str(server.get("main_ipv4") or ""),
            "root_pass": str(server.get("root_pass") or ""),
            "server": server,
            "order": payload,
        }

    async def _wait_extra_ip(self, server_id: str, old_ip: str,
                             timeout: float = 90.0) -> str:
        """Новый адрес появляется в карточке не мгновенно."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            await asyncio.sleep(4)
            try:
                ips = await self.server_ips(server_id)
            except ProviderError:
                continue
            for row in ips:
                value = str(row.get("ip") or "").strip()
                if value and value != old_ip and ":" not in value:
                    return value
        return ""

    async def change_ip(self, server_id: str) -> dict:
        """Смена адреса = покупка дополнительного IPv4 (основной не удаляется).

        Timeweb не меняет основной адрес у живой машины: `DELETE
        /servers/{id}/ips` на нём возвращает «Cannot remove Cloud Server
        primary IP address». Поэтому берём новый адрес, а старый остаётся
        основным — нода переезжает на новый. Дополнительные адреса прошлых
        ротаций снимаем, чтобы сервер не копил платные IP.
        """
        if not self.configured:
            raise ProviderError("Timeweb: не задан API-ключ")
        server = await self.server_details(server_id)
        old_ip = str(server.get("main_ipv4") or "")
        removed: list[str] = []
        if self._bool_setting("timeweb_delete_extra_ips", True):
            for row in await self.server_ips(server_id):
                value = str(row.get("ip") or "").strip()
                if not value or row.get("is_main") or ":" in value:
                    continue
                async with self.client(self._base(), self._headers()) as client:
                    resp = await client.request("DELETE", f"/servers/{server_id}/ips",
                                                json={"ip": value})
                if resp.status_code < 400:
                    removed.append(value)
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.post(f"/servers/{server_id}/ips", json={"type": "ipv4"})
        data = self._check(resp, "выдача дополнительного IPv4")
        fresh = str((data.get("server_ip") or {}).get("ip") or "").strip()
        if not fresh:
            fresh = await self._wait_extra_ip(server_id, old_ip)
        if not fresh:
            raise ProviderError(
                f"Timeweb: сервер {server_id} не получил новый IPv4 — "
                "свободные адреса в этой локации закончились, повторите позже"
            )
        return {
            "old_ip": old_ip,
            "new_ip": fresh,
            "ips": [old_ip, fresh] if old_ip else [fresh],
            "removed": removed,
            "kept_old": True,
        }

    async def delete_server(self, server_id: str) -> dict:
        if not self.configured:
            raise ProviderError("Timeweb: не задан API-ключ")
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.delete(f"/servers/{server_id}")
        # Удаление может требовать код подтверждения из письма (2FA аккаунта):
        # тогда оператор увидит причину, а не голый «HTTP 400».
        self._check(resp, "удаление сервера")
        return {"status": resp.status_code, "body": resp.text[:300]}

    async def wait_gone(self, server_id: str, timeout: float = 900.0) -> bool:
        """Дождаться, пока машина пропадёт из аккаунта: иначе новая упрётся в лимит."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            await asyncio.sleep(8)
            try:
                servers = await self.list_servers()
            except ProviderError:
                continue
            current = next((item for item in servers if item.id == server_id), None)
            if current is None or current.status in _DEAD:
                return True
        return False

    async def wait_new_server(self, known_ids: set[str], timeout: float = 1200.0,
                              on_tick=None) -> dict:
        """Дождаться новой машины: `installing` → `on` + публичный адрес."""
        deadline = time.time() + timeout
        last = ""
        while time.time() < deadline:
            await asyncio.sleep(10)
            try:
                servers = await self.list_servers()
            except ProviderError as exc:
                last = str(exc)
                continue
            fresh = [item for item in servers if item.id not in known_ids]
            ready = next((item for item in fresh
                          if item.ip and item.status in _READY), None)
            state = ", ".join(f"#{item.id} {item.status or '?'}"
                              for item in fresh) or "ещё нет в списке"
            if on_tick and state != last:
                on_tick(f"новый сервер: {state}")
                last = state
            if not ready:
                continue
            password = str((ready.raw or {}).get("root_pass") or "")
            if not password:
                try:
                    password = str((await self.server_details(ready.id)).get("root_pass") or "")
                except ProviderError:
                    password = ""
            return {"id": ready.id, "name": ready.name, "ip": ready.ip,
                    "password": password, "status": ready.status}
        return {}
