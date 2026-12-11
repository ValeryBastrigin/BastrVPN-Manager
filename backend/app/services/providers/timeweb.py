"""Timeweb Cloud Public API (api.timeweb.cloud/api/v1).

Единственный из наших хостеров с настоящей почасовой тарификацией: у
`POST /servers` нет поля «период» — машина просто списывает деньги с баланса
за каждый час работы (`/account/finances` отдаёт `hourly_cost`). Поэтому
стратегия «заменить» (удалить → заказать новую) стоит примерно час работы
машины, а не месяц вперёд, как у Hostes и 4vps.

Смена адреса: публичный IPv4 у Timeweb — отдельная сущность аккаунта
(`/floating-ips`), её можно привязать к серверу и отвязать обратно. Смена
делается целиком по API и не требует SSH: заказываем новый floating IPv4,
привязываем к машине, ждём, пока новый адрес начнёт принимать входящие (порт
ноды), и только потом отвязываем и удаляем старый. Гость адрес подхватывает
сам — проверено на живой машине (nl3).

Резервные шаги на случай, если конкретная машина адрес не подхватила,
включаются настройками и по умолчанию выключены: прописать адрес внутри ОС по
SSH (`timeweb_guest_config`) или перезагрузить сервер через API
(`timeweb_reboot_on_bind`). Если новый адрес так и не ответил, он
отвязывается и удаляется — машина остаётся на старом IP. Через
`/servers/{id}/ips` менять адрес нельзя: Timeweb не даёт удалить основной
(`is_main`) адрес сервера.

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
    # Публичный IPv4 — отдельная сущность аккаунта: новый адрес привязывается к
    # машине, старый отвязывается и удаляется. Машину и ноду пересоздавать не
    # нужно (проверено на живой машине), поэтому «Заменить» = смена адреса.
    replace_strategy = "change_ip"

    def __init__(self, settings: dict) -> None:
        super().__init__(settings)
        # root-пароль Timeweb отдаёт только в ответе на создание сервера, а
        # «Автоноде» он нужен для SSH уже после того, как машина поднялась.
        self._root_pass = ""
        self._presets: list[dict] = []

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
        if self._presets:
            return self._presets
        if not self.configured:
            raise ProviderError("Timeweb: не задан API-ключ")
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.get("/presets/servers")
        data = self._check(resp, "каталог тарифов")
        rows = [row for row in (data.get("server_presets") or []) if isinstance(row, dict)]
        self._presets = rows
        return rows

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
            # У части серверов карточка отдаёт пресет — тогда заказ-копия идёт по
            # нему (это точнее, чем пересобирать configuration вручную).
            "preset_id": _int(server.get("preset_id")),
            "os_id": _int((os_list[0] if os_list else {}).get("id")),
            "os_name": " ".join(str((os_list[0] if os_list else {}).get(key) or "")
                                for key in ("name", "version")).strip(),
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
        raw_configuration = cfg.get("configuration") or {}
        configuration = dict(raw_configuration)
        if configuration and not _int(configuration.get("configurator_id")):
            configuration = {}
        preset_id = _int(cfg.get("preset_id"))
        if not preset_id and not configuration:
            # Копия строится по живой машине: ищем тариф с теми же CPU/RAM/диском.
            # Карточка может не отдать ни preset_id, ни configurator_id, а пайп
            # «Заменить» к этому моменту уже удалил старую машину.
            match = self._match_preset(
                await self.presets(),
                cpu=_int(raw_configuration.get("cpu")),
                ram=_int(raw_configuration.get("ram")),
                disk=_int(raw_configuration.get("disk")),
                location=str(cfg.get("location")
                             or self.s.get("timeweb_location") or "").strip(),
            )
            preset_id = _int(match.get("id"))
        if not preset_id and not configuration:
            # Заказ с нуля (без живой машины): берём тариф из настроек.
            preset_id = self._int_setting("timeweb_preset_id")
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
        # Пароль приходит только здесь — запоминаем для «Автоноды».
        self._root_pass = str(server.get("root_pass") or "")
        return {
            "status": resp.status_code,
            "id": str(server.get("id") or ""),
            "ip": str(server.get("main_ipv4") or ""),
            "root_pass": self._root_pass,
            "server": server,
            "order": payload,
        }

    # ── публичные IPv4 ──────────────────────────────────────────────────
    async def floating_ips(self) -> list[dict]:
        """Публичные адреса аккаунта: id, ip, зона, к какому сервису привязан."""
        if not self.configured:
            raise ProviderError("Timeweb: не задан API-ключ")
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.get("/floating-ips")
        data = self._check(resp, "список публичных IP")
        return [row for row in (data.get("ips") or []) if isinstance(row, dict)]

    async def server_floating_ips(self, server_id: str) -> list[dict]:
        """IPv4-адреса, привязанные именно к этой машине (IPv6 не в счёт)."""
        rows: list[dict] = []
        for row in await self.floating_ips():
            if str(row.get("resource_type") or "") != "server":
                continue
            if str(row.get("resource_id") or "") != str(server_id):
                continue
            if ":" in str(row.get("ip") or ""):
                continue
            rows.append(row)
        return rows

    async def _create_floating_ip(self, zone: str, ddos: bool) -> dict:
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.post("/floating-ips",
                                     json={"availability_zone": zone,
                                           "is_ddos_guard": bool(ddos)})
        data = self._check(resp, "заказ публичного IPv4")
        ip = data.get("ip")
        return ip if isinstance(ip, dict) else {}

    async def _bind_floating_ip(self, ip_id: str, server_id: str) -> None:
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.post(f"/floating-ips/{ip_id}/bind",
                                      json={"resource_type": "server",
                                            "resource_id": _int(server_id)})
        self._check(resp, "привязка IPv4 к серверу")

    async def _drop_floating_ip(self, ip_id: str) -> bool:
        """Отвязать и удалить адрес: иначе он продолжает тарифицироваться."""
        if not ip_id:
            return False
        ok = True
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.post(f"/floating-ips/{ip_id}/unbind")
            if resp.status_code >= 400:
                ok = False
            resp = await client.delete(f"/floating-ips/{ip_id}")
            if resp.status_code >= 400:
                ok = False
        return ok

    async def _wait_ip_ready(self, ip: str, timeout: float = 120.0) -> tuple[bool, str]:
        """Новый адрес принимает входящие? Проверяем порт ноды и SSH.

        Пока это не подтверждено, старый адрес не снимаем: иначе при сбое
        привязки машина осталась бы без доступного IP.
        """
        node_port = int(self.s.get("marzban_node_port") or 62050)
        ports = [node_port] + ([22] if node_port != 22 else [])
        deadline = time.time() + timeout
        last = "нет ответа"
        while time.time() < deadline:
            for port in ports:
                try:
                    _reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(ip, port), timeout=6)
                    writer.close()
                    return True, f"порт {port} отвечает"
                except (OSError, asyncio.TimeoutError) as exc:
                    last = f"{port}: {type(exc).__name__}"
            await asyncio.sleep(8)
        return False, last

    async def _server_action(self, server_id: str, action: str) -> None:
        """Действие над машиной через API: POST /servers/{id}/action.

        Используется только резервным шагом смены IP: перезагрузка нужна, если
        гость не увидел привязанный адрес до перезапуска сети.
        """
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.post(f"/servers/{server_id}/action",
                                     json={"action": action})
        if resp.status_code >= 400:
            raise ProviderError(
                self._describe(f"действие {action}", resp.status_code, resp.text))

    # ── настройка нового адреса внутри гостя ────────────────────────────
    def _guest_credentials(self) -> dict | None:
        """Чем войти в машину: ключ панели или root-пароль из настроек.

        Пароль Timeweb отдаёт только в ответе на создание сервера
        (`hidden-by-api-key-policy` в карточке), поэтому для уже работающих
        машин остаётся либо ключ из «Автоноды», либо пароль, заданный
        оператором в настройках.
        """
        key = (self.s.get("deploy_ssh_key") or "").strip()
        password = (self.s.get("timeweb_ssh_password") or "").strip()
        if not key and not password:
            return None
        return {
            "username": (self.s.get("timeweb_ssh_user") or "root").strip() or "root",
            "port": int(self.s.get("timeweb_ssh_port") or 22),
            "key": key,
            "password": password,
        }

    async def _guest_connect(self, host: str):
        """SSH на живой адрес машины. None — если вход нечем выполнить."""
        creds = self._guest_credentials()
        if creds is None:
            return None
        import asyncssh

        kwargs: dict = {"username": creds["username"], "port": creds["port"],
                        "known_hosts": None, "connect_timeout": 20}
        if creds["key"]:
            kwargs["client_keys"] = [asyncssh.import_private_key(creds["key"])]
        if creds["password"]:
            kwargs["password"] = creds["password"]
        return await asyncssh.connect(host, **kwargs)

    async def _guest_run(self, conn, script: str, action: str) -> str:
        result = await conn.run("sh -s", input=script, check=False)
        if result.exit_status:
            tail = (result.stderr or result.stdout or "").strip()[:200]
            raise ProviderError(
                f"Timeweb: {action} — команда в госте вернула {result.exit_status}"
                + (f": {tail}" if tail else "")
            )
        return (result.stdout or "").strip()

    async def _guest_apply_ip(self, conn, new_ip: str) -> str:
        """Прописать новый адрес в ОС — без этого он не принимает входящие.

        Официальная инструкция Timeweb («Добавление дополнительного IP на
        Linux-сервер») требует добавить адрес на интерфейс, включить
        `ip_nonlocal_bind` и сохранить настройку между перезагрузками. Делаем
        это скриптом и systemd-юнитом: netplan/cloud-init не трогаем, чтобы не
        потерять основной адрес и не оборвать SSH.
        """
        script = "\n".join([
            "set -eu",
            "IFACE=$(ip -4 route show default | awk '{print $5; exit}')",
            '[ -n "$IFACE" ] || { echo "no default route"; exit 3; }',
            "sysctl -q -w net.ipv4.ip_nonlocal_bind=1 || true",
            "printf 'net.ipv4.ip_nonlocal_bind=1\\n' "
            "> /etc/sysctl.d/99-timeweb-extra-ip.conf",
            f'ip -4 addr replace {new_ip}/32 dev "$IFACE"',
            "mkdir -p /usr/local/sbin",
            "cat > /usr/local/sbin/timeweb-extra-ip.sh <<'SH'",
            "#!/bin/sh",
            "IFACE=$(ip -4 route show default | awk '{print $5; exit}')",
            f'[ -n "$IFACE" ] && ip -4 addr replace {new_ip}/32 dev "$IFACE"',
            "SH",
            "chmod +x /usr/local/sbin/timeweb-extra-ip.sh",
            "cat > /etc/systemd/system/timeweb-extra-ip.service <<'UNIT'",
            "[Unit]",
            "Description=Extra public IPv4 (BastrVPN panel)",
            "After=network-online.target",
            "Wants=network-online.target",
            "",
            "[Service]",
            "Type=oneshot",
            "RemainAfterExit=yes",
            "ExecStart=/usr/local/sbin/timeweb-extra-ip.sh",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
            "UNIT",
            "systemctl daemon-reload",
            "systemctl enable timeweb-extra-ip.service >/dev/null 2>&1 || true",
            "echo APPLIED",
        ])
        return await self._guest_run(conn, script,
                                     f"прописываю адрес {new_ip} в ОС машины")

    async def _guest_revert_ip(self, conn, new_ip: str) -> None:
        """Убрать адрес и юнит из гостя, если смена не удалась (best effort)."""
        script = "\n".join([
            "IFACE=$(ip -4 route show default | awk '{print $5; exit}')",
            f'[ -n "$IFACE" ] && ip -4 addr del {new_ip}/32 dev "$IFACE" '
            "2>/dev/null || true",
            "systemctl disable --now timeweb-extra-ip.service >/dev/null 2>&1 || true",
            "rm -f /etc/systemd/system/timeweb-extra-ip.service "
            "/usr/local/sbin/timeweb-extra-ip.sh",
            "systemctl daemon-reload >/dev/null 2>&1 || true",
        ])
        try:
            await conn.run("sh -s", input=script, check=False)
        except Exception:  # noqa: BLE001
            # Машина могла уже потерять связь — откат в аккаунте сделает вызывающий.
            pass

    async def _guest_drop_ip(self, conn, old_ip: str) -> bool:
        """Снять прежний адрес с интерфейса, когда новый уже подтверждён."""
        script = "\n".join([
            "IFACE=$(ip -4 route show default | awk '{print $5; exit}')",
            f'[ -n "$IFACE" ] && ip -4 addr del {old_ip}/32 dev "$IFACE" '
            "2>/dev/null || true",
            f'ip -4 addr show | grep -q " {old_ip}/" && echo STILL || echo DROPPED',
        ])
        out = await self._guest_run(conn, script, f"снимаю старый адрес {old_ip}")
        return "DROPPED" in out

    @staticmethod
    async def _guest_close(conn) -> None:
        """Закрыть SSH-сессию, не роняя пайп из-за ошибок закрытия."""
        if conn is None:
            return
        try:
            conn.close()
            await conn.wait_closed()
        except Exception:  # noqa: BLE001
            pass

    async def change_ip(self, server_id: str) -> dict:
        """Смена адреса: новый публичный IPv4 вместо старого, машина та же.

        Основной путь — только API: заказать floating IPv4, привязать к серверу,
        дождаться, пока новый адрес начнёт принимать входящие (порт ноды), и
        только потом отвязать и удалить старый. Гость адрес подхватывает сам,
        SSH и root-пароль для смены IP не нужны.

        Резервные шаги (на случай, если машина адрес не подхватила) включаются
        настройками и по умолчанию выключены:
          * `timeweb_guest_config` — прописать адрес в ОС по SSH (нужен ключ
            «Автоноды» или root-пароль в настройках);
          * `timeweb_reboot_on_bind` — перезагрузить машину через API, чтобы
            гость увидел новый адрес при старте сети.
        Если ни один способ не дал ответа, новый адрес отвязывается и удаляется:
        машина остаётся на старом IP, платный адрес в аккаунте не висит.

        Раньше здесь покупался «дополнительный» адрес через
        `POST /servers/{id}/ips`, а основной оставался на сервере навсегда: у
        машины копились платные IP, и «смена» на деле оставляла старый адрес
        рабочим. Теперь старый отвязывается и удаляется — он же floating IP.
        """
        if not self.configured:
            raise ProviderError("Timeweb: не задан API-ключ")
        current = await self.server_floating_ips(server_id)
        if not current:
            raise ProviderError(
                f"Timeweb: у сервера {server_id} нет публичного IPv4 — менять нечего. "
                "Проверьте машину в панели Timeweb"
            )
        old = current[0]
        old_ip = str(old.get("ip") or "").strip()
        zone = str(old.get("availability_zone") or "").strip()
        if not zone:
            raise ProviderError(
                f"Timeweb: не удалось определить зону адреса {old_ip} — "
                "смена IP невозможна, повторите позже"
            )

        # SSH — необязательный резерв. Основной путь работает без него, поэтому
        # отсутствие ключа/пароля больше не останавливает смену адреса.
        guest = None
        note = ""
        if self._bool_setting("timeweb_guest_config", False):
            if self._guest_credentials() is None:
                note = ("прописать адрес в ОС нечем: не задан ни ключ «Авто-ноды», "
                        "ни «Timeweb: root-пароль ноды»")
            else:
                try:
                    guest = await self._guest_connect(old_ip)
                except Exception as exc:  # noqa: BLE001
                    note = f"SSH на {old_ip} не поднялся ({type(exc).__name__})"

        try:
            fresh = await self._create_floating_ip(zone, bool(old.get("is_ddos_guard")))
        except Exception:
            await self._guest_close(guest)
            raise
        new_id = str(fresh.get("id") or "")
        new_ip = str(fresh.get("ip") or "").strip()
        if not new_id or not new_ip:
            await self._guest_close(guest)
            raise ProviderError(
                "Timeweb: не удалось заказать новый IPv4 (свободных адресов в зоне "
                f"{zone} нет?) — старый {old_ip} не тронут, повторите позже"
            )
        applied = False
        try:
            await self._bind_floating_ip(new_id, server_id)
            # Гость обычно видит привязанный адрес сразу: сначала даём ему время.
            ready, detail = await self._wait_ip_ready(new_ip, timeout=90)
            if not ready and guest is not None:
                await self._guest_apply_ip(guest, new_ip)
                applied = True
                ready, detail = await self._wait_ip_ready(new_ip, timeout=120)
            if not ready and self._bool_setting("timeweb_reboot_on_bind", False):
                await self._server_action(server_id, "reboot")
                ready, detail = await self._wait_ip_ready(new_ip, timeout=300)
            if not ready:
                raise ProviderError(
                    f"Timeweb: адрес {new_ip} привязан к серверу, но не принимает "
                    f"входящие ({detail}). Вернул старый {old_ip} — машина работает, "
                    "повторите смену позже"
                    + (f". Резерв: {note}" if note else "")
                )
        except Exception:
            # Платный адрес не должен висеть в аккаунте после неудачной попытки.
            if applied:
                await self._guest_revert_ip(guest, new_ip)
            await self._drop_floating_ip(new_id)
            await self._guest_close(guest)
            raise

        released: list[str] = []
        if self._bool_setting("timeweb_delete_extra_ips", True):
            for row in current:
                ip = str(row.get("ip") or "").strip()
                if not ip or ip == new_ip:
                    continue
                if await self._drop_floating_ip(str(row.get("id") or "")):
                    released.append(ip)
        # Из гостя адрес снимаем только когда туда же его и прописали: если
        # нового адреса в ОС не касались, старый после отвязки всё равно не
        # маршрутизируется и исчезнет при следующей перезагрузке.
        if applied:
            for ip in released:
                try:
                    await self._guest_drop_ip(guest, ip)
                except Exception:  # noqa: BLE001
                    pass
        await self._guest_close(guest)
        self._warn_unreleased(current, released)

        kept = [str(row.get("ip") or "") for row in current
                if str(row.get("ip") or "") not in released and row.get("ip")]
        return {
            "old_ip": old_ip,
            "new_ip": new_ip,
            "ips": [new_ip, *kept],
            "released": released,
            "kept_old": bool(kept),
            "zone": zone,
            "guest_applied": applied,
            "api_only": not applied,
            "note": note,
        }

    @staticmethod
    def _warn_unreleased(current: list[dict], released: list[str]) -> None:
        """Предупредить в лог, если старый платный адрес остался в аккаунте."""
        left = [str(row.get("ip") or "") for row in current
                if row.get("ip") and str(row.get("ip")) not in released]
        if left:
            import logging

            logging.getLogger(__name__).warning(
                "Timeweb: старые адреса остались в аккаунте (%s): удаление "
                "выключено настройкой timeweb_delete_extra_ips", ", ".join(left))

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
            if not password:
                # Карточка пароль не отдаёт — берём тот, что пришёл при создании.
                password = self._root_pass
            return {"id": ready.id, "name": ready.name, "ip": ready.ip,
                    "password": password, "status": ready.status}
        return {}
