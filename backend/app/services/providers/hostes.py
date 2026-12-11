"""Hostes: публичный API `api.hostes.io/publicapi` + внутренний API кабинета.

Ключ Public API берётся в кабинете my.hostes.io → «Developer → API-ключи»
(`sk_live_…`), передаётся заголовком `Authorization: Bearer <ключ>`.

Почасовые машины Public API не отдаёт (`HOURLY_NOT_SUPPORTED`) и не создаёт,
поэтому для замены машины панель ходит во внутренний API кабинета
`my.hostes.io/api/v1` (тот же, что использует SPA кабинета):

    POST   /auth/login                     {email, password} → accessToken
    GET    /catalog/locations|configs|os   каталог (slug → UUID, цены, allowHourly)
    POST   /services/vps/create            billingMode=hourly + durationHours
    GET    /services, /services/vps/{id}   список и карточка (видны hourly-машины)
    DELETE /services/vps/{id}              тело {"password": <пароль аккаунта>}

Поэтому у провайдера `replace_strategy = "recreate"`: «Заменить» удаляет машину
(освобождая старый адрес) и заказывает такую же почасовую — минимальный
конструктор 1 CPU / 1 ГБ / 10 ГБ стоит $0.06 в час.

Смены IP у Hostes нет: в Public API есть только покупка дополнительного IPv4
(~$2.00 с баланса) — `change_ip()` делает именно это и возвращает новый адрес,
старый остаётся висеть на сервере.
"""
from __future__ import annotations

import asyncio
import json
import re
import time

from .base import HostProvider, ProviderError, ProviderServer

IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

# Коды ошибок из спецификации: переводим в понятный текст, чтобы оператор
# не гадал над «HTTP 402».
ERROR_HINTS = {
    "INSUFFICIENT_FUNDS": "недостаточно средств на балансе Hostes",
    "IP_LIMIT_REACHED": "у сервера уже максимум IP — лишний придётся убрать в панели",
    "IP_POOL_NOT_CONFIGURED": "в этой локации нет свободных IP",
    "SERVER_NOT_FOUND": "сервер не найден в аккаунте Hostes",
    "SERVICE_EXPIRED": "срок сервера истёк — сначала продлите его",
    "HOURLY_NOT_SUPPORTED": "почасовой сервер: Public API такие машины не отдаёт "
                            "и не меняет — только кабинет my.hostes.io",
    "CONFIG_NOT_AVAILABLE_IN_LOCATION": "тариф недоступен в выбранной локации "
                                        "(сверьте configuration_id с /configs)",
    "OS_REQUIRES_T3": "эта ОС требует тариф мощнее (T3 и выше)",
    "INVALID_SERVER_NAME": "имя сервера не прошло проверку hostname",
    "PASSWORD_INVALID": "пароль не соответствует правилам Hostes",
    "VALIDATION_ERROR": "поле не прошло валидацию Hostes",
}

# POST /servers принимает только такие периоды — почасового заказа в Public API нет.
PERIODS = (1, 3, 6, 12)

# Почасовые машины оформляются в кабинете my.hostes.io: Public API их не видит.
HOURLY_GUIDE = ("почасовой тариф заказывается только в кабинете Hostes "
                "(my.hostes.io → /ru/services?order=vps&config=T1&billing=hourly"
                "&hours=N, N = 1…24). Через Public API заказ возможен лишь на "
                "1, 3, 6 или 12 месяцев")

# ── внутренний API кабинета ─────────────────────────────────────────────────
CABINET_DEFAULT = "https://my.hostes.io/api/v1"

# UUID локаций из /catalog/locations: нужны, если каталог не ответил, а машину
# заказывать надо (пайп идёт по живому IP прямо сейчас).
LOCATION_FALLBACK = {
    "de": "c7aeeb16-32f1-410b-b5f9-a2f331e119a9",
    "pl": "9b9abbfe-fefd-4f5c-978a-cc61fe81be6e",
    "nl": "d7ad1921-3ffe-47d4-984e-182376888150",
    "ru": "1bfe0d35-1fd5-4f87-aa98-f99d24938f9e",
    "poland": "284f5408-dc98-4271-8dce-517600c5ed3f",
}

# Ubuntu 24.04 в каталоге /catalog/os (минимальные требования 1/1/1).
OS_FALLBACK = {"ubuntu 24.04": "31732e29-4b38-4992-87d1-fbcb004d0ced"}

# Заказ оплачивается часами: 1…24, больше кабинет не принимает.
HOURS_RANGE = (1, 24)

# Кабинет отвечает 502/503, когда провайдер занят провижинингом: текст ошибки
# «Провайдер временно недоступен. Попробуйте позже» (`SERVER_CREATION_FAILED`)
# или «Не удалось удалить сервер» (`SERVER_ACTION_FAILED`). Это транзиентные
# ответы: без повторов пайп замены встаёт уже после удаления старой машины, и
# нода остаётся без сервера.
TRANSIENT_STATUS = {502, 503, 504}
TRANSIENT_CODES = {"SERVER_CREATION_FAILED", "SERVER_ACTION_FAILED"}
# Паузы нелинейные: провайдеру нужно 10–40 с, чтобы освободить слот/пул IP.
RETRY_PAUSES = (5.0, 15.0, 30.0)

# Токен кабинета живёт 50 минут; логин ставит cookie и стоит ~0.4 с, поэтому
# кэшируем его на процесс, а не логинимся в каждом шаге пайпа.
_TOKENS: dict[str, tuple[str, float]] = {}



class HostesProvider(HostProvider):
    key = "hostes"
    label = "Hostes"
    # Почасовую машину нельзя «поменять»: пайп удаляет её (в кабинете, с паролем
    # аккаунта) и заказывает новую с чистым IP — как у Aeza.
    replace_strategy = "recreate"
    # Заказ возможен без карточки старого сервера: ресурсы берутся из настроек
    # почасовки (`hostes_hourly_*`), поэтому удалённую машину можно заменить
    # автоматически, не дожидаясь оператора.
    order_without_config = True

    # Ответ последнего заказа: там `ip` и `rootPassword`, которые нужны деплою.
    _last_order: dict = {}

    def _base(self) -> str:
        return (self.s.get("hostes_base_url")
                or "https://api.hostes.io/publicapi").strip()

    def _path(self) -> str:
        return (self.s.get("hostes_servers_path") or "/servers").strip()

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self.api_key}"}

    # ── кабинет my.hostes.io (почасовые машины) ────────────────────────────
    @property
    def cabinet_base(self) -> str:
        return (self.s.get("hostes_cabinet_base_url") or CABINET_DEFAULT).strip()

    @property
    def account_email(self) -> str:
        return (self.s.get("hostes_account_email") or "").strip()

    @property
    def account_password(self) -> str:
        return (self.s.get("hostes_account_password") or "").strip()

    @property
    def cabinet_ready(self) -> bool:
        return bool(self.account_email and self.account_password)

    @property
    def public_ready(self) -> bool:
        """Готов ли Public API: он нужен только для месячных машин и смены IP."""
        return bool(self.api_key)

    @property
    def configured(self) -> bool:
        """Для ротации достаточно кабинета: почасовые машины живут только там."""
        return self.public_ready or self.cabinet_ready

    async def _cabinet_token(self, client: httpx.AsyncClient) -> str:
        """Токен кабинета: из кэша или POST /auth/login."""
        key = self.account_email.lower()
        cached = _TOKENS.get(key)
        if cached and cached[1] > time.time() + 60:
            return cached[0]
        resp = await client.post("/auth/login", json={
            "email": self.account_email, "password": self.account_password})
        if resp.status_code >= 400:
            code, message = self._error_text(resp)
            raise ProviderError(
                f"Hostes: вход в кабинет → HTTP {resp.status_code} "
                f"({code or message}). Проверьте hostes_account_email и "
                "hostes_account_password"
            )
        data = (resp.json() or {}).get("data") or {}
        token = str(data.get("accessToken") or "")
        if not token:
            raise ProviderError("Hostes: кабинет не вернул accessToken — "
                                "возможно, в аккаунте включена 2FA")
        _TOKENS[key] = (token, time.time() + 50 * 60)
        return token

    async def cabinet(self, path: str, method: str = "GET", retries: int | None = None,
                      **kwargs) -> dict:
        """Запрос во внутренний API кабинета; при 401 — повторный логин.

        `retries` — сколько раз повторять транзиентные 5xx (502/503/504). Для
        `POST /services/vps/create` повторы выключены: заказ не идемпотентен, и
        его повтор оформляется отдельно (`create_server`), с проверкой, не
        создалась ли машина на самом деле.
        """
        if not self.cabinet_ready:
            raise ProviderError(
                "Hostes: для почасовых машин заполните hostes_account_email и "
                "hostes_account_password (вход в кабинет my.hostes.io)")
        attempts = len(RETRY_PAUSES) if retries is None else max(0, retries)
        async with self.client(self.cabinet_base) as client:
            client.headers["Origin"] = "https://my.hostes.io"
            token = await self._cabinet_token(client)
            client.headers["Authorization"] = f"Bearer {token}"
            resp = await client.request(method, path, **kwargs)
            if resp.status_code == 401:
                _TOKENS.pop(self.account_email.lower(), None)
                token = await self._cabinet_token(client)
                client.headers["Authorization"] = f"Bearer {token}"
                resp = await client.request(method, path, **kwargs)
            for attempt in range(attempts):
                if resp.status_code not in TRANSIENT_STATUS:
                    break
                await asyncio.sleep(RETRY_PAUSES[attempt])
                resp = await client.request(method, path, **kwargs)
        if resp.status_code >= 400:
            code, message = self._error_text(resp)
            raise ProviderError(
                f"Hostes: кабинет {method} {path} → HTTP {resp.status_code} "
                f"({code or message})")
        try:
            payload = resp.json() if resp.content else {}
        except ValueError:
            payload = {}
        data = payload.get("data") if isinstance(payload, dict) else None
        if isinstance(data, dict):
            return data
        return payload if isinstance(payload, dict) else {}

    async def cabinet_services(self) -> list[dict]:
        """Все сервисы аккаунта из кабинета — включая почасовые."""
        data = await self.cabinet("/services")
        rows = data.get("services") if isinstance(data, dict) else None
        return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []

    async def cabinet_server(self, server_id: str) -> dict:
        """Карточка сервиса: service/config/os/location/ips."""
        data = await self.cabinet(f"/services/vps/{server_id}")
        return data if isinstance(data, dict) else {}

    @staticmethod
    def _cabinet_ips(row: dict) -> list[str]:
        raw = row.get("ip") if row.get("ip") is not None else row.get("ips")
        if isinstance(raw, str):
            raw = [raw]
        values: list[str] = []
        for item in raw or []:
            text = item if isinstance(item, str) else (
                item.get("ip") if isinstance(item, dict) else "")
            if isinstance(text, str) and IPV4.match(text.strip()) \
                    and text.strip() not in values:
                values.append(text.strip())
        return values

    def _cabinet_server(self, row: dict) -> ProviderServer:
        ips = self._cabinet_ips(row)
        return ProviderServer(
            id=str(row.get("id") or ""),
            name=str(row.get("name") or "hostes-server"),
            ip=ips[0] if ips else "",
            status=str(row.get("status") or ""),
            raw=row,
            ips=ips,
        )

    def _hourly_hours(self, config: dict | None = None) -> int:
        raw = (config or {}).get("hours") or self.s.get("hostes_hourly_hours") or 1
        try:
            value = int(float(raw))
        except (TypeError, ValueError):
            value = 1
        return max(HOURS_RANGE[0], min(HOURS_RANGE[1], value))

    def _hourly_resources(self, config: dict) -> tuple[int, int, int]:
        """Ядра/RAM/диск новой машины: из конфигурации удаляемой или настроек."""
        def pick(value, settings_key: str) -> int:
            raw = value if value not in (None, "") else self.s.get(settings_key)
            try:
                return int(float(raw))
            except (TypeError, ValueError):
                return 0

        return (pick(config.get("cores"), "hostes_hourly_cpu"),
                pick(config.get("ram"), "hostes_hourly_ram"),
                pick(config.get("storage"), "hostes_hourly_disk"))

    def _amount(self) -> int:
        try:
            value = int(float(self.s.get("hostes_ip_amount") or 1))
        except (TypeError, ValueError):
            value = 1
        return max(1, min(10, value))

    # ── разбор ответов ─────────────────────────────────────────────────────
    @staticmethod
    def _error_text(resp) -> tuple[str, str]:
        """→ (код, описание) из тела ошибки Hostes/FastAPI."""
        code = ""
        message = ""
        try:
            payload = resp.json()
        except ValueError:
            payload = None
        if isinstance(payload, dict):
            detail = payload.get("detail")
            if isinstance(detail, dict):
                code = str(detail.get("code") or "")
                message = str(detail.get("message") or "")
            elif isinstance(detail, str):
                message = detail
            error = payload.get("error")
            if isinstance(error, dict):
                code = code or str(error.get("code") or "")
                message = message or str(error.get("message") or "")
            elif isinstance(error, str):
                message = message or error
        if not message:
            message = (resp.text or "").strip()[:200] or "без описания"
        return code, message

    def _check(self, resp, action: str) -> dict:
        if resp.status_code < 400:
            payload = resp.json() if resp.content else {}
            data = payload.get("data") if isinstance(payload, dict) else None
            return data if isinstance(data, dict) else {}
        code, message = self._error_text(resp)
        hint = ERROR_HINTS.get(code)
        tail = f"{code}: {message}" if code else message
        if hint:
            tail = f"{tail} — {hint}"
        raise ProviderError(f"Hostes: {action} → HTTP {resp.status_code} ({tail})")

    @staticmethod
    def _ips(item) -> list[str]:
        raw = item.get("ips") if isinstance(item, dict) else None
        values: list[str] = []
        if isinstance(raw, list):
            for value in raw:
                text = value if isinstance(value, str) else (
                    value.get("ip") if isinstance(value, dict) else ""
                )
                if isinstance(text, str) and IPV4.match(text.strip()):
                    values.append(text.strip())
        elif isinstance(raw, str) and IPV4.match(raw.strip()):
            values.append(raw.strip())
        single = item.get("ip") if isinstance(item, dict) else ""
        if isinstance(single, str) and IPV4.match(single.strip()) \
                and single.strip() not in values:
            values.insert(0, single.strip())
        return values

    def _server(self, item: dict) -> ProviderServer:
        ips = self._ips(item)
        return ProviderServer(
            id=str(item.get("id") or ""),
            name=str(item.get("name") or "hostes-server"),
            ip=ips[0] if ips else "",
            status=str(item.get("status") or ""),
            raw=item,
            ips=ips,
        )

    # ── API ───────────────────────────────────────────────────────────────
    async def list_servers(self) -> list[ProviderServer]:
        """Все серверы аккаунта: кабинет (включая почасовые) или Public API.

        Почасовые машины Public API не отдаёт вовсе, поэтому при настроенном
        кабинете список берётся из него: там же лежат и месячные сервисы.
        Public API остаётся запасным путём — когда кабинет не настроен/недоступен.
        """
        if self.cabinet_ready:
            try:
                rows = await self.cabinet_services()
            except ProviderError as exc:
                # Кабинет лёг: без API-ключа список взять неоткуда — говорим прямо.
                if not self.public_ready:
                    raise ProviderError(
                        f"Hostes: кабинет недоступен ({exc}), а API-ключ не задан"
                    ) from exc
                rows = []
            else:
                # Кабинет ответил — доверяем ему полностью (даже пустому ответу).
                return [self._cabinet_server(row) for row in rows if row.get("id")]
        if not self.public_ready:
            raise ProviderError("Hostes: не задан ни API-ключ, ни доступ к кабинету")
        items: list[dict] = []
        total = None
        page = 1
        async with self.client(self._base(), self._headers()) as client:
            while page <= 50:
                resp = await client.get(self._path(), params={"page": page})
                data = self._check(resp, "список серверов")
                chunk = data.get("servers")
                if not isinstance(chunk, list):
                    chunk = data.get("items") if isinstance(data.get("items"), list) else []
                page_items = [item for item in chunk if isinstance(item, dict)]
                items.extend(page_items)
                pagination = data.get("pagination")
                if isinstance(pagination, dict):
                    try:
                        total = int(pagination.get("total"))
                    except (TypeError, ValueError):
                        total = None
                if not page_items:
                    break
                if total is not None and len(items) >= total:
                    break
                page += 1
        servers = [self._server(item) for item in items]
        return [server for server in servers if server.id]

    async def configs(self, location_id: str = "") -> list[dict]:
        """Тарифы локации: `/configs?location_id=…` (без локации API ругается)."""
        if not self.public_ready:
            raise ProviderError("Hostes: не задан API-ключ")
        location_id = (location_id or self.s.get("hostes_location_id")
                       or "").strip()
        if not location_id:
            raise ProviderError(
                "Hostes: для каталога тарифов нужен hostes_location_id "
                "(или location_id в заказе)")
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.get("/configs", params={"location_id": location_id})
        data = self._check(resp, "каталог тарифов")
        rows = data.get("configs")
        return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


    async def get_server(self, server_id: str) -> dict:
        if not self.public_ready:
            raise ProviderError("Hostes: не задан API-ключ")
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.get(f"{self._path()}/{server_id}")
        return self._check(resp, "карточка сервера")

    async def balance(self) -> dict:
        """Баланс аккаунта: доп. IP стоит денег, без него пайп молча упадёт."""
        if not self.public_ready:
            raise ProviderError("Hostes: не задан API-ключ")
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.get("/account/balance")
        return self._check(resp, "баланс")

    async def ip_price(self, server_id: str, amount: int = 1) -> float:
        if not self.public_ready:
            raise ProviderError("Hostes: не задан API-ключ")
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.get(f"{self._path()}/{server_id}/ips/price",
                                    params={"amount": amount})
        data = self._check(resp, "цена дополнительного IP")
        try:
            return float(data.get("price") or 0.0)
        except (TypeError, ValueError):
            return 0.0

    async def change_ip(self, server_id: str) -> dict:
        """Купить дополнительный IPv4 и вернуть его как новый адрес ноды.

        Старый IP остаётся на сервере — Hostes не умеет его «менять». Баланс
        проверяем заранее: иначе разбор ошибки 402 ложится на оператора.
        """
        if not self.public_ready:
            raise ProviderError("Hostes: не задан API-ключ")
        amount = self._amount()
        before = self._ips(await self.get_server(server_id))
        if not before:
            raise ProviderError(f"Hostes: у сервера {server_id} нет IPv4 в ответе API")

        price = 0.0
        money: dict = {}
        try:
            price = await self.ip_price(server_id, amount)
            money = await self.balance()
        except ProviderError:
            price = 0.0  # цена — подсказка, а не условие: решает ответ на покупку
        balance = float(money.get("balance") or 0.0)
        currency = str(money.get("currency") or "USD")
        if price and balance + 0.001 < price:
            raise ProviderError(
                f"Hostes: не хватит баланса — доп. IP стоит {price:.2f} {currency}, "
                f"на балансе {balance:.2f} {currency}. Пополните счёт в кабинете."
            )

        async with self.client(self._base(), self._headers()) as client:
            resp = await client.post(f"{self._path()}/{server_id}/ips",
                                     json={"amount": amount})
        data = self._check(resp, "покупка дополнительного IP")
        charged = data.get("charged")
        after = self._ips(data) or before
        new_ips = [ip for ip in after if ip not in before]

        # Панель отдаёт новый адрес сразу, но иногда список в ответе пустой —
        # тогда досматриваем карточку сервера.
        deadline = time.time() + 120
        while not new_ips and time.time() < deadline:
            await asyncio.sleep(5)
            try:
                after = self._ips(await self.get_server(server_id))
            except ProviderError:
                continue
            new_ips = [ip for ip in after if ip not in before]

        return {
            "status": resp.status_code,
            "old_ip": before[0],
            "old_ips": before,
            "ips": after,
            "new_ip": new_ips[0] if new_ips else "",
            "charged": charged,
            "price_checked": price,
            "balance": balance,
            "currency": currency,
            "body": resp.text[:300],
        }

    async def delete_server(self, server_id: str) -> dict:
        """Удалить машину: в кабинете DELETE требует пароль аккаунта.

        Почасовые сервисы Public API не видит, поэтому основной путь — кабинет
        (`DELETE /services/vps/{id}` + `{"password": …}`). Если id в кабинете не
        нашёлся (машина заказана через Public API), идём старым путём.
        """
        if self.cabinet_ready:
            # Машину в статусе `pending` кабинет удалять отказывается (502
            # SERVER_ACTION_FAILED): ОС ещё ставится. Ждём `active`, иначе пайп
            # «удалил и заказал» получает отказ на ровном месте.
            await self._wait_install(server_id)
            last: ProviderError | None = None
            for attempt in range(len(RETRY_PAUSES) + 1):
                if attempt:
                    await asyncio.sleep(RETRY_PAUSES[attempt - 1])
                try:
                    data = await self.cabinet(f"/services/vps/{server_id}",
                                              method="DELETE",
                                              json={"password": self.account_password},
                                              retries=0)
                    return {"status": 200, "cabinet": True, "body": data}
                except ProviderError as exc:
                    text = str(exc)
                    if "HTTP 404" in text:
                        return {"status": 404, "cabinet": True, "already": True}
                    last = exc
                    if not any(code in text for code in TRANSIENT_CODES) \
                            and "HTTP 50" not in text:
                        break
            if last is not None and not self.configured:
                raise last
        if not self.public_ready:
            raise ProviderError("Hostes: не задан API-ключ")
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.delete(f"{self._path()}/{server_id}")
        if resp.status_code >= 400:
            code, message = self._error_text(resp)
            raise ProviderError(f"Hostes: удаление → HTTP {resp.status_code} "
                                f"({code or message})")
        return {"status": resp.status_code, "body": resp.text[:300]}

    async def _wait_install(self, server_id: str, timeout: float = 600.0) -> None:
        """Дождаться статуса `active`: `pending`-машину удалить нельзя."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                rows = await self.cabinet_services()
            except ProviderError:
                await asyncio.sleep(10)
                continue
            row = next((item for item in rows
                        if str(item.get("id")) == str(server_id)), None)
            if row is None:
                return
            if str(row.get("status") or "").lower() in {"active", "running", "started"}:
                return
            await asyncio.sleep(10)

    async def wait_gone(self, server_id: str, timeout: float = 900.0) -> bool:
        """Дождаться, пока машина исчезнет из аккаунта (список читаем из кабинета)."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                servers = await self.list_servers()
            except ProviderError:
                await asyncio.sleep(5)
                continue
            if not any(item.id == str(server_id) for item in servers):
                return True
            await asyncio.sleep(5)
        return False

    async def server_details(self, server_id: str) -> dict:
        """Статус сервиса для проверки привязки (кабинет, затем Public API).

        Нужен `rotation.rebind_stale_binding`: если сервис из базы уже
        пересоздан, кабинет отвечает `404 SERVICE_NOT_FOUND`, и мы отдаём
        `status=deleted`, чтобы пайп нашёл живую машину по её IP.
        """
        if self.cabinet_ready:
            try:
                data = await self.cabinet(f"/services/vps/{server_id}")
            except ProviderError as exc:
                if "404" not in str(exc):
                    raise
            else:
                service = data.get("service") if isinstance(data.get("service"), dict) else data
                row = service if isinstance(service, dict) else {}
                return {"id": str(server_id),
                        "status": str(row.get("status") or "").lower() or "active",
                        "raw": data}
        if not self.public_ready:
            return {"id": str(server_id), "status": "deleted"}
        try:
            data = await self.get_server(server_id)
        except ProviderError as exc:
            if "404" not in str(exc):
                raise
            return {"id": str(server_id), "status": "deleted"}
        row = data.get("server") if isinstance(data.get("server"), dict) else data
        return {"id": str(server_id),
                "status": str((row or {}).get("status") or "").lower(),
                "raw": row}

    async def _public_card(self, server_id: str) -> dict | None:
        """Конфигурация машины из Public API (`GET /servers/{id}`), без JSON заказа.

        Так «пересоздать» работает для сервисов, которые кабинет не отдаёт
        (месячные машины Public API) — раньше в этом случае панель требовала
        JSON заказа и пайп останавливался.
        """
        if not self.public_ready:
            return None
        try:
            data = await self.get_server(server_id)
        except ProviderError as exc:
            if "404" not in str(exc):
                raise
            return None
        row = data.get("server") if isinstance(data.get("server"), dict) else data
        if not isinstance(row, dict) or not row:
            return None
        conf = row.get("configuration") if isinstance(row.get("configuration"), dict) else {}
        os_row = row.get("os") if isinstance(row.get("os"), dict) else {}
        loc = row.get("location") if isinstance(row.get("location"), dict) else {}
        return {
            "server_id": str(row.get("id") or server_id),
            "name": str(row.get("name") or ""),
            "location": str(loc.get("slug") or loc.get("code") or ""),
            "location_id": str(loc.get("id") or row.get("location_id") or ""),
            "os": str(os_row.get("name") or row.get("os_name") or ""),
            "os_id": str(os_row.get("id") or row.get("os_id") or ""),
            "config_id": str(row.get("configuration_id") or conf.get("id") or ""),
            "cores": conf.get("cpu") or conf.get("cores"),
            "ram": conf.get("ram"),
            "storage": conf.get("disk") or conf.get("storage"),
            "term": "monthly",
            "period_months": row.get("period_months"),
            "price": row.get("price"),
        }

    async def server_config(self, server_id: str) -> dict:
        """Что заказывать вместо удаляемой машины: локация, ОС, ресурсы, часы."""
        if self.cabinet_ready:
            try:
                card = await self.cabinet_server(server_id)
            except ProviderError:
                card = {}
            service = card.get("service") if isinstance(card.get("service"), dict) else {}
            if service:
                conf = card.get("config") or {}
                os_row = card.get("os") or {}
                location = card.get("location") or {}
                hours = service.get("billingPeriodHours")
                return {
                    "server_id": str(service.get("id") or server_id),
                    "name": str(service.get("name") or ""),
                    "location": str(location.get("slug") or ""),
                    "location_id": str(location.get("id") or ""),
                    "os": str(os_row.get("name") or ""),
                    "os_id": str(os_row.get("id") or ""),
                    "cores": conf.get("cores"),
                    "ram": conf.get("ram"),
                    "storage": conf.get("storage"),
                    "term": "hourly" if str(service.get("billingMode") or "") == "hourly"
                            else "monthly",
                    "hours": int(hours) if hours else 0,
                    "price": service.get("price"),
                    "renew_price": service.get("renewPrice"),
                    "monthly_price": service.get("monthlyRenewPrice"),
                }
        # Кабинет такую машину не отдал (пересоздана или заказана через Public
        # API): берём её карточку оттуда — пайп не должен требовать JSON заказа.
        card = await self._public_card(server_id)
        if card:
            return card
        # Совсем не нашли сервис: сначала честно говорим про привязку, и только
        # если оператор задал JSON заказа — заказываем «по шаблону».
        body = (self.s.get("hostes_order_payload") or "").strip()
        if not body:
            raise ProviderError(
                f"Hostes: сервер #{server_id} не найден ни в кабинете, ни в Public "
                "API — привязка ноды устарела. Нажмите «Привязать» в «Автоноде» "
                "(или «Проверить Marzban»), чтобы панель нашла машину по текущему "
                "IP, и повторите замену"
            )
        body = self._order_body()
        return {
            "server_id": str(server_id),
            "name": str(body.get("name") or ""),
            "location_id": str(body.get("location_id") or ""),
            "os_id": str(body.get("os_id") or ""),
            "config_id": str(body.get("configuration_id") or ""),
            "term": "monthly",
            "price": None,
        }

    # ── заказ сервера ─────────────────────────────────────────────────────
    def _order_body(self) -> dict:
        """JSON заказа из настроек + проверка того, что API вообще примет."""
        raw = (self.s.get("hostes_order_payload") or "").strip()
        if not raw:
            raise ProviderError(
                "Hostes: заполните JSON заказа в настройках "
                "(name/location_id/os_id/configuration_id/period_months)"
            )
        try:
            body = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ProviderError(f"Hostes: некорректный JSON заказа: {exc}") from exc
        if not isinstance(body, dict):
            raise ProviderError("Hostes: JSON заказа должен быть объектом")

        hourly = [field for field in ("billing", "billing_type", "hours")
                  if field in body]
        if hourly:
            raise ProviderError(
                f"Hostes: {', '.join(hourly)} — {HOURLY_GUIDE}. "
                f"Уберите это поле из JSON заказа."
            )

        months = body.get("period_months")
        try:
            months = int(months)
        except (TypeError, ValueError):
            raise ProviderError(
                f"Hostes: period_months обязателен и должен быть одним из "
                f"{'/'.join(str(p) for p in PERIODS)}"
            ) from None
        if months not in PERIODS:
            raise ProviderError(
                "Hostes: period_months — только "
                f"{'/'.join(str(p) for p in PERIODS)} месяцев: "
                f"почасового периода в Public API нет, {HOURLY_GUIDE}."
            )
        body["period_months"] = months
        for field in ("name", "location_id", "os_id", "configuration_id"):
            if not str(body.get(field) or "").strip():
                raise ProviderError(f"Hostes: в JSON заказа нет поля {field}")
        return body

    async def order_preview(self, config: dict | None = None) -> dict:
        """Цена и баланс до списания (preflight, без покупки).

        Для почасовой машины цена берётся из карточки удаляемого сервиса
        (`price` = $/час), иначе — из каталога тарифов Public API.
        """
        cfg = dict(config or {})
        hourly = cfg.get("price") if str(cfg.get("term") or "") == "hourly" else None
        if hourly not in (None, ""):
            hours = self._hourly_hours(cfg)
            try:
                rate = float(hourly)
            except (TypeError, ValueError):
                rate = 0.0
            total = round(rate * hours, 2)
            balance, currency = await self._balance()
            preview = {"hours": hours, "hourly": rate, "total": total,
                       "price": cfg.get("monthly_price"),
                       "balance": balance, "currency": currency}
            if total and balance + 0.001 < total:
                raise ProviderError(
                    f"Hostes: не хватит баланса — {hours} ч новой машины стоят "
                    f"{total:.2f} {currency}, на балансе {balance:.2f} {currency}. "
                    "Пополните счёт в кабинете")
            return preview

        body = self._order_body()
        months = body["period_months"]
        price = None
        try:
            catalog = await self.configs(str(body["location_id"]))
        except ProviderError:
            catalog = []
        for row in catalog:
            if str(row.get("id")) == str(body["configuration_id"]):
                try:
                    price = float(row.get("effective_price") or row.get("price") or 0.0)
                except (TypeError, ValueError):
                    price = None
                break
        total = round(price * months, 2) if price is not None else None

        balance, currency = await self._balance()

        preview = {"months": months, "price": price, "total": total,
                   "balance": balance, "currency": currency}
        if total is not None and balance + 0.001 < total:
            raise ProviderError(
                f"Hostes: не хватит баланса на заказ — {months} мес. стоит "
                f"{total:.2f} {currency}, на балансе {balance:.2f} {currency}. "
                f"Пополните счёт или закажите почасовой сервер в кабинете "
                f"(списание по часам из баланса)."
            )
        return preview

    async def _balance(self) -> tuple[float, str]:
        """Баланс аккаунта: в кабинете он точнее (там же видны почасовые списания)."""
        if self.cabinet_ready:
            try:
                money = await self.cabinet("/balance")
                return (float(money.get("balance") or 0.0),
                        str(money.get("currency") or "USD"))
            except ProviderError:
                pass
        try:
            money = await self.balance()
            return (float(money.get("balance") or 0.0),
                    str(money.get("currency") or "USD"))
        except ProviderError:
            return 0.0, "USD"

    async def create_server(self, config: dict | None = None,
                            name: str = "") -> dict:
        """Заказать машину. Почасовую — в кабинете, месячную — через Public API.

        Тело заказа повторяет то, что отправляет кабинет Hostes: ресурсы
        передаются полями `customCores/customRam/customStorage` (конструктор),
        оплата — `billingMode: hourly` + `durationHours`. Ответ сразу содержит
        `serviceId`, `ip` и `rootPassword` — их пайп отдаёт «Авто-ноде».
        """
        cfg = dict(config or {})
        if not self.cabinet_ready:
            return await self._create_monthly()

        location = str(cfg.get("location")
                       or self.s.get("hostes_hourly_location") or "de").strip()
        location_id = str(cfg.get("location_id") or "").strip() \
            or LOCATION_FALLBACK.get(location.lower(), "")
        if not location_id:
            data = await self.cabinet("/catalog/locations")
            rows = data.get("locations") or []
            match = next((row for row in rows
                          if str(row.get("slug") or "").lower() == location.lower()), None)
            if not match:
                raise ProviderError(f"Hostes: локация «{location}» не найдена в кабинете")
            location_id = str(match.get("id"))

        os_id = str(cfg.get("os_id") or "").strip()
        if not os_id:
            os_name = str(cfg.get("os") or self.s.get("hostes_hourly_os")
                          or "Ubuntu 24.04").strip()
            os_id = OS_FALLBACK.get(os_name.lower(), "")
            if not os_id:
                data = await self.cabinet("/catalog/os",
                                          params={"locationId": location_id})
                rows = data.get("os") or []
                match = next((row for row in rows
                              if str(row.get("name") or "").lower() == os_name.lower()), None)
                if not match:
                    raise ProviderError(f"Hostes: ОС «{os_name}» нет в каталоге кабинета")
                os_id = str(match.get("id"))

        cores, ram, disk = self._hourly_resources(cfg)
        hours = self._hourly_hours(cfg)
        body = {
            "name": ((name or cfg.get("name") or "node").strip() or "node")[:50],
            "locationId": location_id,
            "osId": os_id,
            "durationMonths": 1,
            "billingMode": "hourly",
            "durationHours": hours,
            "amount": 1,
        }
        if cores and ram and disk:
            # конструктор: 1/1/10 стоит $0.06 в час (тариф T1 — $0.10)
            body.update({"customCores": cores, "customRam": ram,
                         "customStorage": disk})
        elif cfg.get("config_id"):
            body["configId"] = str(cfg["config_id"])
        else:
            raise ProviderError(
                "Hostes: не заданы ресурсы новой машины — заполните "
                "hostes_hourly_cpu/ram/disk (конструктор 1/1/10 = $0.06/час)")

        data = await self._order_hourly(body)
        rows = data.get("servers") if isinstance(data.get("servers"), list) else [data]
        first = rows[0] if rows and isinstance(rows[0], dict) else {}
        order = {
            "id": str(data.get("serviceId") or first.get("serviceId") or ""),
            "ip": str(data.get("ip") or first.get("ip") or ""),
            "password": str(first.get("rootPassword") or ""),
            "login": str(first.get("login") or "root"),
            "status": str(first.get("status") or data.get("status") or ""),
        }
        self._last_order = order
        return {"status": 200, "order": body, "service": order}

    async def _order_hourly(self, body: dict) -> dict:
        """POST /services/vps/create с повторами на транзиентные 5xx.

        Кабинет отвечает `503 SERVER_CREATION_FAILED` («Провайдер временно
        недоступен. Попробуйте позже»), когда его пул занят — чаще всего сразу
        после удаления предыдущей машины. Заказ не идемпотентен, поэтому перед
        каждым повтором проверяем список сервисов: если машина с нашим именем
        уже появилась, повторять не нужно (иначе спишутся дважды).
        """
        known = {str(row.get("id")) for row in await self.cabinet_services()
                 if row.get("id")}
        name = str(body.get("name") or "")
        last_error: Exception | None = None
        for attempt in range(len(RETRY_PAUSES) + 1):
            if attempt:
                await asyncio.sleep(RETRY_PAUSES[attempt - 1])
            try:
                return await self.cabinet("/services/vps/create", method="POST",
                                          json=body, retries=0)
            except ProviderError as exc:
                text = str(exc)
                if not any(code in text for code in TRANSIENT_CODES) \
                        and "HTTP 50" not in text:
                    raise
                last_error = exc
                twin = await self._order_by_name(known, name)
                if twin:
                    # Машина всё-таки создалась: отдаём её, но без root-пароля —
                    # его придётся взять в ЛК (пайп скажет об этом прямо).
                    return {"servers": [{"serviceId": twin["id"], "ip": twin["ip"],
                                         "status": twin["status"]}],
                            "serviceId": twin["id"], "ip": twin["ip"],
                            "status": twin["status"], "recovered": True}
        raise ProviderError(
            f"Hostes: заказ не прошёл после {len(RETRY_PAUSES) + 1} попыток — "
            f"{last_error}. Машина в кабинете не появилась, статус панели не "
            "изменился: замените IP ещё раз позже")

    async def _order_by_name(self, known: set[str], name: str) -> dict:
        """Найти машину, которую кабинет мог создать, но ответил ошибкой."""
        if not name:
            return {}
        try:
            rows = await self.cabinet_services()
        except ProviderError:
            return {}
        for row in rows:
            if str(row.get("id")) in known:
                continue
            if str(row.get("name") or "") != name:
                continue
            ips = self._cabinet_ips(row)
            return {"id": str(row.get("id")), "ip": ips[0] if ips else "",
                    "status": str(row.get("status") or "")}
        return {}

    async def wait_new_server(self, known_ids: set[str], timeout: float = 1200.0,
                              on_tick=None) -> dict:
        """Дождаться новой машины и её готовности к SSH.

        Пока сервис в статусе `pending`, ОС ещё ставится: IP уже выдан, но
        `rootPassword` из ответа заказа не действует (SSH отвечает «Authentication
        failed»). Ждём `active` — как Aeza, иначе деплой ноды упадёт на входе.
        """
        ready_states = {"active", "running", "started"}
        deadline = time.time() + timeout
        order = self._last_order or {}
        target = str(order.get("id") or "")
        last = ""
        while time.time() < deadline:
            await asyncio.sleep(8)
            try:
                rows = await self.cabinet_services()
            except ProviderError as exc:
                last = str(exc)
                continue
            servers = [self._cabinet_server(row) for row in rows if row.get("id")]
            if target:
                # id из ответа заказа надёжнее списка: чужие машины не подставим
                fresh = [item for item in servers if item.id == target]
            else:
                fresh = [item for item in servers if item.id not in known_ids]
            state = ", ".join(f"#{item.id[:8]} {item.status or '?'}"
                              for item in fresh) or "ещё нет в списке"
            if on_tick and state != last:
                on_tick(f"новый сервер: {state}")
                last = state
            ready = next((item for item in fresh
                          if item.ip and str(item.status or "").lower() in ready_states),
                         None)
            if not ready:
                continue
            return {"id": ready.id, "name": ready.name, "ip": ready.ip,
                    "password": str(order.get("password") or ""),
                    "status": ready.status}
        return {}

    async def _create_monthly(self) -> dict:
        if not self.public_ready:
            raise ProviderError("Hostes: не задан API-ключ")
        body = self._order_body()
        preview = await self.order_preview()
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.post(self._path(), json=body)
        if resp.status_code >= 400:
            code, message = self._error_text(resp)
            raise ProviderError(f"Hostes: заказ → HTTP {resp.status_code} "
                                f"({code or message})")
        return {"status": resp.status_code, "body": resp.text[:500],
                "order": body, "preview": preview}

    async def renew(self, server_id: str, months: int = 1) -> dict:
        """Продление: списание renew_price × period_months (1/3/6/12)."""
        if not self.public_ready:
            raise ProviderError("Hostes: не задан API-ключ")
        try:
            months = int(months)
        except (TypeError, ValueError):
            months = 0
        if months not in PERIODS:
            raise ProviderError(
                "Hostes: период продления — только "
                f"{'/'.join(str(p) for p in PERIODS)} месяцев")
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.post(f"{self._path()}/{server_id}/renew",
                                     json={"period_months": months})
        data = self._check(resp, "продление сервера")
        return {"status": resp.status_code, "months": months, "body": data}


