"""Hostes: публичный API `api.hostes.io/publicapi`.

Ключ берётся в кабинете my.hostes.io → «Developer → API-ключи» (`sk_live_…`),
передаётся заголовком `Authorization: Bearer <ключ>`.

Важная особенность провайдера: смены IP у Hostes нет — есть только покупка
дополнительного IPv4 (`POST /servers/{id}/ips`, ~$2.00 с баланса) и удаление
сервера. Поэтому `change_ip()` возвращает новый адрес, а старый остаётся
висеть на сервере: перевесить A-запись и адрес ноды в Marzban должен пайп.
Удалить лишний IP через API нельзя — только руками в панели.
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

# Почасовые машины оформляются только в кабинете; Public API их не видит.
HOURLY_GUIDE = ("почасовой тариф заказывается только в кабинете Hostes "
                "(my.hostes.io → /ru/services?order=vps&config=T1&billing=hourly"
                "&hours=N, N = 1…24). Через Public API заказ возможен лишь на "
                "1, 3, 6 или 12 месяцев")



class HostesProvider(HostProvider):
    key = "hostes"
    label = "Hostes"

    def _base(self) -> str:
        return (self.s.get("hostes_base_url")
                or "https://api.hostes.io/publicapi").strip()

    def _path(self) -> str:
        return (self.s.get("hostes_servers_path") or "/servers").strip()

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self.api_key}"}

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
        """Все серверы аккаунта. Почасовые Hostes в Public API не отдаёт."""
        if not self.configured:
            raise ProviderError("Hostes: не задан API-ключ")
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
        if not self.configured:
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
        if not self.configured:
            raise ProviderError("Hostes: не задан API-ключ")
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.get(f"{self._path()}/{server_id}")
        return self._check(resp, "карточка сервера")

    async def balance(self) -> dict:
        """Баланс аккаунта: доп. IP стоит денег, без него пайп молча упадёт."""
        if not self.configured:
            raise ProviderError("Hostes: не задан API-ключ")
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.get("/account/balance")
        return self._check(resp, "баланс")

    async def ip_price(self, server_id: str, amount: int = 1) -> float:
        if not self.configured:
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
        if not self.configured:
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
        if not self.configured:
            raise ProviderError("Hostes: не задан API-ключ")
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.delete(f"{self._path()}/{server_id}")
        if resp.status_code >= 400:
            code, message = self._error_text(resp)
            raise ProviderError(f"Hostes: удаление → HTTP {resp.status_code} "
                                f"({code or message})")
        return {"status": resp.status_code, "body": resp.text[:300]}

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

    async def order_preview(self) -> dict:
        """Цена заказа и баланс до списания (для preflight, без покупки)."""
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

        balance = 0.0
        currency = "USD"
        try:
            money = await self.balance()
            balance = float(money.get("balance") or 0.0)
            currency = str(money.get("currency") or "USD")
        except ProviderError:
            pass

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

    async def create_server(self) -> dict:
        if not self.configured:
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
        if not self.configured:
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


