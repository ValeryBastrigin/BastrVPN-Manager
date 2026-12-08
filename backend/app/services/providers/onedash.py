"""OneDash API 2.0 (api.rdp-onedash.ru/api)."""
from __future__ import annotations

import uuid

from .base import HostProvider, ProviderError, ProviderServer


class OneDashProvider(HostProvider):
    key = "onedash"
    label = "OneDash"

    def _base(self) -> str:
        return (self.s.get("onedash_base_url") or "https://api.rdp-onedash.ru/api").strip()

    def _headers(self, idempotent: bool = False) -> dict:
        headers = {"Authorization": f"Bearer {self.api_key}"}
        if idempotent:
            headers["Idempotency-Key"] = uuid.uuid4().hex
        return headers

    @staticmethod
    def _check(resp, action: str) -> dict:
        data = {}
        try:
            data = resp.json()
        except Exception:  # noqa: BLE001
            data = {}
        if resp.status_code >= 400 or data.get("type") is False:
            raise ProviderError(
                f"OneDash: {action} HTTP {resp.status_code} "
                f"{data.get('err', '')} {data.get('message', '')}".strip()
            )
        return data.get("data", {}) if isinstance(data, dict) else {}

    async def list_servers(self) -> list[ProviderServer]:
        if not self.configured:
            raise ProviderError("OneDash: не задан API-ключ")
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.get("/vps", params={"page": 1, "per_page": 100})
        data = self._check(resp, "список VPS")
        servers: list[ProviderServer] = []
        for item in data.get("items", []) or []:
            connection = item.get("connection") or {}
            servers.append(ProviderServer(
                id=str(item.get("id", "")),
                name=str(item.get("name") or f"vps-{item.get('id')}"),
                ip=str(connection.get("host", "")),
                status="active" if item.get("active") else "inactive",
                raw=item,
            ))
        return servers

    async def delete_server(self, server_id: str) -> dict:
        if not self.configured:
            raise ProviderError("OneDash: не задан API-ключ")
        async with self.client(self._base(), self._headers(idempotent=True)) as client:
            resp = await client.post(f"/vps/{server_id}/delete", json={"confirm": True})
        return self._check(resp, "удаление VPS")

    async def balance(self) -> dict:
        if not self.configured:
            raise ProviderError("OneDash: не задан API-ключ")
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.get("/balance")
        return self._check(resp, "баланс")

    async def order_preview(self) -> dict:
        """Цена заказа и баланс до покупки.

        Ротация «пересоздать» удаляет сервер первой, поэтому без этой проверки
        нехватка денег оставила бы проект без машины.
        """
        if not self.configured:
            raise ProviderError("OneDash: не задан API-ключ")
        tariff_id = (self.s.get("onedash_tariff_id") or "").strip()
        if not tariff_id:
            raise ProviderError("OneDash: не задан tariff_id в настройках")
        period = int(float(self.s.get("onedash_period_days") or 7))
        location = (self.s.get("onedash_location") or "msk").strip() or "msk"

        async with self.client(self._base(), self._headers()) as client:
            # Цена зависит от локации: First на 7 дней стоит 49 ₽ в msk и 59 ₽ в ams.
            resp = await client.get("/tariffs", params={"location": location})
        catalog = self._check(resp, "каталог тарифов")
        price = None
        for item in catalog.get("items") or []:
            if str(item.get("id")) != str(int(float(tariff_id))):
                continue
            for row in item.get("prices") or []:
                if int(float(row.get("period") or 0)) == period:
                    try:
                        price = float(row.get("price") or 0)
                    except (TypeError, ValueError):
                        price = None
                    break
            break

        money = await self.balance()
        balance = float(money.get("balance") or 0.0)
        currency = str(money.get("currency") or "RUB")
        preview = {"tariff_id": tariff_id, "period": period, "price": price,
                   "balance": balance, "currency": currency}
        if price is None:
            return preview  # цены нет в каталоге — не блокируем, решает ответ API
        if balance + 0.001 < price:
            raise ProviderError(
                f"OneDash: не хватит баланса — тариф {tariff_id} на {period} дн. "
                f"стоит {price:.2f} {currency}, на балансе {balance:.2f} {currency}. "
                "После удаления сервера деньги вернутся на баланс — пополните счёт "
                "или выберите более дешёвый период."
            )
        return preview

    async def change_ip(self, server_id: str) -> dict:
        if not self.configured:
            raise ProviderError("OneDash: не задан API-ключ")
        async with self.client(self._base(), self._headers()) as client:
            listing = await client.get(f"/vps/{server_id}/ips")
        options = self._check(listing, "варианты смены IP")
        choices = options.get("choices") or []
        if not choices:
            raise ProviderError("OneDash: нет доступных вариантов смены IP")
        choice = choices[0]
        body: dict = {"new_ip": str(choice.get("value", "")), "confirm": True}
        if options.get("requires_recreate"):
            body["allow_data_loss"] = True
        async with self.client(self._base(), self._headers(idempotent=True)) as client:
            resp = await client.post(f"/vps/{server_id}/ip", json=body)
        result = self._check(resp, "смена IP")
        return {"result": result, "requires_recreate": bool(options.get("requires_recreate"))}

    async def create_server(self) -> dict:
        if not self.configured:
            raise ProviderError("OneDash: не задан API-ключ")
        tariff_id = (self.s.get("onedash_tariff_id") or "").strip()
        if not tariff_id:
            raise ProviderError("OneDash: не задан tariff_id в настройках")
        body = {
            "period": int(float(self.s.get("onedash_period_days") or 7)),
            "tariff_id": int(float(tariff_id)),
            "location": self.s.get("onedash_location") or "msk",
            "processor": self.s.get("onedash_processor") or "intel",
            "system": self.s.get("onedash_system") or "ubuntu_24",
            "count": 1,
            "skip_desktop_link": True,
            "additional_options": {
                "static_ip": str(self.s.get("onedash_static_ip")).lower() in {"1", "true", "yes", "on"},
                "nvme": False,
                "backup": False,
            },
            "confirm": True,
        }
        async with self.client(self._base(), self._headers(idempotent=True)) as client:
            resp = await client.post("/vps/create", json=body)
        return self._check(resp, "создание VPS")

    async def credentials(self, server_id: str) -> dict:
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.post(f"/vps/{server_id}/credentials", json={})
        return self._check(resp, "реквизиты VPS")
