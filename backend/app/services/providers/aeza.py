"""Aeza API v2 (my.aeza.net/api/v2).

У Aeza нет бесплатной смены IP: `change_ip` — платная операция (2 ₽) с лимитом
`account.ip.daily` (3 в сутки на аккаунт), а «замена IP» в панели для Aeza —
это пересоздание: удалить машину и заказать новую (у неё сразу новый адрес).
Поэтому здесь два набора методов: смена адреса у существующего сервера и
полный цикл «конфиг → delete → order».
"""
from __future__ import annotations

import asyncio
import json
import time

import httpx

from .base import HostProvider, ProviderError, ProviderServer, find_ip

# Ошибки Aeza — JSON вида
# {"statusCode":400,"message":"Limit exceeded: no more than 3 per period",
#  "error":"limit_expected","payload":{"type":"Account.configuration.ip.daily","max":3}}
# Сырой JSON оператору ничего не говорит («HTTP 400» + латиница), поэтому
# частые причины переводим на человеческий.
_LIMIT_HINTS = {
    "Account.configuration.ip.daily":
        "дневной лимит смен IP на аккаунте исчерпан{n} — это ограничение "
        "Aeza, а не панели. Счётчик суточный (UTC), следующая смена пройдёт "
        "после 00:00 UTC (03:00 МСК). Деньги не списаны.",
}


def _describe_http(action: str, status: int, text: str) -> str:
    """Причина отказа Aeza одной строкой — для журнала и панели."""
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        data = None
    if not isinstance(data, dict):
        return f"Aeza: {action} — HTTP {status} {text[:200]}"
    payload = data.get("payload")
    kind = str(payload.get("type") or "") if isinstance(payload, dict) else ""
    limit = payload.get("max") if isinstance(payload, dict) else None
    code = str(data.get("error") or "")
    if "limit" in code.lower() or kind.lower().endswith((".daily", ".hourly", ".weekly")):
        hint = _LIMIT_HINTS.get(kind)
        bound = f" ({limit} в сутки)" if limit else ""
        if hint:
            return f"Aeza: {action}: " + hint.format(n=bound)
        tail = f", максимум {limit}" if limit else ""
        return (f"Aeza: {action}: лимит провайдера исчерпан ({kind or code}{tail}): "
                f"{data.get('message') or 'повторите позже'}. Деньги не списаны.")
    message = str(data.get("message") or code or "").strip()
    if status == 400 and "invalid status" in message.lower():
        # Сервис уже удалён (Aeza держит карточку в статусе `deleted`) или
        # приостановлен. Для оператора важнее подсказка, что делать.
        return (f"Aeza: {action}: сервис в недопустимом статусе (уже удалён или "
                f"приостановлен) — проверьте привязку ноды в «Автоноде». "
                f"Ответ API: {message}")
    return f"Aeza: {action} — HTTP {status}: {message or text[:200]}"


class AezaProvider(HostProvider):
    key = "aeza"
    label = "Aeza"
    # IP у живой машины меняется только платной операцией с суточным лимитом,
    # поэтому «Заменить» = удалить и заказать новую.
    replace_strategy = "recreate"

    def _base(self) -> str:
        return (self.s.get("aeza_base_url") or "https://my.aeza.net/api/v2").strip()

    def _headers(self) -> dict:
        return {"X-API-KEY": self.api_key}

    async def list_servers(self) -> list[ProviderServer]:
        if not self.configured:
            raise ProviderError("Aeza: не задан API-ключ")
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.get("/services", params={"limit": 50, "offset": 0})
        if resp.status_code >= 400:
            raise ProviderError(_describe_http("список сервисов", resp.status_code, resp.text))
        payload = resp.json()
        items = payload.get("items", []) if isinstance(payload, dict) else payload
        servers: list[ProviderServer] = []
        for item in items or []:
            if not isinstance(item, dict):
                continue
            servers.append(ProviderServer(
                id=str(item.get("id", "")),
                name=str(item.get("name") or item.get("serviceName") or f"service-{item.get('id')}"),
                ip=find_ip(item),
                status=str(item.get("status", "")),
                raw=item,
            ))
        return servers

    async def delete_server(self, server_id: str) -> dict:
        """Удалить сервис: сначала правильный DELETE, затем старый способ «командой».

        Aeza оставляет карточку удалённого сервиса со статусом `deleted`, а
        повторный DELETE отвечает 400 «Service is in an invalid status». Машины
        уже нет и место в лимите освобождено, поэтому это не ошибка пайпа —
        сообщаем «уже удалён» и идём заказывать новую.
        """
        if not self.configured:
            raise ProviderError("Aeza: не задан API-ключ")
        async with self.client(self._base(), self._headers()) as client:
            card = None
            try:
                card = await client.get(f"/services/{server_id}")
            except httpx.HTTPError:
                card = None
            if card is not None:
                if card.status_code == 404:
                    return {"status": 404, "deleted": True,
                            "body": "сервис не найден — уже удалён"}
                if card.status_code < 400:
                    try:
                        state = str((card.json() or {}).get("status") or "").lower()
                    except ValueError:
                        state = ""
                    if state in {"deleted", "removed"}:
                        return {"status": card.status_code, "deleted": True,
                                "body": f"сервис уже удалён (статус {state})"}

            resp = await client.delete(f"/services/{server_id}")
            if resp.status_code in (404, 405):
                command = (self.s.get("aeza_delete_command") or "delete").strip()
                resp = await client.post(f"/services/{server_id}/command/{command}", json="")
            if resp.status_code == 400 and "invalid status" in resp.text.lower():
                return {"status": resp.status_code, "deleted": True,
                        "body": resp.text[:300]}
            if resp.status_code >= 400:
                raise ProviderError(_describe_http("удаление", resp.status_code, resp.text))
        return {"status": resp.status_code, "body": resp.text[:300]}

    async def wait_gone(self, server_id: str, timeout: float = 900.0) -> bool:
        """Дождаться, пока сервис исчезнет из аккаунта.

        Пока он там, место в лимите машин (5/5 у Shared) не освободится и заказ
        новой машины упрётся в `shared-vds: available 0`.
        """
        deadline = time.time() + timeout
        while time.time() < deadline:
            await asyncio.sleep(6)
            try:
                servers = await self.list_servers()
            except ProviderError:
                continue
            if all(item.id != server_id for item in servers):
                return True
        return False

    async def server_details(self, server_id: str) -> dict:
        """Сырая карточка сервиса (нужна для root-пароля и параметров заказа)."""
        if not self.configured:
            raise ProviderError("Aeza: не задан API-ключ")
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.get(f"/services/{server_id}")
        if resp.status_code >= 400:
            raise ProviderError(_describe_http("карточка сервера", resp.status_code,
                                               resp.text))
        data = resp.json() or {}
        return data if isinstance(data, dict) else {}

    async def server_config(self, server_id: str) -> dict:
        """Что заказывать вместо удаляемой машины: продукт, ОС, тариф.

        Копируем конфигурацию живого сервера, чтобы новая машина не оказалась
        слабее или в другой локации.
        """
        data = await self.server_details(server_id)
        product = data.get("product") or {}
        params = data.get("parameters") or {}
        product_id = int(product.get("id") or 0)
        if not product_id:
            # Без productId заказ уйдёт пустышкой и упадёт на валидации уже
            # после удаления машины — пусть ротация отменится раньше.
            raise ProviderError(
                f"Aeza: в карточке #{server_id} нет продукта — заказывать нечего"
            )
        return {
            "server_id": str(data.get("id") or server_id),
            "name": str(data.get("name") or ""),
            "product_id": product_id,
            "product_name": str(product.get("name") or ""),
            "location": str(data.get("locationCode") or ""),
            "term": str(data.get("paymentTerm") or "hour"),
            "os": str(params.get("os") or ""),
            "recipe": params.get("recipe") or None,
            "price": data.get("price"),
            "auto_prolong": bool(data.get("autoProlong")),
        }

    async def order_preview(self, config: dict) -> dict:
        """Цена и доступность до заказа: заказ списывает деньги сразу."""
        product_id = int(config.get("product_id") or 0)
        if not product_id:
            raise ProviderError("Aeza: не удалось определить продукт удаляемой машины")
        term = str(config.get("term") or "hour")
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.get("/services/orders/price",
                                    params={"productId": product_id,
                                            "paymentTerm": term, "termCount": 1})
        if resp.status_code >= 400:
            raise ProviderError(_describe_http("расчёт цены", resp.status_code, resp.text))
        data = resp.json() or {}
        availability = data.get("availability") or {}
        if availability and availability.get("status") not in (None, "ok"):
            raise ProviderError(
                f"Aeza: заказ недоступен ({availability.get('status')}): "
                f"ipv4={'есть' if availability.get('ipv4Available') else 'нет'}, "
                f"ресурсы={'есть' if availability.get('resourcesAvailable') else 'нет'}"
            )
        return {"price": data.get("totalPrice"), "term": term,
                "currency": "₽", "availability": availability}

    async def change_ip(self, server_id: str) -> dict:
        if not self.configured:
            raise ProviderError("Aeza: не задан API-ключ")
        async with self.client(self._base(), self._headers()) as client:
            listing = await client.get(f"/services/{server_id}/networks/ipv4")
            if listing.status_code >= 400:
                raise ProviderError(f"Aeza: ipv4 HTTP {listing.status_code} {listing.text[:200]}")
            payload = listing.json()
            items = payload.get("items", []) if isinstance(payload, dict) else payload
            # Aeza отдаёт записи как {"key": "1318046", "value": "46.226.162.153", …} —
            # идентификатор для /change лежит в key (externalId в ответе нет).
            ip_key = ""
            current = ""
            for item in items or []:
                if not isinstance(item, dict):
                    continue
                if str(item.get("status") or "active") != "active":
                    continue
                ip_key = str(item.get("key") or item.get("externalId") or item.get("id") or "")
                current = str(item.get("value") or "")
                if ip_key:
                    break
            if not ip_key:
                raise ProviderError(
                    f"Aeza: у сервиса {server_id} нет активного IPv4 ({listing.text[:150]})"
                )
            # Тело обязательно: {"method": "balance"} — это способ оплаты смены IP
            # (Aeza берёт 2 ₽ с баланса). "auto"/"card" → 404 BillingPaymentMethodEntity.
            method = (self.s.get("aeza_change_method") or "balance").strip() or "balance"
            resp = await client.post(
                f"/services/{server_id}/networks/ipv4/{ip_key}/change",
                json={"method": method},
            )
        if resp.status_code >= 400:
            raise ProviderError(_describe_http("смена IP", resp.status_code, resp.text))
        return {"status": resp.status_code, "body": resp.text[:300],
                "ip_key": ip_key, "old_ip": current}

    async def create_server(self, config: dict | None = None,
                            name: str = "") -> dict:
        """Заказ новой машины (вызывается после удаления старой).

        Формат тела взят из ЛК Aeza: у VPS локация определяется самим
        `productId`, а в `parameters` идут ОС и рецепт. Поля `location` /
        `paymentTerm`, которые лежали в старой настройке, API не понимает.
        """
        if not self.configured:
            raise ProviderError("Aeza: не задан API-ключ")
        cfg = dict(config or {})
        if cfg.get("product_id"):
            order = {
                "count": 1,
                "term": cfg.get("term") or "hour",
                "termCount": 1,
                # Aeza режет имена длиннее 16 символов (names вроде curved-beige).
                "name": ((name or cfg.get("name") or "node").strip() or "node")[:16],
                "productId": int(cfg["product_id"]),
                "parameters": {"os": cfg.get("os") or "", "recipe": cfg.get("recipe")},
                "autoProlong": bool(cfg.get("auto_prolong", True)),
                "backups": False,
            }
            payload = {"method": (self.s.get("aeza_order_method") or "balance").strip()
                       or "balance", "orders": [order]}
        else:
            raw = (self.s.get("aeza_order_payload") or "").strip()
            try:
                payload = json.loads(raw) if raw else {}
            except json.JSONDecodeError as exc:
                raise ProviderError(f"Aeza: некорректный JSON заказа: {exc}") from exc
        async with self.client(self._base(), self._headers()) as client:
            resp = await client.post("/services/orders", json=payload)
        if resp.status_code >= 400:
            raise ProviderError(_describe_http("заказ", resp.status_code, resp.text))
        try:
            body = resp.json() or {}
        except ValueError:
            body = {}
        return {"status": resp.status_code, "body": resp.text[:500],
                "order": payload, "response": body}

    async def wait_new_server(self, known_ids: set[str], timeout: float = 1200.0,
                              on_tick=None) -> dict:
        """Дождаться новой машины и её root-пароля.

        Ответ `/services/orders` не содержит id сервиса, поэтому запоминаем
        список до заказа и ищем в нём новый. Статус `active` вместе с непустым
        IP означает, что ОС установлена и можно идти по SSH.
        """
        deadline = time.time() + timeout
        last = ""
        while time.time() < deadline:
            await asyncio.sleep(8)
            try:
                servers = await self.list_servers()
            except ProviderError as exc:
                last = str(exc)
                continue
            fresh = [item for item in servers if item.id not in known_ids]
            ready = next((item for item in fresh
                          if item.ip and item.status == "active"), None)
            state = ", ".join(f"#{i.id} {i.status or '?'}"
                              for i in fresh) or "ещё нет в списке"
            if on_tick and state != last:
                on_tick(f"новый сервер: {state}")
                last = state
            if not ready:
                continue
            password = ""
            try:
                details = await self.server_details(ready.id)
                password = str((details.get("secureParameters") or {}).get("password") or "")
            except ProviderError:
                password = ""
            return {"id": ready.id, "name": ready.name, "ip": ready.ip,
                    "password": password, "status": ready.status}
        return {}
