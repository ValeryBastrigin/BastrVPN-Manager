"""Клиент мастер-панели Marzban."""
from __future__ import annotations

import asyncio
import time

import httpx


class MarzbanError(RuntimeError):
    pass


class MarzbanClient:
    def __init__(self, base_url: str, username: str, password: str,
                 verify_tls: bool = True, timeout: float = 20.0) -> None:
        self.base_url = (base_url or "").rstrip("/")
        self.username = username
        self.password = password
        self.verify_tls = verify_tls
        self.timeout = timeout
        self._token: str | None = None
        self._token_exp: float = 0.0

    # --- служебное ---------------------------------------------------------
    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.base_url,
            timeout=self.timeout,
            verify=self.verify_tls,
            headers={"Accept": "application/json"},
        )

    async def _auth(self, client: httpx.AsyncClient) -> str:
        if self._token and time.time() < self._token_exp:
            return self._token
        if not self.base_url:
            raise MarzbanError("не задан URL мастер-панели Marzban")
        resp = await client.post(
            "/api/admin/token",
            data={"username": self.username, "password": self.password,
                  "grant_type": "password"},
        )
        if resp.status_code != 200:
            raise MarzbanError(f"авторизация в Marzban не удалась: HTTP {resp.status_code}")
        token = resp.json().get("access_token", "")
        if not token:
            raise MarzbanError("Marzban не вернул access_token")
        self._token = token
        self._token_exp = time.time() + 3000
        return token

    async def _request(self, method: str, path: str, **kwargs) -> httpx.Response:
        attempts = 3
        resp: httpx.Response | None = None
        for attempt in range(1, attempts + 1):
            try:
                async with self._client() as client:
                    token = await self._auth(client)
                    resp = await client.request(
                        method, path, headers={"Authorization": f"Bearer {token}"}, **kwargs
                    )
                break
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout) as exc:
                # Docker-DNS изредка теряет внешний резолв («No address associated
                # with hostname») — один такой сбой раньше валил всю замену IP.
                if attempt == attempts:
                    raise MarzbanError(
                        f"Marzban недоступен ({exc}) — проверьте сеть и URL панели"
                    ) from exc
                await asyncio.sleep(2 * attempt)
        if resp is None:
            raise MarzbanError(f"Marzban: пустой ответ на {method} {path}")
        if resp.status_code == 401:
            self._token = None
            raise MarzbanError("Marzban: токен отклонён (401)")
        return resp

    # --- API ---------------------------------------------------------------
    async def ping(self) -> dict:
        resp = await self._request("GET", "/api/nodes")
        resp.raise_for_status()
        return {"ok": True, "nodes": len(resp.json() or [])}

    async def node_settings(self) -> str:
        """Публичный сертификат панели, который нода кладёт в ssl_client_cert.pem."""
        resp = await self._request("GET", "/api/node/settings")
        if resp.status_code != 200:
            raise MarzbanError(f"GET /api/node/settings: HTTP {resp.status_code}")
        return resp.json().get("certificate", "")

    async def list_nodes(self) -> list[dict]:
        resp = await self._request("GET", "/api/nodes")
        if resp.status_code != 200:
            raise MarzbanError(f"GET /api/nodes: HTTP {resp.status_code}")
        return resp.json() or []

    async def create_node(self, name: str, address: str, port: int = 62050,
                          api_port: int = 62051, usage_coefficient: float = 1.0,
                          add_as_new_host: bool = False) -> dict:
        """`add_as_new_host` по умолчанию выключен: хост в подписке — решение

        владельца панели. Marzban с `true` создаёт хост с адресом ноды
        асинхронно, и если машину успевают заменить, в подписке остаётся
        мёртвая запись со старым IP.
        """
        payload = {
            "name": name,
            "address": address,
            "port": port,
            "api_port": api_port,
            "usage_coefficient": usage_coefficient,
            "add_as_new_host": add_as_new_host,
        }
        resp = await self._request("POST", "/api/node", json=payload)
        if resp.status_code not in (200, 201):
            raise MarzbanError(f"POST /api/node: HTTP {resp.status_code} {resp.text[:300]}")
        return resp.json()

    async def find_node_by_name(self, name: str) -> dict | None:
        for node in await self.list_nodes():
            if str(node.get("name", "")).strip() == name.strip():
                return node
        return None

    async def ensure_node(self, name: str, address: str, port: int = 62050,
                          api_port: int = 62051, usage_coefficient: float = 1.0,
                          add_as_new_host: bool = False) -> tuple[dict, bool]:
        """Вернуть ноду с таким именем: создать новую или перевести старую.

        Пересоздание машины (Aeza) сохраняет имя ноды, поэтому `POST /api/node`
        отвечает `409 Node already exists`. Правильная реакция — не падать, а
        переиспользовать существующую запись: поменять ей адрес. Так сохраняются
        привязка хостов и статистика, зато пайп больше не спотыкается.

        Возвращает (нода, создана_ли_новая).
        """
        existing = await self.find_node_by_name(name)
        if existing:
            node_id = int(existing.get("id"))
            updated = await self.update_node(node_id, address=address, port=port,
                                             api_port=api_port)
            return updated, False
        try:
            return await self.create_node(
                name=name, address=address, port=port, api_port=api_port,
                usage_coefficient=usage_coefficient, add_as_new_host=add_as_new_host,
            ), True
        except MarzbanError as exc:
            # Гонка: ноду успели создать между list_nodes и POST.
            if "409" not in str(exc):
                raise
            existing = await self.find_node_by_name(name)
            if not existing:
                raise
            node_id = int(existing.get("id"))
            updated = await self.update_node(node_id, address=address, port=port,
                                             api_port=api_port)
            return updated, False

    async def update_node(self, node_id: int, **fields) -> dict:
        resp = await self._request("PUT", f"/api/node/{node_id}", json=fields)
        if resp.status_code != 200:
            raise MarzbanError(f"PUT /api/node/{node_id}: HTTP {resp.status_code}")
        return resp.json()

    async def delete_node(self, node_id: int) -> None:
        resp = await self._request("DELETE", f"/api/node/{node_id}")
        if resp.status_code not in (200, 204):
            raise MarzbanError(f"DELETE /api/node/{node_id}: HTTP {resp.status_code}")

    # --- хосты (именно они попадают в подписку) -----------------------------
    async def hosts_map(self) -> dict[str, list[dict]]:
        """Сырой ответ /api/hosts: {inbound_tag: [host, …]} — формат и чтения, и записи."""
        resp = await self._request("GET", "/api/hosts")
        if resp.status_code != 200:
            raise MarzbanError(f"GET /api/hosts: HTTP {resp.status_code}")
        data = resp.json() or {}
        if not isinstance(data, dict):
            raise MarzbanError(f"GET /api/hosts: неожиданный ответ {type(data).__name__}")
        return {str(tag): [item for item in (items or []) if isinstance(item, dict)]
                for tag, items in data.items()}

    async def list_hosts(self) -> list[dict]:
        """Плоский список хостов с пометкой inbound_tag — для поиска по адресу."""
        hosts: list[dict] = []
        for tag, items in (await self.hosts_map()).items():
            hosts.extend({**item, "inbound_tag": tag} for item in items)
        return hosts

    @staticmethod
    def _clean(host: dict) -> dict:
        """Убрать служебные поля, которых нет в схеме ProxyHost."""
        return {key: value for key, value in host.items()
                if key not in ("id", "inbound_tag")}

    async def update_hosts(self, hosts: dict[str, list[dict]]) -> dict[str, list[dict]]:
        """Записать набор хостов целиком.

        В Marzban 0.8.x нет `PUT /api/host/{id}`: изменение делается bulk-запросом
        `PUT /api/hosts`, тело — словарь {inbound_tag: [ProxyHost, …]}. Поэтому
        сначала читаем текущее состояние, правим нужные элементы и отправляем всё.
        """
        body = {tag: [self._clean(host) for host in items]
                for tag, items in hosts.items()}
        resp = await self._request("PUT", "/api/hosts", json=body)
        if resp.status_code != 200:
            raise MarzbanError(
                f"PUT /api/hosts: HTTP {resp.status_code} {resp.text[:300]}")
        data = resp.json() or {}
        return data if isinstance(data, dict) else {}

    async def update_host(self, host_key: int | str, payload: dict) -> dict:
        """Изменить один хост (по remark или id), остальные не трогаем."""
        target = str(host_key)
        hosts = await self.hosts_map()
        result: dict = {}
        for tag, items in hosts.items():
            for index, host in enumerate(items):
                if target not in (str(host.get("remark")), str(host.get("id"))):
                    continue
                merged = {**host, **self._clean(payload)}
                items[index] = merged
                result = merged
        if not result:
            raise MarzbanError(f"хост {target!r} не найден в /api/hosts")
        await self.update_hosts(hosts)
        return result

    async def sync_hosts_address(self, old_ip: str, new_ip: str) -> list[str]:
        """Перевешивает хосты (адреса из подписки) со старого IP на новый.

        Без этого после смены IP нода работает, а подписка продолжает отдавать
        мёртвый адрес — клиенты видят «нерабочие конфиги».
        """
        old_ip = (old_ip or "").strip()
        new_ip = (new_ip or "").strip()
        if not old_ip or not new_ip or old_ip == new_ip:
            return []
        hosts = await self.hosts_map()
        updated: list[str] = []
        for tag, items in hosts.items():
            for index, host in enumerate(items):
                if str(host.get("address", "")).strip() != old_ip:
                    continue
                items[index] = {**host, "address": new_ip}
                updated.append(f"{host.get('remark') or tag} [{tag}]: {old_ip} → {new_ip}")
        if updated:
            await self.update_hosts(hosts)
        return updated

    async def reconnect_node(self, node_id: int) -> dict:
        """Заставить мастер переподключиться к ноде.

        После смены IP мастер продолжает держать старую сессию и показывает
        `error` («Connection timed out»), хотя порты на новом адресе открыты.
        """
        resp = await self._request("POST", f"/api/node/{node_id}/reconnect")
        if resp.status_code >= 400:
            raise MarzbanError(
                f"POST /api/node/{node_id}/reconnect: HTTP {resp.status_code} "
                f"{resp.text[:200]}"
            )
        try:
            return resp.json() or {}
        except ValueError:
            return {}

    async def reattach(self, node_id: int, timeout: float = 90.0,
                       interval: float = 4.0) -> dict:
        """Переподключить ноду и дождаться статуса connected."""
        await self.reconnect_node(node_id)
        return await self.wait_connected(node_id, timeout=timeout, interval=interval)

    async def wait_connected(self, node_id: int, timeout: float = 120.0,
                             interval: float = 4.0, on_log=None,
                             retries: int = 3) -> dict:
        deadline = time.time() + timeout
        last: dict = {}
        reconnects = 0
        while time.time() < deadline:
            for node in await self.list_nodes():
                if node.get("id") == node_id:
                    last = node
                    break
            status = last.get("status")
            if on_log:
                on_log(f"marzban: нода #{node_id} статус={status}")
            if status == "connected":
                return last
            if status == "error":
                # Мастер мог один раз не дождаться ноды: контейнер ещё тянул
                # образ, машина грузилась или держалась сессия со старым адресом.
                # Раньше первая же `error` обрывала замену («[Errno 110] Connection
                # timed out» при живых портах) — теперь переподключаемся.
                message = str(last.get("message") or "")
                if reconnects >= retries:
                    raise MarzbanError(
                        f"нода #{node_id} в статусе error: {message}")
                reconnects += 1
                if on_log:
                    on_log(f"marzban: нода #{node_id} error ({message}) — "
                           f"переподключение {reconnects}/{retries}")
                try:
                    await self.reconnect_node(node_id)
                except MarzbanError as exc:
                    if on_log:
                        on_log(f"marzban: reconnect не отправлен: {exc}")
                last = {}
                await asyncio.sleep(interval)
                continue
            await asyncio.sleep(interval)
        raise MarzbanError(f"нода #{node_id} не подключилась за {int(timeout)} с")
