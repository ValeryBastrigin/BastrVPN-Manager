"""Базовый интерфейс хостинг-провайдера."""
from __future__ import annotations

from dataclasses import dataclass, field

import httpx


class ProviderError(RuntimeError):
    pass


@dataclass
class ProviderServer:
    id: str
    name: str
    ip: str = ""
    status: str = ""
    raw: dict = field(default_factory=dict)
    # Hostes не меняет IP, а покупает дополнительный: у сервера их становится два.
    # Без этого списка ротация не отличила бы новый адрес от старого.
    ips: list[str] = field(default_factory=list)

    @property
    def all_ips(self) -> list[str]:
        values = [value.strip() for value in self.ips if value and value.strip()]
        if self.ip and self.ip not in values:
            values.insert(0, self.ip)
        return values

    def as_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "ip": self.ip,
                "ips": self.all_ips, "status": self.status}


def find_ip(payload, depth: int = 0) -> str:
    """Эвристический поиск IPv4 в ответе провайдера."""
    import re

    if depth > 4:
        return ""
    if isinstance(payload, dict):
        for key in ("ip", "main_ip", "primary_ip", "public_ip", "address", "ipv4",
                    "ips"):
            value = payload.get(key)
            if isinstance(value, str) and re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", value.strip()):
                return value.strip()
            if isinstance(value, list):
                for item in value:
                    text = item if isinstance(item, str) else (
                        item.get("ip") if isinstance(item, dict) else ""
                    )
                    if isinstance(text, str) and re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", text.strip()):
                        return text.strip()
        for value in payload.values():
            found = find_ip(value, depth + 1)
            if found:
                return found
    elif isinstance(payload, list):
        for item in payload:
            found = find_ip(item, depth + 1)
            if found:
                return found
    return ""


class HostProvider:
    key = "base"
    label = "Base"
    # Как панель «заменяет» машину у этого провайдера:
    #   "change_ip" — у живой машины можно получить другой адрес (Hostes/OneDash);
    #   "recreate"  — адрес у существующей машины не поменять (Aeza, Timeweb),
    #                 поэтому пайп удаляет её и заказывает такую же новую.
    # Кнопка «Заменить» читает этот флаг, чтобы не гадать по ключу провайдера.
    replace_strategy = "change_ip"

    def __init__(self, settings: dict) -> None:
        self.s = settings

    @property
    def api_key(self) -> str:
        return (self.s.get(f"{self.key}_api_key") or "").strip()

    @property
    def configured(self) -> bool:
        return bool(self.api_key)

    def client(self, base_url: str, headers: dict | None = None) -> httpx.AsyncClient:
        # retries: одиночный сбой TLS-хендшейка (бывает на стыках с РКН/DPI) не
        # должен валить ротацию — повторяем только попытку подключения.
        return httpx.AsyncClient(
            base_url=base_url.rstrip("/"),
            timeout=40,
            transport=httpx.AsyncHTTPTransport(retries=2),
            headers={"Accept": "application/json", **(headers or {})},
        )

    async def list_servers(self) -> list[ProviderServer]:
        raise NotImplementedError

    async def delete_server(self, server_id: str) -> dict:
        raise NotImplementedError(f"{self.label}: удаление не реализовано")

    async def find_server_by_ip(self, ip: str) -> ProviderServer | None:
        """Живой сервер с этим адресом — для восстановления устаревшей привязки.

        Провайдер может пересоздать машину под тем же IP (освободившийся адрес
        возвращается в пул): тогда в базе остаётся id уже удалённого сервиса, и
        следующая замена падает на «сервис в недопустимом статусе».
        """
        if not ip:
            return None
        try:
            servers = await self.list_servers()
        except ProviderError:
            return None
        for item in servers:
            if item.ip == ip and str(item.status or "").lower() not in {"deleted", "removed"}:
                return item
        return None

    async def change_ip(self, server_id: str) -> dict:
        raise NotImplementedError(f"{self.label}: смена IP не реализована")

    async def create_server(self) -> dict:
        raise NotImplementedError(f"{self.label}: создание не реализовано")
