"""Реестр хостинг-провайдеров."""
from __future__ import annotations

from .aeza import AezaProvider
from .base import HostProvider, ProviderError
from .hostes import HostesProvider
from .onedash import OneDashProvider
from .timeweb import TimewebProvider

REGISTRY: dict[str, type[HostProvider]] = {
    "aeza": AezaProvider,
    "hostes": HostesProvider,
    "onedash": OneDashProvider,
    "timeweb": TimewebProvider,
}


def get_provider(key: str, settings: dict) -> HostProvider:
    cls = REGISTRY.get(key)
    if not cls:
        raise ProviderError(f"неизвестный провайдер: {key}")
    return cls(settings)


def describe(settings: dict) -> list[dict]:
    result = []
    for key, cls in REGISTRY.items():
        provider = cls(settings)
        result.append({
            "key": key,
            "label": cls.label,
            "configured": provider.configured,
            # Как панель заменяет машину: change_ip (живой IP) или recreate
            # (удалить и заказать новую) — от этого зависит текст кнопки.
            "replace_strategy": getattr(cls, "replace_strategy", "change_ip"),
        })
    return result
