"""Имена нод: `node-<IP>` — автогенерация панели, остальное — роль ноды.

Панель заводит запись ноды как `node-<IP>`, а у Aeza/Hostes имя машины задаётся
при заказе — нового адреса тогда ещё нет. После замены машина остаётся с именем
прежнего IP (прод 10.12: de1 — `node-94.183.253.159` с адресом 94.183.228.39,
de4 — `node-109.120.140.236` с адресом 89.185.85.81). Переименовать саму машину
в ЛК этих хостеров через API нельзя, поэтому актуальное имя держим в панели и
Marzban: иначе в списке нод виден «старый IP», и кажется, что машины с таким
адресом в аккаунте нет.
"""
from __future__ import annotations

import re

# Имя, которое панель придумала сама: `node-` + IPv4. Человеческие имена
# (DE3, Pl1, abstract-maroon) про роль ноды и не переименовываются.
AUTO_NAME = re.compile(r"^node-(\d{1,3}(?:\.\d{1,3}){3})$")
NAME_LIMIT = 40


def looks_auto(name: str) -> bool:
    """Имя сгенерировано панелью, а не задано человеком."""
    return bool(AUTO_NAME.match((name or "").strip()))


def auto_ip(name: str) -> str:
    """IP, зашитый в автоимя; пусто, если имя человеческое."""
    match = AUTO_NAME.match((name or "").strip())
    return match.group(1) if match else ""


def name_for_ip(name: str, old_ip: str, new_ip: str) -> str:
    """Имя ноды после смены адреса: автоимя переводим на новый IP.

    Человеческие имена не трогаем. Если имя авто и содержит прежний адрес
    ноды — меняем на новый: так в панели, в уведомлениях и в Marzban видно
    актуальный IP, а при следующей замене это же имя уйдёт хостеру в заказ.
    """
    value = (name or "").strip()
    new_ip = (new_ip or "").strip()
    if not new_ip:
        return value
    if not value:
        return f"node-{new_ip}"[:NAME_LIMIT]
    match = AUTO_NAME.match(value)
    if match:
        previous = (old_ip or "").strip()
        if not previous or match.group(1) == previous:
            return f"node-{new_ip}"[:NAME_LIMIT]
    return value


def actual_name(name: str, ip: str) -> str:
    """Имя для сверки: автоимя с чужим адресом переводим на текущий IP."""
    value = (name or "").strip()
    ip = (ip or "").strip()
    if not ip:
        return value
    match = AUTO_NAME.match(value)
    if match and match.group(1) != ip:
        return f"node-{ip}"[:NAME_LIMIT]
    return value or f"node-{ip}"[:NAME_LIMIT]
