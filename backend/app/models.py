"""Таблицы БД."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import Column, Text
from sqlmodel import Field, SQLModel


def utcnow() -> datetime:
    """SQLModel 0.0.22+ требует timezone-aware datetime при записи."""
    return datetime.now(timezone.utc)


class Setting(SQLModel, table=True):
    key: str = Field(primary_key=True)
    value: str = Field(default="", sa_column=Column(Text, nullable=False, default=""))
    is_secret: bool = Field(default=False)
    updated_at: datetime = Field(default_factory=utcnow)


class ServerNode(SQLModel, table=True):
    """Развёрнутая нода (результат модуля «Автонода»)."""

    id: Optional[int] = Field(default=None, primary_key=True)
    name: str = ""
    location: str = ""
    ip: str = ""
    ssh_port: int = 22
    ssh_user: str = "root"
    provider: str = ""
    provider_server_id: str = ""
    marzban_node_id: Optional[int] = None
    status: str = "deploying"  # deploying | connected | error | removed
    last_error: str = Field(default="", sa_column=Column(Text, default=""))
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)


class CheckResult(SQLModel, table=True):
    """Результат проверки одного адреса (модуль «IP-чекер»)."""

    id: Optional[int] = Field(default=None, primary_key=True)
    batch_id: str = ""
    address: str = ""
    port: int = 443
    remark: str = ""
    protocol: str = ""
    mode: str = "tunnel"  # tunnel | tcp
    status: str = "ok"  # ok | degraded | fail
    latency_ms: Optional[float] = None
    jitter_ms: Optional[float] = None
    loss_pct: Optional[float] = None
    verdict: str = ""  # ok | local_issue | blocked_by_rkn | manual | unknown
    detail: str = Field(default="", sa_column=Column(Text, default=""))
    created_at: datetime = Field(default_factory=utcnow)


class ProbeResult(SQLModel, table=True):
    """Замер доступности адреса с узлов РФ (модуль «Детекция РФ»).

    Один адрес и один тип замера (tcp/tls) — одна строка на прогон. Источник
    (Globalping или check-host) хранится в строке: по нему видно, чьими
    глазами мы смотрели на ноду.
    """

    id: Optional[int] = Field(default=None, primary_key=True)
    batch_id: str = ""
    address: str = ""
    port: int = 443
    kind: str = "tcp"  # tcp | http
    source: str = ""  # globalping | check-host
    status: str = "ok"  # ok | fail | unknown
    verdict: str = "unknown"  # available | suspected_block | down | unknown
    probes_ok: int = 0
    probes_total: int = 0
    latency_ms: Optional[float] = None
    locations: str = ""
    detail: str = Field(default="", sa_column=Column(Text, default=""))
    created_at: datetime = Field(default_factory=utcnow)


class RotationLog(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    provider: str = ""
    provider_server_id: str = ""
    strategy: str = ""
    old_ip: str = ""
    new_ip: str = ""
    status: str = "started"  # started | done | error
    message: str = Field(default="", sa_column=Column(Text, default=""))
    created_at: datetime = Field(default_factory=utcnow)


class Notification(SQLModel, table=True):
    """Событие для страницы «Уведомления»: замена IP, блокировка, ошибка.

    Пишется поверх «сырых» журналов (RotationLog, replace_jobs.json): там лежат
    технические данные, а здесь — готовое к чтению событие с причиной и деталями
    (шаги пайпа, контуры РФ, текст ошибки), чтобы разбирать инцидент без похода
    в `docker logs`.
    """

    id: Optional[int] = Field(default=None, primary_key=True)
    # rotation — замена/ротация IP, block — серия провалов из чекера,
    # deploy — развёртывание ноды, error — ошибка без привязки к задаче,
    # info — служебные сообщения панели.
    kind: str = "info"
    severity: str = "info"  # ok | warn | err | info
    title: str = ""
    body: str = Field(default="", sa_column=Column(Text, default=""))
    # JSON-снимок для раскрывающегося блока: причина, шаги, контуры, IP.
    details: str = Field(default="", sa_column=Column(Text, default=""))
    address: str = ""
    provider: str = ""
    provider_server_id: str = ""
    job_id: str = ""
    read_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=utcnow)


class AuditLog(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    actor: str = ""
    action: str = ""
    target: str = ""
    detail: str = Field(default="", sa_column=Column(Text, default=""))
    ip: str = ""
    created_at: datetime = Field(default_factory=utcnow)
