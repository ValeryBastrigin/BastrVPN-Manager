"""Подключение к БД и сессии SQLModel."""
from __future__ import annotations

from collections.abc import Iterator

from sqlmodel import Session, SQLModel, create_engine

from .config import config

if config.database_url.startswith("sqlite"):
    config.data_dir.mkdir(parents=True, exist_ok=True)
    _connect_args = {"check_same_thread": False}
else:
    _connect_args = {}

engine = create_engine(config.database_url, connect_args=_connect_args, echo=False)


def init_db() -> None:
    from . import models  # noqa: F401  (регистрация таблиц)

    SQLModel.metadata.create_all(engine)


def get_session() -> Iterator[Session]:
    with Session(engine) as session:
        yield session
