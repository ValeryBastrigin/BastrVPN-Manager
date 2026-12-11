"""Подключение к БД и сессии SQLModel."""
from __future__ import annotations

from collections.abc import Iterator

from sqlalchemy import event
from sqlmodel import Session, SQLModel, create_engine

from .config import config

if config.database_url.startswith("sqlite"):
    config.data_dir.mkdir(parents=True, exist_ok=True)
    _connect_args = {"check_same_thread": False}
else:
    _connect_args = {}

engine = create_engine(config.database_url, connect_args=_connect_args, echo=False)

if config.database_url.startswith("sqlite"):
    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_connection, _connection_record) -> None:
        """WAL + busy_timeout: несколько пайпов пишут в базу одновременно.

        Без WAL второй писатель получал «database is locked» (у pysqlite таймаут
        по умолчанию — 5 с), а замены теперь ходят параллельно и коммитят шаги
        почти в одни и те же секунды.
        """
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=20000")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.close()


def init_db() -> None:
    from . import models  # noqa: F401  (регистрация таблиц)

    SQLModel.metadata.create_all(engine)
    _add_missing_columns()


# Колонки, добавленные после первых релизов. `create_all` не меняет уже
# существующие таблицы, поэтому на проде нужен явный ALTER — иначе новый код
# читает поле, которого в базе нет.
_LATE_COLUMNS = {
    "proberesult": {"ip": "VARCHAR DEFAULT ''"},
}


def _add_missing_columns() -> None:
    from sqlalchemy import inspect, text

    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    for table, columns in _LATE_COLUMNS.items():
        if table not in tables:
            continue
        existing = {column["name"] for column in inspector.get_columns(table)}
        for name, ddl in columns.items():
            if name in existing:
                continue
            with engine.begin() as connection:
                connection.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))


def get_session() -> Iterator[Session]:
    with Session(engine) as session:
        yield session
