"""Чтение/запись настроек. Секреты в БД лежат зашифрованными (Fernet)."""
from __future__ import annotations

from sqlmodel import Session, select

from ..models import Setting, utcnow
from ..security import decrypt, encrypt
from ..settings_spec import DEFAULTS, is_secret, spec_list


def get_all(db: Session) -> dict[str, str]:
    """Все настройки: дефолты, перекрытые значениями из БД."""
    values = {key: str(meta.get("default", "")) for key, meta in DEFAULTS.items()}
    for row in db.exec(select(Setting)).all():
        if row.key not in DEFAULTS:
            continue
        values[row.key] = decrypt(row.value) if row.is_secret else row.value
    return values


def get(db: Session, key: str, default: str | None = None) -> str:
    return get_all(db).get(key, default if default is not None else "")


def get_bool(db: Session, key: str) -> bool:
    return str(get(db, key, "false")).strip().lower() in {"1", "true", "yes", "on"}


def get_int(db: Session, key: str, fallback: int = 0) -> int:
    try:
        return int(float(get(db, key, str(fallback)) or fallback))
    except (TypeError, ValueError):
        return fallback


def get_float(db: Session, key: str, fallback: float = 0.0) -> float:
    try:
        return float(get(db, key, str(fallback)) or fallback)
    except (TypeError, ValueError):
        return fallback


def set_many(db: Session, values: dict[str, str]) -> dict[str, str]:
    """Upsert. Пустое значение у секрета = «не менять» (UI не показывает секрет)."""
    for key, raw in values.items():
        if key not in DEFAULTS:
            continue
        if raw is None:
            continue
        raw = str(raw)
        secret = is_secret(key)
        if secret and raw == "":
            continue
        row = db.get(Setting, key)
        stored = encrypt(raw) if secret else raw
        if row:
            row.value = stored
            row.is_secret = secret
            row.updated_at = utcnow()
        else:
            row = Setting(key=key, value=stored, is_secret=secret)
        db.add(row)
    db.commit()
    return get_all(db)


def public_view(db: Session) -> dict:
    """Настройки для UI: секреты маскируются, метаданные полей прикладываются."""
    values = get_all(db)
    fields = []
    for meta in spec_list():
        key = meta["key"]
        secret = is_secret(key)
        value = values.get(key, "")
        fields.append({
            "key": key,
            "group": meta["group"],
            "type": meta["type"],
            "label": meta["label"],
            "help": meta.get("help", ""),
            "options": meta.get("options", []),
            "default": "" if secret else str(meta.get("default", "")),
            "value": ("" if not value else "••••••••") if secret else value,
            "is_set": bool(value) if secret else True,
        })
    groups = []
    for meta in spec_list():
        if meta["group"] not in groups:
            groups.append(meta["group"])
    return {"fields": fields, "groups": groups}
