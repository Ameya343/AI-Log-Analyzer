"""One-time upgrade of databases written before login data was encrypted.

Runs when the store is opened with keys. It copies the old ``users`` table into ``accounts``, reads every copy
back and compares it, and only then drops the old table. Then it rewrites plain login names in the other tables.
It is safe to interrupt and to run in several processes at once: every step skips what is already done.
"""
from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import Text, cast, inspect, select, text, update
from sqlalchemy.exc import IntegrityError, OperationalError, ProgrammingError

from ..security.crypto import CryptoError
from .sealed import SealedDoc, SealedKeys, SealedName, SealedText

log = logging.getLogger("ala.store")
MARKER = ("_platform", "login_data_encrypted")
VERSION = 2                 # raise it when more columns become encrypted, so that they are rewritten once
KEY_CHECK = ("_platform", "account_key_id")


def encrypt_existing(store: Any) -> None:
    seen = store.kv_setdefault(*KEY_CHECK, store.vault.key_id)
    if seen != store.vault.key_id:
        raise CryptoError("the master key does not belong to this database: its accounts were encrypted with another "
                          "one. Start ALA with the original ALA_MASTER_KEY (or master.key file)")
    if store.kv_get(*MARKER) == VERSION:
        return
    moved = _move_users(store)
    rewritten = _seal_columns(store)
    if moved or rewritten:
        _erase_free_space(store)
        log.warning("login data is now encrypted: %d account(s) and %d other record(s) rewritten. Backups made "
                    "before this upgrade still hold plain names: delete or encrypt them.", moved, rewritten)
    store.kv_set(*MARKER, VERSION)


def _move_users(store: Any) -> int:
    def finished_elsewhere() -> bool:
        """Another process may do the same work at the same time. It drops the table last, once all is verified."""
        return not inspect(store.engine).has_table("users")

    if finished_elsewhere():
        return 0
    try:
        with store.engine.connect() as c:
            rows = [dict(r) for r in c.execute(text("SELECT * FROM users ORDER BY created_at, id")).mappings()]
    except (OperationalError, ProgrammingError):
        if finished_elsewhere():
            return 0
        raise
    import json
    for r in rows:
        if isinstance(r.get("roles"), str):          # raw SQL returns the JSON column as text on SQLite
            r["roles"] = json.loads(r["roles"])
        for flag in ("mfa_enabled", "disabled"):
            r[flag] = bool(r.get(flag))
        if store.get_user(r["id"]) is None:
            values = {k: v for k, v in r.items() if k in (
                "id", "tenant_id", "username", "email", "password_hash", "roles", "mfa_secret", "mfa_enabled",
                "mfa_last_step", "disabled", "failed_attempts", "locked_until", "created_at", "last_login")}
            try:
                store.create_user(**values, over_limit=True)
            except IntegrityError:
                if store.get_user(r["id"]) is None:
                    # two old accounts differ only in case: the later one keeps working under its exact spelling
                    exact = store.vault.index("username", r["tenant_id"], r["username"], exact=True)
                    try:
                        store.create_user(**values, name_index=exact, over_limit=True)
                    except IntegrityError:
                        if store.get_user(r["id"]) is None:         # else another process copied it just now
                            raise
        copy = store.get_user(r["id"])
        wrong = [k for k in ("tenant_id", "username", "password_hash", "roles", "mfa_secret", "mfa_enabled", "disabled")
                 if (copy or {}).get(k) != r.get(k)]
        if copy is None or wrong or (copy["email"] or None) != (r.get("email") or None):
            if finished_elsewhere():                 # the account is in use again and has changed since
                continue
            raise CryptoError(f"account {r['id']} could not be encrypted correctly ({', '.join(wrong) or 'e-mail'}); "
                              "the old table was left unchanged")
    try:
        with store.engine.begin() as c:
            if store.engine.dialect.name == "sqlite":
                c.execute(text("PRAGMA secure_delete=ON"))      # overwrite the freed pages with zeros
            c.execute(text("DROP TABLE users"))
    except (OperationalError, ProgrammingError):
        if not finished_elsewhere():
            raise
    return len(rows)


def _seal_columns(store: Any) -> int:
    from .db import metadata
    n = 0
    pg = store.engine.dialect.name == "postgresql"
    insp = inspect(store.engine)
    for table in metadata.sorted_tables:
        cols = [c for c in table.columns if isinstance(c.type, (SealedName, SealedText, SealedDoc, SealedKeys))]
        if not cols:
            continue
        if pg:                                  # encrypted names are longer than the old VARCHAR limits
            widths = {c["name"]: c["type"] for c in insp.get_columns(table.name)}
            for col in cols:
                if isinstance(col.type, (SealedName, SealedText)) and getattr(widths[col.name], "length", None):
                    with store.engine.begin() as c:
                        c.execute(text(f'ALTER TABLE "{table.name}" ALTER COLUMN "{col.name}" TYPE TEXT'))
        pk = list(table.primary_key.columns)
        raw = [cast(col, Text).label(f"raw_{col.name}") for col in cols]
        last: tuple | None = None
        while True:
            q = select(*pk, *raw).order_by(*pk).limit(1000)
            if last is not None:
                from sqlalchemy import tuple_
                q = q.where(tuple_(*pk) > last if len(pk) > 1 else pk[0] > last[0])
            with store.engine.connect() as c:
                rows = c.execute(q).all()
            if not rows:
                break
            last = tuple(rows[-1][: len(pk)])
            todo = [(r[: len(pk)], [col for col, v in zip(cols, r[len(pk):]) if _is_plain(col, v)]) for r in rows]
            with store.engine.begin() as c:
                for key, plain in todo:
                    if not plain:
                        continue
                    cond = [k == v for k, v in zip(pk, key)]
                    cur = c.execute(select(*plain).where(*cond)).first()
                    if cur is not None:                         # reading opens, writing seals
                        c.execute(update(table).where(*cond).values({col.name: v for col, v in zip(plain, cur)}))
                        n += 1
    return n


def _is_plain(col: Any, value: Any) -> bool:
    if value in (None, "", "null"):
        return False
    s = str(value).lstrip('"')
    if isinstance(col.type, SealedKeys):
        import json
        doc = json.loads(value)
        return any(isinstance(doc.get(k), str) and doc[k] and not doc[k].startswith("n1.") for k in col.type.keys)
    return not s.startswith("n1." if isinstance(col.type, SealedName) else "d1.")


def _erase_free_space(store: Any) -> None:
    """Rewritten rows leave old copies in free pages and in the write-ahead log. SQLite can clear them now."""
    if store.engine.dialect.name != "sqlite" or ":memory:" in store.url:
        return
    try:
        with store.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as c:
            c.execute(text("VACUUM"))
            c.execute(text("PRAGMA wal_checkpoint(TRUNCATE)"))
    except OperationalError as exc:
        log.warning("could not compact the database after encrypting it (%s); old copies may remain in unused pages "
                    "until the next VACUUM", exc)
