"""Relational store for tenants, users, events, detections, incidents, verdicts, audit and more.

Every query takes a tenant ID and filters on it; there is no API in this module that reads
across tenants except the explicitly platform-level ones (``list_tenants``). Tenant
isolation tests exercise this contract through the REST API.
"""
from __future__ import annotations

import json
import random
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Iterable

from sqlalchemy import (JSON, BigInteger, Boolean, CheckConstraint, Column, Index, Integer, LargeBinary, MetaData, String,
                        Table, Text, cast,
                        UniqueConstraint, and_, create_engine, delete, event, func, insert, or_, select,
                        inspect, text, update)
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError, OperationalError, ProgrammingError

from ..schema.models import Detection, Incident
from ..security.rbac import ADMIN_SEATS, SEVERITIES, is_admin
from ..util.ids import random_id
from ..util.jsonutil import dumps
from ..util.timeutil import to_iso, utcnow
from .sealed import VAULT, SealedDoc, SealedKeys, SealedName, SealedText

metadata = MetaData()


class AdminLimitError(Exception):
    """An organisation has at most two administrators, and never none once it had one."""


tenants = Table(
    "tenants", metadata,
    Column("id", String(64), primary_key=True),
    Column("name", String(200), nullable=False),
    Column("status", String(20), nullable=False, default="active"),
    Column("settings", SealedDoc("tenants.settings"), nullable=False, default=dict),
    Column("created_at", String(32)),
)

# Login accounts. Everything that identifies a person or lets them in is encrypted with the account's own key
# (``key``: wrapped with ML-KEM-1024 + X25519, see ``security.vault``); ``name_index`` is a keyed fingerprint.
accounts = Table(
    "accounts", metadata,
    Column("id", String(40), primary_key=True),
    Column("tenant_id", String(64), nullable=False, index=True),
    Column("name_index", String(64), nullable=False),
    Column("email_index", String(64), index=True),
    Column("key", Text, nullable=False),
    Column("username", Text, nullable=False),
    Column("email", Text),
    Column("password_hash", Text),
    Column("mfa_secret", Text),
    Column("status", String(16), nullable=False, default="active"),      # active | pending (sign-up request)
    Column("roles", JSON, nullable=False, default=list),
    Column("mfa_enabled", Boolean, default=False),
    Column("mfa_last_step", BigInteger),
    Column("disabled", Boolean, default=False),
    Column("failed_attempts", Integer, default=0),
    Column("locked_until", String(32)),
    Column("created_at", String(32)),
    Column("last_login", String(32)),
    Column("temp_password_until", String(32)),      # set while the password is one an administrator handed out
    UniqueConstraint("tenant_id", "name_index", name="uq_account_tenant_name"),
)

# One row per active administrator. The primary key and the check make a third one impossible, whatever happens at
# the same moment in other processes.
admin_seats = Table(
    "admin_seats", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("seat", Integer, primary_key=True, autoincrement=False),
    Column("user_id", String(40), nullable=False, unique=True),
    CheckConstraint(f"seat BETWEEN 1 AND {ADMIN_SEATS}", name="ck_admin_seat"),
)

custom_roles = Table(
    "custom_roles", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("name", String(64), primary_key=True),
    Column("label", SealedText("custom_roles.label"), nullable=False),
    Column("description", SealedText("custom_roles.description")),
    Column("permissions", JSON, nullable=False, default=list),
    Column("rules", JSON, nullable=False, default=dict),
    Column("created_by", SealedName("custom_roles.created_by")),
    Column("created_at", String(32)),
    Column("updated_at", String(32)),
)

api_tokens = Table(
    "api_tokens", metadata,
    Column("id", String(40), primary_key=True),
    Column("tenant_id", String(64), nullable=False, index=True),
    Column("name", SealedText("api_tokens.name")),
    Column("token_hash", String(128), nullable=False, unique=True),
    Column("roles", JSON, nullable=False, default=list),
    Column("created_by", SealedName("api_tokens.created_by")),
    Column("created_at", String(32)),
    Column("expires_at", String(32)),
    Column("last_used", String(32)),
    Column("revoked", Boolean, default=False),
)

sessions = Table(
    "sessions", metadata,
    Column("id", String(128), primary_key=True),
    Column("user_id", String(40), nullable=False, index=True),
    Column("tenant_id", String(64), nullable=False),
    Column("created_at", String(32)),
    Column("expires_at", String(32)),
    Column("last_seen", String(32)),
    Column("csrf", String(128)),
    Column("ip", String(64)),
    Column("user_agent", String(300)),
    Column("revoked", Boolean, default=False),
)

events = Table(
    "events", metadata,
    Column("pk", Integer, primary_key=True, autoincrement=True),
    Column("id", String(40), nullable=False),
    Column("tenant_id", String(64), nullable=False),
    Column("ts", String(32), nullable=False),
    Column("source_id", String(128)),
    Column("source_type", String(64)),
    Column("category", String(64)),
    Column("action", String(128)),
    Column("host", String(255)),
    Column("user_name", String(255)),
    Column("src_ip", String(64)),
    Column("dst_ip", String(64)),
    Column("doc", Text, nullable=False),
    Column("raw", Text),
    Column("pinned", Boolean, default=False),
    UniqueConstraint("tenant_id", "id", name="uq_event_tenant_id"),
    Index("ix_events_tenant_ts", "tenant_id", "ts"),
    Index("ix_events_tenant_host", "tenant_id", "host"),
    Index("ix_events_tenant_user", "tenant_id", "user_name"),
    Index("ix_events_tenant_src", "tenant_id", "src_ip"),
)

detections = Table(
    "detections", metadata,
    Column("id", String(48), primary_key=True),
    Column("tenant_id", String(64), nullable=False),
    Column("created_at", String(32)),
    Column("updated_at", String(32)),
    Column("first_seen", String(32)),
    Column("last_seen", String(32)),
    Column("entity_type", String(32)),
    Column("entity_value", String(255)),
    Column("family", String(32)),
    Column("score", Integer),
    Column("severity", String(16)),
    Column("title", String(300)),
    Column("status", String(16)),
    Column("incident_id", String(48)),
    Column("verdict", String(32)),
    Column("search_text", Text),
    Column("doc", JSON, nullable=False),
    Index("ix_det_tenant_last", "tenant_id", "last_seen"),
    Index("ix_det_tenant_entity", "tenant_id", "entity_type", "entity_value"),
    Index("ix_det_tenant_incident", "tenant_id", "incident_id"),
)

incidents = Table(
    "incidents", metadata,
    Column("id", String(48), primary_key=True),
    Column("tenant_id", String(64), nullable=False),
    Column("created_at", String(32)),
    Column("updated_at", String(32)),
    Column("first_seen", String(32)),
    Column("last_seen", String(32)),
    Column("status", String(16)),
    Column("score", Integer),
    Column("severity", String(16)),
    Column("title", String(300)),
    Column("verdict", String(32)),
    Column("assignee", SealedName("incidents.assignee")),
    Column("search_text", Text),
    Column("doc", SealedKeys("incidents.doc", ("assignee",)), nullable=False),
    Index("ix_inc_tenant_status_score", "tenant_id", "status", "score"),
    Index("ix_inc_tenant_last", "tenant_id", "last_seen"),
)

incident_entities = Table(
    "incident_entities", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("entity", String(300), primary_key=True),
    Column("incident_id", String(48), primary_key=True),
    Column("last_seen", String(32)),
)

verdicts = Table(
    "verdicts", metadata,
    Column("id", String(40), primary_key=True),
    Column("tenant_id", String(64), nullable=False, index=True),
    Column("detection_id", String(48), index=True),
    Column("incident_id", String(48)),
    Column("analyst", SealedName("verdicts.analyst")),
    Column("label", String(32)),
    Column("comment", SealedText("verdicts.comment")),
    Column("created_at", String(32)),
)

suppressions = Table(
    "suppressions", metadata,
    Column("id", String(40), primary_key=True),
    Column("tenant_id", String(64), nullable=False, index=True),
    Column("entity_type", String(32)),
    Column("entity_value", String(255)),
    Column("technique", String(32)),
    Column("rule_id", String(128)),
    Column("reason", SealedText("suppressions.reason")),
    Column("created_by", SealedName("suppressions.created_by")),
    Column("created_at", String(32)),
    Column("expires_at", String(32)),
)

entities = Table(
    "entities", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("key", String(300), primary_key=True),
    Column("type", String(32)),
    Column("value", String(255)),
    Column("first_seen", String(32)),
    Column("last_seen", String(32)),
    Column("risk", Integer, default=0),
    Column("count", Integer, default=0),
    Column("attrs", JSON, default=dict),
)

edges = Table(
    "edges", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("src", String(300), primary_key=True),
    Column("dst", String(300), primary_key=True),
    Column("relation", String(48), primary_key=True),
    Column("first_seen", String(32)),
    Column("last_seen", String(32)),
    Column("count", Integer, default=0),
    Column("attrs", JSON, default=dict),
)

model_blobs = Table(
    # model artifacts live in the shared store so every worker on every node can load them;
    # integrity is still checked against the signed manifest before unpickling
    "model_blobs", metadata,
    Column("id", String(120), primary_key=True),
    Column("data", LargeBinary, nullable=False),
)

audit_log = Table(
    "audit_log", metadata,
    Column("seq", Integer, primary_key=True, autoincrement=True),
    Column("chain", String(64), nullable=False),
    Column("ts", String(32), nullable=False),
    Column("actor", SealedName("audit_log.actor")),
    Column("action", String(100)),
    Column("target", SealedName("audit_log.target")),
    Column("details", SealedDoc("audit_log.details")),
    Column("prev_hash", String(64)),
    Column("hash", String(64)),
    Index("ix_audit_chain_seq", "chain", "seq"),
    # a chain is a linked list: each entry's predecessor can be claimed once. Two processes appending at
    # the same moment cannot fork the chain; the loser fails, re-reads the head and appends after it.
    Index("ux_audit_chain_prev", "chain", "prev_hash", unique=True),
)

checkpoints = Table(
    "checkpoints", metadata,
    Column("source_id", String(128), primary_key=True),
    Column("tenant_id", String(64)),
    Column("value", JSON),
    Column("updated_at", String(32)),
)

quarantine = Table(
    "quarantine", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("tenant_id", String(64), index=True),
    Column("source_id", String(128)),
    Column("source_type", String(64)),
    Column("received_at", String(32)),
    Column("reason", String(500)),
    Column("raw", Text),
)

source_health = Table(
    "source_health", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("source_id", String(128), primary_key=True),
    Column("source_type", String(64)),
    Column("last_event_at", String(32)),
    Column("last_received_at", String(32)),
    Column("events_total", BigInteger, default=0),
    Column("parse_failures", BigInteger, default=0),
    Column("expected_interval_s", Integer),
    Column("critical", Boolean, default=False),
    Column("silent_alerted", Boolean, default=False),
)

models = Table(
    "models", metadata,
    Column("id", String(120), primary_key=True),
    Column("tenant_id", String(64)),
    Column("family", String(32)),
    Column("kind", String(32)),
    Column("version", Integer),
    Column("status", String(20)),
    Column("created_at", String(32)),
    Column("approved_by", SealedName("models.approved_by")),
    Column("approved_at", String(32)),
    Column("metrics", JSON),
    Column("manifest", JSON),
    Column("artifact_path", String(500)),
    Column("signature", String(200)),
)

notifications = Table(
    "notifications", metadata,
    Column("id", String(40), primary_key=True),
    Column("tenant_id", String(64), index=True),
    Column("channel", String(32)),
    Column("target", SealedName("notifications.target")),
    Column("subject", String(300)),
    Column("status", String(20)),
    Column("created_at", String(32)),
    Column("sent_at", String(32)),
    Column("error", SealedText("notifications.error")),
    Column("ref_type", String(20)),
    Column("ref_id", String(48)),
)

breaches = Table(
    "breaches", metadata,
    Column("id", String(40), primary_key=True),
    Column("tenant_id", String(64), index=True),
    Column("incident_id", String(48)),
    Column("declared_by", SealedName("breaches.declared_by")),
    Column("declared_at", String(32)),
    Column("status", String(20)),
    Column("doc", SealedDoc("breaches.doc")),
)

reports = Table(
    "reports", metadata,
    Column("id", String(40), primary_key=True),
    Column("tenant_id", String(64), index=True),
    Column("framework", String(64)),
    Column("period_start", String(32)),
    Column("period_end", String(32)),
    Column("created_at", String(32)),
    Column("created_by", SealedName("reports.created_by")),
    Column("sha256", String(64)),
    Column("signature", String(200)),
    Column("attestations", SealedDoc("reports.attestations")),
    Column("content", SealedDoc("reports.content")),
)

kv = Table(
    "kv", metadata,
    Column("tenant_id", String(64), primary_key=True),
    Column("key", String(200), primary_key=True),
    Column("value", JSON),
    Column("updated_at", String(32)),
)

# Connections a tenant admin set up in the GUI: LLMs, SIEM inputs/outputs, webhooks. Credentials live
# only in ``secrets`` (AES-GCM under the tenant key) and are never returned by the API.
integrations = Table(
    "integrations", metadata,
    Column("id", String(40), primary_key=True),
    Column("tenant_id", String(64), nullable=False, index=True),
    Column("kind", String(48), nullable=False),
    Column("name", SealedText("integrations.name"), nullable=False),
    Column("enabled", Boolean, default=True),
    Column("config", SealedDoc("integrations.config"), nullable=False, default=dict),
    Column("secrets", Text),
    Column("created_by", SealedName("integrations.created_by")),
    Column("created_at", String(32)),
    Column("updated_at", String(32)),
    Column("last_test", SealedDoc("integrations.last_test")),
)

# Tenant-scoped Sigma rules ("attack patterns") written or imported in the GUI.
custom_rules = Table(
    "custom_rules", metadata,
    Column("id", String(40), primary_key=True),
    Column("tenant_id", String(64), nullable=False, index=True),
    Column("rule_id", String(200), nullable=False),
    Column("title", SealedText("custom_rules.title")),
    Column("kind", String(16)),
    Column("yaml", SealedText("custom_rules.yaml"), nullable=False),
    Column("status", String(16)),
    Column("sha256", String(64)),
    Column("version", Integer, default=1),
    Column("created_by", SealedName("custom_rules.created_by")),
    Column("created_at", String(32)),
    Column("updated_by", SealedName("custom_rules.updated_by")),
    Column("updated_at", String(32)),
    Column("last_test", JSON),
    UniqueConstraint("tenant_id", "rule_id", name="uq_custom_rule"),
)

# Every state change made through the API or approved from an assistant suggestion: who, what, why,
# and a snapshot of each touched object before and after, signed with the tenant key (rollback and
# forensics). Rows are never updated except to link a later rollback.
changes = Table(
    "changes", metadata,
    Column("seq", Integer, primary_key=True, autoincrement=True),
    Column("id", String(40), nullable=False, unique=True),
    Column("tenant_id", String(64), nullable=False, index=True),
    Column("ts", String(32)),
    Column("actor", SealedName("changes.actor")),
    Column("origin", String(16)),
    Column("action", String(64)),
    Column("params", SealedDoc("changes.params")),
    Column("summary", SealedName("changes.summary")),
    Column("suggestion_id", String(40)),
    Column("acknowledged", Boolean, default=False),
    Column("status", String(16)),
    Column("before", SealedDoc("changes.before")),
    Column("after", SealedDoc("changes.after")),
    Column("before_sha256", String(64)),
    Column("after_sha256", String(64)),
    Column("reason", SealedDoc("changes.reason")),
    Column("rollback_of", String(40)),
    Column("rolled_back_by", String(40)),
    Column("signature", String(200)),
)

assistant_messages = Table(
    "assistant_messages", metadata,
    Column("seq", Integer, primary_key=True, autoincrement=True),
    Column("tenant_id", String(64), nullable=False, index=True),
    Column("thread_id", String(40), nullable=False, index=True),
    Column("username", SealedName("assistant_messages.username")),
    Column("role", String(16)),
    Column("content", SealedDoc("assistant_messages.content")),
    Column("created_at", String(32)),
)

# Actions the assistant proposed. The client only ever sends a suggestion ID back, so the parameters
# that get applied are exactly the ones the user was shown.
suggestions = Table(
    "suggestions", metadata,
    Column("id", String(40), primary_key=True),
    Column("tenant_id", String(64), nullable=False, index=True),
    Column("thread_id", String(40)),
    Column("username", SealedName("suggestions.username")),
    Column("action", String(64)),
    Column("params", SealedDoc("suggestions.params")),
    Column("reason", SealedDoc("suggestions.reason")),
    Column("source", String(16)),
    Column("status", String(16)),
    Column("created_at", String(32)),
    Column("expires_at", String(32)),
    Column("change_id", String(40)),
)


def _retry_on_conflict(fn):  # noqa: ANN001, ANN202
    """Several ingest processes may create the same row at once (one entity first seen by two pods).
    The loser's transaction rolls back; retrying turns its INSERT into an UPDATE of the winner's row."""
    import functools
    import time

    from sqlalchemy.exc import IntegrityError, OperationalError

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        for attempt in range(5):
            try:
                return fn(*args, **kwargs)
            except (IntegrityError, OperationalError) as exc:
                # SQLite reports a write race in WAL mode as "database is locked" (stale snapshot)
                if attempt == 4 or (isinstance(exc, OperationalError) and "locked" not in str(exc).lower()):
                    raise
                time.sleep(0.02 * (attempt + 1))
    return wrapper


def _clip(v: Any, n: int) -> str | None:
    """Fit a value to a VARCHAR(n) column (PostgreSQL enforces lengths; SQLite does not).
    The full value always stays in the row's JSON document."""
    return None if v is None else str(v)[:n]


_EVENT_LIMITS = {"source_id": 128, "source_type": 64, "category": 64, "action": 128, "host": 255,
                 "user_name": 255, "src_ip": 64, "dst_ip": 64}


def _now() -> str:
    return to_iso(utcnow())


class Store:
    """Thin repository over SQLAlchemy Core. Thread-safe; one instance per process."""

    def __init__(self, url: str, *, echo: bool = False, keys: Any = None) -> None:
        kw: dict[str, Any] = {"echo": echo, "future": True, "json_serializer": dumps}
        if url.startswith("sqlite"):
            kw["connect_args"] = {"check_same_thread": False, "timeout": 30}
            path = url.split("///", 1)[-1]
            if path and path != ":memory:":
                Path(path).parent.mkdir(parents=True, exist_ok=True)
        else:
            kw["pool_pre_ping"] = True       # after a restart of the database server, the old connections are dead
        self.url = url
        self.engine: Engine = create_engine(url, **kw)
        if url.startswith("sqlite"):
            @event.listens_for(self.engine, "connect")
            def _pragma(dbapi_conn, _rec):  # noqa: ANN001
                cur = dbapi_conn.cursor()
                cur.execute("PRAGMA journal_mode=WAL")
                cur.execute("PRAGMA synchronous=NORMAL")
                cur.close()
        self.vault = None
        if keys is not None:
            from ..security.vault import Vault
            self.vault = Vault(keys)
            setattr(self.engine.dialect, VAULT, self.vault)
        self._ddl(lambda: metadata.create_all(self.engine))
        self._add_column(accounts.c.temp_password_until)
        if self.vault is not None:
            from .upgrade import encrypt_existing
            encrypt_existing(self)
        self._seat_existing_admins()
        for ix in audit_log.indexes:          # stores created before an index existed get it now
            self._ddl(lambda ix=ix: ix.create(self.engine, checkfirst=True))
        self._audit_lock = threading.Lock()

    def close(self) -> None:
        self.engine.dispose()

    def _ddl(self, make: Callable[[], None]) -> None:
        """SQLAlchemy looks first and creates then, so when several servers start on one database, all but one can
        fail with "already exists". Looking again then finds what the other one made."""
        for attempt in range(20):
            try:
                return make()
            except (OperationalError, ProgrammingError, IntegrityError):
                if attempt == 19:
                    raise
                time.sleep(random.uniform(0.02, 0.1))

    def _add_column(self, col: Any) -> None:
        """``create_all`` creates tables, not columns. Safe when several processes start at once."""
        def there() -> bool:
            return any(c["name"] == col.name for c in inspect(self.engine).get_columns(col.table.name))
        if there():
            return
        try:
            with self.engine.begin() as c:
                c.execute(text(f'ALTER TABLE {col.table.name} ADD COLUMN {col.name} '
                               f'{col.type.compile(self.engine.dialect)}'))
        except (OperationalError, ProgrammingError):
            if not there():
                raise

    # ----------------------------------------------------------- administrators
    def _active_admins(self, c: Any, tenant_id: str) -> list[str]:
        """Oldest first."""
        rows = c.execute(select(accounts.c.id, accounts.c.roles).where(and_(
            accounts.c.tenant_id == tenant_id, accounts.c.status == "active", accounts.c.disabled.isnot(True)))
            .order_by(accounts.c.created_at, accounts.c.id)).all()
        return [r[0] for r in rows if is_admin(r[1] or [])]

    def _take_seat(self, c: Any, tenant_id: str, user_id: str) -> bool:
        ins = pg_insert if self.engine.dialect.name == "postgresql" else sqlite_insert
        mine = select(admin_seats.c.seat).where(admin_seats.c.user_id == user_id)
        for seat in range(1, ADMIN_SEATS + 1):
            if c.execute(mine).first():
                return True
            c.execute(ins(admin_seats).values(tenant_id=tenant_id, seat=seat, user_id=user_id)
                      .on_conflict_do_nothing())
        return c.execute(mine).first() is not None

    def _change_admin(self, c: Any, tenant_id: str, user_id: str, wanted: bool, strict: bool = True) -> None:
        """Runs inside the transaction that changes the account, after the account was written."""
        if wanted:
            if not self._take_seat(c, tenant_id, user_id) and strict:
                raise AdminLimitError(f"there are already {ADMIN_SEATS} administrators, which is the maximum: give one "
                                      "of them another role, or disable the account, first")
            return
        if not self._active_admins(c, tenant_id):
            raise AdminLimitError("this is the last administrator: make somebody else administrator first")
        c.execute(delete(admin_seats).where(admin_seats.c.user_id == user_id))
        self._seat_waiting(c, tenant_id)

    def _lock_seats(self, c: Any, tenant_id: str) -> None:
        """Two administrators must not be able to remove each other at the same moment. An update that changes
        nothing locks the rows on PostgreSQL and takes the write lock on SQLite; whoever waits then sees the result."""
        c.execute(update(admin_seats).where(admin_seats.c.tenant_id == tenant_id).values(seat=admin_seats.c.seat))

    def _seat_waiting(self, c: Any, tenant_id: str) -> None:
        for uid in self._active_admins(c, tenant_id):
            if not self._take_seat(c, tenant_id, uid):
                break

    def _seat_existing_admins(self) -> None:
        """Databases from before the limit: the two oldest administrators get the seats. Others keep working, but
        nobody can be added until there is a free seat."""
        with self.engine.begin() as c:
            rows = c.execute(select(accounts.c.tenant_id, accounts.c.roles).where(and_(
                accounts.c.status == "active", accounts.c.disabled.isnot(True),
                accounts.c.id.not_in(select(admin_seats.c.user_id))))).all()
            for tenant in sorted({r[0] for r in rows if is_admin(r[1] or [])}):
                self._seat_waiting(c, tenant)

    # ------------------------------------------------------------- custom roles
    def get_custom_role(self, tenant_id: str, name: str) -> dict | None:
        with self.engine.connect() as c:
            r = c.execute(select(custom_roles).where(and_(custom_roles.c.tenant_id == tenant_id,
                                                          custom_roles.c.name == name))).mappings().first()
        return dict(r) if r else None

    def list_custom_roles(self, tenant_id: str) -> list[dict]:
        with self.engine.connect() as c:
            return [dict(r) for r in c.execute(select(custom_roles).where(custom_roles.c.tenant_id == tenant_id)
                                               .order_by(custom_roles.c.created_at, custom_roles.c.name)).mappings()]

    def add_custom_role(self, row: dict) -> None:
        """Raises ``IntegrityError`` if the name is taken."""
        with self.engine.begin() as c:
            c.execute(insert(custom_roles).values(**row, created_at=_now(), updated_at=_now()))

    def update_custom_role(self, tenant_id: str, name: str, **values: Any) -> int:
        with self.engine.begin() as c:
            return c.execute(update(custom_roles).where(and_(
                custom_roles.c.tenant_id == tenant_id, custom_roles.c.name == name))
                .values(**values, updated_at=_now())).rowcount

    def role_users(self, tenant_id: str) -> dict[str, int]:
        """How many accounts and valid API tokens hold each role. Disabled accounts count: they can be enabled."""
        out: dict[str, int] = {}
        with self.engine.connect() as c:
            for q in (select(accounts.c.roles).where(accounts.c.tenant_id == tenant_id),
                      select(api_tokens.c.roles).where(and_(api_tokens.c.tenant_id == tenant_id,
                                                            api_tokens.c.revoked.isnot(True)))):
                for (roles,) in c.execute(q):
                    for r in set(roles or []):
                        out[r] = out.get(r, 0) + 1
        return out

    def delete_custom_role(self, tenant_id: str, name: str) -> int:
        with self.engine.begin() as c:
            return c.execute(delete(custom_roles).where(and_(custom_roles.c.tenant_id == tenant_id,
                                                             custom_roles.c.name == name))).rowcount

    # ------------------------------------------------------------------ tenants
    def create_tenant(self, tenant_id: str, name: str, settings: dict | None = None) -> dict:
        row = {"id": tenant_id, "name": name, "status": "active", "settings": settings or {}, "created_at": _now()}
        with self.engine.begin() as c:
            c.execute(insert(tenants).values(**row))
        return row

    def get_tenant(self, tenant_id: str) -> dict | None:
        with self.engine.connect() as c:
            r = c.execute(select(tenants).where(tenants.c.id == tenant_id)).mappings().first()
        return dict(r) if r else None

    def list_tenants(self) -> list[dict]:
        with self.engine.connect() as c:
            return [dict(r) for r in c.execute(select(tenants).order_by(tenants.c.id)).mappings()]

    def update_tenant(self, tenant_id: str, **values: Any) -> None:
        with self.engine.begin() as c:
            c.execute(update(tenants).where(tenants.c.id == tenant_id).values(**values))

    # ----------------------------------------------------------------- accounts
    _SECRET_FIELDS = ("username", "email", "password_hash", "mfa_secret")

    def _need_vault(self) -> Any:
        if self.vault is None:
            raise RuntimeError("accounts are encrypted: open the store with keys")
        return self.vault

    def _open_account(self, row: Any) -> dict:
        v, r = self._need_vault(), dict(row)
        dek = v.open_key(r["tenant_id"], r["id"], r.pop("key"))
        for f in self._SECRET_FIELDS:
            r[f] = v.open_field(dek, r["tenant_id"], r["id"], f, r[f])
        r.pop("name_index")
        r.pop("email_index")
        return r

    def create_user(self, *, tenant_id: str, username: str, password_hash: str | None, roles: list[str],
                    email: str | None = None, status: str = "active", **more: Any) -> dict:
        """Raises ``IntegrityError`` if the organisation already has this username, in any spelling, and
        ``AdminLimitError`` for a third administrator (``over_limit=True`` is for upgrades of old databases)."""
        over_limit = more.pop("over_limit", False)
        v = self._need_vault()
        uid = more.pop("id", None) or random_id("usr-")
        dek, wrapped = v.new_key(tenant_id, uid)
        plain = {"username": username, "email": email or None, "password_hash": password_hash,
                 "mfa_secret": more.pop("mfa_secret", None)}
        name_index = more.pop("name_index", None) or v.index("username", tenant_id, username)
        row = {"id": uid, "tenant_id": tenant_id, "status": status, "roles": roles, "mfa_enabled": False,
               "disabled": False, "failed_attempts": 0, "created_at": _now(), **more}
        sealed = {f: v.seal_field(dek, tenant_id, uid, f, plain[f]) for f in self._SECRET_FIELDS}
        with self.engine.begin() as c:
            c.execute(insert(accounts).values(**row, **sealed, key=wrapped, name_index=name_index,
                                              email_index=v.index("email", tenant_id, email) if email else None))
            if status == "active" and is_admin(roles) and not row["disabled"]:
                self._change_admin(c, tenant_id, uid, True, strict=not over_limit)
        return {**row, **plain}

    def get_user(self, user_id: str) -> dict | None:
        with self.engine.connect() as c:
            r = c.execute(select(accounts).where(accounts.c.id == user_id)).mappings().first()
        return self._open_account(r) if r else None

    def find_user(self, tenant_id: str, username: str) -> dict | None:
        """By name, ignoring case. Two old accounts that differ only in case are told apart by the exact name."""
        v = self._need_vault()
        exact = v.index("username", tenant_id, username, exact=True)
        with self.engine.connect() as c:
            rows = c.execute(select(accounts).where(and_(accounts.c.tenant_id == tenant_id, accounts.c.name_index.in_(
                [exact, v.index("username", tenant_id, username)])))).mappings().all()
        rows = sorted(rows, key=lambda r: r["name_index"] != exact)
        return self._open_account(rows[0]) if rows else None

    def email_in_use(self, tenant_id: str, email: str) -> bool:
        idx = self._need_vault().index("email", tenant_id, email)
        with self.engine.connect() as c:
            return c.execute(select(accounts.c.id).where(and_(accounts.c.tenant_id == tenant_id,
                                                              accounts.c.email_index == idx))).first() is not None

    def list_users(self, tenant_id: str, status: str = "active") -> list[dict]:
        with self.engine.connect() as c:
            rows = c.execute(select(accounts).where(and_(accounts.c.tenant_id == tenant_id,
                                                         accounts.c.status == status))).mappings().all()
        return sorted((self._open_account(r) for r in rows), key=lambda u: u["username"])

    def count_accounts(self, tenant_id: str | None = None, status: str = "active") -> int:
        q = select(func.count()).select_from(accounts).where(accounts.c.status == status)
        if tenant_id is not None:
            q = q.where(accounts.c.tenant_id == tenant_id)
        with self.engine.connect() as c:
            return int(c.execute(q).scalar() or 0)

    def update_user(self, user_id: str, **values: Any) -> None:
        if {"roles", "disabled", "status"} & set(values):
            raise ValueError("use change_access for roles and disabled")
        secret = {k: values.pop(k) for k in self._SECRET_FIELDS if k in values}
        with self.engine.begin() as c:
            if secret:
                v = self._need_vault()
                r = c.execute(select(accounts.c.tenant_id, accounts.c.key).where(accounts.c.id == user_id)).first()
                if r is None:
                    return
                dek = v.open_key(r[0], user_id, r[1])
                values.update({f: v.seal_field(dek, r[0], user_id, f, x) for f, x in secret.items()})
                if secret.get("username"):
                    values["name_index"] = v.index("username", r[0], secret["username"])
                if "email" in secret:
                    values["email_index"] = v.index("email", r[0], secret["email"]) if secret["email"] else None
            if values:
                c.execute(update(accounts).where(accounts.c.id == user_id).values(**values))

    def change_access(self, tenant_id: str, user_id: str, *, roles: list[str] | None = None,
                      disabled: bool | None = None) -> bool:
        """The only way to change an account's roles or to switch it on or off, because both can add or remove an
        administrator. Raises ``AdminLimitError`` and changes nothing if that would break the limit."""
        values = {k: v for k, v in (("roles", roles), ("disabled", disabled)) if v is not None}
        me = and_(accounts.c.id == user_id, accounts.c.tenant_id == tenant_id, accounts.c.status == "active")
        with self.engine.begin() as c:
            self._lock_seats(c, tenant_id)
            before = c.execute(select(accounts.c.roles, accounts.c.disabled).where(me)).first()
            if before is None or not values:
                return before is not None
            c.execute(update(accounts).where(me).values(**values))
            was = is_admin(before.roles or []) and not before.disabled
            now = is_admin(values.get("roles", before.roles) or []) and not values.get("disabled", before.disabled)
            if was != now:
                self._change_admin(c, tenant_id, user_id, now)
        return True

    def approve_signup(self, tenant_id: str, user_id: str, roles: list[str]) -> int:
        """Compare-and-set, so a request is approved or rejected once."""
        with self.engine.begin() as c:
            n = c.execute(update(accounts).where(and_(
                accounts.c.id == user_id, accounts.c.tenant_id == tenant_id, accounts.c.status == "pending"))
                .values(status="active", roles=roles, failed_attempts=0, locked_until=None)).rowcount
            if n and is_admin(roles):
                self._change_admin(c, tenant_id, user_id, True)
            return n

    def delete_signup(self, tenant_id: str, user_id: str) -> int:
        with self.engine.begin() as c:
            return c.execute(delete(accounts).where(and_(
                accounts.c.id == user_id, accounts.c.tenant_id == tenant_id, accounts.c.status == "pending"))).rowcount

    def purge_signups(self, before: str) -> int:
        with self.engine.begin() as c:
            return c.execute(delete(accounts).where(and_(accounts.c.status == "pending",
                                                         accounts.c.created_at < before))).rowcount

    # ------------------------------------------------------------------- tokens
    def create_token(self, *, tenant_id: str, name: str, token_hash: str, roles: list[str], created_by: str,
                     expires_at: str | None) -> dict:
        row = {"id": random_id("tok-"), "tenant_id": tenant_id, "name": name, "token_hash": token_hash,
               "roles": roles, "created_by": created_by, "created_at": _now(), "expires_at": expires_at,
               "revoked": False}
        with self.engine.begin() as c:
            c.execute(insert(api_tokens).values(**row))
        return row

    def find_token(self, token_hash: str) -> dict | None:
        with self.engine.connect() as c:
            r = c.execute(select(api_tokens).where(api_tokens.c.token_hash == token_hash)).mappings().first()
        return dict(r) if r else None

    def list_tokens(self, tenant_id: str) -> list[dict]:
        with self.engine.connect() as c:
            rows = c.execute(select(api_tokens).where(api_tokens.c.tenant_id == tenant_id))
            return [{k: v for k, v in dict(r).items() if k != "token_hash"} for r in rows.mappings()]

    def update_token(self, token_id: str, tenant_id: str, **values: Any) -> int:
        with self.engine.begin() as c:
            res = c.execute(update(api_tokens).where(and_(api_tokens.c.id == token_id,
                                                          api_tokens.c.tenant_id == tenant_id)).values(**values))
            return res.rowcount

    # ----------------------------------------------------------------- sessions
    def create_session(self, row: dict) -> None:
        with self.engine.begin() as c:
            c.execute(insert(sessions).values(**row))

    def get_session(self, session_hash: str) -> dict | None:
        with self.engine.connect() as c:
            r = c.execute(select(sessions).where(sessions.c.id == session_hash)).mappings().first()
        return dict(r) if r else None

    def update_session(self, session_hash: str, **values: Any) -> None:
        with self.engine.begin() as c:
            c.execute(update(sessions).where(sessions.c.id == session_hash).values(**values))

    def revoke_user_sessions(self, user_id: str) -> None:
        with self.engine.begin() as c:
            c.execute(update(sessions).where(sessions.c.user_id == user_id).values(revoked=True))

    # ------------------------------------------------------------------- events
    @_retry_on_conflict
    def insert_events(self, rows: list[dict]) -> int:
        """Insert events, ignoring ones already stored (idempotent replays)."""
        if not rows:
            return 0
        inserted = 0
        with self.engine.begin() as c:
            ids_by_tenant: dict[str, list[str]] = {}
            for r in rows:
                ids_by_tenant.setdefault(r["tenant_id"], []).append(r["id"])
            existing: set[tuple[str, str]] = set()
            for tenant, ids in ids_by_tenant.items():
                for i in range(0, len(ids), 500):
                    chunk = ids[i:i + 500]
                    for (eid,) in c.execute(select(events.c.id).where(and_(events.c.tenant_id == tenant,
                                                                           events.c.id.in_(chunk)))):
                        existing.add((tenant, eid))
            fresh, seen = [], set()
            for r in rows:
                key = (r["tenant_id"], r["id"])
                if key in existing or key in seen:
                    continue
                seen.add(key)
                fresh.append(r)
            if fresh:
                c.execute(insert(events), [{**r, **{k: _clip(r.get(k), n) for k, n in _EVENT_LIMITS.items() if k in r}}
                                           for r in fresh])
                inserted = len(fresh)
        return inserted

    def get_events(self, tenant_id: str, ids: Iterable[str]) -> list[dict]:
        ids = list(ids)
        out: list[dict] = []
        with self.engine.connect() as c:
            for i in range(0, len(ids), 500):
                rows = c.execute(select(events).where(and_(events.c.tenant_id == tenant_id,
                                                           events.c.id.in_(ids[i:i + 500]))))
                out.extend(dict(r) for r in rows.mappings())
        order = {eid: n for n, eid in enumerate(ids)}
        out.sort(key=lambda r: order.get(r["id"], 0))
        return out

    def search_events(self, tenant_id: str, *, host: str | None = None, user: str | None = None,
                      ip: str | None = None, action: str | None = None, start: str | None = None,
                      end: str | None = None, limit: int = 200) -> list[dict]:
        q = select(events).where(events.c.tenant_id == tenant_id)
        if host:
            q = q.where(events.c.host == host)
        if user:
            q = q.where(events.c.user_name == user)
        if ip:
            q = q.where(or_(events.c.src_ip == ip, events.c.dst_ip == ip))
        if action:
            q = q.where(events.c.action == action)
        if start:
            q = q.where(events.c.ts >= start)
        if end:
            q = q.where(events.c.ts <= end)
        q = q.order_by(events.c.ts.desc()).limit(min(limit, 5000))
        with self.engine.connect() as c:
            return [dict(r) for r in c.execute(q).mappings()]

    def pin_events(self, tenant_id: str, ids: Iterable[str]) -> None:
        ids = list(ids)
        with self.engine.begin() as c:
            for i in range(0, len(ids), 500):
                c.execute(update(events).where(and_(events.c.tenant_id == tenant_id,
                                                    events.c.id.in_(ids[i:i + 500]))).values(pinned=True))

    def purge_events(self, tenant_id: str, before: str, *, keep_pinned: bool = True) -> int:
        cond = and_(events.c.tenant_id == tenant_id, events.c.ts < before)
        if keep_pinned:
            cond = and_(cond, or_(events.c.pinned.is_(False), events.c.pinned.is_(None)))
        with self.engine.begin() as c:
            return c.execute(delete(events).where(cond)).rowcount

    def count_events(self, tenant_id: str, start: str | None = None, end: str | None = None) -> int:
        q = select(func.count()).select_from(events).where(events.c.tenant_id == tenant_id)
        if start:
            q = q.where(events.c.ts >= start)
        if end:
            q = q.where(events.c.ts <= end)
        with self.engine.connect() as c:
            return int(c.execute(q).scalar() or 0)

    def oldest_event_ts(self, tenant_id: str) -> str | None:
        with self.engine.connect() as c:
            return c.execute(select(func.min(events.c.ts)).where(events.c.tenant_id == tenant_id)).scalar()

    # --------------------------------------------------------------- detections
    @staticmethod
    def _det_row(d: Detection) -> dict:
        doc = d.to_dict()
        text = " ".join([d.title or "", d.entity_value or "", " ".join(d.techniques), " ".join(d.rule_ids),
                         " ".join(d.labels)]).lower()
        return {"id": d.id, "tenant_id": d.tenant, "created_at": d.created_at, "updated_at": d.updated_at,
                "first_seen": d.first_seen, "last_seen": d.last_seen, "entity_type": d.entity_type,
                "entity_value": _clip(d.entity_value, 255), "family": _clip(d.family, 32), "score": d.score,
                "severity": d.severity,
                "title": d.title[:300], "status": d.status, "incident_id": d.incident_id, "verdict": d.verdict,
                "search_text": text, "doc": json.loads(dumps(doc))}

    @_retry_on_conflict
    def upsert_detection(self, d: Detection) -> None:
        row = self._det_row(d)
        with self.engine.begin() as c:
            exists = c.execute(select(detections.c.id).where(detections.c.id == d.id)).first()
            if exists:
                c.execute(update(detections).where(detections.c.id == d.id).values(**row))
            else:
                c.execute(insert(detections).values(**row))

    def get_detection(self, tenant_id: str, det_id: str) -> Detection | None:
        with self.engine.connect() as c:
            r = c.execute(select(detections.c.doc).where(and_(detections.c.id == det_id,
                                                              detections.c.tenant_id == tenant_id))).first()
        return Detection.from_dict(r[0]) if r else None

    def get_detections(self, tenant_id: str, ids: Iterable[str]) -> list[Detection]:
        ids = list(ids)
        out = []
        with self.engine.connect() as c:
            for i in range(0, len(ids), 500):
                rows = c.execute(select(detections.c.doc).where(and_(detections.c.tenant_id == tenant_id,
                                                                     detections.c.id.in_(ids[i:i + 500]))))
                out.extend(Detection.from_dict(r[0]) for r in rows)
        return out

    def list_detections(self, tenant_id: str, *, status: str | None = None, min_score: int | None = None,
                        severity: str | None = None, q: str | None = None, incident_id: str | None = None,
                        since: str | None = None, limit: int = 100, offset: int = 0) -> list[Detection]:
        query = select(detections.c.doc).where(detections.c.tenant_id == tenant_id)
        if status:
            query = query.where(detections.c.status == status)
        if min_score is not None:
            query = query.where(detections.c.score >= min_score)
        if severity:
            query = query.where(detections.c.severity == severity)
        if incident_id:
            query = query.where(detections.c.incident_id == incident_id)
        if since:
            query = query.where(detections.c.last_seen >= since)
        if q:
            query = query.where(detections.c.search_text.like(f"%{q.lower()}%"))
        query = query.order_by(detections.c.score.desc(), detections.c.last_seen.desc()).limit(
            min(limit, 1000)).offset(offset)
        with self.engine.connect() as c:
            return [Detection.from_dict(r[0]) for r in c.execute(query)]

    def find_open_detections(self, tenant_id: str, entity_type: str, entity_value: str, since: str,
                             limit: int = 20) -> list[Detection]:
        """Open detections for one entity seen since ``since`` (newest first)."""
        q = (select(detections.c.doc)
             .where(and_(detections.c.tenant_id == tenant_id, detections.c.entity_type == entity_type,
                         detections.c.entity_value == _clip(entity_value, 255), detections.c.status == "open",
                         detections.c.last_seen >= since))
             .order_by(detections.c.last_seen.desc()).limit(limit))
        with self.engine.connect() as c:
            return [Detection.from_dict(r[0]) for r in c.execute(q)]

    def detections_between(self, tenant_id: str, start: str, end: str) -> list[Detection]:
        q = select(detections.c.doc).where(and_(detections.c.tenant_id == tenant_id,
                                                detections.c.first_seen >= start, detections.c.first_seen <= end))
        with self.engine.connect() as c:
            return [Detection.from_dict(r[0]) for r in c.execute(q)]

    # ---------------------------------------------------------------- incidents
    @staticmethod
    def _inc_row(i: Incident) -> dict:
        ents = " ".join(v for vals in i.entities.values() for v in vals)
        text = " ".join([i.title or "", ents, " ".join(i.techniques), i.summary or ""]).lower()[:8000]
        return {"id": i.id, "tenant_id": i.tenant, "created_at": i.created_at, "updated_at": i.updated_at,
                "first_seen": i.first_seen, "last_seen": i.last_seen, "status": i.status, "score": i.score,
                "severity": i.severity, "title": i.title[:300], "verdict": i.verdict, "assignee": i.assignee,
                "search_text": text, "doc": json.loads(dumps(i.to_dict()))}

    @_retry_on_conflict
    def upsert_incident(self, inc: Incident) -> None:
        row = self._inc_row(inc)
        with self.engine.begin() as c:
            exists = c.execute(select(incidents.c.id).where(incidents.c.id == inc.id)).first()
            if exists:
                c.execute(update(incidents).where(incidents.c.id == inc.id).values(**row))
            else:
                c.execute(insert(incidents).values(**row))
            index_src = inc.core_entities or inc.entities
            keys = [f"{t}:{str(v).lower()}" for t, vals in index_src.items() for v in vals]
            c.execute(delete(incident_entities).where(and_(incident_entities.c.tenant_id == inc.tenant,
                                                           incident_entities.c.incident_id == inc.id)))
            if keys and inc.status == "open":
                c.execute(insert(incident_entities), [
                    {"tenant_id": inc.tenant, "entity": k[:300], "incident_id": inc.id, "last_seen": inc.last_seen}
                    for k in dict.fromkeys(keys)])

    def get_incident(self, tenant_id: str, inc_id: str) -> Incident | None:
        with self.engine.connect() as c:
            r = c.execute(select(incidents.c.doc).where(and_(incidents.c.id == inc_id,
                                                             incidents.c.tenant_id == tenant_id))).first()
        return Incident.from_dict(r[0]) if r else None

    def find_open_incidents(self, tenant_id: str, entity_keys: Iterable[str], since: str) -> list[Incident]:
        keys = [k[:300] for k in entity_keys]
        if not keys:
            return []
        with self.engine.connect() as c:
            ids = {r[0] for r in c.execute(select(incident_entities.c.incident_id).where(and_(
                incident_entities.c.tenant_id == tenant_id, incident_entities.c.entity.in_(keys),
                incident_entities.c.last_seen >= since)))}
            if not ids:
                return []
            rows = c.execute(select(incidents.c.doc).where(and_(incidents.c.tenant_id == tenant_id,
                                                                incidents.c.id.in_(list(ids)),
                                                                incidents.c.status == "open")))
            return [Incident.from_dict(r[0]) for r in rows]

    def list_incidents(self, tenant_id: str, *, status: str | None = "open", min_score: int | None = None,
                       severity: str | None = None, q: str | None = None, limit: int = 100,
                       offset: int = 0) -> list[Incident]:
        query = select(incidents.c.doc).where(incidents.c.tenant_id == tenant_id)
        if status:
            query = query.where(incidents.c.status == status)
        if min_score is not None:
            query = query.where(incidents.c.score >= min_score)
        if severity:
            query = query.where(incidents.c.severity == severity)
        if q:
            query = query.where(incidents.c.search_text.like(f"%{q.lower()}%"))
        query = query.order_by(incidents.c.score.desc(), incidents.c.last_seen.desc()).limit(
            min(limit, 1000)).offset(offset)
        with self.engine.connect() as c:
            return [Incident.from_dict(r[0]) for r in c.execute(query)]

    def overview(self, tenant_id: str, username: str, days: int) -> dict[str, Any]:
        """Counts for the first page. Replayed or historical data ends at its newest alert instead of today."""
        mine, inc, det = incidents.c.tenant_id == tenant_id, incidents.c, detections.c
        with self.engine.connect() as c:
            by_sev = {sev: n for sev, n in c.execute(select(inc.severity, func.count()).where(
                mine, inc.status == "open").group_by(inc.severity))}
            unassigned = c.execute(select(func.count()).select_from(incidents).where(
                mine, inc.status == "open", or_(inc.assignee.is_(None), inc.assignee == ""))).scalar_one()
            assigned = c.execute(select(func.count()).select_from(incidents).where(
                mine, inc.status == "open", inc.assignee == username)).scalar_one()
            newest = c.execute(select(func.max(det.last_seen)).where(det.tenant_id == tenant_id)).scalar_one()
            today = utcnow().date()
            end = min(today, datetime.fromisoformat(newest[:10]).date()) if newest else today
            if (today - end).days < days:
                end = today
            first = end - timedelta(days=days - 1)
            day = func.substr(det.last_seen, 1, 10)
            rows = c.execute(select(day, det.severity, func.count()).where(
                det.tenant_id == tenant_id, det.last_seen >= first.isoformat(),
                det.last_seen < (end + timedelta(days=1)).isoformat()).group_by(day, det.severity)).all()
        series = {(first + timedelta(days=i)).isoformat(): dict.fromkeys(SEVERITIES, 0) for i in range(days)}
        for d, sev, n in rows:
            if d in series and sev in SEVERITIES:
                series[d][sev] += n
        return {"open": {s: by_sev.get(s, 0) for s in SEVERITIES}, "open_total": sum(by_sev.values()),
                "unassigned": unassigned, "assigned_to_me": assigned, "historical": end != today,
                "alerts_by_day": [{"day": d, **v} for d, v in series.items()]}

    def open_techniques(self, tenant_id: str) -> list[tuple[str, int]]:
        """ATT&CK techniques in open incidents, most frequent first."""
        out: dict[str, int] = {}
        for i in self.list_incidents(tenant_id, status="open", limit=500):
            for t in set(i.techniques):
                out[t] = out.get(t, 0) + 1
        return sorted(out.items(), key=lambda x: (-x[1], x[0]))

    def incidents_between(self, tenant_id: str, start: str, end: str) -> list[Incident]:
        q = select(incidents.c.doc).where(and_(incidents.c.tenant_id == tenant_id,
                                               incidents.c.first_seen >= start, incidents.c.first_seen <= end))
        with self.engine.connect() as c:
            return [Incident.from_dict(r[0]) for r in c.execute(q)]

    # ----------------------------------------------------------------- verdicts
    def add_verdict(self, *, tenant_id: str, detection_id: str | None, incident_id: str | None, analyst: str,
                    label: str, comment: str | None) -> dict:
        row = {"id": random_id("vrd-"), "tenant_id": tenant_id, "detection_id": detection_id,
               "incident_id": incident_id, "analyst": analyst, "label": label, "comment": comment,
               "created_at": _now()}
        with self.engine.begin() as c:
            c.execute(insert(verdicts).values(**row))
        return row

    def list_verdicts(self, tenant_id: str, since: str | None = None) -> list[dict]:
        q = select(verdicts).where(verdicts.c.tenant_id == tenant_id)
        if since:
            q = q.where(verdicts.c.created_at >= since)
        with self.engine.connect() as c:
            return [dict(r) for r in c.execute(q.order_by(verdicts.c.created_at)).mappings()]

    # ------------------------------------------------------------- suppressions
    def add_suppression(self, *, tenant_id: str, entity_type: str | None, entity_value: str | None,
                        technique: str | None, rule_id: str | None, reason: str, created_by: str,
                        expires_at: str) -> dict:
        row = {"id": random_id("sup-"), "tenant_id": tenant_id, "entity_type": entity_type,
               "entity_value": entity_value, "technique": technique, "rule_id": rule_id, "reason": reason,
               "created_by": created_by, "created_at": _now(), "expires_at": expires_at}
        with self.engine.begin() as c:
            c.execute(insert(suppressions).values(**row))
        return row

    def active_suppressions(self, tenant_id: str, now: str | None = None) -> list[dict]:
        now = now or _now()
        with self.engine.connect() as c:
            rows = c.execute(select(suppressions).where(and_(suppressions.c.tenant_id == tenant_id,
                                                             suppressions.c.expires_at > now)))
            return [dict(r) for r in rows.mappings()]

    def delete_suppression(self, tenant_id: str, sup_id: str) -> int:
        with self.engine.begin() as c:
            return c.execute(delete(suppressions).where(and_(suppressions.c.id == sup_id,
                                                             suppressions.c.tenant_id == tenant_id))).rowcount

    def entity_keys(self, tenant_id: str, etype: str, limit: int = 200_000) -> list[str]:
        with self.engine.connect() as c:
            return list(c.execute(select(entities.c.key).where(and_(
                entities.c.tenant_id == tenant_id, entities.c.type == etype))
                .order_by(entities.c.last_seen.desc()).limit(limit)).scalars())

    def user_identities(self, tenant_id: str, limit: int = 200_000) -> set[str]:
        """Every user name ALA knows for a tenant (seen in logs, or named in a suppression), casefolded: the names
        that must not reach masked roles in free text."""
        with self.engine.connect() as c:
            rows = c.execute(select(entities.c.value).where(and_(
                entities.c.tenant_id == tenant_id, entities.c.type == "user"))
                .order_by(entities.c.last_seen.desc()).limit(limit)).scalars().all()
            sups = c.execute(select(suppressions.c.entity_value).where(and_(
                suppressions.c.tenant_id == tenant_id, suppressions.c.entity_type == "user"))).scalars().all()
            # suppressions that were removed since: their change record still names the user
            old = c.execute(select(changes.c.params).where(and_(
                changes.c.tenant_id == tenant_id, changes.c.action == "suppression.add"))).scalars().all()
        gone = [(p or {}).get("entity_value") for p in old if (p or {}).get("entity_type") == "user"]
        return {str(v).casefold() for v in (*rows, *sups, *gone) if v}

    # ------------------------------------------------------------ graph storage
    @_retry_on_conflict
    def upsert_entities(self, tenant_id: str, rows: list[dict]) -> None:
        """Bulk merge: one SELECT per 500 keys, then executemany UPDATE/INSERT."""
        if not rows:
            return
        with self.engine.begin() as c:
            keys = [r["key"][:300] for r in rows]
            existing: dict[str, Any] = {}
            for i in range(0, len(keys), 500):
                for row in c.execute(select(entities.c.key, entities.c.count, entities.c.first_seen,
                                            entities.c.attrs, entities.c.risk).where(and_(
                                                entities.c.tenant_id == tenant_id,
                                                entities.c.key.in_(keys[i:i + 500])))):
                    existing[row[0]] = row
            ins, upd = [], []
            for r in rows:
                key = r["key"][:300]
                cur = existing.get(key)
                if cur is not None:
                    attrs = dict(cur[3] or {})
                    attrs.update(r.get("attrs") or {})
                    risk = max(int(r.get("risk", 0)), int(cur[4] or 0)) if r.get("risk_mode") == "max" \
                        else int(r.get("risk", cur[4] or 0))
                    upd.append({"b_tenant": tenant_id, "b_key": key, "last_seen": max(r["last_seen"], cur[2] or ""),
                                "count": (cur[1] or 0) + r.get("count", 1), "attrs": attrs, "risk": risk})
                else:
                    ins.append({"tenant_id": tenant_id, "key": key, "type": r["type"], "value": str(r["value"])[:255],
                                "first_seen": r.get("first_seen", r["last_seen"]), "last_seen": r["last_seen"],
                                "count": r.get("count", 1), "risk": int(r.get("risk", 0)), "attrs": r.get("attrs") or {}})
            if ins:
                c.execute(insert(entities), ins)
            if upd:
                from sqlalchemy import bindparam
                c.execute(update(entities).where(and_(entities.c.tenant_id == bindparam("b_tenant"),
                                                      entities.c.key == bindparam("b_key")))
                          .values(last_seen=bindparam("last_seen"), count=bindparam("count"),
                                  attrs=bindparam("attrs"), risk=bindparam("risk")), upd)

    @_retry_on_conflict
    def upsert_edges(self, tenant_id: str, rows: list[dict]) -> None:
        if not rows:
            return
        from sqlalchemy import bindparam
        with self.engine.begin() as c:
            ids = [(r["src"][:300], r["dst"][:300], r["relation"]) for r in rows]
            existing: dict[tuple, Any] = {}
            for i in range(0, len(ids), 300):
                chunk = ids[i:i + 300]
                srcs = list({s for s, _, _ in chunk})
                for row in c.execute(select(edges.c.src, edges.c.dst, edges.c.relation, edges.c.count, edges.c.attrs)
                                     .where(and_(edges.c.tenant_id == tenant_id, edges.c.src.in_(srcs)))):
                    existing[(row[0], row[1], row[2])] = row
            ins, upd = [], []
            for r, key in zip(rows, ids):
                cur = existing.get(key)
                if cur is not None:
                    attrs = dict(cur[4] or {})
                    for k, v in (r.get("attrs") or {}).items():
                        if isinstance(v, (int, float)) and isinstance(attrs.get(k), (int, float)) \
                                and k.endswith(("bytes", "_count")):
                            attrs[k] = attrs[k] + v
                        elif k == "ports" and isinstance(v, list):
                            merged = list(attrs.get("ports") or [])
                            merged += [p for p in v if p not in merged]
                            attrs[k] = merged[:20]
                        else:
                            attrs[k] = v
                    upd.append({"b_tenant": tenant_id, "b_src": key[0], "b_dst": key[1], "b_rel": key[2],
                                "last_seen": r["last_seen"], "count": (cur[3] or 0) + r.get("count", 1),
                                "attrs": attrs})
                else:
                    ins.append({"tenant_id": tenant_id, "src": key[0], "dst": key[1], "relation": key[2],
                                "first_seen": r.get("first_seen", r["last_seen"]), "last_seen": r["last_seen"],
                                "count": r.get("count", 1), "attrs": r.get("attrs") or {}})
            if ins:
                c.execute(insert(edges), ins)
            if upd:
                c.execute(update(edges).where(and_(edges.c.tenant_id == bindparam("b_tenant"),
                                                   edges.c.src == bindparam("b_src"), edges.c.dst == bindparam("b_dst"),
                                                   edges.c.relation == bindparam("b_rel")))
                          .values(last_seen=bindparam("last_seen"), count=bindparam("count"),
                                  attrs=bindparam("attrs")), upd)


    def graph_snapshot(self, tenant_id: str, since: str | None = None, limit_edges: int = 20000,
                       include: Iterable[str] = ()) -> tuple[list, list]:
        """(entities, relationships). An entity with alerts belongs to the picture even when nothing is known about its
        relationships, and so does one that is asked for in ``include``."""
        eq = select(edges).where(edges.c.tenant_id == tenant_id)
        if since:
            eq = eq.where(edges.c.last_seen >= since)
        eq = eq.order_by(edges.c.last_seen.desc()).limit(limit_edges)
        with self.engine.connect() as c:
            edge_rows = [dict(r) for r in c.execute(eq).mappings()]
            keys = {r["src"] for r in edge_rows} | {r["dst"] for r in edge_rows} | set(include)
            alerted = select(entities.c.key).where(and_(entities.c.tenant_id == tenant_id, entities.c.risk > 0))
            if since:
                alerted = alerted.where(entities.c.last_seen >= since)
            keys.update(c.execute(alerted.order_by(entities.c.risk.desc(), entities.c.last_seen.desc()).limit(400)).scalars())
            ent_rows: list[dict] = []
            key_list = list(keys)
            for i in range(0, len(key_list), 500):
                ent_rows.extend(dict(r) for r in c.execute(select(entities).where(and_(
                    entities.c.tenant_id == tenant_id, entities.c.key.in_(key_list[i:i + 500])))).mappings())
        return ent_rows, edge_rows

    def web_requests(self, tenant_id: str, ip: str, since: str | None = None, newest: int = 3000) -> tuple[list[dict], bool]:
        """The web servers that an address sent requests to, counted from its ``newest`` stored events, and whether it
        has more events than that."""
        e = events.c
        seen = select(e.category, e.host, e.dst_ip, e.source_id, e.ts).where(
            and_(e.tenant_id == tenant_id, e.src_ip == ip)).order_by(e.pk.desc()).limit(newest).subquery().c
        by = (seen.category, seen.host, seen.dst_ip, seen.source_id)
        q = select(*by, func.min(seen.ts).label("first_seen"), func.max(seen.ts).label("last_seen"),
                   func.count().label("count")).group_by(*by).order_by(func.count().desc())
        with self.engine.connect() as c:
            rows = [dict(r) for r in c.execute(q).mappings()]
        web = [r for r in rows if r.pop("category") == "web" and (not since or r["last_seen"] >= since)]
        return web[:20], sum(r["count"] for r in rows) >= newest

    def entity_edges(self, tenant_id: str, key: str, limit: int = 200) -> list[dict]:
        with self.engine.connect() as c:
            rows = c.execute(select(edges).where(and_(edges.c.tenant_id == tenant_id,
                                                      or_(edges.c.src == key, edges.c.dst == key)))
                             .order_by(edges.c.count.desc()).limit(limit)).mappings()
            return [dict(r) for r in rows]

    def get_entity(self, tenant_id: str, key: str) -> dict | None:
        with self.engine.connect() as c:
            r = c.execute(select(entities).where(and_(entities.c.tenant_id == tenant_id,
                                                      entities.c.key == key))).mappings().first()
        return dict(r) if r else None

    def search_entities(self, tenant_id: str, q: str = "", etype: str | None = None, limit: int = 50) -> list[dict]:
        query = select(entities).where(entities.c.tenant_id == tenant_id)
        if etype:
            query = query.where(entities.c.type == etype)
        if q:
            query = query.where(entities.c.value.like(f"%{q}%"))
        query = query.order_by(entities.c.risk.desc(), entities.c.last_seen.desc()).limit(min(limit, 500))
        with self.engine.connect() as c:
            return [dict(r) for r in c.execute(query).mappings()]

    # -------------------------------------------------------------------- audit
    # -------------------------------------------------------------- model blobs
    @_retry_on_conflict
    def put_model_blob(self, model_id: str, data: bytes) -> None:
        with self.engine.begin() as c:
            if c.execute(select(model_blobs.c.id).where(model_blobs.c.id == model_id)).first():
                c.execute(update(model_blobs).where(model_blobs.c.id == model_id).values(data=data))
            else:
                c.execute(insert(model_blobs).values(id=model_id, data=data))

    def get_model_blob(self, model_id: str) -> bytes | None:
        with self.engine.connect() as c:
            r = c.execute(select(model_blobs.c.data).where(model_blobs.c.id == model_id)).first()
        return bytes(r[0]) if r else None

    @_retry_on_conflict
    def audit_append(self, chain: str, row: dict, hasher) -> dict:  # noqa: ANN001
        with self._audit_lock, self.engine.begin() as c:
            last = c.execute(select(audit_log.c.hash).where(audit_log.c.chain == chain)
                             .order_by(audit_log.c.seq.desc()).limit(1)).first()
            prev = last[0] if last else "0" * 64
            row = dict(row, chain=chain, prev_hash=prev)
            row["hash"] = hasher(prev, row)
            res = c.execute(insert(audit_log).values(**row))
            row["seq"] = res.inserted_primary_key[0]
        return row

    def audit_count(self, chain: str) -> int:
        with self.engine.connect() as c:
            return int(c.execute(select(func.count()).select_from(audit_log).where(audit_log.c.chain == chain))
                       .scalar() or 0)

    def audit_rows(self, chain: str, start: str | None = None, end: str | None = None,
                   limit: int | None = None) -> list[dict]:
        q = select(audit_log).where(audit_log.c.chain == chain)
        if start:
            q = q.where(audit_log.c.ts >= start)
        if end:
            q = q.where(audit_log.c.ts <= end)
        q = q.order_by(audit_log.c.seq)
        if limit:
            q = q.limit(limit)
        with self.engine.connect() as c:
            return [dict(r) for r in c.execute(q).mappings()]

    # -------------------------------------------------------------- checkpoints
    def get_checkpoint(self, source_id: str) -> Any:
        with self.engine.connect() as c:
            r = c.execute(select(checkpoints.c.value).where(checkpoints.c.source_id == source_id)).first()
        return r[0] if r else None

    @_retry_on_conflict
    def set_checkpoint(self, source_id: str, tenant_id: str, value: Any) -> None:
        with self.engine.begin() as c:
            if c.execute(select(checkpoints.c.source_id).where(checkpoints.c.source_id == source_id)).first():
                c.execute(update(checkpoints).where(checkpoints.c.source_id == source_id)
                          .values(value=value, updated_at=_now()))
            else:
                c.execute(insert(checkpoints).values(source_id=source_id, tenant_id=tenant_id, value=value,
                                                     updated_at=_now()))

    # --------------------------------------------------------------- quarantine
    def add_quarantine(self, rows: list[dict]) -> None:
        if rows:
            with self.engine.begin() as c:
                c.execute(insert(quarantine), rows)

    def list_quarantine(self, tenant_id: str, limit: int = 100) -> list[dict]:
        with self.engine.connect() as c:
            rows = c.execute(select(quarantine).where(quarantine.c.tenant_id == tenant_id)
                             .order_by(quarantine.c.id.desc()).limit(limit))
            return [dict(r) for r in rows.mappings()]

    # ------------------------------------------------------------ source health
    @_retry_on_conflict
    def bump_source_health(self, tenant_id: str, source_id: str, source_type: str, *, events_n: int,
                           failures_n: int, last_event_at: str | None) -> None:
        now = _now()
        with self.engine.begin() as c:
            cond = and_(source_health.c.tenant_id == tenant_id, source_health.c.source_id == source_id)
            cur = c.execute(select(source_health).where(cond)).mappings().first()
            if cur:
                vals: dict[str, Any] = {"events_total": (cur["events_total"] or 0) + events_n,
                                        "parse_failures": (cur["parse_failures"] or 0) + failures_n,
                                        "last_received_at": now}
                if last_event_at and (not cur["last_event_at"] or last_event_at > cur["last_event_at"]):
                    vals["last_event_at"] = last_event_at
                if events_n:
                    vals["silent_alerted"] = False
                c.execute(update(source_health).where(cond).values(**vals))
            else:
                c.execute(insert(source_health).values(
                    tenant_id=tenant_id, source_id=source_id, source_type=source_type,
                    last_event_at=last_event_at, last_received_at=now, events_total=events_n,
                    parse_failures=failures_n, critical=False, silent_alerted=False))

    def list_source_health(self, tenant_id: str) -> list[dict]:
        with self.engine.connect() as c:
            rows = c.execute(select(source_health).where(source_health.c.tenant_id == tenant_id))
            return [dict(r) for r in rows.mappings()]

    def update_source_health(self, tenant_id: str, source_id: str, **values: Any) -> None:
        with self.engine.begin() as c:
            c.execute(update(source_health).where(and_(source_health.c.tenant_id == tenant_id,
                                                       source_health.c.source_id == source_id)).values(**values))

    # ------------------------------------------------------------------- models
    def register_model(self, row: dict) -> None:
        with self.engine.begin() as c:
            c.execute(insert(models).values(**row))

    def list_models(self, family: str | None = None, tenant_id: str | None = None) -> list[dict]:
        q = select(models)
        if family:
            q = q.where(models.c.family == family)
        if tenant_id is not None:
            q = q.where(or_(models.c.tenant_id == tenant_id, models.c.tenant_id.is_(None)))
        with self.engine.connect() as c:
            return [dict(r) for r in c.execute(q.order_by(models.c.family, models.c.version)).mappings()]

    def update_model(self, model_id: str, **values: Any) -> None:
        with self.engine.begin() as c:
            c.execute(update(models).where(models.c.id == model_id).values(**values))

    # ------------------------------------------------------------ notifications
    def add_notification(self, row: dict) -> dict:
        row = dict(row)
        row.setdefault("id", random_id("ntf-"))
        row.setdefault("created_at", _now())
        with self.engine.begin() as c:
            c.execute(insert(notifications).values(**row))
        return row

    def update_notification(self, ntf_id: str, **values: Any) -> None:
        with self.engine.begin() as c:
            c.execute(update(notifications).where(notifications.c.id == ntf_id).values(**values))

    def list_notifications(self, tenant_id: str, limit: int = 200) -> list[dict]:
        with self.engine.connect() as c:
            rows = c.execute(select(notifications).where(notifications.c.tenant_id == tenant_id)
                             .order_by(notifications.c.created_at.desc()).limit(limit))
            return [dict(r) for r in rows.mappings()]

    # ----------------------------------------------------------------- breaches
    def upsert_breach(self, row: dict) -> None:
        with self.engine.begin() as c:
            if c.execute(select(breaches.c.id).where(breaches.c.id == row["id"])).first():
                c.execute(update(breaches).where(breaches.c.id == row["id"]).values(**row))
            else:
                c.execute(insert(breaches).values(**row))

    def list_breaches(self, tenant_id: str) -> list[dict]:
        with self.engine.connect() as c:
            rows = c.execute(select(breaches).where(breaches.c.tenant_id == tenant_id)
                             .order_by(breaches.c.declared_at.desc()))
            return [dict(r) for r in rows.mappings()]

    def get_breach(self, tenant_id: str, breach_id: str) -> dict | None:
        with self.engine.connect() as c:
            r = c.execute(select(breaches).where(and_(breaches.c.id == breach_id,
                                                      breaches.c.tenant_id == tenant_id))).mappings().first()
        return dict(r) if r else None

    # ------------------------------------------------------------------ reports
    def add_report(self, row: dict) -> None:
        with self.engine.begin() as c:
            c.execute(insert(reports).values(**row))

    def get_report(self, tenant_id: str, report_id: str) -> dict | None:
        with self.engine.connect() as c:
            r = c.execute(select(reports).where(and_(reports.c.id == report_id,
                                                     reports.c.tenant_id == tenant_id))).mappings().first()
        return dict(r) if r else None

    def list_reports(self, tenant_id: str) -> list[dict]:
        with self.engine.connect() as c:
            rows = c.execute(select(reports.c.id, reports.c.framework, reports.c.period_start,
                                    reports.c.period_end, reports.c.created_at, reports.c.created_by,
                                    reports.c.sha256, reports.c.attestations)
                             .where(reports.c.tenant_id == tenant_id).order_by(reports.c.created_at.desc()))
            return [dict(r) for r in rows.mappings()]

    def update_report(self, tenant_id: str, report_id: str, **values: Any) -> None:
        with self.engine.begin() as c:
            c.execute(update(reports).where(and_(reports.c.id == report_id,
                                                 reports.c.tenant_id == tenant_id)).values(**values))

    # ----------------------------------------------------------------------- kv
    def kv_get(self, tenant_id: str, key: str, default: Any = None) -> Any:
        with self.engine.connect() as c:
            r = c.execute(select(kv.c.value).where(and_(kv.c.tenant_id == tenant_id, kv.c.key == key))).first()
        return r[0] if r else default

    @_retry_on_conflict
    def kv_set(self, tenant_id: str, key: str, value: Any) -> None:
        with self.engine.begin() as c:
            cond = and_(kv.c.tenant_id == tenant_id, kv.c.key == key)
            if c.execute(select(kv.c.key).where(cond)).first():
                c.execute(update(kv).where(cond).values(value=value, updated_at=_now()))
            else:
                c.execute(insert(kv).values(tenant_id=tenant_id, key=key, value=value, updated_at=_now()))

    def kv_setdefault(self, tenant_id: str, key: str, value: Any) -> Any:
        """Create a key once, whichever process comes first; returns the value that won."""
        from sqlalchemy.exc import IntegrityError
        found = self.kv_get(tenant_id, key)
        if found is None:
            try:
                with self.engine.begin() as c:
                    c.execute(insert(kv).values(tenant_id=tenant_id, key=key, value=value, updated_at=_now()))
                return value
            except IntegrityError:
                found = self.kv_get(tenant_id, key)
        return found

    def kv_take(self, tenant_id: str, key: str, value: str) -> bool:
        """Delete a key if it still holds ``value``; True for the one caller that removed it."""
        with self.engine.begin() as c:
            return c.execute(delete(kv).where(and_(kv.c.tenant_id == tenant_id, kv.c.key == key,
                                                   cast(kv.c.value, Text) == json.dumps(value)))).rowcount == 1

    def kv_bump(self, tenant_id: str, key: str) -> int:
        """Increment an integer counter (generation numbers that tell other processes to reload)."""
        with self.engine.begin() as c:
            cond = and_(kv.c.tenant_id == tenant_id, kv.c.key == key)
            r = c.execute(select(kv.c.value).where(cond)).first()
            n = (int(r[0]) if r and isinstance(r[0], int) else 0) + 1
            if r:
                c.execute(update(kv).where(cond).values(value=n, updated_at=_now()))
            else:
                c.execute(insert(kv).values(tenant_id=tenant_id, key=key, value=n, updated_at=_now()))
        return n

    # ------------------------------------------------------------- integrations
    def add_integration(self, row: dict) -> dict:
        row = {"id": random_id("int-"), "created_at": _now(), "updated_at": _now(), **row}
        with self.engine.begin() as c:
            c.execute(insert(integrations).values(**row))
        return row

    def get_integration(self, tenant_id: str, int_id: str) -> dict | None:
        with self.engine.connect() as c:
            r = c.execute(select(integrations).where(and_(integrations.c.id == int_id,
                                                          integrations.c.tenant_id == tenant_id))).mappings().first()
        return dict(r) if r else None

    def list_integrations(self, tenant_id: str | None, kind_prefix: str | None = None) -> list[dict]:
        """``tenant_id=None`` lists every tenant's rows (connector supervisor only, never the API)."""
        q = select(integrations)
        if tenant_id is not None:
            q = q.where(integrations.c.tenant_id == tenant_id)
        if kind_prefix:
            q = q.where(integrations.c.kind.like(kind_prefix.replace("%", "") + "%"))
        with self.engine.connect() as c:
            return [dict(r) for r in c.execute(q.order_by(integrations.c.created_at)).mappings()]

    def update_integration(self, tenant_id: str, int_id: str, **values: Any) -> int:
        values.setdefault("updated_at", _now())
        with self.engine.begin() as c:
            return c.execute(update(integrations).where(and_(integrations.c.id == int_id,
                                                             integrations.c.tenant_id == tenant_id))
                             .values(**values)).rowcount

    def put_integration(self, row: dict) -> None:
        """Insert or replace a whole row (rollback restores an exact earlier snapshot)."""
        with self.engine.begin() as c:
            cond = and_(integrations.c.id == row["id"], integrations.c.tenant_id == row["tenant_id"])
            if c.execute(select(integrations.c.id).where(cond)).first():
                c.execute(update(integrations).where(cond).values(**row))
            else:
                c.execute(insert(integrations).values(**row))

    def delete_integration(self, tenant_id: str, int_id: str) -> int:
        with self.engine.begin() as c:
            return c.execute(delete(integrations).where(and_(integrations.c.id == int_id,
                                                             integrations.c.tenant_id == tenant_id))).rowcount

    # ------------------------------------------------------------- custom rules
    def get_custom_rule(self, tenant_id: str, row_id: str) -> dict | None:
        with self.engine.connect() as c:
            r = c.execute(select(custom_rules).where(and_(custom_rules.c.id == row_id,
                                                          custom_rules.c.tenant_id == tenant_id))).mappings().first()
        return dict(r) if r else None

    def find_custom_rule(self, tenant_id: str, rule_id: str) -> dict | None:
        with self.engine.connect() as c:
            r = c.execute(select(custom_rules).where(and_(custom_rules.c.rule_id == rule_id,
                                                          custom_rules.c.tenant_id == tenant_id))).mappings().first()
        return dict(r) if r else None

    def list_custom_rules(self, tenant_id: str | None, status: str | None = None) -> list[dict]:
        """``tenant_id=None`` lists every tenant's rules (rule loading only, never the API)."""
        q = select(custom_rules)
        if tenant_id is not None:
            q = q.where(custom_rules.c.tenant_id == tenant_id)
        if status:
            q = q.where(custom_rules.c.status == status)
        with self.engine.connect() as c:
            return [dict(r) for r in c.execute(q.order_by(custom_rules.c.created_at)).mappings()]

    def put_custom_rule(self, row: dict) -> None:
        with self.engine.begin() as c:
            cond = and_(custom_rules.c.id == row["id"], custom_rules.c.tenant_id == row["tenant_id"])
            if c.execute(select(custom_rules.c.id).where(cond)).first():
                c.execute(update(custom_rules).where(cond).values(**row))
            else:
                c.execute(insert(custom_rules).values(**row))

    def delete_custom_rule(self, tenant_id: str, row_id: str) -> int:
        with self.engine.begin() as c:
            return c.execute(delete(custom_rules).where(and_(custom_rules.c.id == row_id,
                                                             custom_rules.c.tenant_id == tenant_id))).rowcount

    # ------------------------------------------------------------------ changes
    def add_change(self, row: dict) -> None:
        with self.engine.begin() as c:
            c.execute(insert(changes).values(**row))

    def get_change(self, tenant_id: str, change_id: str) -> dict | None:
        with self.engine.connect() as c:
            r = c.execute(select(changes).where(and_(changes.c.id == change_id,
                                                     changes.c.tenant_id == tenant_id))).mappings().first()
        return dict(r) if r else None

    def list_changes(self, tenant_id: str, *, limit: int = 200, offset: int = 0, action: str | None = None,
                     target: str | None = None) -> list[dict]:
        q = select(changes).where(changes.c.tenant_id == tenant_id)
        if action:
            q = q.where(changes.c.action == action)
        q = q.order_by(changes.c.seq.desc())
        with self.engine.connect() as c:
            if not target:
                return [dict(r) for r in c.execute(q.limit(limit).offset(offset)).mappings()]
            # the summary is encrypted, so the text filter runs here, newest first, until the page is full
            out, needle = [], target.lower()
            for r in c.execute(q.execution_options(yield_per=500)).mappings():
                if needle in str(r["summary"] or "").lower():
                    out.append(dict(r))
                    if len(out) >= offset + limit:
                        break
            return out[offset:]

    def link_rollback(self, tenant_id: str, change_id: str, rollback_id: str) -> int:
        """The only update a change row ever gets: compare-and-set so a change is rolled back once."""
        with self.engine.begin() as c:
            return c.execute(update(changes).where(and_(changes.c.id == change_id, changes.c.tenant_id == tenant_id,
                                                        changes.c.rolled_back_by.is_(None)))
                             .values(rolled_back_by=rollback_id, status="rolled_back")).rowcount

    def unlink_rollback(self, tenant_id: str, change_id: str, rollback_id: str) -> None:
        with self.engine.begin() as c:
            c.execute(update(changes).where(and_(changes.c.id == change_id, changes.c.tenant_id == tenant_id,
                                                 changes.c.rolled_back_by == rollback_id))
                      .values(rolled_back_by=None, status="applied"))

    # ---------------------------------------------------------------- assistant
    def add_message(self, row: dict) -> None:
        with self.engine.begin() as c:
            c.execute(insert(assistant_messages).values(created_at=_now(), **row))

    def thread_messages(self, tenant_id: str, thread_id: str, username: str, limit: int = 200) -> list[dict]:
        with self.engine.connect() as c:
            rows = c.execute(select(assistant_messages).where(and_(
                assistant_messages.c.tenant_id == tenant_id, assistant_messages.c.thread_id == thread_id,
                assistant_messages.c.username == username)).order_by(assistant_messages.c.seq.desc()).limit(limit))
            return list(reversed([dict(r) for r in rows.mappings()]))

    def list_threads(self, tenant_id: str, username: str, limit: int = 50) -> list[dict]:
        with self.engine.connect() as c:
            rows = c.execute(select(assistant_messages.c.thread_id, func.min(assistant_messages.c.created_at),
                                    func.max(assistant_messages.c.created_at), func.count())
                             .where(and_(assistant_messages.c.tenant_id == tenant_id,
                                         assistant_messages.c.username == username))
                             .group_by(assistant_messages.c.thread_id)
                             .order_by(func.max(assistant_messages.c.created_at).desc()).limit(limit)).all()
            out = []
            for tid, first, last, n in rows:
                q = c.execute(select(assistant_messages.c.content).where(and_(
                    assistant_messages.c.tenant_id == tenant_id, assistant_messages.c.thread_id == tid,
                    assistant_messages.c.role == "user")).order_by(assistant_messages.c.seq).limit(1)).first()
                title = (q[0] or {}).get("text", "") if q and isinstance(q[0], dict) else ""
                out.append({"thread_id": tid, "started": first, "last": last, "messages": n, "title": title[:120]})
            return out

    def add_suggestion(self, row: dict) -> None:
        with self.engine.begin() as c:
            c.execute(insert(suggestions).values(**row))

    def get_suggestion(self, tenant_id: str, sid: str) -> dict | None:
        with self.engine.connect() as c:
            r = c.execute(select(suggestions).where(and_(suggestions.c.id == sid,
                                                         suggestions.c.tenant_id == tenant_id))).mappings().first()
        return dict(r) if r else None

    def list_suggestions(self, tenant_id: str, username: str, status: str | None = None,
                         limit: int = 100) -> list[dict]:
        q = select(suggestions).where(and_(suggestions.c.tenant_id == tenant_id, suggestions.c.username == username))
        if status:
            q = q.where(suggestions.c.status == status)
        with self.engine.connect() as c:
            return [dict(r) for r in c.execute(q.order_by(suggestions.c.created_at.desc()).limit(limit)).mappings()]

    def claim_suggestion(self, tenant_id: str, sid: str, from_status: str, to_status: str,
                         change_id: str | None = None) -> int:
        """Compare-and-set the status so two clicks cannot apply the same suggestion twice."""
        with self.engine.begin() as c:
            return c.execute(update(suggestions).where(and_(suggestions.c.id == sid,
                                                            suggestions.c.tenant_id == tenant_id,
                                                            suggestions.c.status == from_status))
                             .values(status=to_status, change_id=change_id)).rowcount

    def delete_verdicts(self, tenant_id: str, ids: Iterable[str]) -> int:
        ids = list(ids)
        if not ids:
            return 0
        with self.engine.begin() as c:
            return c.execute(delete(verdicts).where(and_(verdicts.c.tenant_id == tenant_id,
                                                         verdicts.c.id.in_(ids)))).rowcount

    def get_suppression(self, tenant_id: str, sup_id: str) -> dict | None:
        with self.engine.connect() as c:
            r = c.execute(select(suppressions).where(and_(suppressions.c.id == sup_id,
                                                          suppressions.c.tenant_id == tenant_id))).mappings().first()
        return dict(r) if r else None

    def put_suppression(self, row: dict) -> None:
        with self.engine.begin() as c:
            cond = and_(suppressions.c.id == row["id"], suppressions.c.tenant_id == row["tenant_id"])
            if c.execute(select(suppressions.c.id).where(cond)).first():
                c.execute(update(suppressions).where(cond).values(**row))
            else:
                c.execute(insert(suppressions).values(**row))

    def changed_since(self, tenant_id: str, since: str, limit: int = 50) -> dict[str, list[dict]]:
        """Detections and incidents updated after ``since`` (the GUI's live feed)."""
        with self.engine.connect() as c:
            d = c.execute(select(detections.c.id, detections.c.title, detections.c.score, detections.c.severity,
                                 detections.c.created_at, detections.c.updated_at, detections.c.last_seen,
                                 detections.c.incident_id, detections.c.entity_type, detections.c.entity_value)
                          .where(and_(detections.c.tenant_id == tenant_id, detections.c.updated_at > since))
                          .order_by(detections.c.updated_at.desc()).limit(limit)).mappings()
            dets = [dict(r) for r in d]
            i = c.execute(select(incidents.c.id, incidents.c.title, incidents.c.score, incidents.c.severity,
                                 incidents.c.status, incidents.c.created_at, incidents.c.updated_at,
                                 incidents.c.last_seen)
                          .where(and_(incidents.c.tenant_id == tenant_id, incidents.c.updated_at > since))
                          .order_by(incidents.c.updated_at.desc()).limit(limit)).mappings()
            return {"detections": dets, "incidents": [dict(r) for r in i]}


def days_ago(days: float) -> str:
    return to_iso(utcnow() - timedelta(days=days))


def iso(dt: datetime) -> str:
    return to_iso(dt)
