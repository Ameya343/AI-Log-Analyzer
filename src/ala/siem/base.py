"""What every SIEM connection shares: the object model, the guarded HTTP client and the errors people see."""
from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import quote, urlsplit

import httpx

from ..util.jsonutil import canonical_json, safe_loads

log = logging.getLogger("ala.siem")
MAX_ANSWER = 40 * 1024 * 1024


class SiemError(ValueError):
    """Shown to the user as it is."""


def digest(body: Any) -> str:
    return hashlib.sha256(canonical_json(body).encode()).hexdigest()


@dataclass
class Obj:
    """One thing ALA can put into a SIEM. ``key`` is stable, ``state`` is what is written and read back."""
    key: str
    title: str
    group: str                      # dashboards | alerts | rules | setup
    state: dict[str, Any]
    digest: str
    detail: str = ""


@dataclass
class Rendered:
    objects: list[Obj] = field(default_factory=list)
    skipped: list[dict[str, Any]] = field(default_factory=list)     # rules that cannot be used there, and why
    notes: list[str] = field(default_factory=list)
    rules: list[Any] = field(default_factory=list)                  # the Sigma rules that were taken


@dataclass(frozen=True)
class Choice:
    """What the user ticked."""
    dashboards: tuple[str, ...] = ()
    alerts: bool = True
    rules: bool = False
    products: tuple[str, ...] = ()
    origins: tuple[str, ...] = ("own", "community", "custom")
    min_level: str = "high"
    limit: int = 50


class Door:
    """An HTTP client for one SIEM that lets only the listed calls through, whatever the rest of the code asks for."""

    def __init__(self, base: str, allowed: tuple[tuple[str, str], ...], client: httpx.Client, product: str) -> None:
        self.base, self.client, self.product = base.rstrip("/"), client, product
        self.allowed = tuple((m, re.compile(p)) for m, p in allowed)

    def __call__(self, method: str, path: str, *, ok: tuple[int, ...] = (200, 201), none: tuple[int, ...] = (),
                 what: str = "", **kw: Any) -> Any:
        """The parsed answer (dict, list or text); None for a status in ``none``."""
        if not any(m == method and p.fullmatch(path) for m, p in self.allowed):
            raise SiemError(f"refused: {method} {path[:80]} is not something ALA does in {self.product}")
        url = self.base + path
        if urlsplit(url).netloc != urlsplit(self.base).netloc:
            raise SiemError("refused: wrong address")
        try:
            with self.client.stream(method, url, **kw) as r:
                body = bytearray()
                for chunk in r.iter_bytes():
                    body += chunk
                    if len(body) > MAX_ANSWER:
                        raise SiemError(f"{self.product} sent an answer that is too large")
                status, ctype = r.status_code, r.headers.get("content-type", "")
        except httpx.TimeoutException as exc:
            raise SiemError(f"{self.product} did not answer in time") from exc
        except httpx.HTTPError as exc:
            blocked = str(exc).split("blocked:", 1)
            raise SiemError(f"cannot connect to {self.product}" + (f": {blocked[1].strip()[:160]}" if len(blocked) > 1 else "")) \
                from exc
        text = body.decode("utf-8", "replace")
        data: Any = text
        if "json" in ctype or text[:1] in "{[":
            try:
                data = safe_loads(text)
            except ValueError:
                data = text
        if status in none:
            return None
        if status in ok:
            return data
        raise SiemError(self._why(status, data, what or path))

    def _why(self, status: int, data: Any, what: str) -> str:
        said = _message(data)
        log.warning("%s answered HTTP %s to %s: %s", self.product, status, what, said)
        if status == 401:
            return f"{self.product} rejected the credentials (HTTP 401)"
        if status == 403:
            return f"{self.product} does not allow this user to {what if ' ' in what else 'do this'} (HTTP 403)"
        return f"{self.product} answered HTTP {status}" + (f" to '{what}'" if " " in what else "") + (f": {said}" if said else "")


def _message(data: Any) -> str:
    """The short reason in an error answer, as plain text."""
    if not isinstance(data, dict):
        return ""
    for get in (lambda d: d["messages"][0]["text"], lambda d: d["error"]["reason"], lambda d: d["detail"],
                lambda d: d["message"], lambda d: d["error"]):
        try:
            v = get(data)
        except (KeyError, IndexError, TypeError):
            continue
        if isinstance(v, list):
            v = "; ".join(str(x) for x in v[:3])
        if isinstance(v, str) and v:
            return " ".join(re.sub(r"[\x00-\x1f\x7f]", " ", v).split())[:240]
    return ""


def sub(d: Any, *path: str) -> dict[str, Any]:
    """The object at ``path`` of an answer; empty when the answer is shaped in another way."""
    for p in path:
        d = d.get(p) if isinstance(d, dict) else None
    return d if isinstance(d, dict) else {}


def rows(d: Any, *path: str) -> list[dict[str, Any]]:
    """The list of objects at ``path`` of an answer."""
    v = sub(d, *path[:-1]).get(path[-1])
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def seg(value: str) -> str:
    """One path segment."""
    if value in ("", ".", "..") or "/" in value or "\\" in value or any(ord(c) < 32 for c in value):
        raise SiemError("refused: not a usable object name")
    return quote(value, safe="")


class Adapter:
    """One connected SIEM. Reading and writing work on whole objects, in the form :class:`Obj` has."""
    product = ""

    def __init__(self, cfg: dict[str, Any], secrets: dict[str, str], tenant: str, open_client: Callable[..., httpx.Client]) \
            -> None:
        from .content import slug
        self.cfg, self.tenant, self.slug = cfg, tenant, slug(tenant)
        self._seen: dict[str, dict[str, Any] | None] = {}

    def check(self) -> tuple[str, dict[str, Any]]:
        raise NotImplementedError

    def render(self, choice: Choice, pick: Callable[[Any], tuple[list, list[dict[str, Any]], int]]) -> Rendered:
        raise NotImplementedError

    def fetch(self, key: str) -> dict[str, Any] | None:
        raise NotImplementedError

    def store(self, key: str, state: dict[str, Any] | None) -> None:
        raise NotImplementedError

    def mark_of(self, key: str, state: dict[str, Any]) -> tuple[str, str] | None:
        raise NotImplementedError

    def listed(self) -> list[str]:
        """Keys of everything there that carries this organisation's mark."""
        return []

    def fixed(self) -> list[str]:
        """Keys of the objects that always have the same name, whether they are there or not."""
        return []

    def prefetch(self) -> None:
        """Reads many objects with one call, where the SIEM can do that."""

    def merged(self, key: str, new: dict[str, Any], old: dict[str, Any] | None) -> dict[str, Any]:
        """What is written over ``old``: the new content with the settings that belong to the analysts."""
        return new

    def overlaps(self) -> list[str]:
        """Notes about things installed by hand that do the same as the alerts ALA would create."""
        return []

    def finish(self, restart: bool) -> list[str]:
        return []

    def package(self, r: Rendered) -> dict[str, bytes]:
        raise NotImplementedError

    def close(self) -> None:
        for d in vars(self).values():
            if isinstance(d, Door):
                d.client.close()

    # ---- a short memory, so that preview, snapshot and writing within one request do not ask for everything again
    def forget(self) -> None:
        self._seen.clear()

    def read(self, key: str) -> dict[str, Any] | None:
        if key not in self._seen:
            self._seen[key] = self.fetch(key)
        return self._seen[key]

    def write(self, key: str, state: dict[str, Any] | None) -> None:
        self._seen.pop(key, None)
        self.store(key, state)
