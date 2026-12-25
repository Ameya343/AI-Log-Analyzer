"""Secret references: ``env:NAME``, ``file:/path``, ``vault:mount/path#field``.

Secrets live in the environment, mounted files or HashiCorp Vault (NFR-8), never in the
config file or the database. Resolved values are registered with :class:`SecretRedactor`
so they cannot leak into ALA's own logs.
"""
from __future__ import annotations

import logging
import os
import threading
from pathlib import Path

_known: set[str] = set()
_lock = threading.Lock()


class SecretError(RuntimeError):
    pass


def _remember(value: str | None) -> str | None:
    if value and len(value) >= 6:
        with _lock:
            _known.add(value)
    return value


def resolve_secret(ref: str | None, *, allow_inline: bool = False) -> str | None:
    if ref is None or ref == "":
        return None
    if ref.startswith("env:"):
        return _remember(os.environ.get(ref[4:]))
    if ref.startswith("file:"):
        p = Path(ref[5:])
        if not p.exists():
            raise SecretError(f"secret file not found: {p}")
        return _remember(p.read_text(encoding="utf-8").strip())
    if ref.startswith("vault:"):
        return _remember(_vault(ref[6:]))
    if ref.startswith("literal:"):
        if not allow_inline:
            raise SecretError("inline secrets are disabled; use env:, file: or vault:")
        return _remember(ref[8:])
    if allow_inline:
        return _remember(ref)
    raise SecretError("secret must be a reference such as env:NAME, file:/path or vault:mount/path#field")


def _vault(spec: str) -> str:
    """Read a field from HashiCorp Vault KV v2: ``mount/path#field``."""
    import httpx

    if "#" not in spec:
        raise SecretError("vault reference needs #field")
    path, field = spec.split("#", 1)
    mount, _, sub = path.partition("/")
    addr = os.environ.get("VAULT_ADDR")
    token = os.environ.get("VAULT_TOKEN")
    if not token and os.environ.get("VAULT_TOKEN_FILE"):
        token = Path(os.environ["VAULT_TOKEN_FILE"]).read_text(encoding="utf-8").strip()
    if not addr or not token:
        raise SecretError("VAULT_ADDR and VAULT_TOKEN (or VAULT_TOKEN_FILE) are required for vault: secrets")
    verify: str | bool = os.environ.get("VAULT_CACERT") or True
    resp = httpx.get(f"{addr.rstrip('/')}/v1/{mount}/data/{sub}", headers={"X-Vault-Token": token},
                     timeout=10.0, verify=verify)
    resp.raise_for_status()
    value = resp.json().get("data", {}).get("data", {}).get(field)
    if value is None:
        raise SecretError(f"field {field!r} not found in vault path {path!r}")
    return str(value)


def redact(text: str) -> str:
    with _lock:
        known = sorted(_known, key=len, reverse=True)
    for secret in known:
        if secret in text:
            text = text.replace(secret, "***")
    return text


class SecretRedactor(logging.Filter):
    """Logging filter that masks any resolved secret value."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:  # noqa: BLE001 - never break logging
            return True
        red = redact(msg)
        if red != msg:
            record.msg, record.args = red, ()
        return True
