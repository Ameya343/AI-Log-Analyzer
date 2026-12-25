"""Column types that encrypt login names and the records that quote them, transparently for every query.

The vault travels on the engine's dialect object, because table definitions are shared by all stores in a
process while keys are not. A store opened without keys (unit tests, offline tools) reads and writes plain
values; :class:`ala.context.AppContext` always opens it with keys.
"""
from __future__ import annotations

from typing import Any

from sqlalchemy import JSON, Text
from sqlalchemy.types import TypeDecorator

VAULT = "_ala_vault"


class SealedName(TypeDecorator):
    """A login name. Encrypted deterministically, so ``column == name`` and ``GROUP BY`` still work."""
    impl = Text
    cache_ok = True

    def __init__(self, column: str) -> None:
        super().__init__()
        self.column = column

    def process_bind_param(self, value: Any, dialect: Any) -> Any:
        v = getattr(dialect, VAULT, None)
        return v.seal_name(self.column, value) if v is not None else value

    def process_result_value(self, value: Any, dialect: Any) -> Any:
        v = getattr(dialect, VAULT, None)
        return v.open_name(self.column, value) if v is not None else value


class SealedText(TypeDecorator):
    """Text people typed (a reason, a comment), which may name someone. Randomised; cannot be searched in SQL."""
    impl = Text
    cache_ok = True

    def __init__(self, column: str) -> None:
        super().__init__()
        self.column = column

    def process_bind_param(self, value: Any, dialect: Any) -> Any:
        v = getattr(dialect, VAULT, None)
        return v.seal_doc(self.column, value) if v is not None else value

    def process_result_value(self, value: Any, dialect: Any) -> Any:
        v = getattr(dialect, VAULT, None)
        out = v.open_doc(self.column, value) if v is not None else value
        return out.get("error") if isinstance(out, dict) else out


class SealedDoc(TypeDecorator):
    """A JSON document that may quote login names or e-mail addresses. Randomised; cannot be searched in SQL."""
    impl = JSON
    cache_ok = True

    def __init__(self, column: str) -> None:
        super().__init__()
        self.column = column

    def process_bind_param(self, value: Any, dialect: Any) -> Any:
        v = getattr(dialect, VAULT, None)
        return v.seal_doc(self.column, value) if v is not None else value

    def process_result_value(self, value: Any, dialect: Any) -> Any:
        v = getattr(dialect, VAULT, None)
        return v.open_doc(self.column, value) if v is not None else value


class SealedKeys(TypeDecorator):
    """A JSON document of log data in which only the named top-level keys hold login names."""
    impl = JSON
    cache_ok = True

    def __init__(self, column: str, keys: tuple[str, ...]) -> None:
        super().__init__()
        self.column, self.keys = column, keys

    def _each(self, value: Any, fn: Any) -> Any:
        if not isinstance(value, dict) or not any(value.get(k) for k in self.keys):
            return value
        return {k: fn(f"{self.column}.{k}", v) if k in self.keys and isinstance(v, str) else v
                for k, v in value.items()}

    def process_bind_param(self, value: Any, dialect: Any) -> Any:
        v = getattr(dialect, VAULT, None)
        return self._each(value, v.seal_name) if v is not None else value

    def process_result_value(self, value: Any, dialect: Any) -> Any:
        v = getattr(dialect, VAULT, None)
        return self._each(value, v.open_name) if v is not None else value
