"""How an integration kind describes its form."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class FieldSpec:
    name: str
    label: str
    type: str = "text"              # text | url | secret | bool | int | select
    required: bool = False
    default: Any = None
    help: str = ""
    options: tuple[str, ...] = ()
    max_length: int = 500
    multiline: bool = False         # key files and lists


@dataclass(frozen=True)
class KindSpec:
    kind: str
    group: str                      # llm | output | input | cloud | siem
    label: str
    description: str
    fields: tuple[FieldSpec, ...] = field(default_factory=tuple)
    guide: tuple[str, ...] = ()     # steps on the other side
    policy: str = ""                # the least rights that are enough, ready to copy

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "group": self.group, "label": self.label, "description": self.description,
                "guide": list(self.guide), "policy": self.policy,
                "fields": [{"name": f.name, "label": f.label, "type": f.type, "required": f.required, "default": f.default,
                            "help": f.help, "options": list(f.options), "multiline": f.multiline,
                            "max_length": f.max_length} for f in self.fields]}
