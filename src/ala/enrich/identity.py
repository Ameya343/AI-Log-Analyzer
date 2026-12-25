"""Identity resolution: one canonical user for ``CORP\\alice``, ``alice@corp.com`` and an AWS
role session named ``alice@corp.com`` (SRS section 8, entity graph).

YAML format::

    domains: [corp.com, corp.local, CORP]
    users:
      alice: {aliases: [a.smith, alice.smith@corp.com], role: admin, privileged: true}
      svc_backup: {role: service}
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

NOISY_ACCOUNTS = {
    "system", "local service", "network service", "anonymous logon", "anonymous", "-", "", "localsystem",
    "nt authority\\system", "font driver host", "window manager", "iusr", "defaultaccount", "guest",
}
NOISY_PREFIXES = ("dwm-", "umfd-", "system:node:", "system:kube-", "system:apiserver")
ADMIN_NAMES = {"root", "administrator", "admin"}


class IdentityResolver:
    def __init__(self, domains: list[str] | None = None, users: dict[str, dict[str, Any]] | None = None) -> None:
        self.domains = {d.lower() for d in (domains or [])}
        self.users: dict[str, dict[str, Any]] = {}
        self._alias: dict[str, str] = {}
        for name, info in (users or {}).items():
            canon = name.lower()
            self.users[canon] = dict(info or {})
            for a in (info or {}).get("aliases", []):
                self._alias[str(a).lower()] = canon

    @classmethod
    def load(cls, path: str | Path | None) -> "IdentityResolver":
        if not path or not Path(path).exists():
            return cls()
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        return cls(data.get("domains"), data.get("users"))

    def canonical(self, name: Any, domain: Any = None) -> str | None:
        if name is None:
            return None
        s = str(name).strip().lower()
        if not s:
            return None
        if s in self._alias:
            return self._alias[s]
        if "\\" in s:
            s = s.split("\\", 1)[1]
        if s.startswith("arn:aws:"):
            s = s.rsplit("/", 1)[-1]
        if s in self._alias:
            return self._alias[s]
        if "@" in s:
            local, _, dom = s.partition("@")
            if s in self._alias:
                return self._alias[s]
            if not self.domains or dom in self.domains or local in self.users:
                s = local
        return self._alias.get(s, s)

    def is_noisy(self, canon: str | None) -> bool:
        if not canon:
            return True
        return canon in NOISY_ACCOUNTS or canon.endswith("$") or canon.startswith(NOISY_PREFIXES)

    def info(self, canon: str | None) -> dict[str, Any]:
        if not canon:
            return {}
        info = dict(self.users.get(canon, {}))
        role = info.get("role")
        if not role:
            if canon in ADMIN_NAMES:
                role = "admin"
            elif canon.startswith(("svc", "svc_", "srv_", "system:serviceaccount")) or canon.endswith("$"):
                role = "service"
            else:
                role = "user"
        info["role"] = role
        info["privileged"] = bool(info.get("privileged", role == "admin"))
        return info
