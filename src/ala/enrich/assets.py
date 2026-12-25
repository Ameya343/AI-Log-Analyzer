"""Asset inventory: criticality, tags, host groups and IP-to-host mapping.

YAML format::

    assets:
      - name: srv-db
        hosts: ["srv-db*"]          # glob on host name
        cidrs: ["10.0.5.0/24"]
        ips: ["10.0.0.40"]
        criticality: critical       # low | medium | high | critical | 0..1
        tags: [pci, pii, crown-jewel]
        group: db-servers
      - name: domain-controllers
        hosts: ["dc-*"]
        criticality: critical
        tags: [dc, hub]

Hosts in autoscaled fleets (``web-7f9c8d-x2k4``) are grouped by their stable prefix so a new
pod or instance does not look like a "first-time host" (horizontal-scaling logs).
"""
from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import Any

import yaml

from ..util.net import CIDRSet, norm_ip

CRITICALITY = {"low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0}
HUB_TAGS = {"hub", "dc", "domain-controller", "dns-server", "proxy", "jump-host", "scanner", "siem"}
_EPHEMERAL = re.compile(r"^(?P<base>[a-z][a-z0-9-]*?)(?:-[a-f0-9]{6,10})?(?:-[a-z0-9]{5})$")
_TRAILING_NUM = re.compile(r"^(?P<base>[a-z][a-z-]*?)[-_]?\d+$")
_AWS_HOST = re.compile(r"^(ip-\d+-\d+-\d+-\d+|i-[0-9a-f]{8,17})$")


def canonical_host(name: Any) -> str | None:
    if not name:
        return None
    s = str(name).strip().lower()
    if not s or s in ("-", "localhost"):
        return None
    if norm_ip(s):
        return norm_ip(s)
    return s.split(".")[0]


def host_group_heuristic(host: str) -> str:
    if _AWS_HOST.match(host):
        return "aws-instance"
    m = _EPHEMERAL.match(host)
    if m and m.group("base") and m.group("base") != host:
        return m.group("base")
    m = _TRAILING_NUM.match(host)
    if m:
        return m.group("base").rstrip("-_")
    return host


class AssetInventory:
    def __init__(self, entries: list[dict[str, Any]] | None = None) -> None:
        self.entries: list[dict[str, Any]] = []
        self._cidrs = CIDRSet()
        self._ip_map: dict[str, str] = {}
        for e in entries or []:
            self.add(e)

    @classmethod
    def load(cls, path: str | Path | None) -> "AssetInventory":
        if not path or not Path(path).exists():
            return cls()
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        return cls(data.get("assets", []))

    def add(self, e: dict[str, Any]) -> None:
        crit = e.get("criticality", "medium")
        crit_v = CRITICALITY.get(str(crit).lower(), None)
        if crit_v is None:
            try:
                crit_v = max(0.0, min(1.0, float(crit)))
            except (TypeError, ValueError):
                crit_v = 0.5
        entry = {"name": e.get("name"), "hosts": [h.lower() for h in e.get("hosts", [])],
                 "criticality": crit_v, "tags": [t.lower() for t in e.get("tags", [])], "group": e.get("group"),
                 "owner": e.get("owner")}
        idx = len(self.entries)
        self.entries.append(entry)
        for c in e.get("cidrs", []):
            self._cidrs.add(c, idx)
        for ip in e.get("ips", []):
            n = norm_ip(ip)
            if n:
                self._cidrs.add(n, idx)
                if e.get("hosts") and "*" not in e["hosts"][0]:
                    self._ip_map[n] = canonical_host(e["hosts"][0]) or n

    def _for_host(self, host: str | None) -> dict[str, Any] | None:
        if not host:
            return None
        for entry in self.entries:
            for pattern in entry["hosts"]:
                if fnmatch.fnmatchcase(host, pattern):
                    return entry
        return None

    def lookup(self, host: str | None = None, ip: str | None = None) -> dict[str, Any] | None:
        e = self._for_host(canonical_host(host)) if host else None
        if e is None and ip:
            idx = self._cidrs.lookup(ip)
            if idx is not None:
                e = self.entries[idx]
        return e

    def criticality(self, host: str | None = None, ip: str | None = None, default: float = 0.25) -> float:
        e = self.lookup(host, ip)
        return e["criticality"] if e else default

    def group(self, host: str) -> str:
        e = self._for_host(host)
        if e and e.get("group"):
            return str(e["group"])
        return host_group_heuristic(host)

    def is_hub(self, host: str | None = None, ip: str | None = None) -> bool:
        e = self.lookup(host, ip)
        return bool(e and HUB_TAGS & set(e["tags"]))

    def static_host_for_ip(self, ip: str) -> str | None:
        return self._ip_map.get(ip)
