"""Local threat-intelligence matching (IPs/CIDRs, domains, URLs, file hashes, JA3).

Feeds are files in a directory, so air-gapped sites can import them:

* ``*.csv`` with header ``type,value,source,confidence,tags,expires``
* ``*.txt`` one indicator per line (type inferred)
* ``*.json`` STIX 2.1 bundles (``indicator`` objects with simple ``[x:value = '...']`` patterns)
"""
from __future__ import annotations

import csv
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from ..schema.event import Event, as_list, get
from ..util.net import CIDRSet, parse_ip
from ..util.text import clean_domain
from ..util.timeutil import try_parse_time, utcnow

_HASH = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")
_STIX = re.compile(r"\[(?P<obj>[a-z0-9-]+):(?P<prop>[a-z0-9_.'\[\]-]+)\s*=\s*'(?P<val>[^']+)'\]")
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")


def infer_type(value: str) -> str | None:
    v = value.strip()
    if parse_ip(v.split("/")[0]) is not None:
        return "ip"
    if _HASH.match(v):
        return "hash"
    if v.lower().startswith(("http://", "https://")):
        return "url"
    if _DOMAIN.match(v.lower()):
        return "domain"
    return None


class ThreatIntel:
    def __init__(self) -> None:
        self.ips = CIDRSet()
        self.domains: dict[str, dict[str, Any]] = {}
        self.hashes: dict[str, dict[str, Any]] = {}
        self.urls: dict[str, dict[str, Any]] = {}
        self.ja3: dict[str, dict[str, Any]] = {}
        self.count = 0

    def add(self, itype: str, value: str, *, source: str = "local", confidence: int = 70,
            tags: list[str] | None = None, expires: str | datetime | None = None) -> None:
        exp = try_parse_time(expires) if expires else None
        if exp is not None and exp < utcnow():
            return
        meta = {"source": source, "confidence": int(confidence), "tags": tags or [], "value": value,
                "expires": exp.isoformat() if exp else None, "type": itype}
        v = value.strip()
        if itype == "ip":
            self.ips.add(v, meta)
        elif itype == "domain":
            self.domains[clean_domain(v)] = meta
        elif itype == "hash":
            self.hashes[v.lower()] = meta
        elif itype == "url":
            self.urls[v.lower()] = meta
        elif itype == "ja3":
            self.ja3[v.lower()] = meta
        else:
            return
        self.count += 1

    @classmethod
    def load_dir(cls, path: str | Path | None) -> "ThreatIntel":
        ti = cls()
        if not path or not Path(path).is_dir():
            return ti
        for f in sorted(Path(path).iterdir()):
            try:
                if f.suffix == ".csv":
                    with open(f, newline="", encoding="utf-8") as fh:
                        for row in csv.DictReader(fh):
                            val = (row.get("value") or "").strip()
                            if val:
                                ti.add(row.get("type") or infer_type(val) or "", val, source=row.get("source") or f.stem,
                                       confidence=int(row.get("confidence") or 70),
                                       tags=[t for t in (row.get("tags") or "").split(";") if t],
                                       expires=row.get("expires") or None)
                elif f.suffix == ".txt":
                    for line in f.read_text(encoding="utf-8").splitlines():
                        line = line.strip()
                        if line and not line.startswith("#"):
                            t = infer_type(line)
                            if t:
                                ti.add(t, line, source=f.stem)
                elif f.suffix == ".json":
                    ti._load_stix(json.loads(f.read_text(encoding="utf-8")), f.stem)
            except (OSError, ValueError, KeyError):
                continue
        return ti

    def _load_stix(self, bundle: dict[str, Any], source: str) -> None:
        for obj in bundle.get("objects", []):
            if obj.get("type") != "indicator":
                continue
            for m in _STIX.finditer(obj.get("pattern", "")):
                o, prop, val = m["obj"], m["prop"], m["val"]
                itype = {"ipv4-addr": "ip", "ipv6-addr": "ip", "domain-name": "domain", "url": "url"}.get(o)
                if o == "file" and "hashes" in prop:
                    itype = "hash"
                if itype:
                    self.add(itype, val, source=source, confidence=int(obj.get("confidence", 70)),
                             tags=obj.get("labels", []), expires=obj.get("valid_until"))

    def match_domain(self, name: str | None) -> dict[str, Any] | None:
        n = clean_domain(name)
        while n:
            if n in self.domains:
                return self.domains[n]
            if "." not in n:
                break
            n = n.split(".", 1)[1]
        return None

    def match_event(self, ev: Event) -> list[dict[str, Any]]:
        if not self.count:
            return []
        hits: list[dict[str, Any]] = []
        for field in ("source.ip", "destination.ip"):
            v = get(ev, field)
            if v:
                m = self.ips.lookup(v)
                if m:
                    hits.append(dict(m, field=field, matched=v))
        for field in ("dns.question.name", "destination.domain", "url.domain", "tls.client.server_name"):
            v = get(ev, field)
            if v:
                m = self.match_domain(v)
                if m:
                    hits.append(dict(m, field=field, matched=v))
        for ip in as_list(get(ev, "dns.resolved_ip")):
            m = self.ips.lookup(ip)
            if m:
                hits.append(dict(m, field="dns.resolved_ip", matched=ip))
        for field in ("process.hash.sha256", "process.hash.md5", "process.hash.sha1", "file.hash.sha256"):
            v = get(ev, field)
            if v and v.lower() in self.hashes:
                hits.append(dict(self.hashes[v.lower()], field=field, matched=v))
        ja3 = get(ev, "tls.client.ja3")
        if ja3 and ja3.lower() in self.ja3:
            hits.append(dict(self.ja3[ja3.lower()], field="tls.client.ja3", matched=ja3))
        url = get(ev, "url.original")
        if url and url.lower() in self.urls:
            hits.append(dict(self.urls[url.lower()], field="url.original", matched=url))
        return hits
