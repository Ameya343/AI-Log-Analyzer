"""Applies all enrichments to an ECS event and extracts the entities used for correlation."""
from __future__ import annotations

import threading
from datetime import datetime
from typing import Any

from ..schema.event import Event, as_list, failed_logon, get, set_path
from ..util.net import CIDRSet, is_internal, norm_ip
from ..util.text import base_domain, decode_powershell_encoded
from ..util.timeutil import parse_time
from .assets import AssetInventory, canonical_host
from .geoip import GeoIP
from .identity import IdentityResolver
from .threatintel import ThreatIntel


class Enricher:
    def __init__(self, *, geo: GeoIP | None = None, assets: AssetInventory | None = None,
                 identities: IdentityResolver | None = None, ti: ThreatIntel | None = None,
                 vpn_ranges: list[str] | None = None, business_hours: tuple[int, int] = (7, 20)) -> None:
        self.geo = geo or GeoIP()
        self.assets = assets or AssetInventory()
        self.identities = identities or IdentityResolver()
        self.ti = ti or ThreatIntel()
        self.vpn = CIDRSet(vpn_ranges or [])
        self.business_hours = business_hours
        self._ip_host: dict[str, str] = {}   # learned IP -> host (bounded)
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ helpers
    def host_for_ip(self, ip: str | None) -> str | None:
        if not ip:
            return None
        return self.assets.static_host_for_ip(ip) or self._ip_host.get(ip)

    def _learn(self, ip: str | None, host: str | None) -> None:
        if not ip or not host or not is_internal(ip) or ip.startswith("127.") or ip == "::1":
            return
        with self._lock:
            if len(self._ip_host) > 200_000:
                self._ip_host.clear()
            self._ip_host[ip] = host

    def _geo(self, ev: Event, side: str) -> None:
        ip = get(ev, f"{side}.ip")
        if not ip:
            return
        info = self.geo.lookup(ip)
        if info:
            geo = {k: v for k, v in info.items() if k in ("country_iso_code", "country_name", "city_name", "location")}
            if geo:
                cur = get(ev, f"{side}.geo") or {}
                cur.update({k: v for k, v in geo.items() if k not in cur})
                set_path(ev, f"{side}.geo", cur)
            if info.get("asn"):
                set_path(ev, f"{side}.as", {"number": int(info["asn"]) if str(info["asn"]).isdigit()
                                             else info["asn"], "organization": {"name": info.get("as_org")}})

    # ------------------------------------------------------------------- enrich
    def enrich(self, ev: Event) -> Event:
        ala = ev.setdefault("ala", {})
        host = canonical_host(get(ev, "host.name"))
        # learn IP <-> host from events where the IP is known to belong to the host
        for hip in as_list(get(ev, "host.ip")):
            self._learn(norm_ip(hip), host)
        if host and get(ev, "network.direction") in ("egress", "outbound") and get(ev, "ala.product") == "windows":
            self._learn(get(ev, "source.ip"), host)
        # show analysts (and the AI assistant) what `powershell -enc <base64>` actually ran
        decoded = decode_powershell_encoded(get(ev, "process.command_line"))
        if decoded:
            ala["decoded_command"] = decoded
        src, dst = get(ev, "source.ip"), get(ev, "destination.ip")
        self._geo(ev, "source")
        self._geo(ev, "destination")
        if src:
            ala["src_internal"] = is_internal(src)
            if src in self.vpn:
                ala["src_vpn"] = True
        if dst:
            ala["dst_internal"] = is_internal(dst)
        if src and dst and not get(ev, "network.direction"):
            si, di = is_internal(src), is_internal(dst)
            set_path(ev, "network.direction", "internal" if si and di else "outbound" if si else
                     "inbound" if di else "external")
        # assets
        asset = self.assets.lookup(host, None) if host else None
        if asset is None and dst and not host:
            asset = self.assets.lookup(None, dst)
        if asset:
            ala["asset"] = {"name": asset["name"], "criticality": asset["criticality"], "tags": asset["tags"]}
        if host:
            ala["host_group"] = self.assets.group(host)
        # identities
        uname = get(ev, "user.name")
        canon = self.identities.canonical(uname, get(ev, "user.domain"))
        if canon:
            info = self.identities.info(canon)
            ala["user"] = {"canonical": canon, "role": info["role"], "privileged": info["privileged"],
                           "noisy": self.identities.is_noisy(canon)}
        # time context in the tenant's business hours
        try:
            ts: datetime = parse_time(ev.get("@timestamp"))
            ala["time"] = {"hour": ts.hour, "weekday": ts.weekday(),
                           "business_hours": self.business_hours[0] <= ts.hour < self.business_hours[1]
                           and ts.weekday() < 5}
        except ValueError:
            pass
        # threat intel
        hits = self.ti.match_event(ev)
        if hits:
            ala["ti"] = hits[:10]
        ala["entities"] = self.entities(ev)
        ala["core_entities"] = self.core_entities(ev)
        return ev

    def core_entities(self, ev: Event) -> dict[str, list[str]]:
        """Actor-side entities: where it happened, who did it, from which address/process/session.

        Incidents join on these only, so a port scan does not merge into the victim host's
        incident and a popular destination never glues unrelated detections together.
        """
        core: dict[str, list[str]] = {}

        def add(kind: str, value: Any) -> None:
            if value in (None, "", "-", "?", "unknown"):
                return
            lst = core.setdefault(kind, [])
            if value not in lst:
                lst.append(value)

        host = canonical_host(get(ev, "host.name"))
        add("host", host)
        src = get(ev, "source.ip")
        if not (src and failed_logon(ev)):      # an account somebody failed to log in to is a target, not an actor
            for path in ("user.name", "user.target.name"):
                c = self.identities.canonical(get(ev, path))
                if c and not self.identities.is_noisy(c):
                    add("user", c)
        if src and not str(src).startswith("127.") and src != "::1":
            add("ip", src)
            add("host", self.host_for_ip(src))
        if get(ev, "dns.question.name"):
            add("domain", get(ev, "dns.question.registered_domain") or base_domain(get(ev, "dns.question.name")))
        if host:
            for path in ("process.entity_id", "process.parent.entity_id"):
                v = get(ev, path)
                if v:
                    add("process", f"{host}|{v}")
            logon_id = get(ev, "winlog.logon.id")
            if logon_id and logon_id not in ("0x3e7", "0x3e4", "0x3e5"):
                add("session", f"{host}|{logon_id}")
        add("cloud_identity", get(ev, "ala.cloud_identity"))
        return core

    def entities(self, ev: Event) -> dict[str, list[str]]:
        ents: dict[str, list[str]] = {}

        def add(kind: str, value: Any) -> None:
            if value in (None, "", "-", "?", "unknown"):
                return
            lst = ents.setdefault(kind, [])
            if value not in lst:
                lst.append(value)

        host = canonical_host(get(ev, "host.name"))
        add("host", host)
        for path in ("user.name", "user.target.name"):
            c = self.identities.canonical(get(ev, path))
            if c and not self.identities.is_noisy(c):
                add("user", c)
        eff = self.identities.canonical(get(ev, "user.effective.name"))
        if eff and not self.identities.is_noisy(eff) and eff not in ("root",):
            add("user", eff)
        for side in ("source", "destination"):
            ip = get(ev, f"{side}.ip")
            if ip and not str(ip).startswith("127.") and ip != "::1":
                add("ip", ip)
                mapped = self.host_for_ip(ip)
                if mapped:
                    add("host", mapped)
        dst_dom = get(ev, "destination.domain")
        if dst_dom and not norm_ip(dst_dom):
            d = str(dst_dom).lower().rstrip(".")
            short = canonical_host(d)
            if short and ("." not in d or any(d.endswith("." + dom) for dom in self.identities.domains)
                          or self.assets.lookup(short) is not None):
                add("host", short)
        for path in ("dns.question.name", "tls.client.server_name", "url.domain"):
            v = get(ev, path)
            if v and not norm_ip(v):
                add("domain", base_domain(v))
        if host:
            for path in ("process.entity_id", "process.parent.entity_id"):
                v = get(ev, path)
                if v:
                    add("process", f"{host}|{v}")
            if not get(ev, "process.entity_id") and get(ev, "process.pid") and get(ev, "process.executable"):
                add("process", f"{host}|{get(ev, 'process.pid')}|{str(get(ev, 'process.executable')).lower()}")
            logon_id = get(ev, "winlog.logon.id")
            if logon_id and logon_id not in ("0x3e7", "0x3e4", "0x3e5"):
                add("session", f"{host}|{logon_id}")
        ci = get(ev, "ala.cloud_identity")
        if ci:
            add("cloud_identity", ci)
        return ents
