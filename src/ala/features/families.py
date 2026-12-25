"""Feature families: what ALA measures per entity, and the built-in analytics on that state.

Each family owns (1) the routing key that decides which worker keeps the entity's state,
(2) an ordered feature vector for the anomaly model and classifier, (3) deterministic
analytics that explain themselves, and (4) a ``learn`` step that updates long-term
baselines only for events that were *not* flagged, so attackers cannot teach the
baseline that their behaviour is normal (SRS step 7).
"""
from __future__ import annotations

import math
import re
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable

from ..enrich.assets import canonical_host
from ..enrich.geoip import haversine_km
from ..cloud.actions import CLOUD_PRODUCTS
from ..schema.event import as_list, event_id, failed_logon, get
from ..schema.models import RuleHit
from ..util.net import is_external, is_internal
from ..util.text import base_domain, digit_ratio, longest_label, shannon_entropy, subdomain
from ..util.timeutil import parse_time
from .state import LRU, Profile, SlidingCounter, SlidingDistinct, SlidingSum, coefficient_of_variation, log1p_scaled

OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe", "onenote.exe"}
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "bash", "sh", "zsh",
          "dash", "python", "python3", "perl"}
LOLBINS = {"rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "mshta.exe", "wmic.exe", "msbuild.exe",
           "installutil.exe", "regasm.exe", "regsvcs.exe", "cmstp.exe", "odbcconf.exe", "msiexec.exe", "forfiles.exe",
           "hh.exe", "pcalua.exe", "esentutl.exe", "expand.exe", "extrac32.exe", "ieexec.exe", "msxsl.exe"}
ADMIN_PORTS = {22, 135, 139, 445, 3389, 5985, 5986, 5900}
STANDARD_PORTS = {"http": {80, 8080, 8000, 8008}, "tls": {443, 8443, 993, 995, 465, 636, 853}, "ssl": {443, 8443},
                  "ssh": {22}, "dns": {53}, "smtp": {25, 587}, "rdp": {3389}, "smb": {445}}
CLOUD_STORAGE = ("dropbox", "drive.google", "googleapis", "onedrive", "sharepoint", "box.com", "mega.nz", "mega.io",
                 "s3.amazonaws", "blob.core.windows", "wetransfer", "anonfiles", "transfer.sh", "pastebin")
SENSITIVE_API = re.compile(r"(?i)^(create|delete|attach|detach|put|update|add|remove|stop|disable|authorize|"
                           r"modify|set|reset).*(user|role|policy|key|trail|logging|detector|securitygroup|sink|"
                           r"iampolicy|credential|password|loginprofile|flowlog|firewall|rolebinding)")
_ENC = re.compile(r"(?i)\s[-/–](e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}")
_DOWNLOAD = re.compile(r"(?i)https?://|downloadstring|downloadfile|invoke-webrequest|\biwr\b|net\.webclient|"
                       r"\bcurl\b|\bwget\b|-urlcache|start-bitstransfer")


def ts_of(ev: dict) -> float:
    return parse_time(ev.get("@timestamp")).timestamp()


def _basename(p: Any) -> str:
    return re.split(r"[\\/]", str(p or ""))[-1].lower()


def _off_hours(ev: dict) -> float:
    t = get(ev, "ala.time") or {}
    return 0.0 if t.get("business_hours", True) else 1.0


@dataclass
class FeatureResult:
    family: str
    key: str
    entity_type: str
    entity_value: str
    features: dict[str, float]
    context: dict[str, Any] = field(default_factory=dict)
    hits: list[RuleHit] = field(default_factory=list)
    learn: Callable[[], None] | None = None


class Family:
    name = ""
    entity_type = ""
    feature_names: list[str] = []
    default_technique = ""
    ml = True

    def __init__(self, warmup: int = 5, thresholds: dict[str, float] | None = None) -> None:
        self.warmup = warmup
        self.t = dict(self.DEFAULT_THRESHOLDS)
        self.t.update(thresholds or {})

    DEFAULT_THRESHOLDS: dict[str, float] = {}

    def key(self, ev: dict) -> str | None:
        raise NotImplementedError

    def new_state(self) -> Any:
        raise NotImplementedError

    def compute(self, state: Any, ev: dict) -> FeatureResult | None:
        raise NotImplementedError

    def vector(self, fr: FeatureResult) -> list[float]:
        return [float(fr.features.get(n, 0.0)) for n in self.feature_names]


def _hit(rule_id: str, title: str, level: str, techniques: list[str], ev: dict, entity_type: str, entity_value: str,
         conditions: list[dict], family: str, score: int | None = None, labels: list[str] | None = None,
         measured: dict | None = None, event_ids: list[str] | None = None) -> RuleHit:
    return RuleHit(rule_id=rule_id, title=title, level=level, source="analytic", family=family, techniques=techniques,
                   conditions=conditions, event_ids=event_ids or [event_id(ev)], entity_type=entity_type,
                   entity_value=entity_value, labels=labels or [], score=score, measured=measured or {})


def _cond(field_: str, op: str, expected: Any, actual: Any) -> dict:
    return {"selection": "analytic", "field": field_, "op": op, "expected": expected, "actual": actual}


def _is_auth(ev: dict) -> bool:
    return "authentication" in as_list(get(ev, "event.category")) and get(ev, "event.outcome") in ("success", "failure") \
        and get(ev, "event.action") not in ("logged-out", "special-privileges-assigned")


# ------------------------------------------------------------------------- auth_src
class AuthSrcState:
    def __init__(self) -> None:
        self.fails_5m = SlidingCounter(300)
        self.fails_1h = SlidingCounter(3600)
        self.total_1h = SlidingCounter(3600)
        self.events_1m = SlidingCounter(60)
        self.users_5m = SlidingDistinct(300)
        self.hosts_5m = SlidingDistinct(300)
        self.first_ts = 0.0
        self.fired_until = 0.0


class AuthSrcFamily(Family):
    name, entity_type, default_technique = "auth_src", "ip", "T1110"
    feature_names = ["failed_logins_src_5m", "distinct_users_per_src_5m", "distinct_hosts_per_src_5m",
                     "auth_rate_src_1m", "failure_ratio_src_1h", "success_after_failures", "src_is_external",
                     "source_is_known_vpn_range", "src_threat_intel", "new_source_ip", "off_hours"]
    DEFAULT_THRESHOLDS = {"success_after_fail_min": 5}

    def key(self, ev: dict) -> str | None:
        ip = get(ev, "source.ip")
        if not ip or not _is_auth(ev) or str(ip).startswith("127.") or ip == "::1":
            return None
        return str(ip)

    def new_state(self) -> AuthSrcState:
        return AuthSrcState()

    def compute(self, s: AuthSrcState, ev: dict) -> FeatureResult:
        ts = ts_of(ev)
        ip = get(ev, "source.ip")
        fail = get(ev, "event.outcome") == "failure"
        prior_fails = s.fails_5m.count(ts)
        new_ip = 1.0 if not s.first_ts else 0.0
        if not s.first_ts:
            s.first_ts = ts
        user = get(ev, "ala.user.canonical") or get(ev, "user.name")
        if fail:
            s.fails_5m.add(ts)
            s.fails_1h.add(ts)
        s.total_1h.add(ts)
        s.events_1m.add(ts)
        s.users_5m.add(ts, user)
        s.hosts_5m.add(ts, canonical_host(get(ev, "host.name")))
        saf = 1.0 if (not fail and prior_fails >= 3) else 0.0
        f = {
            "failed_logins_src_5m": float(s.fails_5m.count(ts)),
            "distinct_users_per_src_5m": float(s.users_5m.distinct(ts)),
            "distinct_hosts_per_src_5m": float(s.hosts_5m.distinct(ts)),
            "auth_rate_src_1m": float(s.events_1m.count(ts)),
            "failure_ratio_src_1h": s.fails_1h.count(ts) / max(1, s.total_1h.count(ts)),
            "success_after_failures": saf,
            "src_is_external": 1.0 if is_external(ip) else 0.0,
            "source_is_known_vpn_range": 1.0 if get(ev, "ala.src_vpn") else 0.0,
            "src_threat_intel": 1.0 if any(h.get("field") == "source.ip" for h in get(ev, "ala.ti") or []) else 0.0,
            "new_source_ip": new_ip,
            "off_hours": _off_hours(ev),
        }
        ctx = {"src_ip": ip, "user": user, "country": get(ev, "source.geo.country_iso_code"),
               "host": canonical_host(get(ev, "host.name"))}
        hits = []
        if not fail and prior_fails >= self.t["success_after_fail_min"] and ts >= s.fired_until:
            s.fired_until = ts + 300
            hits.append(_hit("ala-an-auth-success-after-failures", "Successful logon right after repeated failures",
                             "high", ["T1110", "T1078"], ev, "ip", ip,
                             [_cond("failed_logins_src_5m", ">=", int(self.t["success_after_fail_min"]), prior_fails),
                              _cond("event.outcome", "equals", "success", "success"),
                              _cond("user.name", "equals", user, user)], self.name,
                             measured={"failures_before_success": prior_fails, "user": user}))
        return FeatureResult(self.name, str(ip), "ip", str(ip), f, ctx, hits)


# ------------------------------------------------------------------------ auth_user
class AuthUserState:
    def __init__(self) -> None:
        self.fails_10m = SlidingCounter(600)
        self.srcs_1h = SlidingDistinct(3600)
        self.hosts_1h = SlidingDistinct(3600)
        self.countries = Profile(64)
        self.hosts = Profile(256)
        self.src_ips = Profile(256)
        self.logon_types = Profile(32)
        self.hours = [0] * 24
        self.successes = 0
        self.last_geo: dict | None = None


class AuthUserFamily(Family):
    name, entity_type, default_technique = "auth_user", "user", "T1078"
    feature_names = ["failed_logins_user_10m", "distinct_src_ips_user_1h", "distinct_hosts_user_1h",
                     "source_country_new_for_user", "host_new_for_user", "src_ip_new_for_user",
                     "impossible_travel_kmh", "off_hours_for_user", "logon_type_new_for_user", "privileged_user",
                     "remote_interactive", "mfa_not_used"]
    DEFAULT_THRESHOLDS = {"travel_kmh": 900.0, "travel_min_km": 500.0}

    def key(self, ev: dict) -> str | None:
        if not _is_auth(ev):
            return None
        u = get(ev, "ala.user")
        if not u or u.get("noisy") or not u.get("canonical"):
            return None
        return u["canonical"]

    def new_state(self) -> AuthUserState:
        return AuthUserState()

    def compute(self, s: AuthUserState, ev: dict) -> FeatureResult:
        ts = ts_of(ev)
        user = get(ev, "ala.user.canonical")
        success = get(ev, "event.outcome") == "success"
        host = canonical_host(get(ev, "host.name")) or get(ev, "cloud.provider")
        ip = get(ev, "source.ip")
        country = get(ev, "source.geo.country_iso_code")
        loc = get(ev, "source.geo.location")
        ltype = get(ev, "winlog.logon.type") or get(ev, "ala.service")
        vpn = bool(get(ev, "ala.src_vpn"))
        warm = s.successes >= self.warmup
        hour = (get(ev, "ala.time") or {}).get("hour", 12)
        if not success:
            s.fails_10m.add(ts)
        s.srcs_1h.add(ts, ip)
        s.hosts_1h.add(ts, host)
        speed = 0.0
        dist = 0.0
        if success and loc and s.last_geo and not vpn and not s.last_geo.get("vpn"):
            dist = haversine_km(s.last_geo, loc)
            hours = max((ts - s.last_geo["ts"]) / 3600.0, 1.0 / 60)
            speed = min(20000.0, dist / hours)
        total_hours = sum(s.hours)
        f = {
            "failed_logins_user_10m": float(s.fails_10m.count(ts)),
            "distinct_src_ips_user_1h": float(s.srcs_1h.distinct(ts)),
            "distinct_hosts_user_1h": float(s.hosts_1h.distinct(ts)),
            "source_country_new_for_user": 1.0 if success and warm and country and not vpn
            and not s.countries.seen(country) else 0.0,
            "host_new_for_user": 1.0 if success and warm and host and not s.hosts.seen(host) else 0.0,
            "src_ip_new_for_user": 1.0 if success and warm and ip and not s.src_ips.seen(ip) else 0.0,
            "impossible_travel_kmh": speed,
            "off_hours_for_user": 1.0 if warm and total_hours and s.hours[hour] / total_hours < 0.02 else 0.0,
            "logon_type_new_for_user": 1.0 if success and warm and ltype and not s.logon_types.seen(ltype) else 0.0,
            "privileged_user": 1.0 if get(ev, "ala.user.privileged") else 0.0,
            "remote_interactive": 1.0 if str(ltype) in ("RemoteInteractive", "sshd", "signinlogs", "cloudtrail")
            else 0.0,
            "mfa_not_used": 1.0 if get(ev, "ala.mfa_used") is False else 0.0,
        }
        ctx = {"user": user, "src_ip": ip, "country": country, "host": host, "logon_type": ltype,
               "previous_country": (s.last_geo or {}).get("country"), "distance_km": round(dist)}
        hits = []
        if speed >= self.t["travel_kmh"] and dist >= self.t["travel_min_km"]:
            hits.append(_hit("ala-an-impossible-travel", "Impossible travel between two successful logons", "high",
                             ["T1078"], ev, "user", user,
                             [_cond("travel_speed_kmh", ">=", self.t["travel_kmh"], round(speed)),
                              _cond("distance_km", ">=", self.t["travel_min_km"], round(dist)),
                              _cond("countries", "changed", s.last_geo.get("country") if s.last_geo else None,
                                    country)], self.name,
                             measured={"speed_kmh": round(speed), "distance_km": round(dist)}))
        elif f["source_country_new_for_user"]:
            hits.append(_hit("ala-an-new-country", "Logon from a country never seen for this user", "medium", ["T1078"],
                             ev, "user", user, [_cond("source.geo.country_iso_code", "not in baseline",
                                                      sorted(s.countries.counts)[:10], country)], self.name, score=50))
        if success and loc:
            s.last_geo = {"lat": loc["lat"], "lon": loc["lon"], "ts": ts, "country": country, "vpn": vpn}

        def learn() -> None:
            if not success:
                return
            s.countries.add(country, ts)
            s.hosts.add(host, ts)
            s.src_ips.add(ip, ts)
            s.logon_types.add(ltype, ts)
            s.hours[hour] += 1
            s.successes += 1

        return FeatureResult(self.name, user, "user", user, f, ctx, hits, learn)


# -------------------------------------------------------------------------- process
class ProcGroupState:
    def __init__(self) -> None:
        self.pairs = Profile(4096)
        self.exes = Profile(4096)
        self.total = 0
        self.trees: LRU = LRU(500)       # host -> LRU(entity -> node)


class ProcessFamily(Family):
    name, entity_type, default_technique = "process", "host", "T1059"
    feature_names = ["parent_child_rarity", "process_new_for_group", "office_parent", "shell_child", "encoded_command",
                     "cmdline_entropy", "cmdline_length", "lolbin", "download_indicator", "tree_depth",
                     "suspicious_chain", "user_privileged"]

    def key(self, ev: dict) -> str | None:
        if get(ev, "ala.category") != "process_creation" and not (
                "process" in as_list(get(ev, "event.category")) and "start" in as_list(get(ev, "event.type"))):
            return None
        host = canonical_host(get(ev, "host.name"))
        if not host:
            return None
        return get(ev, "ala.host_group") or host

    def new_state(self) -> ProcGroupState:
        return ProcGroupState()

    @staticmethod
    def _node_id(ev: dict, prefix: str) -> str | None:
        eid = get(ev, f"{prefix}.entity_id")
        if eid:
            return str(eid)
        pid = get(ev, f"{prefix}.pid")
        return f"pid:{pid}" if pid is not None else None

    def compute(self, s: ProcGroupState, ev: dict) -> FeatureResult:
        ts = ts_of(ev)
        host = canonical_host(get(ev, "host.name")) or "?"
        child = _basename(get(ev, "process.executable") or get(ev, "process.name"))
        parent = _basename(get(ev, "process.parent.executable"))
        cmd = str(get(ev, "process.command_line") or "")
        tree: LRU = s.trees.get_or_create(host, lambda: LRU(5000))
        me, par = self._node_id(ev, "process"), self._node_id(ev, "process.parent")
        if me:
            tree[me] = {"p": par, "img": child, "parent_img": parent, "ts": ts, "cmd": cmd[:200]}
        chain = [child]
        cur = par
        depth = 0
        if parent:
            chain.append(parent)
        seen = set()
        while cur and cur in tree and depth < 10 and cur not in seen:
            seen.add(cur)
            node = tree[cur]
            if node.get("parent_img") and node["parent_img"] not in chain[-1:]:
                chain.append(node["parent_img"])
            cur = node.get("p")
            depth += 1
        warm = s.total >= 50
        pair = f"{parent}|{child}"
        freq = (s.pairs.count(pair) + 0.5) / (s.total + 1)
        rarity = min(1.0, -math.log10(freq) / 4.0) if warm else 0.0
        office_anc = any(c in OFFICE for c in chain[1:4])
        suspicious_chain = 1.0 if office_anc and (child in SHELLS or child in LOLBINS or
                                                  any(c in SHELLS for c in chain[1:3])) else 0.0
        f = {
            "parent_child_rarity": rarity,
            "process_new_for_group": 1.0 if warm and not s.exes.seen(child) else 0.0,
            "office_parent": 1.0 if parent in OFFICE else 0.0,
            "shell_child": 1.0 if child in SHELLS else 0.0,
            "encoded_command": 1.0 if _ENC.search(" " + cmd) else 0.0,
            "cmdline_entropy": shannon_entropy(cmd[:4096]),
            "cmdline_length": log1p_scaled(len(cmd)),
            "lolbin": 1.0 if child in LOLBINS else 0.0,
            "download_indicator": 1.0 if _DOWNLOAD.search(cmd) else 0.0,
            "tree_depth": float(min(len(chain), 10)),
            "suspicious_chain": suspicious_chain,
            "user_privileged": 1.0 if get(ev, "ala.user.privileged") else 0.0,
        }
        ctx = {"host": host, "parent": parent, "child": child, "chain": " → ".join(reversed(chain)),
               "command_line": cmd[:300]}
        hits = []
        if suspicious_chain:
            hits.append(_hit("ala-an-suspicious-process-tree", "Suspicious process tree: Office application led to "
                             "a shell or system binary", "high", ["T1204.002", "T1059"], ev, "host", host,
                             [_cond("process.tree", "matches", "office → shell/script/LOLBin", ctx["chain"]),
                              _cond("process.command_line", "observed", None, cmd[:200])], self.name,
                             measured={"chain": list(reversed(chain))}))

        def learn() -> None:
            s.pairs.add(pair, ts)
            s.exes.add(child, ts)
            s.total += 1

        return FeatureResult(self.name, host, "host", host, f, ctx, hits, learn)


# ----------------------------------------------------------------------- dns_domain
class DnsDomainState:
    def __init__(self) -> None:
        self.subs_10m = SlidingDistinct(600)
        self.queries_10m = SlidingCounter(600)
        self.clients_10m = SlidingDistinct(600)
        self.txt_10m = SlidingCounter(600)
        self.nx_10m = SlidingCounter(600)
        self.answers_10m = SlidingCounter(600)
        self.sub_bytes_10m = SlidingSum(600)
        self.answers: LRU = LRU(256)      # qname -> Profile of answer IPs
        self.ttl_min: dict[str, float] = {}
        self.first_ts = 0.0
        self.fired: dict[str, float] = {}


class DnsDomainFamily(Family):
    name, entity_type, default_technique = "dns_domain", "domain", "T1071.004"
    feature_names = ["query_length", "subdomain_entropy", "label_count", "longest_label", "digit_ratio_subdomain",
                     "distinct_subdomains_per_domain_10m", "queries_per_domain_10m", "txt_null_any_ratio_10m",
                     "subdomain_bytes_10m", "nxdomain_ratio_domain_10m", "answer_mismatch", "ttl_anomaly",
                     "domain_threat_intel", "domain_new"]
    DEFAULT_THRESHOLDS = {"tunnel_subdomains": 30, "tunnel_entropy": 3.2, "tunnel_label": 20}

    def key(self, ev: dict) -> str | None:
        q = get(ev, "dns.question.name")
        if not q:
            return None
        return get(ev, "dns.question.registered_domain") or base_domain(q)

    def new_state(self) -> DnsDomainState:
        return DnsDomainState()

    def compute(self, s: DnsDomainState, ev: dict) -> FeatureResult:
        ts = ts_of(ev)
        qname = str(get(ev, "dns.question.name")).lower()
        dom = get(ev, "dns.question.registered_domain") or base_domain(qname)
        sub = subdomain(qname)
        qtype = str(get(ev, "dns.question.type") or "").upper()
        rcode = str(get(ev, "dns.response_code") or "").upper()
        ips = [ip for ip in as_list(get(ev, "dns.resolved_ip")) if ip]
        client = get(ev, "source.ip") or canonical_host(get(ev, "host.name"))
        new_domain = 1.0 if not s.first_ts else 0.0
        if not s.first_ts:
            s.first_ts = ts
        s.subs_10m.add(ts, sub or None)
        s.queries_10m.add(ts)
        s.clients_10m.add(ts, client)
        if qtype in ("TXT", "NULL", "ANY", "CNAME", "MX"):
            s.txt_10m.add(ts)
        if rcode:
            s.answers_10m.add(ts)
            if rcode == "NXDOMAIN":
                s.nx_10m.add(ts)
        if sub:
            s.sub_bytes_10m.add(ts, len(sub))
        prof: Profile | None = s.answers.get(qname)
        mismatch = 0.0
        if ips and prof is not None and prof.total >= 3:
            known = set(prof.counts)
            if not (set(ips) & known):
                prefixes = {ip.rsplit(".", 1)[0] for ip in known if ip.count(".") == 3}
                if not any(ip.rsplit(".", 1)[0] in prefixes for ip in ips if ip.count(".") == 3):
                    mismatch = 1.0
        ttls = [a.get("ttl") for a in as_list(get(ev, "dns.answers")) if isinstance(a, dict) and a.get("ttl")]
        ttl_anom = 0.0
        if ttls and qname in s.ttl_min and prof is not None and prof.total >= 3:
            if min(ttls) < 0.25 * s.ttl_min[qname]:
                ttl_anom = 1.0
        q10 = s.queries_10m.count(ts)
        f = {
            "query_length": float(len(qname)),
            "subdomain_entropy": shannon_entropy(sub.replace(".", "")),
            "label_count": float(qname.count(".") + 1),
            "longest_label": float(longest_label(qname)),
            "digit_ratio_subdomain": digit_ratio(sub),
            "distinct_subdomains_per_domain_10m": float(s.subs_10m.distinct(ts)),
            "queries_per_domain_10m": float(q10),
            "txt_null_any_ratio_10m": s.txt_10m.count(ts) / max(1, q10),
            "subdomain_bytes_10m": log1p_scaled(s.sub_bytes_10m.sum(ts)),
            "nxdomain_ratio_domain_10m": s.nx_10m.count(ts) / max(1, s.answers_10m.count(ts)),
            "answer_mismatch": mismatch,
            "ttl_anomaly": ttl_anom,
            "domain_threat_intel": 1.0 if any(str(h.get("field", "")).startswith("dns") for h in
                                              get(ev, "ala.ti") or []) else 0.0,
            "domain_new": new_domain,
        }
        ctx = {"domain": dom, "qname": qname, "client": client, "answers": ips[:5],
               "baseline_answers": sorted(prof.counts)[:5] if prof else [],
               "distinct_subdomains": int(f["distinct_subdomains_per_domain_10m"])}
        hits = []
        if (f["distinct_subdomains_per_domain_10m"] >= self.t["tunnel_subdomains"]
                and f["subdomain_entropy"] >= self.t["tunnel_entropy"]
                and (f["longest_label"] >= self.t["tunnel_label"] or f["txt_null_any_ratio_10m"] >= 0.5)
                and ts >= s.fired.get("tunnel", 0)):
            s.fired["tunnel"] = ts + 600
            hits.append(_hit("ala-an-dns-tunnelling", f"DNS tunnelling pattern to {dom}", "high",
                             ["T1071.004", "T1048"], ev, "domain", dom,
                             [_cond("distinct_subdomains_10m", ">=", self.t["tunnel_subdomains"],
                                    int(f["distinct_subdomains_per_domain_10m"])),
                              _cond("subdomain_entropy", ">=", self.t["tunnel_entropy"],
                                    round(f["subdomain_entropy"], 2)),
                              _cond("longest_label", ">=", self.t["tunnel_label"], int(f["longest_label"]))],
                             self.name, measured={"client": client, "subdomain_bytes_10m":
                                                  int(s.sub_bytes_10m.sum(ts))}))
        if mismatch and ts >= s.fired.get(f"mm:{qname}", 0):
            s.fired[f"mm:{qname}"] = ts + 600
            server_log = get(ev, "ala.category") == "dns" and get(ev, "ala.product") in ("linux", "windows")
            techs = ["T1557", "T1584.002"] if server_log else ["T1557"]
            hits.append(_hit("ala-an-dns-answer-mismatch", f"DNS answer for {qname} differs from its baseline "
                             "(possible poisoning or spoofing)", "high", techs, ev, "domain", dom,
                             [_cond("dns.resolved_ip", "not in baseline", ctx["baseline_answers"], ips[:5]),
                              _cond("ttl_anomaly", "equals", 1, int(ttl_anom))], self.name,
                             labels=["dns-poisoning"], measured={"client": client}))
        if len(s.fired) > 512:
            s.fired = {k: v for k, v in s.fired.items() if v > ts}

        def learn() -> None:
            if ips:
                p = s.answers.get_or_create(qname, lambda: Profile(16))
                for ip in ips:
                    p.add(ip, ts)
            if ttls:
                s.ttl_min[qname] = min(s.ttl_min.get(qname, float("inf")), float(min(ttls)))
                if len(s.ttl_min) > 512:
                    s.ttl_min.pop(next(iter(s.ttl_min)))

        return FeatureResult(self.name, dom, "domain", dom, f, ctx, hits, learn)


# ------------------------------------------------------------------------- dns_host
class DnsHostState:
    def __init__(self) -> None:
        self.q_1m = SlidingCounter(60)
        self.answers_5m = SlidingCounter(300)
        self.nx_5m = SlidingCounter(300)
        self.domains_5m = SlidingDistinct(300)
        self.nx_domains_5m = SlidingDistinct(300)
        self.fired_until = 0.0


class DnsHostFamily(Family):
    name, entity_type, default_technique = "dns_host", "host", "T1568.002"
    feature_names = ["nxdomain_count_host_5m", "nxdomain_ratio_host_5m", "distinct_domains_host_5m",
                     "distinct_nx_domains_host_5m", "queries_host_1m"]
    DEFAULT_THRESHOLDS = {"dga_nx_domains": 25}

    def key(self, ev: dict) -> str | None:
        if not get(ev, "dns.question.name"):
            return None
        if get(ev, "ala.category") == "dns_query":
            return canonical_host(get(ev, "host.name"))
        return get(ev, "source.ip") or canonical_host(get(ev, "host.name"))

    def new_state(self) -> DnsHostState:
        return DnsHostState()

    def compute(self, s: DnsHostState, ev: dict) -> FeatureResult:
        ts = ts_of(ev)
        key = self.key(ev) or "?"
        dom = get(ev, "dns.question.registered_domain") or base_domain(get(ev, "dns.question.name"))
        rcode = str(get(ev, "dns.response_code") or "").upper()
        s.q_1m.add(ts)
        s.domains_5m.add(ts, dom)
        if rcode:
            s.answers_5m.add(ts)
        if rcode == "NXDOMAIN":
            s.nx_5m.add(ts)
            s.nx_domains_5m.add(ts, dom)
        f = {"nxdomain_count_host_5m": float(s.nx_5m.count(ts)),
             "nxdomain_ratio_host_5m": s.nx_5m.count(ts) / max(1, s.answers_5m.count(ts)),
             "distinct_domains_host_5m": float(s.domains_5m.distinct(ts)),
             "distinct_nx_domains_host_5m": float(s.nx_domains_5m.distinct(ts)),
             "queries_host_1m": float(s.q_1m.count(ts))}
        etype = "host" if get(ev, "ala.category") == "dns_query" or not get(ev, "source.ip") else "ip"
        hits = []
        if f["distinct_nx_domains_host_5m"] >= self.t["dga_nx_domains"] and ts >= s.fired_until:
            s.fired_until = ts + 600
            hits.append(_hit("ala-an-dga-nxdomain", "Burst of failed lookups for random-looking domains (DGA)",
                             "medium", ["T1568.002"], ev, etype, key,
                             [_cond("distinct_nx_domains_5m", ">=", self.t["dga_nx_domains"],
                                    int(f["distinct_nx_domains_host_5m"]))], self.name))
        return FeatureResult(self.name, key, etype, key, f, {"client": key, "domain": dom}, hits)


# ---------------------------------------------------------------------------- network
class NetSrcState:
    def __init__(self) -> None:
        self.conns_5m = SlidingCounter(300)
        self.failed_5m = SlidingCounter(300)
        self.ports_by_dst: LRU = LRU(512)
        self.dsts_by_port: LRU = LRU(256)
        self.bytes_by_dst_1h: LRU = LRU(512)
        self.bytes_total_1h = SlidingSum(3600)
        self.times_by_dst: LRU = LRU(512)
        self.admin_dsts_10m = SlidingDistinct(600)
        self.dst_profile = Profile(1024)
        self.first_ts = 0.0
        self.fired: dict[str, float] = {}


class NetworkFamily(Family):
    name, entity_type, default_technique = "network", "ip", "T1071"
    feature_names = ["distinct_dst_ports_5m", "distinct_dst_hosts_same_port_5m", "conn_count_src_5m",
                     "failed_conn_ratio_5m", "bytes_out_to_dst_1h", "bytes_out_total_1h", "bytes_out_ratio",
                     "dst_external", "dst_new_for_src", "beacon_score", "non_standard_port", "admin_port",
                     "dst_threat_intel", "off_hours"]
    DEFAULT_THRESHOLDS = {"scan_ports": 50, "sweep_hosts": 25, "beacon_score": 0.85, "beacon_min_conns": 10,
                          "exfil_bytes": 100 * 1024 * 1024, "fanout_admin_hosts": 10}

    def key(self, ev: dict) -> str | None:
        if "network" not in as_list(get(ev, "event.category")) or get(ev, "dns.question.name"):
            return None
        if not get(ev, "destination.ip") or not get(ev, "source.ip"):
            return None
        return str(get(ev, "source.ip"))

    def new_state(self) -> NetSrcState:
        return NetSrcState()

    def _fire(self, s: NetSrcState, key: str, ts: float, window: float) -> bool:
        if ts < s.fired.get(key, 0):
            return False
        s.fired[key] = ts + window
        if len(s.fired) > 1024:
            s.fired = {k: v for k, v in s.fired.items() if v > ts}
        return True

    def compute(self, s: NetSrcState, ev: dict) -> FeatureResult:
        ts = ts_of(ev)
        src, dst = str(get(ev, "source.ip")), str(get(ev, "destination.ip"))
        port = get(ev, "destination.port")
        proto = str(get(ev, "network.protocol") or "").lower()
        out_b = float(get(ev, "source.bytes") or 0)
        in_b = float(get(ev, "destination.bytes") or 0)
        types = as_list(get(ev, "event.type"))
        failed = get(ev, "event.outcome") == "failure" or "denied" in types or \
            str(get(ev, "network.state") or "") in ("S0", "REJ", "RSTOS0", "SH")
        if not s.first_ts:
            s.first_ts = ts
        s.conns_5m.add(ts)
        if failed:
            s.failed_5m.add(ts)
        ports: SlidingDistinct = s.ports_by_dst.get_or_create(dst, lambda: SlidingDistinct(300))
        ports.add(ts, port)
        dsts: SlidingDistinct = s.dsts_by_port.get_or_create(str(port), lambda: SlidingDistinct(300))
        dsts.add(ts, dst)
        bytes_dst: SlidingSum = s.bytes_by_dst_1h.get_or_create(dst, lambda: SlidingSum(3600))
        if out_b:
            bytes_dst.add(ts, out_b)
            s.bytes_total_1h.add(ts, out_b)
        times: deque = s.times_by_dst.get_or_create(dst, lambda: deque(maxlen=40))
        times.append(ts)
        ext = is_external(dst)
        if port is not None and int(port) in ADMIN_PORTS and is_internal(dst) and not failed:
            s.admin_dsts_10m.add(ts, dst)
        beacon = 0.0
        if len(times) >= 8:
            st = sorted(times)
            gaps = [b - a for a, b in zip(st, st[1:]) if b - a > 0]
            if len(gaps) >= 6:
                mean = sum(gaps) / len(gaps)
                if 10 <= mean <= 3600:
                    beacon = max(0.0, 1.0 - coefficient_of_variation(gaps))
        nonstd = 0.0
        if proto in STANDARD_PORTS and port is not None and int(port) not in STANDARD_PORTS[proto]:
            nonstd = 1.0
        warm = s.dst_profile.total >= self.warmup * 4
        ti = any(h.get("field") in ("destination.ip",) for h in get(ev, "ala.ti") or [])
        b_dst = bytes_dst.sum(ts)
        f = {
            "distinct_dst_ports_5m": float(ports.distinct(ts)),
            "distinct_dst_hosts_same_port_5m": float(dsts.distinct(ts)),
            "conn_count_src_5m": float(s.conns_5m.count(ts)),
            "failed_conn_ratio_5m": s.failed_5m.count(ts) / max(1, s.conns_5m.count(ts)),
            "bytes_out_to_dst_1h": log1p_scaled(b_dst),
            "bytes_out_total_1h": log1p_scaled(s.bytes_total_1h.sum(ts)),
            "bytes_out_ratio": log1p_scaled(out_b / (in_b + 1.0)) if out_b else 0.0,
            "dst_external": 1.0 if ext else 0.0,
            "dst_new_for_src": 1.0 if warm and not s.dst_profile.seen(dst) else 0.0,
            "beacon_score": beacon,
            "non_standard_port": nonstd,
            "admin_port": 1.0 if port is not None and int(port) in ADMIN_PORTS else 0.0,
            "dst_threat_intel": 1.0 if ti else 0.0,
            "off_hours": _off_hours(ev),
        }
        dst_name = get(ev, "destination.domain") or get(ev, "tls.client.server_name") or get(ev, "url.domain") or dst
        ctx = {"src_ip": src, "dst": dst, "dst_name": dst_name, "port": port, "protocol": proto,
               "bytes_out_1h": int(b_dst), "connections": len(times)}
        hits: list[RuleHit] = []
        if f["distinct_dst_ports_5m"] >= self.t["scan_ports"] and self._fire(s, f"scan:{dst}", ts, 300):
            hits.append(_hit("ala-an-port-scan", f"Port scan of {dst}", "medium", ["T1046"], ev, "ip", src,
                             [_cond("distinct_dst_ports_5m", ">=", self.t["scan_ports"],
                                    int(f["distinct_dst_ports_5m"])), _cond("destination.ip", "equals", dst, dst)],
                             self.name))
        if f["distinct_dst_hosts_same_port_5m"] >= self.t["sweep_hosts"] and self._fire(s, f"sweep:{port}", ts, 300):
            hits.append(_hit("ala-an-host-sweep", f"Host sweep on port {port}", "medium", ["T1046", "T1018"], ev, "ip",
                             src, [_cond("distinct_dst_hosts_5m", ">=", self.t["sweep_hosts"],
                                         int(f["distinct_dst_hosts_same_port_5m"])),
                                   _cond("destination.port", "equals", port, port)], self.name))
        if (beacon >= self.t["beacon_score"] and len(times) >= self.t["beacon_min_conns"] and ext
                and self._fire(s, f"beacon:{dst}", ts, 3600)):
            techs = ["T1071", "T1573"] if proto in ("tls", "ssl") or port == 443 else ["T1071"]
            hits.append(_hit("ala-an-beaconing", f"Regular beaconing to {dst_name}", "high", techs, ev, "ip", src,
                             [_cond("beacon_score", ">=", self.t["beacon_score"], round(beacon, 3)),
                              _cond("connections", ">=", self.t["beacon_min_conns"], len(times))], self.name,
                             measured={"period_s": round(sum(b - a for a, b in zip(sorted(times),
                                                                                    sorted(times)[1:]))
                                                         / max(1, len(times) - 1), 1)}))
        if b_dst >= self.t["exfil_bytes"] and ext and self._fire(s, f"exfil:{dst}", ts, 3600):
            name = str(dst_name).lower()
            if ti or s.fired.get(f"beacon:{dst}"):
                techs = ["T1041"]
            elif any(c in name for c in CLOUD_STORAGE):
                techs = ["T1567.002"]
            else:
                techs = ["T1048"]
            hits.append(_hit("ala-an-exfil-volume", f"Large outbound transfer to {dst_name}", "high", techs, ev, "ip",
                             src, [_cond("bytes_out_to_dst_1h", ">=", int(self.t["exfil_bytes"]), int(b_dst))],
                             self.name, measured={"megabytes": round(b_dst / 1048576, 1)}))
        if s.admin_dsts_10m.distinct(ts) >= self.t["fanout_admin_hosts"] and self._fire(s, "fanout", ts, 600):
            hits.append(_hit("ala-an-lateral-fanout", "One host connected to many internal hosts on admin ports",
                             "high", ["T1021", "T1570"], ev, "ip", src,
                             [_cond("internal_hosts_on_admin_ports_10m", ">=", self.t["fanout_admin_hosts"],
                                    s.admin_dsts_10m.distinct(ts))], self.name,
                             measured={"hosts": s.admin_dsts_10m.values()[:20]}))
        if ti and self._fire(s, f"ti:{dst}", ts, 3600):
            hit_ti = next(h for h in get(ev, "ala.ti") if h.get("field") == "destination.ip")
            hits.append(_hit("ala-an-threat-intel-ip", f"Connection to threat-intelligence listed address {dst}",
                             "high", ["T1071"], ev, "ip", src,
                             [_cond("destination.ip", "in threat intel", hit_ti.get("source"), dst)], self.name,
                             score=min(95, 50 + int(hit_ti.get("confidence", 70)) // 2)))
        if get(ev, "ala.cleartext_credentials") and self._fire(s, f"clear:{dst}", ts, 3600):
            cc = get(ev, "ala.cleartext_credentials")
            hits.append(_hit("ala-an-cleartext-credentials", f"Credentials sent in cleartext ({cc.get('protocol')})",
                             "medium", ["T1040"], ev, "ip", src,
                             [_cond("protocol", "equals", cc.get("protocol"), cc.get("protocol")),
                              _cond("username", "observed", None, cc.get("username"))], self.name,
                             labels=["cleartext-credentials"]))
        if nonstd and ext and self._fire(s, f"nonstd:{dst}:{port}", ts, 3600):
            hits.append(_hit("ala-an-nonstandard-port", f"{proto.upper()} on non-standard port {port}", "low",
                             ["T1571"], ev, "ip", src, [_cond("destination.port", "not standard for " + proto,
                                                              sorted(STANDARD_PORTS[proto]), port)], self.name))

        def learn() -> None:
            s.dst_profile.add(dst, ts)

        return FeatureResult(self.name, src, "ip", src, f, ctx, hits, learn)


# ------------------------------------------------------------------------------ cloud
class CloudIdState:
    def __init__(self) -> None:
        self.calls_10m = SlidingCounter(600)
        self.apis_1h = SlidingDistinct(3600)
        self.errors_1h = SlidingCounter(3600)
        self.total_1h = SlidingCounter(3600)
        self.getobj_1h = SlidingCounter(3600)
        self.denied_apis_10m = SlidingDistinct(600)
        self.apis = Profile(512)
        self.regions = Profile(64)
        self.ips = Profile(256)
        self.last_ts = 0.0
        self.events = 0
        self.fired: dict[str, float] = {}


class CloudFamily(Family):
    name, entity_type, default_technique = "cloud", "user", "T1078.004"
    feature_names = ["api_calls_10m", "distinct_apis_1h", "error_ratio_1h", "api_new_for_identity",
                     "region_new_for_identity", "src_ip_new_for_identity", "sensitive_api", "dormant_days",
                     "console_without_mfa"]
    DEFAULT_THRESHOLDS = {"dormant_days": 30, "bulk_reads": 500, "denied_apis": 10}

    def key(self, ev: dict) -> str | None:
        if get(ev, "ala.product") not in CLOUD_PRODUCTS:
            return None
        return get(ev, "ala.user.canonical") or get(ev, "ala.cloud_identity") or get(ev, "user.name")

    def new_state(self) -> CloudIdState:
        return CloudIdState()

    def compute(self, s: CloudIdState, ev: dict) -> FeatureResult:
        ts = ts_of(ev)
        ident = self.key(ev) or "?"
        api = str(get(ev, "event.action") or "")
        region = get(ev, "cloud.region")
        ip = get(ev, "source.ip")
        failed = get(ev, "event.outcome") == "failure"
        dormant = (ts - s.last_ts) / 86400.0 if s.last_ts else 0.0
        warm = s.events >= self.warmup * 4
        s.calls_10m.add(ts)
        s.apis_1h.add(ts, api)
        s.total_1h.add(ts)
        if failed:
            s.errors_1h.add(ts)
            s.denied_apis_10m.add(ts, api)
        if api == "GetObject":
            s.getobj_1h.add(ts)
        f = {
            "api_calls_10m": float(s.calls_10m.count(ts)),
            "distinct_apis_1h": float(s.apis_1h.distinct(ts)),
            "error_ratio_1h": s.errors_1h.count(ts) / max(1, s.total_1h.count(ts)),
            "api_new_for_identity": 1.0 if warm and not s.apis.seen(api) else 0.0,
            "region_new_for_identity": 1.0 if warm and region and not s.regions.seen(region) else 0.0,
            "src_ip_new_for_identity": 1.0 if warm and ip and not s.ips.seen(ip) else 0.0,
            "sensitive_api": 1.0 if SENSITIVE_API.match(api.split(".")[-1].split(":")[0].split("/")[-1]) else 0.0,
            "dormant_days": log1p_scaled(min(dormant, 365.0)),
            "console_without_mfa": 1.0 if api in ("ConsoleLogin", "azure-signin") and get(ev, "ala.mfa_used") is False
            else 0.0,
        }
        ctx = {"identity": ident, "api": api, "region": region, "src_ip": ip, "dormant_days": round(dormant, 1)}
        hits = []
        if (api in ("CreateAccessKey", "CreateServiceAccountKey") or "service principal credentials" in api.lower()) \
                and dormant >= self.t["dormant_days"] and s.last_ts:
            hits.append(_hit("ala-an-dormant-identity-key", "New access key for an identity dormant for "
                             f"{int(dormant)} days", "high", ["T1098.001"], ev, "user", ident,
                             [_cond("dormant_days", ">=", self.t["dormant_days"], round(dormant, 1)),
                              _cond("event.action", "equals", api, api)], self.name))
        if s.getobj_1h.count(ts) >= self.t["bulk_reads"] and ts >= s.fired.get("bulk", 0):
            s.fired["bulk"] = ts + 3600
            hits.append(_hit("ala-an-bulk-object-reads", "Bulk cloud storage object reads", "high", ["T1530"], ev,
                             "user", ident, [_cond("GetObject_1h", ">=", self.t["bulk_reads"],
                                                   s.getobj_1h.count(ts))], self.name))
        if s.denied_apis_10m.distinct(ts) >= self.t["denied_apis"] and ts >= s.fired.get("denied", 0):
            s.fired["denied"] = ts + 600
            hits.append(_hit("ala-an-cloud-enumeration", "Many different cloud API calls denied (enumeration)",
                             "medium", ["T1580", "T1526"], ev, "user", ident,
                             [_cond("distinct_denied_apis_10m", ">=", self.t["denied_apis"],
                                    s.denied_apis_10m.distinct(ts))], self.name))
        s.last_ts = max(s.last_ts, ts)
        s.events += 1

        def learn() -> None:
            s.apis.add(api, ts)
            s.regions.add(region, ts)
            s.ips.add(ip, ts)

        return FeatureResult(self.name, ident, "user", ident, f, ctx, hits, learn)


# -------------------------------------------------------------------------- registry
ML_FAMILIES = ("auth_src", "auth_user", "process", "dns_domain", "dns_host", "network", "cloud")
RULE_ONLY_FAMILIES = ("host", "iam", "ids")


def build_families(warmup: int = 5, thresholds: dict[str, dict[str, float]] | None = None) -> dict[str, Family]:
    thresholds = thresholds or {}
    fams: list[Family] = [AuthSrcFamily(warmup, thresholds.get("auth_src")),
                          AuthUserFamily(warmup, thresholds.get("auth_user")),
                          ProcessFamily(warmup, thresholds.get("process")),
                          DnsDomainFamily(warmup, thresholds.get("dns_domain")),
                          DnsHostFamily(warmup, thresholds.get("dns_host")),
                          NetworkFamily(warmup, thresholds.get("network")),
                          CloudFamily(warmup, thresholds.get("cloud"))]
    return {f.name: f for f in fams}


def default_family_for(ev: dict) -> tuple[str, str, str]:
    """(family, entity_type, entity_value) for rule hits that do not name a family."""
    cats = as_list(get(ev, "event.category"))
    ents = get(ev, "ala.entities") or {}
    if get(ev, "ala.product") in CLOUD_PRODUCTS and get(ev, "event.kind") != "alert":
        v = get(ev, "ala.user.canonical") or get(ev, "ala.cloud_identity") or get(ev, "user.name")
        if not v and get(ev, "source.ip"):                      # web firewall, load balancer: nobody signed in
            return "cloud", "ip", str(get(ev, "source.ip"))
        return "cloud", "user", str(v or "?")
    if get(ev, "source.ip") and failed_logon(ev):
        return "auth_src", "ip", str(get(ev, "source.ip"))      # the account is the target, the address the actor
    if "authentication" in cats and get(ev, "ala.user.canonical"):
        return "auth_user", "user", get(ev, "ala.user.canonical")
    if get(ev, "event.kind") == "alert" and get(ev, "source.ip"):
        return "ids", "ip", str(get(ev, "source.ip"))
    if "iam" in cats:
        v = (ents.get("user") or [get(ev, "user.name") or "?"])[0]
        return "iam", "user", str(v)
    host = canonical_host(get(ev, "host.name"))
    if host:
        return "host", "host", host
    ip = get(ev, "source.ip")
    if ip:
        return "network", "ip", str(ip)
    user = get(ev, "ala.user.canonical")
    return ("iam", "user", str(user)) if user else ("host", "host", "unknown")
