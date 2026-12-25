"""Linux auditd parser. Groups the records of one audit event (same serial) into one ECS event.

Handles raw and ENRICHED log formats, hex-encoded EXECVE arguments and PROCTITLE, and the
record types ALA's detections need: process execution, sensitive-file access, network
connects, authentication, account changes, and audit-system tampering (rules removed,
auditd stopped).
"""
from __future__ import annotations

import re
from typing import Any

from ..schema.event import Event, set_if, set_path
from ..util.net import norm_ip
from .base import ParseError, Parser, RawRecord

_HDR = re.compile(r"type=(?P<type>\S+)\s+msg=audit\((?P<ts>\d+(?:\.\d+)?):(?P<serial>\d+)\):\s?(?P<body>.*)$", re.S)
_KV = re.compile(r"([A-Za-z_][\w-]*)=(\"(?:[^\"\\]|\\.)*\"|'[^']*'|\S+)")
_HEX = re.compile(r"^[0-9A-Fa-f]+$")
_ENRICHED_KEYS = {"UID", "AUID", "EUID", "SUID", "FSUID", "GID", "EGID", "SGID", "FSGID", "OUID", "OGID", "ARCH",
                  "SYSCALL", "SADDR"}

MULTI_TYPES = {"SYSCALL", "EXECVE", "PATH", "CWD", "PROCTITLE", "SOCKADDR", "BPRM_FCAPS", "OBJ_PID",
               "MMAP", "NETFILTER_CFG", "IPC", "FD_PAIR", "CAPSET", "SECCOMP", "AVC"}
SYSCALLS = {
    "c000003e": {59: "execve", 322: "execveat", 2: "open", 257: "openat", 42: "connect", 87: "unlink",
                 263: "unlinkat", 82: "rename", 316: "renameat2", 90: "chmod", 268: "fchmodat", 92: "chown",
                 105: "setuid", 101: "ptrace", 175: "init_module", 313: "finit_module", 176: "delete_module",
                 49: "bind", 43: "accept", 288: "accept4", 165: "mount", 62: "kill"},
    "c00000b7": {221: "execve", 281: "execveat", 56: "openat", 203: "connect", 35: "unlinkat", 38: "renameat",
                 117: "ptrace", 105: "init_module", 273: "finit_module", 200: "bind"},
    "40000003": {11: "execve", 5: "open", 295: "openat", 102: "socketcall", 10: "unlink", 26: "ptrace"},
}
AUTH_TYPES = {"USER_AUTH", "USER_LOGIN", "USER_ACCT", "USER_START", "USER_ERR", "CRED_ACQ", "CRED_REFR",
              "USER_CMD", "ANOM_LOGIN_FAILURES"}
IAM_TYPES = {"ADD_USER": "user-account-created", "DEL_USER": "user-account-deleted",
             "ADD_GROUP": "group-created", "DEL_GROUP": "group-deleted", "USER_MGMT": "user-account-changed",
             "GRP_MGMT": "group-changed", "ROLE_ASSIGN": "role-assigned", "USER_CHAUTHTOK": "password-changed"}


def _unquote(v: str) -> str:
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    return v


def _decode(v: str) -> str:
    """auditd hex-encodes values that contain spaces or special characters."""
    if v.startswith(("\"", "'")):
        return _unquote(v)
    if v != "(null)" and len(v) % 2 == 0 and len(v) >= 2 and _HEX.match(v):
        try:
            return bytes.fromhex(v).decode("utf-8", errors="replace").replace("\x00", " ").strip()
        except ValueError:
            return v
    return v


def parse_kv(body: str) -> tuple[dict[str, str], dict[str, str]]:
    raw, _, enriched = body.partition("\x1d")
    fields = {k: v for k, v in _KV.findall(raw)}
    if "msg" in fields and fields["msg"].startswith("'"):
        inner = _unquote(fields.pop("msg"))
        for k, v in _KV.findall(inner):
            fields.setdefault(k, v)
    enr = {k: _unquote(v) for k, v in _KV.findall(enriched)}
    # Some shippers replace the \x1d separator with a space or drop it; ENRICHED keys are upper-case.
    for k in [k for k in fields if k in _ENRICHED_KEYS]:
        enr.setdefault(k, _unquote(fields.pop(k)))
    return fields, enr


def _sockaddr(hexval: str) -> tuple[str | None, int | None]:
    try:
        b = bytes.fromhex(hexval)
    except ValueError:
        return None, None
    if len(b) >= 8 and int.from_bytes(b[0:2], "little") == 2:  # AF_INET
        return ".".join(str(x) for x in b[4:8]), int.from_bytes(b[2:4], "big")
    if len(b) >= 24 and int.from_bytes(b[0:2], "little") == 10:  # AF_INET6
        import ipaddress
        return str(ipaddress.IPv6Address(b[8:24])), int.from_bytes(b[2:4], "big")
    return None, None


class AuditdParser(Parser):
    names = ("auditd", "linux_audit", "audit")

    def __init__(self) -> None:
        self._pending: dict[str, dict[str, Any]] = {}

    def parse(self, rec: RawRecord) -> list[Event]:
        line = rec.text().strip()
        idx = line.find("type=")
        if idx > 0:
            line = line[idx:]
        m = _HDR.match(line)
        if not m:
            raise ParseError("not an auditd record")
        serial, rtype = m["serial"], m["type"]
        out: list[Event] = []
        for s in [s for s in self._pending if s != serial]:
            out.extend(self._emit(s))
        group = self._pending.setdefault(serial, {"ts": m["ts"], "records": [], "rec": rec, "lines": []})
        fields, enr = parse_kv(m["body"])
        group["records"].append((rtype, fields, enr))
        group["lines"].append(line)
        if rtype == "EOE" or rtype not in MULTI_TYPES:
            out.extend(self._emit(serial))
        return out

    def flush(self) -> list[Event]:
        out: list[Event] = []
        for s in list(self._pending):
            out.extend(self._emit(s))
        return out

    def _emit(self, serial: str) -> list[Event]:
        g = self._pending.pop(serial, None)
        if not g:
            return []
        rec: RawRecord = g["rec"]
        records = [r for r in g["records"] if r[0] != "EOE"]
        if not records:
            return []
        ev = self.make(rec, float(g["ts"]), original="\n".join(g["lines"]),
                       raw_event_id=f"audit:{g['ts']}:{serial}", product="linux", service="auditd")
        host = rec.meta.get("sender_host")
        if host:
            ev["host"] = {"name": host, "hostname": host.split(".")[0]}
        ev.setdefault("host", {})["os"] = {"type": "linux", "family": "linux"}
        ev["event"].update({"module": "auditd", "dataset": "auditd.log"})
        merged: dict[str, Any] = {"type": [r[0] for r in records]}
        enriched: dict[str, str] = {}
        args: dict[int, str] = {}
        paths: list[str] = []
        sock = None
        for rtype, fields, enr in records:
            enriched.update(enr)
            if rtype == "EXECVE":
                for k, v in fields.items():
                    if re.fullmatch(r"a\d+", k):
                        args[int(k[1:])] = _decode(v)
                    merged.setdefault(k, _decode(v))
            elif rtype == "PATH":
                name = _decode(fields.get("name", ""))
                if name and fields.get("nametype") != "PARENT":
                    paths.append(name)
            elif rtype == "PROCTITLE":
                merged["proctitle"] = _decode(fields.get("proctitle", ""))
            elif rtype == "SOCKADDR":
                sock = _sockaddr(fields.get("saddr", ""))
            elif rtype == "CWD":
                merged["cwd"] = _decode(fields.get("cwd", ""))
            else:
                for k, v in fields.items():
                    merged.setdefault(k, _decode(v) if k in ("exe", "comm", "key", "acct", "cmd") else _unquote(v))
        if paths:
            merged["name"] = paths[0]
            for i, p in enumerate(paths):
                merged[f"name_{i}"] = p
        rtypes = set(merged["type"])
        arch = str(merged.get("arch", "")).lower()
        syscall = enriched.get("SYSCALL")
        if not syscall and str(merged.get("syscall", "")).isdigit():
            syscall = SYSCALLS.get(arch, {}).get(int(merged["syscall"]))
        if syscall:
            merged["syscall_name"] = syscall
        ev["auditd"] = {"data": {k: v for k, v in merged.items() if k not in ("msg",)}, "serial": serial}
        ev["ala"]["native"] = merged
        # identities: auid = login user (who really did it), uid/euid = effective
        auid_name = enriched.get("AUID")
        uid_name = enriched.get("UID") or enriched.get("EUID")
        auid = merged.get("auid")
        if auid_name and auid_name not in ("unset", "4294967295"):
            set_path(ev, "user.name", auid_name)
        elif merged.get("acct"):
            set_path(ev, "user.name", merged["acct"])
        if auid and auid not in ("4294967295", "-1", "unset"):
            set_path(ev, "user.id", auid)
        set_if(ev, "user.effective.name", uid_name)
        set_if(ev, "user.effective.id", merged.get("euid") or merged.get("uid"))
        if merged.get("exe"):
            set_path(ev, "process.executable", merged["exe"])
            set_path(ev, "process.name", str(merged["exe"]).rsplit("/", 1)[-1])
        elif merged.get("comm"):
            set_path(ev, "process.name", merged["comm"])
        for key, path in (("pid", "process.pid"), ("ppid", "process.parent.pid")):
            if str(merged.get(key, "")).isdigit():
                set_path(ev, path, int(merged[key]))
        set_if(ev, "process.working_directory", merged.get("cwd"))
        if merged.get("key") and merged["key"] != "(null)":
            set_path(ev, "tags", [f"audit-key:{merged['key']}"])
        success = str(merged.get("success", merged.get("res", "yes"))).lower() in ("yes", "success", "1")
        outcome = "success" if success else "failure"
        if "EXECVE" in rtypes or syscall in ("execve", "execveat"):
            cmd = " ".join(args[i] for i in sorted(args)) if args else merged.get("proctitle", "")
            set_if(ev, "process.command_line", cmd)
            set_if(ev, "process.args", [args[i] for i in sorted(args)] or None)
            ev["ala"]["category"] = "process_creation"
            ev["event"].update({"category": ["process"], "type": ["start"], "action": "executed", "outcome": outcome})
        elif syscall in ("open", "openat") and paths:
            set_path(ev, "file.path", paths[-1] if len(paths) > 1 else paths[0])
            ev["ala"]["category"] = "file_access"
            ev["event"].update({"category": ["file"], "type": ["access"], "action": "opened-file", "outcome": outcome})
        elif syscall in ("unlink", "unlinkat", "rename", "renameat2") and paths:
            set_path(ev, "file.path", paths[-1])
            ev["ala"]["category"] = "file_delete" if "unlink" in syscall else "file_rename"
            ev["event"].update({"category": ["file"], "type": ["deletion" if "unlink" in syscall else "change"],
                                "action": "deleted-file" if "unlink" in syscall else "renamed-file",
                                "outcome": outcome})
        elif syscall == "connect" and sock and sock[0]:
            set_path(ev, "destination.ip", sock[0])
            if sock[1]:
                set_path(ev, "destination.port", sock[1])
            ev["ala"]["category"] = "network_connection"
            ev["event"].update({"category": ["network"], "type": ["connection", "start"], "action": "connected-to",
                                "outcome": outcome})
        elif rtypes & AUTH_TYPES:
            ip = norm_ip(merged.get("addr"))
            if ip:
                set_path(ev, "source.ip", ip)
            set_if(ev, "source.domain", merged.get("hostname") if merged.get("hostname") not in ("?", "") else None)
            action = {"USER_LOGIN": "logged-in", "USER_AUTH": "authenticated", "USER_ACCT": "was-authorized",
                      "USER_START": "session-started", "USER_ERR": "auth-error", "USER_CMD": "ran-command",
                      "ANOM_LOGIN_FAILURES": "login-failures-exceeded"}.get(next(iter(rtypes & AUTH_TYPES)),
                                                                            "authenticated")
            res = str(merged.get("res", "")).lower()
            outcome = "failure" if res in ("failed", "fail", "0") else "success"
            if action == "ran-command" and merged.get("cmd"):
                set_path(ev, "process.command_line", merged["cmd"])
            ev["event"].update({"category": ["authentication"], "type": ["start"], "action": action,
                                "outcome": outcome})
        elif "CONFIG_CHANGE" in rtypes:
            op = str(merged.get("op", ""))
            ev["event"].update({"category": ["configuration"], "type": ["change"], "action": "audit-config-changed",
                                "outcome": outcome})
            removed = "remove" in op or str(merged.get("audit_enabled")) == "0" or op == "remove_rule"
            if removed:
                ev["event"]["reason"] = "audit rule removed or auditing disabled"
                ev["ala"]["audit_tamper"] = True
        elif rtypes & {"DAEMON_END", "DAEMON_ABORT"} or (
                "SERVICE_STOP" in rtypes and "audit" in str(merged.get("unit", ""))):
            ev["event"].update({"category": ["configuration"], "type": ["change"], "action": "audit-daemon-stopped",
                                "outcome": "success"})
            ev["ala"]["audit_tamper"] = True
        elif rtypes & set(IAM_TYPES):
            action = IAM_TYPES[next(iter(rtypes & set(IAM_TYPES)))]
            ev["event"].update({"category": ["iam"], "type": ["change"], "action": action, "outcome": outcome})
            set_if(ev, "user.target.name", merged.get("acct") or merged.get("id"))
        else:
            ev["event"].update({"category": ["host"], "type": ["info"],
                                "action": f"audit-{next(iter(rtypes)).lower()}", "outcome": outcome})
        return [ev]
