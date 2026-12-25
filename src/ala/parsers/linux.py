"""Linux syslog / auth.log / secure parser (sshd, sudo, su, account management, cron, systemd).

Lines whose program is a DNS server, the kernel firewall, pfSense filterlog or auditd are
handed to the matching specialised parser, so a single syslog feed can carry all of them.
"""
from __future__ import annotations

import re
from typing import Callable

from ..schema.event import Event, set_if, set_path
from ..util.net import norm_ip
from .base import ParseError, Parser, RawRecord
from .devices import cisco, esxi, is_device_message
from .syslog_header import SyslogHeader, parse_header

_SSH_FAILED = re.compile(r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>.*?) from (?P<ip>\S+)"
                         r" port (?P<port>\d+)")
_SSH_ACCEPTED = re.compile(r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
_SSH_INVALID = re.compile(r"^Invalid user (?P<user>.*?) from (?P<ip>\S+)(?: port (?P<port>\d+))?")
_SSH_MAXAUTH = re.compile(r"^error: maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S+)"
                          r" from (?P<ip>\S+) port (?P<port>\d+)")
_SSH_CLOSED = re.compile(r"^(?:Disconnected from|Connection closed by|Received disconnect from)\s+"
                         r"(?:(?:invalid |authenticating )?user (?P<user>\S+) )?(?P<ip>[0-9a-fA-F:.]+)"
                         r"(?: port (?P<port>\d+))?")
_PAM_FAIL = re.compile(r"pam_unix\((?P<svc>[^:]+):auth\): authentication failure;(?P<rest>.*)$")
_PAM_SESSION = re.compile(r"pam_unix\((?P<svc>[^:]+):session\): session (?P<what>opened|closed) for user "
                          r"(?P<user>[^\s(]+)(?:\(uid=\d+\))?(?: by (?P<by>[^\s(]*)(?:\(uid=(?P<uid>\d+)\))?)?")
_SUDO = re.compile(r"^\s*(?P<user>\S+) : (?:(?P<fail>[^;]*?(?:incorrect password attempts?|NOT in sudoers|"
                   r"command not allowed|a password is required|not allowed to execute)[^;]*) ; )?"
                   r"TTY=(?P<tty>\S+) ; PWD=(?P<pwd>.*?) ; USER=(?P<runas>\S+) ;(?: GROUP=\S+ ;)?"
                   r"(?: ENV=.*? ;)?(?: COMMAND=(?P<cmd>.*))?$")
_SU_FAILED = re.compile(r"^FAILED SU \(to (?P<runas>\S+)\) (?P<user>\S+) on (?P<tty>\S+)")
_SU_OK = re.compile(r"^(?:Successful su for (?P<runas2>\S+) by (?P<user2>\S+)|\(to (?P<runas>\S+)\) (?P<user>\S+) on "
                    r"(?P<tty>\S+))")
_NEW_USER = re.compile(r"new user: name=(?P<user>[^,]+), UID=(?P<uid>\d+)")
_NEW_GROUP = re.compile(r"(?:new group: name=|group added to /etc/group: name=)(?P<group>[^,]+)")
_ADD_TO_GROUP = re.compile(r"add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'|user (?P<user2>\S+) added "
                           r"by \S+ to group (?P<group2>\S+)")
_DEL_USER = re.compile(r"delete user '(?P<user>[^']+)'")
_PASSWD = re.compile(r"password changed for (?P<user>\S+)")
_CRON_CMD = re.compile(r"^\((?P<user>[^)]+)\) CMD \((?P<cmd>.*)\)\s*$")
_CRONTAB = re.compile(r"^\((?P<user>[^)]+)\) (?P<op>REPLACE|BEGIN EDIT|END EDIT|DELETE|LIST) \((?P<target>[^)]+)\)")
_KV_REST = re.compile(r"(\w+)=(\S*)")

PRIV_GROUPS = {"sudo", "wheel", "admin", "root", "adm", "docker", "lxd", "disk", "shadow"}


def _auth(ev: Event, outcome: str, action: str, user: str | None, ip: str | None, port: str | None = None,
          method: str | None = None) -> None:
    ev["event"].update({"category": ["authentication"], "type": ["start"], "action": action, "outcome": outcome})
    set_if(ev, "user.name", user)
    nip = norm_ip(ip)
    if nip:
        set_path(ev, "source.ip", nip)
        if port and str(port).isdigit():
            set_path(ev, "source.port", int(port))
    set_if(ev, "ala.auth_method", method)


def _sshd(ev: Event, msg: str) -> None:
    ev["ala"]["service"] = "sshd"
    for rx, outcome, action in ((_SSH_FAILED, "failure", "ssh-login-failed"), (_SSH_ACCEPTED, "success", "ssh-login"),
                                (_SSH_MAXAUTH, "failure", "ssh-max-auth-exceeded")):
        m = rx.match(msg)
        if m:
            user = m["user"]
            _auth(ev, outcome, action, user, m["ip"], m["port"], m.groupdict().get("method"))
            if m.groupdict().get("invalid"):
                ev["event"]["reason"] = "invalid user"
            set_path(ev, "network.protocol", "ssh")
            return
    m = _SSH_INVALID.match(msg)
    if m:
        _auth(ev, "failure", "ssh-invalid-user", m["user"], m["ip"], m["port"])
        ev["event"]["reason"] = "invalid user"
        return
    m = _PAM_FAIL.search(msg)
    if m:
        kv = dict(_KV_REST.findall(m["rest"]))
        _auth(ev, "failure", "pam-auth-failed", kv.get("user") or None, kv.get("rhost") or None)
        return
    m = _PAM_SESSION.search(msg)
    if m:
        ev["event"].update({"category": ["session"], "type": ["start" if m["what"] == "opened" else "end"],
                            "action": f"session-{m['what']}", "outcome": "success"})
        set_if(ev, "user.name", m["user"])
        return
    m = _SSH_CLOSED.match(msg)
    if m:
        ev["event"].update({"category": ["session"], "type": ["end"], "action": "ssh-disconnected"})
        set_if(ev, "user.name", m["user"])
        nip = norm_ip(m["ip"])
        if nip:
            set_path(ev, "source.ip", nip)


def _sudo(ev: Event, msg: str) -> None:
    ev["ala"]["service"] = "sudo"
    m = _SUDO.match(msg)
    if m:
        set_if(ev, "user.name", m["user"])
        set_if(ev, "user.effective.name", m["runas"])
        set_if(ev, "process.working_directory", m["pwd"])
        if m["cmd"]:
            cmd = m["cmd"].strip()
            set_path(ev, "process.command_line", cmd)
            set_path(ev, "process.executable", cmd.split(" ", 1)[0])
            set_path(ev, "process.name", cmd.split(" ", 1)[0].rsplit("/", 1)[-1])
        if m["fail"]:
            ev["event"].update({"category": ["authentication", "process"], "type": ["start"],
                                "action": "sudo-denied", "outcome": "failure", "reason": m["fail"].strip()})
        else:
            ev["event"].update({"category": ["process"], "type": ["start"], "action": "sudo-command",
                                "outcome": "success"})
        return
    m = _PAM_FAIL.search(msg)
    if m:
        kv = dict(_KV_REST.findall(m["rest"]))
        _auth(ev, "failure", "sudo-auth-failed", kv.get("ruser") or kv.get("logname") or None, None)
        set_if(ev, "user.effective.name", kv.get("user"))
        return
    m = _PAM_SESSION.search(msg)
    if m:
        ev["event"].update({"category": ["session"], "type": ["start" if m["what"] == "opened" else "end"],
                            "action": f"sudo-session-{m['what']}", "outcome": "success"})
        set_if(ev, "user.effective.name", m["user"])
        set_if(ev, "user.name", m["by"])


def _su(ev: Event, msg: str) -> None:
    ev["ala"]["service"] = "su"
    m = _SU_FAILED.match(msg)
    if m:
        _auth(ev, "failure", "su-failed", m["user"], None)
        set_if(ev, "user.effective.name", m["runas"])
        return
    m = _SU_OK.match(msg)
    if m:
        _auth(ev, "success", "su", m["user"] or m["user2"], None)
        set_if(ev, "user.effective.name", m["runas"] or m["runas2"])
        return
    m = _PAM_SESSION.search(msg)
    if m and m["what"] == "opened":
        ev["event"].update({"category": ["session"], "type": ["start"], "action": "su-session-opened",
                            "outcome": "success"})
        set_if(ev, "user.effective.name", m["user"])
        set_if(ev, "user.name", m["by"])
        return
    m = _PAM_FAIL.search(msg)
    if m:
        kv = dict(_KV_REST.findall(m["rest"]))
        _auth(ev, "failure", "su-auth-failed", kv.get("ruser") or kv.get("logname") or None, None)
        set_if(ev, "user.effective.name", kv.get("user"))


def _account(ev: Event, msg: str) -> None:
    ev["ala"]["service"] = "auth"
    m = _NEW_USER.search(msg)
    if m:
        ev["event"].update({"category": ["iam"], "type": ["user", "creation"], "action": "user-account-created",
                            "outcome": "success"})
        set_path(ev, "user.target.name", m["user"].strip())
        set_path(ev, "user.target.id", m["uid"])
        return
    m = _ADD_TO_GROUP.search(msg)
    if m:
        group = m["group"] or m["group2"]
        ev["event"].update({"category": ["iam"], "type": ["group", "change"], "action": "added-member-to-group",
                            "outcome": "success"})
        set_path(ev, "user.target.name", m["user"] or m["user2"])
        set_path(ev, "group.name", group)
        if group in PRIV_GROUPS:
            ev["ala"]["privileged_group"] = True
        return
    m = _NEW_GROUP.search(msg)
    if m:
        ev["event"].update({"category": ["iam"], "type": ["group", "creation"], "action": "group-created",
                            "outcome": "success"})
        set_path(ev, "group.name", m["group"].strip())
        return
    m = _DEL_USER.search(msg)
    if m:
        ev["event"].update({"category": ["iam"], "type": ["user", "deletion"], "action": "user-account-deleted",
                            "outcome": "success"})
        set_path(ev, "user.target.name", m["user"])
        return
    m = _PASSWD.search(msg)
    if m:
        ev["event"].update({"category": ["iam"], "type": ["user", "change"], "action": "password-changed",
                            "outcome": "success"})
        set_path(ev, "user.target.name", m["user"])


def _cron(ev: Event, msg: str) -> None:
    ev["ala"]["service"] = "cron"
    m = _CRON_CMD.match(msg)
    if m:
        ev["event"].update({"category": ["process"], "type": ["start"], "action": "cron-job-executed",
                            "outcome": "success"})
        set_path(ev, "user.name", m["user"])
        set_path(ev, "process.command_line", m["cmd"])
        return
    m = _CRONTAB.match(msg)
    if m:
        ev["event"].update({"category": ["configuration"], "type": ["change"],
                            "action": f"crontab-{m['op'].lower().replace(' ', '-')}", "outcome": "success"})
        set_path(ev, "user.name", m["user"])
        set_path(ev, "user.target.name", m["target"])


def _systemd(ev: Event, msg: str) -> None:
    ev["ala"]["service"] = "systemd"
    m = re.match(r"^(?P<what>Stopped|Started|Stopping|Starting|Created|Removed|Reloaded) (?P<unit>.+?)\.?$", msg)
    if m:
        unit = m["unit"]
        set_path(ev, "service.name", unit)
        action = {"Stopped": "service-stopped", "Stopping": "service-stopping", "Started": "service-started",
                  "Starting": "service-starting"}.get(m["what"], "service-" + m["what"].lower())
        ev["event"].update({"category": ["configuration"], "type": ["change"], "action": action})
        if "audit" in unit.lower():
            ev["ala"]["audit_service"] = True


HANDLERS: dict[str, Callable[[Event, str], None]] = {
    "sshd": _sshd, "sshd-session": _sshd, "sudo": _sudo, "su": _su, "useradd": _account, "usermod": _account,
    "groupadd": _account, "userdel": _account, "passwd": _account, "chpasswd": _account, "gpasswd": _account,
    "groupmod": _account, "adduser": _account, "cron": _cron, "crond": _cron, "crontab": _cron, "systemd": _systemd,
}


class SyslogParser(Parser):
    names = ("syslog", "linux", "auth", "authlog", "secure", "linux_secure", "linux_auth", "auth.log")

    def __init__(self) -> None:
        self._delegates: dict[str, Parser] = {}

    def _delegate(self, name: str) -> Parser:
        if name not in self._delegates:
            from . import create_parser
            self._delegates[name] = create_parser(name)
        return self._delegates[name]

    def parse(self, rec: RawRecord) -> list[Event]:
        line = rec.text().rstrip("\r\n")
        if not line.strip():
            raise ParseError("empty line")
        hdr = parse_header(line)
        if hdr is None:
            if "type=" in line and "msg=audit(" in line:
                return self._delegate("auditd").parse(rec)
            raise ParseError("not a syslog line")
        prog = hdr.program.lower()
        if prog in ("named", "unbound", "dnsmasq", "pdns_recursor"):
            return self._delegate("dns").parse(rec)
        if prog == "filterlog" or (prog == "kernel" and " SRC=" in hdr.msg and " DST=" in hdr.msg):
            return self._delegate("firewall").parse(rec)
        if prog in ("audit", "auditd", "audispd") or hdr.msg.startswith("type=") or "msg=audit(" in hdr.msg[:80]:
            return self._delegate("auditd").parse(RawRecord(rec.tenant, rec.source_id, "auditd", hdr.msg,
                                                            rec.received_at, rec.raw_event_id, rec.meta))
        return [self.build(rec, hdr, line)]

    def build(self, rec: RawRecord, hdr: SyslogHeader, line: str) -> Event:
        prog = hdr.program.lower()
        ev = self.make(rec, hdr.ts, original=line, product="linux", service=prog or "syslog")
        host = hdr.host or rec.meta.get("sender_host")
        if host:
            ev["host"] = {"name": host, "hostname": host.split(".")[0]}
        ev.setdefault("host", {})["os"] = {"type": "linux", "family": "linux"}
        set_if(ev, "process.name", hdr.program)
        if hdr.pid is not None:
            set_path(ev, "process.pid", hdr.pid)
        ev["message"] = hdr.msg[:8192]
        ev["event"].update({"module": "system", "dataset": f"system.{'auth' if prog in HANDLERS else 'syslog'}"})
        if hdr.facility:
            ev["log"] = {"syslog": {"facility": {"name": hdr.facility}, "severity": {"name": hdr.severity}}}
        device = is_device_message(hdr)
        if device:
            ev["event"].update({"category": ["host"], "type": ["info"], "action": "syslog-message"})
            (cisco if device == "cisco" else esxi)(ev, hdr)
            return ev
        handler = HANDLERS.get(prog)
        if handler is None and prog.startswith("sshd"):
            handler = _sshd
        if handler:
            handler(ev, hdr.msg)
        if "category" not in ev["event"]:
            ev["event"].update({"category": ["host"], "type": ["info"], "action": "syslog-message"})
        return ev
