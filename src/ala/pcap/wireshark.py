"""Wireshark integration: tshark/dumpcap discovery, safe live capture, evidence export, and coloring
rules that highlight ALA's suspicious hosts when the analyst opens a capture in Wireshark."""
from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess  # noqa: S404 - argument lists only, never a shell
from pathlib import Path
from typing import Any

from ..util.net import norm_ip

_IFACE_OK = re.compile(r"^[A-Za-z0-9_.:{}\\\- ]{1,200}$")
_FILTER_OK = re.compile(r"^[A-Za-z0-9_.:=!<>&|()\"' \-/\[\],~]{0,2000}$")


def find_tool(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    candidates = []
    if platform.system() == "Windows":
        for base in (os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramFiles(x86)", "")):
            if base:
                candidates.append(Path(base) / "Wireshark" / f"{name}.exe")
    elif platform.system() == "Darwin":
        candidates.append(Path("/Applications/Wireshark.app/Contents/MacOS") / name)
    else:
        candidates += [Path("/usr/bin") / name, Path("/usr/sbin") / name, Path("/usr/local/bin") / name]
    for c in candidates:
        if c.exists():
            return str(c)
    return None


def _run(args: list[str], timeout: float = 60.0) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)  # noqa: S603


def version() -> str | None:
    t = find_tool("tshark")
    if not t:
        return None
    out = _run([t, "--version"], 15).stdout
    return out.splitlines()[0] if out else None


def interfaces() -> list[dict[str, str]]:
    t = find_tool("dumpcap") or find_tool("tshark")
    if not t:
        return []
    out = []
    for line in _run([t, "-D"], 30).stdout.splitlines():
        m = re.match(r"^(\d+)\.\s+(\S+)(?:\s+\((.*)\))?", line.strip())
        if m:
            out.append({"index": m.group(1), "name": m.group(2), "description": m.group(3) or ""})
    return out


def validate_interface(name: str) -> str:
    if not name or name.startswith("-") or not _IFACE_OK.fullmatch(name):
        raise ValueError("invalid interface name")
    known = {i["name"] for i in interfaces()} | {i["index"] for i in interfaces()}
    if known and name not in known:
        raise ValueError(f"interface {name!r} not found; run `ala pcap interfaces`")
    return name


def validate_filter(expr: str) -> str:
    if expr.startswith("-") or not _FILTER_OK.fullmatch(expr):
        raise ValueError("display/capture filter contains characters that are not allowed")
    return expr


def start_capture(interface: str, out_dir: str | Path, *, file_mb: int = 50, files: int = 20,
                  capture_filter: str | None = None) -> subprocess.Popen:
    """Ring-buffer capture with dumpcap (least privilege: ALA itself needs no capture rights)."""
    dumpcap = find_tool("dumpcap")
    if not dumpcap:
        raise FileNotFoundError("dumpcap not found; install Wireshark or tshark")
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    args = [dumpcap, "-q", "-i", validate_interface(interface), "-b", f"filesize:{int(file_mb) * 1024}",
            "-b", f"files:{int(files)}", "-w", str(out / "ala.pcapng")]
    if capture_filter:
        args += ["-f", validate_filter(capture_filter)]
    return subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)  # noqa: S603


def export_evidence(pcap: str | Path, display_filter: str, out: str | Path) -> Path:
    """Write only the packets behind an alert to a new pcapng, for the case file."""
    t = find_tool("tshark")
    if not t:
        raise FileNotFoundError("tshark not found")
    res = _run([t, "-r", str(pcap), "-Y", validate_filter(display_filter), "-w", str(out)], 300)
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip()[:300])
    return Path(out)


def tshark_fields(pcap: str | Path, fields: list[str], display_filter: str = "") -> list[list[str]]:
    t = find_tool("tshark")
    if not t:
        raise FileNotFoundError("tshark not found")
    args = [t, "-r", str(pcap), "-T", "fields", "-E", "separator=\t"]
    for f in fields:
        if not re.fullmatch(r"[a-z0-9_.]+", f):
            raise ValueError(f"bad field {f}")
        args += ["-e", f]
    if display_filter:
        args += ["-Y", validate_filter(display_filter)]
    res = _run(args, 300)
    return [line.split("\t") for line in res.stdout.splitlines()]


def coloring_rules(incidents: list[Any]) -> str:
    """Wireshark ``colorfilters`` text: red for critical, orange for high, yellow for medium entities."""
    colours = {"critical": "[65535,0,0][65535,65535,65535]", "high": "[65535,32896,0][0,0,0]",
               "medium": "[65535,65535,0][0,0,0]", "low": "[51400,51400,51400][0,0,0]"}
    lines = ["# ALA coloring rules: View > Coloring Rules > Import"]
    seen = set()
    for inc in sorted(incidents, key=lambda i: -i.score):
        for ip in (inc.entities or {}).get("ip", [])[:20]:
            n = norm_ip(ip)
            if not n or n in seen:
                continue
            seen.add(n)
            field = "ipv6.addr" if ":" in n else "ip.addr"
            lines.append(f"@ALA {inc.severity} {inc.id}@{field} == {n}@{colours.get(inc.severity, colours['low'])}")
    return "\n".join(lines) + "\n"
