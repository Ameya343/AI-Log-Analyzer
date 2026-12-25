"""Output encoding helpers.

Log content is attacker-controlled. Anything that leaves ALA (HTML, e-mail headers, CSV,
syslog, LLM prompts) passes through one of these functions so a crafted log line cannot
inject markup, headers, spreadsheet formulas or fake log records.
"""
from __future__ import annotations

import html as _html
import re
import unicodedata

from .redact import redact_secrets

__all__ = ["csv_cell", "header_name", "header_value", "html", "redact_secrets", "safe_filename", "single_line", "strip_control",
           "syslog_param"]

# C0/C1 controls, line/paragraph separators and every bidirectional formatting character (Trojan Source)
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]")
_SURROGATE = re.compile("[\ud800-\udfff]")
_WIN_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(10)), *(f"LPT{i}" for i in range(10))}
_FORMULA_START = ("=", "+", "-", "@", "|", "%")


def strip_control(text: object, *, keep_newlines: bool = False) -> str:
    s = _SURROGATE.sub("\ufffd", "" if text is None else str(text))   # unencodable anywhere downstream
    if keep_newlines:
        s = s.replace("\r\n", "\n")
        return "\n".join(_CONTROL.sub("\ufffd", line) for line in s.split("\n"))
    s = s.replace("\r", "\\r").replace("\n", "\\n").replace("\t", " ")
    return _CONTROL.sub("\ufffd", s)


def single_line(text: object, max_len: int = 1024) -> str:
    s = strip_control(text)
    return s if len(s) <= max_len else s[: max_len - 1] + "\u2026"


def html(text: object) -> str:
    return _html.escape("" if text is None else str(text), quote=True)


def csv_cell(text: object) -> str:
    """OWASP CSV-injection defence: neutralise leading formula characters."""
    raw = "" if text is None else str(text)
    s = single_line(raw, 32000)
    # spreadsheet apps skip leading whitespace/control characters before deciding a cell is a formula
    first = raw.lstrip(" \t\r\n\x00\x0b\x0c")[:1]
    if s and (first in _FORMULA_START or raw[:1] in ("\t", "\r")):
        return "'" + s
    return s


def header_value(text: object, max_len: int = 200) -> str:
    """Safe for e-mail/HTTP header values: no CR/LF, no control characters."""
    s = unicodedata.normalize("NFKC", "" if text is None else str(text))
    s = re.sub(r"[\r\n]+", " ", s)
    return single_line(s, max_len)


def header_name(text: object, max_len: int = 60) -> str:
    """An RFC 5322 / RFC 9110 header field name: letters, digits and '-' only (no ':', spaces or line breaks)."""
    s = re.sub(r"[^A-Za-z0-9-]+", "-", "" if text is None else str(text)).strip("-")
    return s[:max_len] or "X-ALA"


def syslog_param(text: object) -> str:
    """RFC 5424 structured-data PARAM-VALUE escaping."""
    s = single_line(text, 4096)
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def safe_filename(text: object, max_len: int = 80) -> str:
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", str(text or "file")).strip("._")
    s = (s or "file")[:max_len]
    if s.split(".")[0].upper() in _WIN_RESERVED:       # CON, NUL, COM1 ... are devices on Windows
        s = ("file-" + s)[:max_len]
    return s
