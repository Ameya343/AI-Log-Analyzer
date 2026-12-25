"""Only logs come in: the rules for everything ALA fetches from another system.

ALA holds credentials for SIEMs and reads from them all day, so both directions are restricted:

* **What ALA asks for.** A connector can only call the one search endpoint of its product. The configurable parts
  (Splunk search, index pattern, time field) are validated, so they cannot be used to run Splunk commands, read
  user accounts or leave the log indexes.
* **What ALA accepts.** Only a bounded JSON answer that holds log records. A record must look like a log (a time or
  a raw log line), and only its log fields are kept. Web pages, programs, user databases, saved searches and
  configuration are refused. Refused content is not stored; Health shows how much was refused and why.
* **What a log can say.** Data is only ever data. ALA's own fields (``ala.*``) are removed from foreign records,
  otherwise a log could name its own score, hide itself from detection or poison model training
  (``parsers.base.strip_reserved``).
"""
from __future__ import annotations

import re
from typing import Any

from ..parsers.base import MAX_RECORD_BYTES, RawRecord
from ..util.jsonutil import safe_loads

MAX_RESPONSE_BYTES = 128 * 1024 * 1024
MAX_FIELDS = 5000
MAX_DEPTH = 32
_INDEX = re.compile(r"^(?:[A-Za-z0-9*][A-Za-z0-9_*-]{0,62}:)?(?:\.(?:ds|alerts|internal\.alerts)-)?[A-Za-z0-9*]"
                    r"[A-Za-z0-9_.*-]{0,127}$")
_FIELD = re.compile(r"^[@A-Za-z_][A-Za-z0-9_.@-]{0,127}$")
# metadata indexes that hold accounts, dashboards or cluster state; data streams and alert indexes are logs
_LOG_DOT_INDEX = (".ds-", ".alerts-", ".internal.alerts-")
SPLUNK_LOG_FIELDS = ("_raw", "_time", "_indextime", "_cd", "index", "host", "source", "sourcetype", "splunk_server",
                     "linecount")
_JSON_TYPES = ("json", "ndjson", "text/plain")
_CONTROL = re.compile(r"[\x00-\x08\x0e-\x1a\x1c-\x1f\x7f\ufffd]")
_PAGE = re.compile(r"^\s*(?:<!doctype\s+html|<html[\s>]|%PDF-|MZ[\ufffd\x00-\x1f]|\x7fELF|PK\x03\x04)", re.I)


class NotALog(ValueError):
    """The content is refused; the message says why and never quotes the content."""


# ---------------------------------------------------------------- what may be asked
def check_spl(search: str) -> str:
    """A Splunk *search expression* only. Pipes, subsearches and macros run commands that read more than logs
    (``| rest``, ``| inputlookup``), send data away or delete events."""
    s = str(search or "").strip()
    if not s or len(s) > 4000 or any(ord(c) < 32 for c in s):
        raise NotALog("the Splunk search must be one line of at most 4,000 characters")
    quoted = escaped = False
    depth = 0
    for ch in s:
        if escaped:
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == '"':
            quoted = not quoted
        elif not quoted:
            if ch in "|[]`":
                raise NotALog(f"the Splunk search may only select log events: {ch!r} (commands, subsearches and "
                              "macros) is not allowed")
            depth += (ch == "(") - (ch == ")")
            if depth < 0:
                break
    if quoted or escaped or depth:
        raise NotALog("the Splunk search has an unclosed quote or bracket")
    if '\\"' in s and any(c in s for c in "|[]`"):       # never depend on how Splunk reads an escaped quote
        raise NotALog("the Splunk search may not combine escaped quotes with | [ ] or `")
    return s


def check_index(pattern: str) -> str:
    parts = [p.strip() for p in str(pattern or "").split(",")]
    if not parts or len(parts) > 50:
        raise NotALog("give 1 to 50 log indexes")
    for p in parts:
        name = p.split(":", 1)[-1]
        if not _INDEX.fullmatch(p) or ".." in p or p == "_all" or not name.strip("*.-_"):
            raise NotALog(f"{p[:60]!r} is not a log index: name the indexes that hold logs, for example logs-* "
                          "(not every index, and no system index)")
    return ",".join(parts)


def check_field(name: str) -> str:
    if not _FIELD.fullmatch(str(name or "")):
        raise NotALog("the time field must be a plain field name, for example @timestamp")
    return str(name)


# ---------------------------------------------------------------- what may come back
def check_content_type(value: str | None) -> None:
    ct = (value or "").split(";")[0].strip().lower()
    if ct and not any(t in ct for t in _JSON_TYPES):
        raise NotALog(f"the server answered with {ct[:60]!r} instead of log records")


def check_hit_index(index: Any) -> None:
    name = str(index or "")
    if name.startswith((".", "_")) and not name.startswith(_LOG_DOT_INDEX):
        raise NotALog("from a system index, not a log index")


def check_shape(doc: Any) -> None:
    """Bounded nesting and size, without recursion (the content is not trusted)."""
    n, stack = 0, [(doc, 1)]
    while stack:
        cur, depth = stack.pop()
        if depth > MAX_DEPTH:
            raise NotALog("nested too deeply for a log record")
        items = cur.values() if isinstance(cur, dict) else cur
        n += len(cur)
        if n > MAX_FIELDS:
            raise NotALog("too many fields for a log record")
        stack.extend((v, depth + 1) for v in items if isinstance(v, (dict, list)))


def check_text(line: str) -> str:
    """One line of text from a file, a message bus or the network."""
    if len(line) > MAX_RECORD_BYTES:
        raise NotALog("too long for a log line")
    if _PAGE.match(line):
        raise NotALog("a document or program, not a log line")
    head = line[:4096]
    bad = len(_CONTROL.findall(head))
    if "\x00" in head or bad > max(8, len(head) // 5):
        raise NotALog("binary data or UTF-16 text, not a UTF-8 log line")
    return line


def _get(doc: dict, path: str) -> Any:
    if path in doc:
        return doc[path]
    cur: Any = doc
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def splunk_event(result: Any) -> dict[str, Any]:
    if not isinstance(result, dict) or not isinstance(result.get("_raw"), str) or not result["_raw"].strip():
        raise NotALog("not a Splunk event: it has no raw log text")
    check_text(result["_raw"].replace("\n", " "))
    return {k: result[k] for k in SPLUNK_LOG_FIELDS if isinstance(result.get(k), (str, int, float))}


def indexer_event(source: Any, time_field: str) -> dict[str, Any]:
    if not isinstance(source, dict) or not source:
        raise NotALog("not a log document")
    when = _get(source, time_field)
    if isinstance(when, bool) or not isinstance(when, (str, int, float)) or when == "":
        raise NotALog(f"no time in the field {time_field}, so it is not a log event")
    check_shape(source)
    return {k: v for k, v in source.items() if not k.startswith("_")}


def check_cursor(sort: Any) -> list[Any]:
    """The paging position is sent back to the server in the next query, so it must be plain values."""
    if not isinstance(sort, list) or len(sort) != 2 or any(
            not (v is None or isinstance(v, (str, int, float))) or (isinstance(v, str) and len(v) > 1024) for v in sort):
        raise NotALog("the server returned an invalid paging position")
    return sort


def admit(rec: RawRecord) -> RawRecord:
    """Final check on a fetched record; raises NotALog."""
    p = rec.payload
    if isinstance(p, (bytes, bytearray)):
        p = bytes(p).decode("utf-8", "replace")
        rec.payload = p
    if isinstance(p, str):
        check_text(p.replace("\n", " ").replace("\r", " "))
    elif isinstance(p, dict):
        check_shape(p)
    else:
        raise NotALog("neither text nor a log record")
    return rec


def loads_bounded(line: str) -> Any:
    return safe_loads(line, max_bytes=8 * MAX_RECORD_BYTES)
