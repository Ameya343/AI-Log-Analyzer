"""Timestamp parsing and normalisation to UTC.

Every parser routes timestamps through :func:`parse_time` so the rest of ALA only
ever sees timezone-aware UTC datetimes. The original offset is kept separately
(``event.timezone``) as the SRS requires.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any

from .errors import ParseError

UTC = timezone.utc

_MONTHS = {m: i for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], 1)}
_FRACTION = re.compile(r"(?<=\d{2}:\d{2}:\d{2})[.,](\d+)")
_OFFSET = re.compile(r"(Z|z|[+-]\d{2}:?\d{2})$")
_SYSLOG = re.compile(
    r"^(?P<mon>[A-Za-z]{3})\s+(?P<day>\d{1,2})\s+(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})(?:\.(?P<frac>\d+))?")
_APACHE = re.compile(
    r"^(?P<day>\d{2})/(?P<mon>[A-Za-z]{3})/(?P<year>\d{4}):(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})"
    r"(?:\s*(?P<tz>[+-]\d{4}))?")
_BIND = re.compile(
    r"^(?P<day>\d{2})-(?P<mon>[A-Za-z]{3})-(?P<year>\d{4})\s+(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})"
    r"(?:\.(?P<frac>\d+))?")
_US_DATE = re.compile(
    r"^(?P<mo>\d{1,2})/(?P<day>\d{1,2})/(?P<year>\d{4})\s+(?P<h>\d{1,2}):(?P<m>\d{2}):(?P<s>\d{2})"
    r"(?:\s*(?P<ampm>[AaPp][Mm]))?")
_SNORT = re.compile(
    r"^(?P<mo>\d{2})/(?P<day>\d{2})(?:/(?P<year>\d{4}|\d{2}))?-(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})"
    r"(?:\.(?P<frac>\d+))?")
_NUMBER = re.compile(r"^-?\d+(\.\d+)?$")

MIN_EPOCH = 0.0
MAX_EPOCH = 4102444800.0  # 2100-01-01


class TimeParseError(ParseError):
    """Raised when a timestamp cannot be understood (a malformed record, never a crash)."""


def utcnow() -> datetime:
    return datetime.now(UTC)


def to_iso(dt: datetime) -> str:
    """Render as ECS-style ``YYYY-MM-DDTHH:MM:SS.mmmZ``."""
    dt = dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)
    # explicit padding: glibc strftime renders year 5 as "5", which would not parse back
    return (f"{dt.year:04d}-{dt.month:02d}-{dt.day:02d}T{dt.hour:02d}:{dt.minute:02d}:{dt.second:02d}."
            f"{dt.microsecond // 1000:03d}Z")


def _from_epoch(value: float) -> datetime:
    v = abs(value)
    if v > 1e17:
        value /= 1e9
    elif v > 1e14:
        value /= 1e6
    elif v > 1e11:
        value /= 1e3
    if not (MIN_EPOCH <= value <= MAX_EPOCH):
        raise TimeParseError(f"epoch out of range: {value}")
    return datetime.fromtimestamp(value, UTC)


def _frac_to_us(frac: str | None) -> int:
    if not frac:
        return 0
    return int((frac + "000000")[:6])


def _norm_fraction(s: str) -> str:
    return _FRACTION.sub(lambda m: "." + (m.group(1) + "000000")[:6], s, count=1)


def tz_offset(value: Any) -> str | None:
    """Return the original UTC offset of a timestamp string (``+05:30``), if it carried one."""
    if not isinstance(value, str):
        return None
    m = _OFFSET.search(value.strip())
    if not m:
        return None
    off = m.group(1)
    if off in ("Z", "z"):
        return "+00:00"
    if ":" not in off:
        off = off[:3] + ":" + off[3:]
    return off


def parse_time(value: Any, *, now: datetime | None = None, assume_tz: timezone = UTC) -> datetime:
    """Parse almost any log timestamp into an aware UTC datetime.

    Anything that cannot be a real instant (31 February, Feb 29 in a common year, out-of-range
    epochs) raises :class:`TimeParseError`, so callers handle one exception type.
    """
    try:
        return _parse_time(value, now=now, assume_tz=assume_tz)
    except TimeParseError:
        raise
    except (ValueError, OverflowError, OSError) as exc:
        raise TimeParseError(f"invalid timestamp {str(value)[:64]!r}: {exc}") from exc


def _parse_time(value: Any, *, now: datetime | None, assume_tz: timezone) -> datetime:
    if value is None:
        raise TimeParseError("empty timestamp")
    if isinstance(value, datetime):
        return (value if value.tzinfo else value.replace(tzinfo=assume_tz)).astimezone(UTC)
    if isinstance(value, bool):
        raise TimeParseError("boolean is not a timestamp")
    if isinstance(value, (int, float)):
        return _from_epoch(float(value))
    s = str(value).strip()
    if not s:
        raise TimeParseError("empty timestamp")
    if _NUMBER.match(s):
        return _from_epoch(float(s))
    iso = s
    if re.match(r"^\d{4}-\d{2}-\d{2} \d", iso):
        iso = iso.replace(" ", "T", 1)
    iso = _norm_fraction(iso)
    if iso.endswith(("Z", "z")):
        iso = iso[:-1] + "+00:00"
    if re.search(r"T.*[+-]\d{4}$", iso):
        iso = iso[:-2] + ":" + iso[-2:]
    try:
        dt = datetime.fromisoformat(iso)
        return (dt if dt.tzinfo else dt.replace(tzinfo=assume_tz)).astimezone(UTC)
    except ValueError:
        pass
    m = _APACHE.match(s)
    if m and _MONTHS.get(m["mon"].lower()):
        dt = datetime(int(m["year"]), _MONTHS[m["mon"].lower()], int(m["day"]), int(m["h"]), int(m["m"]),
                      int(m["s"]))
        tz = assume_tz
        if m["tz"]:
            sign = 1 if m["tz"][0] == "+" else -1
            tz = timezone(sign * timedelta(hours=int(m["tz"][1:3]), minutes=int(m["tz"][3:5])))
        return dt.replace(tzinfo=tz).astimezone(UTC)
    m = _BIND.match(s)
    if m and _MONTHS.get(m["mon"].lower()):
        dt = datetime(int(m["year"]), _MONTHS[m["mon"].lower()], int(m["day"]), int(m["h"]), int(m["m"]),
                      int(m["s"]), _frac_to_us(m["frac"]))
        return dt.replace(tzinfo=assume_tz).astimezone(UTC)
    m = _US_DATE.match(s)
    if m:
        hour = int(m["h"])
        if m["ampm"]:
            hour = hour % 12 + (12 if m["ampm"].lower() == "pm" else 0)
        dt = datetime(int(m["year"]), int(m["mo"]), int(m["day"]), hour, int(m["m"]), int(m["s"]))
        return dt.replace(tzinfo=assume_tz).astimezone(UTC)
    m = _SNORT.match(s)
    if m:
        ref = now or utcnow()
        if m["year"]:
            year = int(m["year"]) + (2000 if len(m["year"]) <= 2 else 0)
            return datetime(year, int(m["mo"]), int(m["day"]), int(m["h"]), int(m["m"]), int(m["s"]),
                            _frac_to_us(m["frac"]), tzinfo=assume_tz).astimezone(UTC)
        return _yearless(ref, int(m["mo"]), int(m["day"]), int(m["h"]), int(m["m"]), int(m["s"]),
                         _frac_to_us(m["frac"]), assume_tz)
    m = _SYSLOG.match(s)
    if m and _MONTHS.get(m["mon"].lower()):
        return _yearless(now or utcnow(), _MONTHS[m["mon"].lower()], int(m["day"]), int(m["h"]), int(m["m"]),
                         int(m["s"]), _frac_to_us(m["frac"]), assume_tz)
    raise TimeParseError(f"unrecognised timestamp: {s[:64]!r}")


def _yearless(ref: datetime, month: int, day: int, h: int, mi: int, s: int, us: int, tz: timezone) -> datetime:
    """Timestamps without a year (syslog, Snort): the most recent such instant, at most a day ahead of ``ref``.

    A December line read in January belongs to last year; "Feb 29" belongs to the latest leap year.
    """
    for year in range(ref.year, ref.year - 9, -1):
        try:
            dt = datetime(year, month, day, h, mi, s, us, tzinfo=tz).astimezone(UTC)
        except ValueError:
            continue                     # Feb 29 in a common year
        if dt <= ref + timedelta(days=1):
            return dt
    raise TimeParseError(f"no valid year for month {month} day {day}")


def try_parse_time(value: Any, default: datetime | None = None, **kw: Any) -> datetime | None:
    try:
        return parse_time(value, **kw)
    except (TimeParseError, ValueError, OverflowError):
        return default


_DURATION = re.compile(r"^\s*(\d+)\s*([smhdw])\s*$", re.I)


def parse_duration(text: str | int | float) -> timedelta:
    """Parse ``5m``/``24h``/``30s``/``7d`` (Sigma timespans) or a number of seconds."""
    if isinstance(text, (int, float)):
        return timedelta(seconds=float(text))
    m = _DURATION.match(str(text))
    if not m:
        raise ValueError(f"bad duration: {text!r}")
    n, unit = int(m.group(1)), m.group(2).lower()
    return timedelta(seconds=n * {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[unit])
