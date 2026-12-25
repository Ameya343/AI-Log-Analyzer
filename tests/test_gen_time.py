"""Generated timestamp tests: a random instant rendered in every supported log format parses back to the same
instant; malformed and adversarial strings raise TimeParseError only; ISO rendering round-trips for any year.

Known, documented limit: bare epoch numbers are told apart by magnitude, so epoch *milliseconds* before
1973-03-03 (< 1e11) read as seconds. The generators therefore use instants from 1975 for epoch formats.
"""
from __future__ import annotations

import random
import string
from datetime import datetime, timedelta, timezone

import pytest

from ala.util.timeutil import TimeParseError, parse_duration, parse_time, to_iso, try_parse_time, tz_offset

UTC = timezone.utc
N = 50


def _instant(rng: random.Random, lo: int = 1975, hi: int = 2099) -> datetime:
    start = datetime(lo, 1, 1, tzinfo=UTC).timestamp()
    end = datetime(hi, 12, 31, 23, 59, 59, tzinfo=UTC).timestamp()
    return datetime.fromtimestamp(rng.uniform(start, end), UTC).replace(microsecond=rng.randrange(10 ** 6))


def _offset(rng: random.Random) -> timezone:
    return timezone(timedelta(minutes=rng.choice(range(-12 * 60, 14 * 60 + 1, 15))))


def _off_text(tz: timezone, colon: bool = True) -> str:
    mins = int(tz.utcoffset(None).total_seconds() // 60)
    sign = "+" if mins >= 0 else "-"
    h, m = divmod(abs(mins), 60)
    return f"{sign}{h:02d}:{m:02d}" if colon else f"{sign}{h:02d}{m:02d}"


def _render(fmt: str, rng: random.Random):
    """Returns (text, expected instant, tolerance, kwargs for parse_time)."""
    dt = _instant(rng)
    sec = dt.replace(microsecond=0)
    if fmt == "iso_z":
        return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{dt.microsecond:06d}Z", dt, 0, {}
    if fmt == "iso_offset":
        tz = _offset(rng)
        return dt.astimezone(tz).isoformat(), dt, 0, {}
    if fmt == "iso_offset_nocolon":
        tz = _offset(rng)
        return dt.astimezone(tz).strftime("%Y-%m-%dT%H:%M:%S") + _off_text(tz, colon=False), sec, 0, {}
    if fmt == "iso_space_naive":
        return dt.strftime("%Y-%m-%d %H:%M:%S.%f"), dt, 0, {}
    if fmt == "iso_comma_ms":
        ms = dt.replace(microsecond=dt.microsecond // 1000 * 1000)
        return ms.strftime("%Y-%m-%d %H:%M:%S,") + f"{ms.microsecond // 1000:03d}", ms, 0, {}
    if fmt == "iso_nanos":
        return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond:06d}{rng.randrange(1000):03d}Z", dt, 0, {}
    if fmt == "epoch_s":
        return rng.choice([int(sec.timestamp()), str(int(sec.timestamp()))]), sec, 0, {}
    if fmt == "epoch_float":
        return rng.choice([dt.timestamp(), f"{dt.timestamp():.6f}"]), dt, timedelta(microseconds=5), {}
    if fmt == "epoch_ms":
        ms = int(dt.timestamp() * 1000)
        return rng.choice([ms, str(ms)]), datetime.fromtimestamp(ms / 1000, UTC), timedelta(milliseconds=1), {}
    if fmt == "epoch_us":
        us = int(dt.timestamp() * 10 ** 6)
        return us, dt, timedelta(microseconds=2), {}
    if fmt == "epoch_ns":
        ns = int(dt.timestamp() * 10 ** 6) * 1000
        return ns, dt, timedelta(microseconds=2), {}
    if fmt == "apache":
        tz = _offset(rng)
        return dt.astimezone(tz).strftime("%d/%b/%Y:%H:%M:%S ") + _off_text(tz, colon=False), sec, 0, {}
    if fmt == "bind":
        ms = dt.replace(microsecond=dt.microsecond // 1000 * 1000)
        return ms.strftime("%d-%b-%Y %H:%M:%S.") + f"{ms.microsecond // 1000:03d}", ms, 0, {}
    if fmt == "us_12h":
        return sec.strftime("%m/%d/%Y %I:%M:%S %p"), sec, 0, {}
    if fmt == "us_24h":
        return sec.strftime("%m/%d/%Y %H:%M:%S"), sec, 0, {}
    if fmt == "snort_year":
        d2 = dt if dt.year >= 2000 else dt.replace(year=2000 + dt.year % 100)
        d2 = d2.replace(microsecond=d2.microsecond)
        return d2.strftime("%m/%d/%y-%H:%M:%S.%f"), d2, 0, {}
    if fmt == "snort_yearless":
        now = dt + timedelta(days=rng.uniform(0, 360))
        return dt.strftime("%m/%d-%H:%M:%S.%f"), dt, 0, {"now": now}
    if fmt == "syslog":
        now = sec + timedelta(days=rng.uniform(0, 360))
        day = f"{sec.day:2d}" if rng.random() < 0.5 else str(sec.day)
        return sec.strftime("%b ") + day + sec.strftime(" %H:%M:%S"), sec, 0, {"now": now}
    raise AssertionError(fmt)


FORMATS = ["iso_z", "iso_offset", "iso_offset_nocolon", "iso_space_naive", "iso_comma_ms", "iso_nanos", "epoch_s",
           "epoch_float", "epoch_ms", "epoch_us", "epoch_ns", "apache", "bind", "us_12h", "us_24h", "snort_year",
           "snort_yearless", "syslog"]


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize("seed", range(N))
def test_every_format_roundtrips_to_the_same_instant(fmt, seed):
    rng = random.Random(f"{fmt}:{seed}")
    text, expected, tol, kw = _render(fmt, rng)
    got = parse_time(text, **kw)
    assert got.tzinfo is not None and got.utcoffset() == timedelta(0)
    assert abs(got - expected) <= (tol or timedelta(0)), (text, got, expected)
    # the canonical rendering parses back to the same millisecond
    assert parse_time(to_iso(got)) == got.replace(microsecond=got.microsecond // 1000 * 1000)


@pytest.mark.parametrize("seed", range(40))
def test_iso_rendering_is_zero_padded_and_roundtrips_for_any_year(seed):
    rng = random.Random(f"year:{seed}")
    year = rng.choice([1, 9, 10, 99, 100, 999, 1000, 1969, 1970, 2038, 2100, 9998]) if seed < 20 else rng.randint(1, 9998)
    dt = datetime(year, rng.randint(1, 12), rng.randint(1, 28), rng.randint(0, 23), rng.randint(0, 59),
                  rng.randint(0, 59), rng.randrange(10 ** 6), tzinfo=UTC)
    text = to_iso(dt)
    assert len(text) == 24 and text[4] == "-" and text.endswith("Z"), text
    assert parse_time(text) == dt.replace(microsecond=dt.microsecond // 1000 * 1000)


@pytest.mark.parametrize("seed", range(30))
def test_offsets_are_reported_and_applied(seed):
    rng = random.Random(f"tz:{seed}")
    dt, tz = _instant(rng), _offset(rng)
    for text in (dt.astimezone(tz).isoformat(), dt.astimezone(tz).strftime("%Y-%m-%dT%H:%M:%S") + _off_text(tz, False)):
        assert tz_offset(text) == _off_text(tz)
        assert parse_time(text) == dt.replace(microsecond=0 if "." not in text else dt.microsecond)
    assert tz_offset(dt.strftime("%Y-%m-%dT%H:%M:%SZ")) == "+00:00"
    assert tz_offset(dt.strftime("%Y-%m-%dT%H:%M:%S")) is None and tz_offset(12345) is None


_NEAR_MISSES = [
    "Feb 30 10:00:00", "Feb 29 25:00:00", "Jan 32 00:00:00", "Foo 12 10:00:00", "13/45/2024 99:99:99 PM",
    "02/30/2024 10:00:00", "00/10/2024 10:00:00", "2024-02-30T00:00:00Z", "2023-02-29T00:00:00Z",
    "2024-13-01T00:00:00Z", "2024-01-01T24:00:01Z", "2024-01-01T00:00:00+25:00", "9999-12-31T23:59:59-01:00",
    "0001-01-01T00:00:00+01:00", "32/Jan/2024:10:00:00 +0000", "10/Foo/2024:10:00:00 +0000", "99/99-99:99:99.000",
    "02/30/24-10:00:00", "31-Feb-2024 10:00:00.000", "-1", "-1700000000", "99999999999999999999999", "1e10", "nan",
    "inf", "", "   ", "T", "Z", "01/02/124-10:00:00", "2024", "2024-01", "10:00:00", "now", "yesterday", "\x00", "\ud800", "0x5f5e100",
]


@pytest.mark.parametrize("seed", range(150))
def test_malformed_timestamps_raise_timeparseerror_only(seed):
    rng = random.Random(f"bad:{seed}")
    if seed < len(_NEAR_MISSES):
        value = _NEAR_MISSES[seed]
    elif seed % 3 == 0:
        value = "".join(rng.choice(string.digits + "-/:.T Z+,") for _ in range(rng.randint(1, 30)))
    elif seed % 3 == 1:
        value = rng.choice([None, True, False, [], {}, float("nan"), float("inf"), -1e300, 1e300, 2 ** 80, -5,
                            b"2024-01-01", object()])
    else:
        value = "".join(rng.choice(string.printable) for _ in range(rng.randint(0, 40)))
    try:
        got = parse_time(value, now=datetime(2026, 6, 1, tzinfo=UTC))
    except TimeParseError:
        assert try_parse_time(value) is None
        return
    assert isinstance(got, datetime) and got.tzinfo is not None
    assert try_parse_time(value, now=datetime(2026, 6, 1, tzinfo=UTC)) == got


@pytest.mark.parametrize("seed", range(40))
def test_parse_duration(seed):
    rng = random.Random(f"dur:{seed}")
    n, unit = rng.randint(0, 10 ** 6), rng.choice("smhdwSMHDW")
    secs = n * {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[unit.lower()]
    assert parse_duration(f"{n}{unit}") == timedelta(seconds=secs)
    assert parse_duration(f" {n} {unit} ") == timedelta(seconds=secs)
    assert parse_duration(n) == timedelta(seconds=n)
    for bad in (f"{n}x", f"-{n}s", f"{n}.5m", "", "m", f"{n}ms"):
        with pytest.raises(ValueError):
            parse_duration(bad)
