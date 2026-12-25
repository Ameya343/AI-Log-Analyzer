"""IP address helpers and fast CIDR membership sets."""
from __future__ import annotations

import bisect
import ipaddress
from functools import lru_cache
from typing import Any, Iterable

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_EMPTY = {"", "-", "::", "0.0.0.0",  # nosec B104 - placeholder values, not a bind
          "none", "null", "n/a", "unknown", "localhost"}
# Explicit internal space. Documentation ranges (TEST-NET) are deliberately *not* internal:
# they stand in for internet addresses in examples, simulations and tests.
_INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "198.18.0.0/15", "::1/128", "::/128", "fc00::/7", "fe80::/10")]


def parse_ip(value: Any) -> IPAddress | None:
    """Parse an IP from log text: tolerates brackets, zone IDs, IPv4-mapped IPv6 and ``ip:port``."""
    if value is None:
        return None
    if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return value
    return _parse_ip_str(str(value))


@lru_cache(maxsize=65536)
def _parse_ip_str(value: str) -> IPAddress | None:
    s = value.strip()
    if s.lower() in _EMPTY:
        return None
    if s.startswith("[") and "]" in s:
        s = s[1:s.index("]")]
    if "%" in s:
        s = s.split("%", 1)[0]
    if s.count(":") == 1 and "." in s:  # 1.2.3.4:443
        s = s.split(":", 1)[0]
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def norm_ip(value: Any) -> str | None:
    ip = parse_ip(value)
    return str(ip) if ip is not None else None


def is_ip(value: Any) -> bool:
    return parse_ip(value) is not None


def is_internal(value: Any) -> bool:
    """RFC1918, loopback, link-local, CGNAT, ULA and other non-global space."""
    ip = parse_ip(value)
    if ip is None:
        return False
    return _is_internal_ip(ip)


@lru_cache(maxsize=65536)
def _is_internal_ip(ip: IPAddress) -> bool:
    return any(ip.version == net.version and ip in net for net in _INTERNAL_NETS)


def is_external(value: Any) -> bool:
    ip = parse_ip(value)
    return ip is not None and not is_internal(ip) and not ip.is_multicast


class CIDRSet:
    """Membership test for many networks (overlaps allowed); returns the most specific match."""

    def __init__(self, items: Iterable[Any] | None = None) -> None:
        self._by_len: dict[tuple[int, int], dict[int, Any]] = {}
        self._lengths: dict[int, list[int]] = {4: [], 6: []}
        for item in items or ():
            if isinstance(item, tuple):
                self.add(item[0], item[1])
            else:
                self.add(item)

    def add(self, cidr: Any, value: Any = True) -> None:
        net = ipaddress.ip_network(str(cidr).strip(), strict=False)
        bucket = self._by_len.setdefault((net.version, net.prefixlen), {})
        bucket[int(net.network_address)] = value
        lens = self._lengths[net.version]
        if net.prefixlen not in lens:
            lens.append(net.prefixlen)
            lens.sort(reverse=True)

    def __len__(self) -> int:
        return sum(len(b) for b in self._by_len.values())

    def lookup(self, value: Any) -> Any:
        ip = parse_ip(value)
        if ip is None:
            return None
        bits = 32 if ip.version == 4 else 128
        n = int(ip)
        for plen in self._lengths[ip.version]:
            mask = ((1 << plen) - 1) << (bits - plen) if plen else 0
            hit = self._by_len[(ip.version, plen)].get(n & mask)
            if hit is not None:
                return hit
        return None

    def __contains__(self, value: Any) -> bool:
        return self.lookup(value) is not None


class RangeTable:
    """Non-overlapping ``[start, end] -> value`` ranges with binary search (GeoIP/ASN CSVs)."""

    def __init__(self) -> None:
        self._rows: dict[int, list[tuple[int, int, Any]]] = {4: [], 6: []}
        self._starts: dict[int, list[int]] = {4: [], 6: []}
        self._sorted = True

    def add(self, start: Any, end: Any, value: Any) -> None:
        a, b = parse_ip(start), parse_ip(end)
        if a is None or b is None or a.version != b.version:
            raise ValueError(f"bad range {start}-{end}")
        self._rows[a.version].append((int(a), int(b), value))
        self._sorted = False

    def add_cidr(self, cidr: str, value: Any) -> None:
        net = ipaddress.ip_network(cidr, strict=False)
        self.add(net.network_address, net.broadcast_address, value)

    def _ensure_sorted(self) -> None:
        if self._sorted:
            return
        for v in (4, 6):
            self._rows[v].sort(key=lambda r: r[0])
            self._starts[v] = [r[0] for r in self._rows[v]]
        self._sorted = True

    def lookup(self, value: Any) -> Any:
        ip = parse_ip(value)
        if ip is None:
            return None
        self._ensure_sorted()
        n = int(ip)
        i = bisect.bisect_right(self._starts[ip.version], n) - 1
        if i >= 0:
            start, end, val = self._rows[ip.version][i]
            if start <= n <= end:
                return val
        return None

    def __len__(self) -> int:
        return len(self._rows[4]) + len(self._rows[6])
