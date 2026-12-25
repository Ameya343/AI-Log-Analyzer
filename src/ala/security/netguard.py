"""Outbound URL guard against SSRF (webhooks, tickets, connectors configured by tenants)."""
from __future__ import annotations

import ipaddress
import socket
from typing import Any
from urllib.parse import urlsplit

import httpcore
import httpx

from ..util.net import is_internal, parse_ip

_METADATA = {
    ipaddress.ip_address("169.254.169.254"), ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("100.100.100.200"), ipaddress.ip_address("192.0.0.192"),
    ipaddress.ip_address("fd00:ec2::254"),
}


_NAT64_WKP = ipaddress.ip_network("64:ff9b::/96")          # RFC 6052 well-known prefix (IPv4 in the low 32 bits)
_NON_PUBLIC_V6 = [ipaddress.ip_network(n) for n in (
    "64:ff9b:1::/48",   # RFC 8215 local-use NAT64: translates into private space by definition
    "fec0::/10",        # deprecated site-local, still routed by some stacks
)]


class UnsafeURL(ValueError):
    pass


def embedded_ipv4(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    """IPv4 addresses an IPv6 address can deliver packets to (transition mechanisms and legacy forms).

    Without this, ``[64:ff9b::a9fe:a9fe]`` (NAT64), ``[2002:a9fe:a9fe::]`` (6to4), Teredo or ``[::a9fe:a9fe]``
    reach 169.254.169.254 while looking like ordinary public IPv6 addresses.
    """
    if not isinstance(ip, ipaddress.IPv6Address):
        return []
    n = int(ip)
    out: list[ipaddress.IPv4Address] = []
    if ip.ipv4_mapped is not None:
        out.append(ip.ipv4_mapped)                                   # ::ffff:a.b.c.d
    if n >> 32 == 0xFFFF0000:
        out.append(ipaddress.IPv4Address(n & 0xFFFFFFFF))            # ::ffff:0:a.b.c.d (SIIT)
    if n >> 32 == 0 and n > 1:
        out.append(ipaddress.IPv4Address(n & 0xFFFFFFFF))            # ::a.b.c.d (IPv4-compatible)
    if ip in _NAT64_WKP:
        out.append(ipaddress.IPv4Address(n & 0xFFFFFFFF))
    if ip.sixtofour is not None:
        out.append(ip.sixtofour)
    if ip.teredo is not None:
        out.extend(ip.teredo)                                        # (server, client)
    return out


def _non_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if is_internal(ip) or ip.is_multicast or ip.is_unspecified or ip.is_link_local:
        return True
    if isinstance(ip, ipaddress.IPv4Address):
        return ip.is_reserved                                        # 240.0.0.0/4 incl. 255.255.255.255
    return any(ip in net for net in _NON_PUBLIC_V6)


def check_address(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_private: bool = False) -> str | None:
    """Why an outbound connection to ``ip`` is refused, or ``None`` when it is allowed."""
    targets = [ip, *embedded_ipv4(ip)]
    if any(t in _METADATA for t in targets):
        return "cloud metadata endpoints are never allowed"
    if not allow_private:
        for t in targets:
            if _non_public(t):
                return f"non-public address {t}" + (f" (embedded in {ip})" if t != ip else "")
    return None


def _resolve(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    ip = parse_ip(host)
    if ip is not None:
        return [ip]
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise UnsafeURL(f"cannot resolve {host}") from exc
    out = []
    for info in infos:
        parsed = parse_ip(info[4][0])
        if parsed is not None:
            out.append(parsed)
    return out


def validate_outbound_url(url: str, *, allow_private: bool = False, schemes: tuple[str, ...] = ("https",),
                          resolve: bool = True) -> str:
    parts = urlsplit(url)
    if parts.scheme.lower() not in schemes:
        raise UnsafeURL(f"scheme {parts.scheme!r} not allowed (allowed: {', '.join(schemes)})")
    if not parts.hostname:
        raise UnsafeURL("URL has no host")
    if parts.username or parts.password:
        raise UnsafeURL("credentials in URLs are not allowed; use a secret reference")
    if resolve:
        addrs = _resolve(parts.hostname)
        if not addrs:
            raise UnsafeURL(f"{parts.hostname} has no addresses")
        for ip in addrs:
            reason = check_address(ip, allow_private=allow_private)
            if reason:
                raise UnsafeURL(f"{parts.hostname}: {reason}")
    return url


class _PinnedBackend(httpcore.SyncBackend):
    """Resolve, check and connect in one step, so DNS cannot change between the check and the connection.

    ``validate_outbound_url`` runs when a webhook is configured; without this, a tenant admin who controls a
    domain's DNS could pass that check with a public address and later rebind the name to 169.254.169.254 or an
    internal service (DNS rebinding). TLS still verifies the certificate against the original host name.
    """

    def __init__(self, allow_private: bool) -> None:
        super().__init__()
        self.allow_private = allow_private

    def connect_tcp(self, host: str, port: int, timeout: float | None = None, local_address: str | None = None,
                    socket_options: Any = None) -> httpcore.NetworkStream:
        try:
            addrs = _resolve(host)
        except UnsafeURL as exc:
            raise httpcore.ConnectError(str(exc)) from exc
        if not addrs:
            raise httpcore.ConnectError(f"{host} has no addresses")
        for ip in addrs:
            reason = check_address(ip, allow_private=self.allow_private)
            if reason:
                raise httpcore.ConnectError(f"outbound connection to {host} blocked: {reason}")
        return super().connect_tcp(str(addrs[0]), port, timeout=timeout, local_address=local_address,
                                   socket_options=socket_options)


def pinned_transport(*, allow_private: bool = False, **kw: Any) -> httpx.HTTPTransport:
    """An httpx transport whose every connection goes through the SSRF check (``kw`` as for HTTPTransport)."""
    transport = httpx.HTTPTransport(**kw)
    pool = getattr(transport, "_pool", None)
    if pool is None or not hasattr(pool, "_network_backend"):     # httpx/httpcore internals changed: fail closed
        raise RuntimeError("cannot pin outbound connections with this httpx version")
    pool._network_backend = _PinnedBackend(allow_private)
    return transport


def is_local_endpoint(url: str) -> bool:
    """True when the URL points at this machine or a private network (used for the local-LLM policy)."""
    host = urlsplit(url).hostname or ""
    if host in ("localhost", "ip6-localhost"):
        return True
    try:
        return all(is_internal(ip) for ip in _resolve(host))
    except UnsafeURL:
        return False
