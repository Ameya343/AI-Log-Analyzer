"""Streaming pcap / pcapng reader and a pcap writer.

Capture files can be attacker-supplied, so every length is bounds-checked, packet sizes are capped
and a malformed file ends iteration with :class:`PcapError` instead of crashing or allocating
unbounded memory.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator

MAX_PACKET = 262_144
MAX_BLOCK = 16 * 1024 * 1024
PCAP_MAGICS = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
               b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"


class PcapError(ValueError):
    pass


@dataclass
class RawPacket:
    ts: float
    linktype: int
    data: bytes
    orig_len: int
    iface: int = 0


def _read(fh: BinaryIO, n: int) -> bytes:
    b = fh.read(n)
    if len(b) != n:
        raise EOFError
    return b


def iter_packets(path_or_fh: str | Path | BinaryIO) -> Iterator[RawPacket]:
    fh = open(path_or_fh, "rb") if isinstance(path_or_fh, (str, Path)) else path_or_fh
    try:
        magic = fh.read(4)
        if magic in PCAP_MAGICS:
            yield from _iter_pcap(fh, magic)
        elif magic == PCAPNG_SHB:
            yield from _iter_pcapng(fh)
        else:
            raise PcapError("not a pcap or pcapng file")
    finally:
        if isinstance(path_or_fh, (str, Path)):
            fh.close()


def _iter_pcap(fh: BinaryIO, magic: bytes) -> Iterator[RawPacket]:
    endian, res = PCAP_MAGICS[magic]
    try:
        hdr = _read(fh, 20)
    except EOFError as exc:
        raise PcapError("truncated pcap header") from exc
    _vmaj, _vmin, _zone, _sig, _snap, linktype = struct.unpack(endian + "HHiIII", hdr)
    linktype &= 0x0FFFFFFF
    while True:
        try:
            rec = _read(fh, 16)
        except EOFError:
            return
        sec, frac, incl, orig = struct.unpack(endian + "IIII", rec)
        if incl > MAX_PACKET:
            raise PcapError(f"packet length {incl} exceeds limit")
        try:
            data = _read(fh, incl)
        except EOFError:
            return
        yield RawPacket(sec + frac * res, linktype, data, orig)


def _iter_pcapng(fh: BinaryIO) -> Iterator[RawPacket]:
    endian = "<"
    ifaces: list[tuple[int, float]] = []
    first = True
    while True:
        try:
            btype_raw = PCAPNG_SHB if first else _read(fh, 4)
            blen_raw = _read(fh, 4)
        except EOFError:
            return
        if btype_raw == PCAPNG_SHB:
            try:
                bom = _read(fh, 4)
            except EOFError:
                return                     # truncated inside the section header: nothing more to read
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">" if bom == b"\x1a\x2b\x3c\x4d" else ""
            if not endian:
                raise PcapError("bad pcapng byte-order magic")
            blen = struct.unpack(endian + "I", blen_raw)[0]
            if blen < 28 or blen > MAX_BLOCK:
                raise PcapError("bad section header length")
            try:
                _read(fh, blen - 12)
            except EOFError:
                return
            ifaces = []
            first = False
            continue
        first = False
        btype = struct.unpack(endian + "I", btype_raw)[0]
        blen = struct.unpack(endian + "I", blen_raw)[0]
        if blen < 12 or blen > MAX_BLOCK or blen % 4:
            raise PcapError(f"bad block length {blen}")
        try:
            body = _read(fh, blen - 12)
            _read(fh, 4)
        except EOFError:
            return
        if btype == 1 and len(body) >= 8:  # Interface Description Block
            linktype = struct.unpack(endian + "H", body[:2])[0]
            res = 1e-6
            off = 8
            while off + 4 <= len(body):
                code, olen = struct.unpack(endian + "HH", body[off:off + 4])
                if code == 0:
                    break
                val = body[off + 4: off + 4 + olen]
                if code == 9 and val:
                    v = val[0]
                    res = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                off += 4 + olen + (-olen % 4)
            ifaces.append((linktype, res))
        elif btype == 6 and len(body) >= 20:  # Enhanced Packet Block
            iface, hi, lo, cap, orig = struct.unpack(endian + "IIIII", body[:20])
            if iface >= len(ifaces) or cap > MAX_PACKET or 20 + cap > len(body):
                raise PcapError("enhanced packet block inconsistent")
            linktype, res = ifaces[iface]
            yield RawPacket(((hi << 32) | lo) * res, linktype, body[20:20 + cap], orig, iface)
        elif btype == 3 and len(body) >= 4 and ifaces:  # Simple Packet Block
            orig = struct.unpack(endian + "I", body[:4])[0]
            cap = min(orig, len(body) - 4, MAX_PACKET)
            yield RawPacket(0.0, ifaces[0][0], body[4:4 + cap], orig)


class PcapWriter:
    """Classic pcap (microsecond) writer, used for evidence exports and tests."""

    def __init__(self, path: str | Path, linktype: int = 1, snaplen: int = 65535) -> None:
        self.fh = open(path, "wb")
        self.fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, linktype))

    def write(self, ts: float, data: bytes) -> None:
        sec = int(ts)
        usec = int(round((ts - sec) * 1e6))
        if usec >= 1_000_000:
            sec, usec = sec + 1, usec - 1_000_000
        self.fh.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
        self.fh.write(data)

    def close(self) -> None:
        self.fh.close()

    def __enter__(self) -> "PcapWriter":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
