"""Offline GeoIP/ASN lookups.

ALA never calls an online geolocation API (logs must not leave the network). Load a CSV
export (DB-IP Lite, IP2Location LITE, or your own) or, if the optional ``maxminddb``
package is installed, a MaxMind GeoLite2/GeoIP2 database.

CSV columns (header required): ``start,end,country_iso,country,city,lat,lon,asn,as_org``.
"""
from __future__ import annotations

import csv
import math
from pathlib import Path
from typing import Any

from ..util.net import RangeTable, is_internal


class GeoIP:
    def __init__(self) -> None:
        self.table = RangeTable()
        self._mm = None
        self._mm_asn = None

    @classmethod
    def from_csv(cls, path: str | Path) -> "GeoIP":
        g = cls()
        with open(path, newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                start, end = row.get("start") or row.get("start_ip"), row.get("end") or row.get("end_ip")
                if not start or not end:
                    continue
                info: dict[str, Any] = {}
                for src, dst in (("country_iso", "country_iso_code"), ("country", "country_name"),
                                 ("city", "city_name"), ("asn", "asn"), ("as_org", "as_org")):
                    if row.get(src):
                        info[dst] = row[src]
                try:
                    if row.get("lat") and row.get("lon"):
                        info["location"] = {"lat": float(row["lat"]), "lon": float(row["lon"])}
                except ValueError:
                    pass
                g.table.add(start, end, info)
        return g

    @classmethod
    def from_maxmind(cls, city_db: str, asn_db: str | None = None) -> "GeoIP":
        import maxminddb  # optional dependency

        g = cls()
        g._mm = maxminddb.open_database(city_db)
        if asn_db:
            g._mm_asn = maxminddb.open_database(asn_db)
        return g

    def lookup(self, ip: Any) -> dict[str, Any] | None:
        if ip is None or is_internal(ip):
            return None
        if self._mm is not None:
            rec = self._mm.get(str(ip)) or {}
            out: dict[str, Any] = {}
            if rec.get("country"):
                out["country_iso_code"] = rec["country"].get("iso_code")
                out["country_name"] = (rec["country"].get("names") or {}).get("en")
            if rec.get("city"):
                out["city_name"] = (rec["city"].get("names") or {}).get("en")
            if rec.get("location"):
                out["location"] = {"lat": rec["location"].get("latitude"), "lon": rec["location"].get("longitude")}
            if self._mm_asn is not None:
                a = self._mm_asn.get(str(ip)) or {}
                if a:
                    out["asn"] = a.get("autonomous_system_number")
                    out["as_org"] = a.get("autonomous_system_organization")
            return out or None
        return self.table.lookup(ip)


def haversine_km(a: dict[str, float], b: dict[str, float]) -> float:
    lat1, lon1, lat2, lon2 = map(math.radians, (a["lat"], a["lon"], b["lat"], b["lon"]))
    h = math.sin((lat2 - lat1) / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    return 6371.0 * 2 * math.asin(min(1.0, math.sqrt(h)))
