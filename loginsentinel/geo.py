"""IP -> country look-up and country-level geography.

Uses the DB-IP Lite country database (CC BY 4.0, https://db-ip.com), as packaged by
sapics/ip-location-db. Distances use one approximate representative point per country,
so 'impossible travel' is judged at country level - a documented limitation.
"""
from __future__ import annotations

import bisect
import gzip
import ipaddress
import math
import random
from functools import lru_cache
from pathlib import Path

GEO_DB = Path(__file__).resolve().parents[1] / "data/geo/dbip-country-ipv4.csv.gz"

# Approximate representative point (lat, lon) per country - major city or centroid.
COUNTRY_POINT = {
    "AE": (25.20, 55.27), "PK": (31.55, 74.34), "GB": (51.51, -0.13), "IN": (19.08, 72.88),
    "SA": (24.71, 46.68), "US": (39.83, -98.58), "CN": (39.90, 116.40), "RU": (55.76, 37.62),
    "BR": (-23.55, -46.63), "DE": (50.11, 8.68), "NL": (52.37, 4.90), "FR": (48.86, 2.35),
    "SG": (1.35, 103.82), "VN": (21.03, 105.85), "KR": (37.57, 126.98), "JP": (35.68, 139.69),
    "TR": (41.01, 28.98), "ID": (-6.21, 106.85), "NG": (6.52, 3.38), "IR": (35.69, 51.39),
    "UA": (50.45, 30.52), "HK": (22.32, 114.17), "TW": (25.03, 121.57), "CA": (43.65, -79.38),
    "AU": (-33.87, 151.21), "ES": (40.42, -3.70), "IT": (41.90, 12.50), "EG": (30.04, 31.24),
    "ZA": (-26.20, 28.05), "MX": (19.43, -99.13), "AR": (-34.60, -58.38), "TH": (13.76, 100.50),
    "MY": (3.14, 101.69), "BD": (23.81, 90.41), "PH": (14.60, 120.98), "PL": (52.23, 21.01),
    "RO": (44.43, 26.10), "KZ": (43.24, 76.89), "CL": (-33.45, -70.67), "CO": (4.71, -74.07),
    "QA": (25.29, 51.53), "OM": (23.59, 58.41), "KW": (29.38, 47.99), "BH": (26.23, 50.59),
}


@lru_cache(maxsize=1)
def _db():
    starts, ends, ccs = [], [], []
    by_cc: dict[str, list[tuple[int, int]]] = {}
    with gzip.open(GEO_DB, "rt") as fh:
        for line in fh:
            a, b, cc = line.strip().split(",")
            s, e = int(ipaddress.IPv4Address(a)), int(ipaddress.IPv4Address(b))
            starts.append(s); ends.append(e); ccs.append(cc)
            by_cc.setdefault(cc, []).append((s, e))
    return starts, ends, ccs, by_cc


def country(ip: str) -> str | None:
    try:
        n = int(ipaddress.IPv4Address(ip))
    except ValueError:
        return None
    starts, ends, ccs, _ = _db()
    i = bisect.bisect_right(starts, n) - 1
    return ccs[i] if i >= 0 and n <= ends[i] else None


def random_ip(cc: str, rng: random.Random) -> str:
    """A random routable IPv4 address that DB-IP places in country ``cc``."""
    ranges = [r for r in _db()[3][cc] if r[1] - r[0] >= 255]
    for _ in range(100):
        s, e = rng.choice(ranges)
        ip = ipaddress.IPv4Address(rng.randint(s + 1, e - 1))
        if ip.is_global and not str(ip).endswith((".0", ".255")):
            return str(ip)
    raise RuntimeError(f"no address found for {cc}")


def km(cc1: str | None, cc2: str | None) -> float | None:
    if cc1 == cc2:
        return 0.0
    if cc1 not in COUNTRY_POINT or cc2 not in COUNTRY_POINT:
        return None
    (la1, lo1), (la2, lo2) = COUNTRY_POINT[cc1], COUNTRY_POINT[cc2]
    p1, p2, dl, dn = map(math.radians, (la1, la2, la2 - la1, lo2 - lo1))
    a = math.sin(dl / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dn / 2) ** 2
    return 6371 * 2 * math.asin(math.sqrt(a))
