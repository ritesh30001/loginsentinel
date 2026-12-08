"""Behaviour profiles learned from the BASELINE period only (no attacks injected there).

Built from parsed log text plus the HR-style directory - never from labels.
"""
from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from . import geo
from .logformat import Attempt

ORG_COUNTRIES = {"AE", "PK", "GB", "IN"}


@dataclass
class UserProfile:
    user: str
    role: str
    home_country: str
    utc_offset: float
    ips: set = field(default_factory=set)
    countries: set = field(default_factory=set)
    hours: list = field(default_factory=list)     # local hours of successful logins

    def local_hour(self, ts) -> float:
        t = ts + timedelta(hours=self.utc_offset)
        return t.hour + t.minute / 60

    def typical(self) -> tuple[float, float]:
        if len(self.hours) < 5:
            return (7.0, 20.0)
        h = sorted(self.hours)
        return h[int(0.05 * (len(h) - 1))], h[int(0.95 * (len(h) - 1))]


@dataclass
class Profiles:
    users: dict[str, UserProfile]
    known_ips: set

    def get(self, user: str) -> UserProfile | None:
        return self.users.get(user)


def load_directory(path: str | Path = "data/generated/directory.json") -> list[dict]:
    return json.loads(Path(path).read_text())


def build(baseline: list[Attempt], directory: list[dict]) -> Profiles:
    users = {d["user"]: UserProfile(d["user"], d["role"], d["home_country"], d["utc_offset"]) for d in directory}
    known = set()
    for a in baseline:
        if a.outcome != "success" or a.user not in users:
            continue
        p = users[a.user]
        p.ips.add(a.ip)
        p.countries.add(geo.country(a.ip))
        p.hours.append(p.local_hour(a.ts))
        known.add(a.ip)
    for p in users.values():
        p.countries.add(p.home_country)
    return Profiles(users, known)
