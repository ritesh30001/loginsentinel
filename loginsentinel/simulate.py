"""Simulated organisation: users, their normal SSH behaviour, internet background noise
and benign-but-unusual events ("hard negatives") that make false alarms realistic.

The organisation runs one internet-facing SSH bastion ("lab-bastion"). Time is UTC.
"""
from __future__ import annotations

import math
import random
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta

from . import geo
from .logformat import Attempt
from .realdata import username_weights

START = datetime(2026, 11, 1)
DAYS = 30
PERIODS = {  # split by time: learn from the past, test on the future
    "baseline": (START, START + timedelta(days=10)),
    "dev": (START + timedelta(days=10), START + timedelta(days=20)),
    "test": (START + timedelta(days=20), START + timedelta(days=30)),
}

FIRST = ["ahmed", "fatima", "omar", "sara", "ali", "ayesha", "hassan", "zainab", "bilal", "maryam", "usman", "hira",
         "khalid", "noor", "imran", "sana", "faisal", "amna", "tariq", "rabia", "james", "emma", "raj", "priya",
         "yusuf", "layla", "hamza", "iqra", "saad", "mehwish", "kamran", "nadia", "adnan", "huma", "waqar", "farah"]
LAST = ["khan", "ahmed", "malik", "hussain", "qureshi", "sheikh", "butt", "raza", "mirza", "siddiqui", "chaudhry",
        "rahman", "haddad", "mansoori", "nasser", "smith", "patel", "sharma", "iqbal", "aziz", "farooq", "javed"]
TZ = {"AE": 4, "PK": 5, "GB": 0, "IN": 5.5, "SA": 3, "QA": 3, "TR": 3, "US": -5}


@dataclass
class User:
    name: str
    role: str              # staff | engineer | admin | contractor | service
    country: str
    tz: float
    home_ip: str
    rate: float            # mean logins per working day
    pubkey_share: float
    fixed_ip: str = ""     # service accounts

    def directory_entry(self) -> dict:
        return {"user": self.name, "role": self.role, "home_country": self.country, "utc_offset": self.tz}


@dataclass
class Org:
    users: list[User]
    office_ips: list[str]
    servers: dict[str, str]
    hard_negatives: list[dict] = field(default_factory=list)

    def by_role(self, *roles) -> list[User]:
        return [u for u in self.users if u.role in roles]

    def human(self) -> list[User]:
        return self.by_role("staff", "engineer", "admin", "contractor")

    def directory(self) -> list[dict]:
        return [u.directory_entry() for u in self.users]


def build_org(rng: random.Random) -> Org:
    names, users = set(), []

    def name():
        while True:
            n = f"{rng.choice(FIRST)}.{rng.choice(LAST)}"
            if n not in names:
                names.add(n)
                return n

    for role, cc, n, rate, pk in [("staff", "AE", 28, 2.0, 0.0), ("engineer", "PK", 14, 4.0, 0.7),
                                  ("admin", "AE", 3, 6.0, 0.8), ("admin", "PK", 2, 6.0, 0.8),
                                  ("contractor", "GB", 2, 1.5, 0.3), ("contractor", "IN", 2, 1.5, 0.3)]:
        for _ in range(n):
            users.append(User(name(), role, cc, TZ[cc], geo.random_ip(cc, rng), rate, pk))
    servers = {"backup": geo.random_ip("AE", rng), "ci": geo.random_ip("AE", rng), "monitor": geo.random_ip("AE", rng)}
    for svc, ip in [("svc_backup", servers["backup"]), ("svc_deploy", servers["ci"]), ("svc_monitor", servers["monitor"])]:
        users.append(User(svc, "service", "AE", 4, ip, 0, 1.0, fixed_ip=ip))
    return Org(users, [geo.random_ip("AE", rng) for _ in range(3)], servers)


# ------------------------------------------------------------------ helpers
def poisson(rng: random.Random, lam: float) -> int:
    if lam <= 0:
        return 0
    L, k, p = math.exp(-lam), 0, 1.0
    while True:
        p *= rng.random()
        if p <= L:
            return k
        k += 1


def local_day_start(day: datetime, u: User) -> datetime:
    """UTC instant of local midnight for the user's calendar day ``day``."""
    return day - timedelta(hours=u.tz)


def working_day(day: datetime) -> bool:
    return day.weekday() < 5   # Mon-Fri (UAE and most PK offices: Sat-Sun weekend)


def login_hour(rng, u: User) -> float:
    c = rng.choice([9.5, 11.0, 14.0, 16.5])
    lo, hi = (7, 22) if u.role == "admin" else (7.5, 19.5)
    return min(hi, max(lo, rng.gauss(c, 1.0)))


def attempt(ts, ip, user, outcome, method="password", label="normal", tag="", aid=""):
    return Attempt(ts, ip, user, outcome, method, label=label, tag=tag, attack_id=aid)


# ------------------------------------------------------------------ normal behaviour
def normal_activity(org: Org, rng: random.Random) -> list[Attempt]:
    out: list[Attempt] = []
    for d in range(DAYS):
        day = START + timedelta(days=d)
        for u in org.human():
            lam = u.rate if working_day(day) else (0.3 if u.role == "admin" else 0.1)
            for _ in range(poisson(rng, lam)):
                ts = local_day_start(day, u) + timedelta(hours=login_hour(rng, u), seconds=rng.randint(0, 59))
                if u.role == "staff" and rng.random() < 0.6 and working_day(day):
                    ip = rng.choice(org.office_ips)
                elif u.role == "engineer" and rng.random() < 0.1:
                    ip = geo.random_ip(u.country, rng)      # mobile / tethering
                else:
                    ip = u.home_ip
                method = "publickey" if rng.random() < u.pubkey_share else "password"
                if method == "password" and rng.random() < 0.05:   # typo(s) first
                    for k in range(rng.randint(1, 2)):
                        out.append(attempt(ts - timedelta(seconds=rng.randint(8, 50) * (k + 1)), ip, u.name, "fail"))
                out.append(attempt(ts, ip, u.name, "success", method))
        # service accounts
        out.append(attempt(day + timedelta(hours=2, seconds=rng.randint(0, 120)), org.servers["backup"], "svc_backup", "success", "publickey"))
        if working_day(day):
            for _ in range(rng.randint(3, 8)):
                out.append(attempt(day + timedelta(hours=rng.uniform(5, 14)), org.servers["ci"], "svc_deploy", "success", "publickey"))
        for h in range(24):
            out.append(attempt(day + timedelta(hours=h, minutes=rng.randint(0, 3)), org.servers["monitor"], "svc_monitor", "success", "publickey"))
    return out


SCANNER_COUNTRIES = ["CN", "US", "RU", "BR", "IN", "VN", "KR", "NL", "DE", "ID", "TW", "HK", "FR", "SG", "UA", "IR", "TR"]


def background_noise(rng: random.Random, per_day: float = 120) -> list[Attempt]:
    """Internet scanners: many IPs, 1-4 quick attempts each - ambient, not a targeted attack."""
    w = username_weights()
    names, weights = list(w), list(w.values())
    out = []
    for d in range(DAYS):
        day = START + timedelta(days=d)
        for _ in range(poisson(rng, per_day)):
            ip = geo.random_ip(rng.choice(SCANNER_COUNTRIES), rng)
            t = day + timedelta(seconds=rng.randint(0, 86399))
            for _ in range(rng.randint(1, 4)):
                user = "root" if rng.random() < 0.35 else rng.choices(names, weights)[0]
                out.append(attempt(t, ip, user, "fail" if user == "root" else "invalid_user", label="noise", tag="noise"))
                t += timedelta(seconds=rng.randint(1, 20))
    return out


# ------------------------------------------------------------------ hard negatives
HN_PER_PERIOD = {"N1": 3, "N2": 2, "N3": 2, "N4": 2, "N5": 1}
HN_NAMES = {"N1": "forgotten password", "N2": "business travel", "N3": "home ISP / IP change",
            "N4": "admin night maintenance", "N5": "service account with broken key"}


def hard_negatives(org: Org, events: list[Attempt], rng: random.Random) -> list[Attempt]:
    """Mutates ``events`` (travel / IP change) and returns extra events. Records each in org.hard_negatives."""
    extra: list[Attempt] = []
    n = 0
    for period, (p0, p1) in PERIODS.items():
        for tag, count in HN_PER_PERIOD.items():
            for _ in range(count):
                n += 1
                hid = f"HN{n:02d}-{tag}"
                day = p0 + timedelta(days=rng.randint(0, 7))
                while not working_day(day):
                    day += timedelta(days=1)
                rec = {"id": hid, "tag": tag, "name": HN_NAMES[tag], "period": period}
                if tag == "N1":
                    u = rng.choice(org.by_role("staff"))
                    t = local_day_start(day, u) + timedelta(hours=rng.uniform(8.5, 17))
                    ip = rng.choice([u.home_ip, *org.office_ips])
                    k = rng.randint(6, 12)
                    for i in range(k):
                        extra.append(attempt(t + timedelta(seconds=i * rng.randint(10, 25)), ip, u.name, "fail", label="hard_negative", tag=tag, aid=hid))
                    end = t + timedelta(seconds=k * 25 + 30)
                    if rng.random() < 0.7:
                        extra.append(attempt(end, ip, u.name, "success", label="hard_negative", tag=tag, aid=hid))
                    rec.update(user=u.name, ips=[ip], start=t, end=end)
                elif tag == "N2":
                    u = rng.choice(org.by_role("staff", "engineer"))
                    dest = rng.choice([c for c in ["GB", "SA", "IN", "QA", "TR", "US"] if c != u.country])
                    hotel = geo.random_ip(dest, rng)
                    t0 = day + timedelta(hours=6)
                    t1 = t0 + timedelta(days=rng.randint(2, 5))
                    for e in events:
                        if e.user == u.name and t0 <= e.ts < t1:
                            e.ip, e.label, e.tag, e.attack_id = hotel, "hard_negative", tag, hid
                    # flight time: no logins for 10 h either side of the trip
                    events[:] = [e for e in events if not (e.user == u.name and e.label != "hard_negative"
                                                          and (t0 - timedelta(hours=10) <= e.ts < t0 or t1 <= e.ts < t1 + timedelta(hours=10)))]
                    rec.update(user=u.name, ips=[hotel], country=dest, start=t0, end=t1)
                elif tag == "N3":
                    u = rng.choice(org.by_role("staff", "engineer"))
                    old, new = u.home_ip, geo.random_ip(u.country, rng)
                    t0 = day
                    for e in events:
                        if e.user == u.name and e.ip == old and e.ts >= t0:
                            e.ip = new
                            if e.ts < t0 + timedelta(days=2):
                                e.label, e.tag, e.attack_id = "hard_negative", tag, hid
                    u.home_ip = new
                    rec.update(user=u.name, ips=[new], start=t0, end=t0 + timedelta(days=2))
                elif tag == "N4":
                    u = rng.choice(org.by_role("admin"))
                    t = local_day_start(day, u) + timedelta(hours=rng.uniform(22, 23.5))
                    k = rng.randint(10, 20)
                    for i in range(k):
                        ts = t + timedelta(minutes=i * rng.uniform(5, 15))
                        if rng.random() < 0.15:
                            extra.append(attempt(ts - timedelta(seconds=20), u.home_ip, u.name, "fail", label="hard_negative", tag=tag, aid=hid))
                        extra.append(attempt(ts, u.home_ip, u.name, "success", "publickey", "hard_negative", tag, hid))
                    rec.update(user=u.name, ips=[u.home_ip], start=t, end=t + timedelta(minutes=k * 15))
                elif tag == "N5":
                    t = day + timedelta(hours=rng.uniform(5, 9))
                    hours = rng.uniform(2, 6)
                    k = int(hours * 12)
                    for i in range(k):
                        extra.append(attempt(t + timedelta(minutes=5 * i), org.servers["ci"], "svc_deploy", "fail", "publickey", "hard_negative", tag, hid))
                    extra.append(attempt(t + timedelta(minutes=5 * k + 2), org.servers["ci"], "svc_deploy", "success", "publickey", "hard_negative", tag, hid))
                    rec.update(user="svc_deploy", ips=[org.servers["ci"]], start=t, end=t + timedelta(minutes=5 * k + 2))
                org.hard_negatives.append(rec)
    return extra


def org_to_json(org: Org) -> dict:
    return {"users": [asdict(u) for u in org.users], "office_ips": org.office_ips, "servers": org.servers}
