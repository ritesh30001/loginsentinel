"""Labelled attack injectors: 4 classic, 4 evasive, plus real-traffic replay.

Every instance records the IPs and usernames involved and its time span, so alerts
can be matched to it. MITRE ATT&CK technique IDs are attached to each type.
Evasive types are built to stay under common SIEM rule thresholds - that is the point
of the experiment, and it is stated openly in the report.
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta

from . import geo
from .logformat import Attempt
from .realdata import bursts, replay, username_weights
from .simulate import FIRST, LAST, Org, local_day_start

ATTACKER_COUNTRIES = ["CN", "RU", "VN", "BR", "US", "NL", "KR", "IN", "NG", "UA", "IR", "ID"]
FAR_COUNTRIES = ["CN", "RU", "BR", "US", "NG", "KR", "MX"]


@dataclass(frozen=True)
class AttackType:
    tag: str
    name: str
    technique: str
    family: str          # classic | evasive | real
    description: str


TYPES = {
    "A1": AttackType("A1", "brute_force", "T1110.001", "classic", "One IP, one account, rapid password guessing"),
    "A2": AttackType("A2", "password_spraying", "T1110.003", "classic", "One IP, a few common passwords across many accounts"),
    "A3": AttackType("A3", "credential_stuffing", "T1110.004", "classic", "Leaked username/password pairs, mostly invalid accounts, one try each"),
    "A4": AttackType("A4", "impossible_travel", "T1078", "classic", "Stolen credentials used from a distant country hours after the real user"),
    "E1": AttackType("E1", "low_and_slow_bruteforce", "T1110.001", "evasive", "One guess every 20-90 min for days"),
    "E2": AttackType("E2", "distributed_spraying", "T1110.003", "evasive", "Botnet: dozens of IPs, 1-2 attempts each, spread over hours"),
    "E3": AttackType("E3", "threshold_aware_bruteforce", "T1110.001", "evasive", "Rotating IPs, pacing kept just under common rule thresholds"),
    "E4": AttackType("E4", "compromised_account_blend", "T1078", "evasive", "Valid login from a new same-country IP at night, then repeated sessions"),
    "R0": AttackType("R0", "real_bruteforce_replay", "T1110.001", "real", "Real brute-force source from the Loghub sample, time-shifted"),
}


def _ev(ts, ip, user, outcome, aid, tag, method="password"):
    return Attempt(ts, ip, user, outcome, method, label="attack", tag=tag, attack_id=aid)


def _instance(aid, tag, events, extra=None):
    ips = sorted({e.ip for e in events if e.attack_id == aid})
    users = sorted({e.user for e in events if e.attack_id == aid})
    ts = [e.ts for e in events if e.attack_id == aid]
    t = TYPES[tag]
    rec = {"attack_id": aid, "tag": tag, "name": t.name, "technique": t.technique, "family": t.family,
           "start": min(ts).replace(microsecond=0), "end": max(ts).replace(microsecond=0), "ips": ips, "users": users, "n_attempts": len(ts),
           "success": any(e.outcome == "success" for e in events if e.attack_id == aid)}
    rec.update(extra or {})
    return rec


def _valid_targets(org: Org, rng, k):
    pool = [u.name for u in org.human()]
    return rng.sample(pool, min(k, len(pool)))


def a1(org, rng, t0, aid):
    ip = geo.random_ip(rng.choice(ATTACKER_COUNTRIES), rng)
    target = "root" if rng.random() < 0.3 else _valid_targets(org, rng, 1)[0]
    ev, t = [], t0
    for _ in range(rng.randint(50, 250)):
        ev.append(_ev(t, ip, target, "fail", aid, "A1"))
        t += timedelta(seconds=rng.randint(1, 6))
    if target != "root" and rng.random() < 0.3:
        ev.append(_ev(t, ip, target, "success", aid, "A1"))
    return ev


def a2(org, rng, t0, aid):
    ip = geo.random_ip(rng.choice(ATTACKER_COUNTRIES), rng)
    users = _valid_targets(org, rng, rng.randint(20, 45)) + [f"{rng.choice(FIRST)}{rng.randint(1, 99)}" for _ in range(rng.randint(0, 5))]
    valid = {u.name for u in org.users}
    ev, t = [], t0
    for rnd in range(rng.randint(1, 2)):
        for u in users:
            ev.append(_ev(t, ip, u, "fail" if u in valid else "invalid_user", aid, "A2"))
            t += timedelta(seconds=rng.randint(10, 40))
    if rng.random() < 0.2:
        ev.append(_ev(t, ip, rng.choice([u for u in users if u in valid]), "success", aid, "A2"))
    return ev


def a3(org, rng, t0, aid):
    ips = [geo.random_ip(rng.choice(ATTACKER_COUNTRIES), rng) for _ in range(rng.randint(1, 3))]
    valid_names = {u.name for u in org.users}
    leaked = [f"{rng.choice(FIRST)}.{rng.choice(LAST)}" for _ in range(rng.randint(60, 150))]
    leaked += _valid_targets(org, rng, rng.randint(5, 10))
    rng.shuffle(leaked)
    reused = set(rng.sample([u for u in leaked if u in valid_names], 1)) if rng.random() < 0.4 else set()
    ev, t = [], t0
    for u in leaked:
        ip = rng.choice(ips)
        outcome = "success" if u in reused else ("fail" if u in valid_names else "invalid_user")
        ev.append(_ev(t, ip, u, outcome, aid, "A3"))
        t += timedelta(seconds=rng.randint(2, 15))
    return ev


def a4(org, rng, t0, aid):
    victim = rng.choice(org.by_role("staff", "engineer"))
    day = t0.replace(hour=0, minute=0, second=0)
    legit = local_day_start(day, victim) + timedelta(hours=rng.uniform(9, 12))
    ev = [Attempt(legit, victim.home_ip, victim.name, "success", "password", label="normal")]   # the real user
    ip = geo.random_ip(rng.choice(FAR_COUNTRIES), rng)
    t = legit + timedelta(hours=rng.uniform(0.5, 3))
    for _ in range(rng.randint(1, 4)):
        ev.append(_ev(t, ip, victim.name, "success", aid, "A4"))
        t += timedelta(minutes=rng.randint(10, 40))
    return ev


def e1(org, rng, t0, aid):
    ip = geo.random_ip(rng.choice(ATTACKER_COUNTRIES), rng)
    target = _valid_targets(org, rng, 1)[0]
    end = t0 + timedelta(days=rng.uniform(2, 5))
    ev, t = [], t0
    while t < end:
        ev.append(_ev(t, ip, target, "fail", aid, "E1"))
        t += timedelta(minutes=rng.uniform(20, 90))
    if rng.random() < 0.3:
        ev.append(_ev(t, ip, target, "success", aid, "E1"))
    return ev


def e2(org, rng, t0, aid):
    ips = [geo.random_ip(rng.choice(ATTACKER_COUNTRIES + ["DE", "FR", "TW", "TR"]), rng) for _ in range(rng.randint(30, 80))]
    users = _valid_targets(org, rng, rng.randint(20, 50))
    span = timedelta(hours=rng.uniform(2, 8)).total_seconds()
    ev = []
    for ip in ips:
        for _ in range(rng.randint(1, 2)):
            ev.append(_ev(t0 + timedelta(seconds=rng.uniform(0, span)), ip, rng.choice(users), "fail", aid, "E2"))
    if rng.random() < 0.25:
        e = rng.choice(ev)
        ev.append(_ev(e.ts + timedelta(seconds=30), e.ip, e.user, "success", aid, "E2"))
    return sorted(ev, key=lambda e: e.ts)


def e3(org, rng, t0, aid):
    """Stay under 'IP >= 5 failures / 10 min' and 'user >= 10 failures / 10 min'."""
    ips = [geo.random_ip(rng.choice(ATTACKER_COUNTRIES), rng) for _ in range(rng.randint(3, 6))]
    targets = _valid_targets(org, rng, rng.randint(1, 2))
    end = t0 + timedelta(hours=rng.uniform(6, 24))
    ev, t, i = [], t0, 0
    while t < end:
        ev.append(_ev(t, ips[i % len(ips)], targets[i % len(targets)], "fail", aid, "E3"))
        i += 1
        t += timedelta(seconds=rng.uniform(90, 150))   # <= ~6.7 attempts / 10 min in total, spread over IPs
    if rng.random() < 0.3:
        ev.append(_ev(t, ips[0], targets[0], "success", aid, "E3"))
    return ev


def e4(org, rng, t0, aid):
    victim = rng.choice(org.by_role("staff", "engineer"))
    ip = geo.random_ip(victim.country, rng)          # residential IP in the victim's own country
    day = t0.replace(hour=0, minute=0, second=0)
    t = local_day_start(day, victim) + timedelta(hours=rng.uniform(1, 4))
    ev = []
    for _ in range(rng.randint(3, 6)):
        ev.append(_ev(t, ip, victim.name, "success", aid, "E4"))
        t += timedelta(minutes=rng.uniform(20, 70))
    return ev


INJECTORS = {"A1": a1, "A2": a2, "A3": a3, "A4": a4, "E1": e1, "E2": e2, "E3": e3, "E4": e4}
PER_PERIOD = {"dev": 3, "test": 4}
REAL_REPLAY = {"dev": ["183.62.140.253", "112.95.230.3"], "test": ["187.141.143.180", "103.99.0.122", "5.188.10.180"]}


def inject(org: Org, rng: random.Random, periods: dict) -> tuple[list[Attempt], list[dict]]:
    events, instances = [], []
    real = bursts()
    n = 0
    for period, count in PER_PERIOD.items():
        p0, p1 = periods[period]
        for tag, fn in INJECTORS.items():
            for _ in range(count):
                n += 1
                aid = f"ATK{n:03d}-{tag}"
                latest = p1 - timedelta(days=5 if tag == "E1" else 1)
                t0 = p0 + timedelta(seconds=rng.uniform(0, (latest - p0).total_seconds()))
                ev = fn(org, rng, t0, aid)
                events += ev
                instances.append(_instance(aid, tag, ev, {"period": period}))
        for ip in REAL_REPLAY[period]:
            n += 1
            aid = f"ATK{n:03d}-R0"
            t0 = p0 + timedelta(seconds=rng.uniform(0, (p1 - p0).total_seconds() - 6 * 3600))
            ev = replay(real[ip], t0, aid)
            events += ev
            instances.append(_instance(aid, "R0", ev, {"period": period, "source": "Loghub OpenSSH_2k.log"}))
    return events, instances
