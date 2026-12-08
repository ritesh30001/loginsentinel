"""Rule-based baseline: 10 SIEM-style detections mapped to MITRE ATT&CK.

Thresholds are common SIEM-style defaults, fixed BEFORE looking at any attack data.
They are only checked against the clean baseline period (alert volume), never tuned
to the injected attacks.

    python -m loginsentinel.rules --period dev
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path

from . import geo
from .logformat import Attempt, parse_file
from .profile import Profiles, build, load_directory

FAILED = ("fail", "invalid_user")


@dataclass
class Alert:
    rule: str
    technique: str
    severity: str
    entity_type: str      # ip | user
    entity: str
    start: datetime       # first event in the triggering window
    end: datetime         # time the alert fires (last event)
    detail: str

    def to_dict(self):
        d = asdict(self)
        d["start"], d["end"] = self.start.isoformat(), self.end.isoformat()
        return d


RULES = {
    "R1": ("brute_force_from_ip", "T1110.001", "high", "IP >= 10 failed logins in 5 min"),
    "R2": ("spraying_from_ip", "T1110.003", "high", "IP fails against >= 5 distinct users in 15 min"),
    "R3": ("invalid_users_from_ip", "T1110.004", "medium", "IP tries >= 5 non-existent users in 10 min"),
    "R4": ("account_under_attack", "T1110", "high", "User has >= 10 failed logins in 10 min"),
    "R5": ("success_after_failures", "T1110", "critical", "Success from an IP with >= 5 failures in the previous 30 min"),
    "R6": ("impossible_travel", "T1078", "high", "Consecutive successes imply travel faster than 900 km/h"),
    "R7": ("new_country_login", "T1078", "medium", "Success from a country never seen for this user"),
    "R8": ("off_hours_login", "T1078", "low", "Non-admin success between 00:00 and 05:00 local time"),
    "R9": ("root_login", "T1078.003", "critical", "Successful login as root"),
    "R10": ("distributed_attack_on_account", "T1110", "medium", "User fails from >= 5 distinct IPs within 1 h"),
}


def _mk(rid, etype, ent, start, end, detail):
    name, tech, sev, _ = RULES[rid]
    return Alert(rid, tech, sev, etype, ent, start, end, detail)


def _window_rule(seq, key, window, threshold, rid, etype, describe, distinct=None):
    """Sliding window over one entity's events; one alert per burst (re-arms after the window clears)."""
    alerts, q, armed_after = [], deque(), None
    for a in seq:
        q.append(a)
        while q and a.ts - q[0].ts > window:
            q.popleft()
        val = len({distinct(x) for x in q}) if distinct else len(q)
        if val >= threshold and (armed_after is None or a.ts > armed_after):
            alerts.append(_mk(rid, etype, key, q[0].ts, a.ts, describe(val)))
            armed_after = a.ts + window
        elif alerts and armed_after and a.ts <= armed_after and val >= threshold:
            alerts[-1].end = a.ts                       # extend the open alert
            armed_after = a.ts + window
    return alerts


def detect(attempts: list[Attempt], prof: Profiles) -> list[Alert]:
    by_ip, by_user = defaultdict(list), defaultdict(list)
    for a in attempts:
        by_ip[a.ip].append(a)
        by_user[a.user].append(a)
    alerts: list[Alert] = []

    for ip, seq in by_ip.items():
        fails = [a for a in seq if a.outcome in FAILED]
        alerts += _window_rule(fails, ip, timedelta(minutes=5), 10, "R1", "ip", lambda v: f"{v} failures in 5 min")
        alerts += _window_rule(fails, ip, timedelta(minutes=15), 5, "R2", "ip", lambda v: f"{v} distinct users failed in 15 min",
                               distinct=lambda x: x.user)
        inv = [a for a in seq if a.outcome == "invalid_user"]
        alerts += _window_rule(inv, ip, timedelta(minutes=10), 5, "R3", "ip", lambda v: f"{v} invalid users in 10 min",
                               distinct=lambda x: x.user)
        recent = deque()
        for a in seq:                                                   # R5
            while recent and a.ts - recent[0].ts > timedelta(minutes=30):
                recent.popleft()
            if a.outcome == "success" and len(recent) >= 5:
                alerts.append(_mk("R5", "ip", ip, recent[0].ts, a.ts, f"success as {a.user} after {len(recent)} failures"))
            if a.outcome in FAILED:
                recent.append(a)

    seen_cc = {u: set(p.countries) for u, p in prof.users.items()}
    for user, seq in by_user.items():
        fails = [a for a in seq if a.outcome in FAILED]
        alerts += _window_rule(fails, user, timedelta(minutes=10), 10, "R4", "user", lambda v: f"{v} failures in 10 min")
        alerts += _window_rule(fails, user, timedelta(hours=1), 5, "R10", "user", lambda v: f"failures from {v} distinct IPs in 1 h",
                               distinct=lambda x: x.ip)
        p = prof.get(user)
        prev = None
        for a in (x for x in seq if x.outcome == "success"):
            cc = geo.country(a.ip)
            if user == "root":
                alerts.append(_mk("R9", "user", user, a.ts, a.ts, f"root login from {a.ip} ({cc})"))
            if p is None:
                continue
            if cc and cc not in seen_cc[user]:
                alerts.append(_mk("R7", "user", user, a.ts, a.ts, f"first login from {cc} ({a.ip})"))
                seen_cc[user].add(cc)                    # "never seen" - alert once per new country
            if p.role not in ("admin", "service") and p.local_hour(a.ts) < 5:
                alerts.append(_mk("R8", "user", user, a.ts, a.ts, f"login at {p.local_hour(a.ts):.1f}h local from {a.ip}"))
            if prev is not None:
                d = geo.km(geo.country(prev.ip), cc)
                hrs = max((a.ts - prev.ts).total_seconds() / 3600, 1 / 60)
                if d is not None and d > 500 and d / hrs > 900:
                    alerts.append(_mk("R6", "user", user, prev.ts, a.ts,
                                      f"{geo.country(prev.ip)}->{cc} {d:.0f} km in {hrs:.1f} h"))
            prev = a
    return sorted(alerts, key=lambda x: x.end)


def load_period(period: str, data: str = "data/generated") -> list[Attempt]:
    return parse_file(Path(data) / "logs" / f"{period}.log")


def profiles(data: str = "data/generated") -> Profiles:
    return build(load_period("baseline", data), load_directory(Path(data) / "directory.json"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--period", default="dev", choices=["baseline", "dev", "test"])
    ap.add_argument("--data", default="data/generated")
    ap.add_argument("--out", default="results")
    a = ap.parse_args()
    if a.period == "test" and not Path("FROZEN").exists():
        raise SystemExit("Test period is locked until the models are frozen (Phase 4 creates FROZEN).")
    alerts = detect(load_period(a.period, a.data), profiles(a.data))
    out = Path(a.out) / a.period
    out.mkdir(parents=True, exist_ok=True)
    (out / "rules_alerts.json").write_text(json.dumps([x.to_dict() for x in alerts], indent=1))
    print(f"{len(alerts)} alerts -> {out / 'rules_alerts.json'}")


if __name__ == "__main__":
    main()
