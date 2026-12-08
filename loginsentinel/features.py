"""Feature tables for the Phase 4 anomaly models.

Two entity views over tumbling 1-hour windows, computed from parsed logs plus the
baseline profiles (no labels used for features):

  ip_hour.csv    one row per (source IP, hour) with activity
  user_hour.csv  one row per (username, hour) with activity

Columns starting with ``y_`` are ground truth joined from the label files for
evaluation only - models must never train on them.

    python -m loginsentinel.features
"""
from __future__ import annotations

import csv
import statistics
from collections import defaultdict
from datetime import timedelta
from pathlib import Path

import pandas as pd

from . import geo
from .logformat import Attempt
from .profile import ORG_COUNTRIES, Profiles
from .rules import load_period, profiles

FAILED = ("fail", "invalid_user")


def _hour(ts):
    return ts.replace(minute=0, second=0, microsecond=0)


def _gaps(seq):
    g = [(b.ts - a.ts).total_seconds() for a, b in zip(seq, seq[1:])]
    return (statistics.mean(g), statistics.pstdev(g), min(g)) if g else (3600.0, 0.0, 3600.0)


def ip_hour(attempts: list[Attempt], prof: Profiles, directory_users: set[str]) -> pd.DataFrame:
    by = defaultdict(list)
    for a in attempts:
        by[(a.ip, _hour(a.ts))].append(a)
    fail_hours = defaultdict(list)          # ip -> hours with failures (for 24 h look-back)
    for (ip, h), seq in by.items():
        if any(a.outcome in FAILED for a in seq):
            fail_hours[ip].append(h)
    rows = []
    for (ip, h), seq in by.items():
        f = [a for a in seq if a.outcome in FAILED]
        users = {a.user for a in seq}
        mg, sg, ming = _gaps(seq)
        cc = geo.country(ip)
        rows.append({
            "ip": ip, "hour": h, "n": len(seq), "n_fail": len(f),
            "n_invalid": sum(a.outcome == "invalid_user" for a in seq),
            "n_success": sum(a.outcome == "success" for a in seq),
            "n_users": len(users), "valid_user_share": sum(u in directory_users for u in users) / len(users),
            "fail_ratio": len(f) / len(seq), "gap_mean_s": mg, "gap_std_s": sg, "gap_min_s": ming,
            "ip_known": int(ip in prof.known_ips), "org_country": int(cc in ORG_COUNTRIES),
            "fail_hours_24h": sum(1 for x in fail_hours[ip] if h - timedelta(hours=24) < x <= h),
            "hour_utc": h.hour,
        })
    return pd.DataFrame(rows)


def user_hour(attempts: list[Attempt], prof: Profiles) -> pd.DataFrame:
    by = defaultdict(list)
    for a in attempts:
        by[(a.user, _hour(a.ts))].append(a)
    last_success = {}
    fail_ips_day = defaultdict(list)
    rows = []
    for (user, h), seq in sorted(by.items(), key=lambda kv: kv[0][1]):
        p = prof.get(user)
        f = [a for a in seq if a.outcome in FAILED]
        s = [a for a in seq if a.outcome == "success"]
        ccs = {geo.country(a.ip) for a in s}
        speed = 0.0
        for a in s:
            if user in last_success:
                prev = last_success[user]
                d = geo.km(geo.country(prev.ip), geo.country(a.ip)) or 0.0
                speed = max(speed, d / max((a.ts - prev.ts).total_seconds() / 3600, 1 / 60))
            last_success[user] = a
        fail_ips_day[user] += [(a.ts, a.ip) for a in f]
        recent_ips = {ip for t, ip in fail_ips_day[user] if h - timedelta(hours=24) < t <= h + timedelta(hours=1)}
        lo, hi = p.typical() if p else (7.0, 20.0)
        lh = p.local_hour(h) if p else h.hour
        rows.append({
            "user": user, "hour": h, "known_user": int(p is not None), "n": len(seq), "n_fail": len(f),
            "n_success": len(s), "n_ips": len({a.ip for a in seq}),
            "n_new_ips": len({a.ip for a in s if not p or a.ip not in p.ips}),
            "new_country": int(bool(p) and any(c not in p.countries for c in ccs if c)),
            "max_speed_kmh": speed, "hour_outside_typical": max(0.0, lo - lh, lh - hi) if s else 0.0,
            "weekend": int(h.weekday() >= 5), "fail_ips_24h": len(recent_ips),
            "role_admin": int(bool(p) and p.role in ("admin", "service")),
        })
    return pd.DataFrame(rows)


def campaign_hour(attempts: list[Attempt], prof: Profiles, directory_users: set[str]) -> pd.DataFrame:
    """Cross-IP view: one row per hour describing failures against REAL accounts from unknown IPs.

    Built for distributed spraying, where every single IP looks harmless.
    ``ips`` lists the unknown IPs that failed on real accounts that hour (the alert's entities).
    """
    by = defaultdict(list)
    for a in attempts:
        by[_hour(a.ts)].append(a)
    rows = []
    for h, seq in sorted(by.items()):
        f = [a for a in seq if a.outcome in FAILED]
        fv = [a for a in f if a.user in directory_users]
        fvu = [a for a in fv if a.ip not in prof.known_ips]
        rows.append({
            "hour": h, "n_fail": len(f), "n_fail_ips": len({a.ip for a in f}),
            "n_invalid": sum(a.outcome == "invalid_user" for a in seq),
            "n_valid_users_failed": len({a.user for a in fv}),
            "n_unknown_ips_on_valid": len({a.ip for a in fvu}),
            "n_valid_users_from_unknown": len({a.user for a in fvu}),
            "share_fail_on_valid": len(fv) / len(f) if f else 0.0,
            "ips": ";".join(sorted({a.ip for a in fvu})),
        })
    return pd.DataFrame(rows)


def _campaign_truth(df: pd.DataFrame, labels: list[dict]) -> pd.DataFrame:
    ids = defaultdict(set)
    for r in labels:
        if r["label"] == "attack":
            ids[(r["ip"], pd.Timestamp(r["ts"]).floor("h").to_pydatetime())].add(r["attack_id"])
    df["y_attack_ids"] = [";".join(sorted(set().union(*[ids.get((ip, h), set()) for ip in ips.split(";") if ip])))
                          if isinstance(ips, str) else "" for ips, h in zip(df["ips"], df["hour"])]
    df["y_is_attack"] = (df["y_attack_ids"] != "").astype(int)
    return df


def _attach_truth(df: pd.DataFrame, key: str, labels: list[dict]) -> pd.DataFrame:
    truth = defaultdict(set)
    kinds = defaultdict(set)
    for r in labels:
        h = pd.Timestamp(r["ts"]).floor("h").to_pydatetime()
        if r["attack_id"]:
            if r["label"] == "attack":
                truth[(r[key], h)].add(r["attack_id"])
            kinds[(r[key], h)].add(r["label"])
        else:
            kinds[(r[key], h)].add(r["label"])
    df["y_attack_ids"] = [";".join(sorted(truth.get((k, h), []))) for k, h in zip(df[key], df["hour"])]
    df["y_is_attack"] = (df["y_attack_ids"] != "").astype(int)
    df["y_labels"] = [";".join(sorted(kinds.get((k, h), []))) for k, h in zip(df[key], df["hour"])]
    return df


def build_all(data: str = "data/generated", out: str = "data/features") -> dict:
    import json
    prof = profiles(data)
    directory_users = {d["user"] for d in json.loads((Path(data) / "directory.json").read_text())}
    Path(out).mkdir(parents=True, exist_ok=True)
    sizes = {}
    for period in ("baseline", "dev", "test"):
        att = load_period(period, data)
        labels = list(csv.DictReader(open(Path(data) / "labels" / f"{period}.csv")))
        for name, df, key in (("ip_hour", ip_hour(att, prof, directory_users), "ip"), ("user_hour", user_hour(att, prof), "user")):
            df = _attach_truth(df, key, labels)
            df.to_csv(Path(out) / f"{name}_{period}.csv", index=False)
            sizes[f"{name}_{period}"] = {"rows": len(df), "attack_rows": int(df["y_is_attack"].sum())}
        df = _campaign_truth(campaign_hour(att, prof, directory_users), labels)
        df.to_csv(Path(out) / f"campaign_hour_{period}.csv", index=False)
        sizes[f"campaign_hour_{period}"] = {"rows": len(df), "attack_rows": int(df["y_is_attack"].sum())}
    return sizes


if __name__ == "__main__":
    import json
    print(json.dumps(build_all(), indent=1))
