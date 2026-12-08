"""Match alerts to labelled attack instances and compute security-team metrics.

An alert counts as a TRUE detection of an attack instance when its entity (IP or user)
is involved in that instance and its time span overlaps the instance's span.
Unmatched alerts are classified by the events behind them:
  noise         - only internet background scanning (reported, not counted as false alarm)
  false_alarm   - normal or hard-negative activity (attributed to the hard-negative type)

Metrics: detection rate per attack type, alert precision, false alarms per day,
time-to-detect (alert time - attack start).
"""
from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from statistics import median

from .simulate import PERIODS


def _dt(s):
    return s if isinstance(s, datetime) else datetime.fromisoformat(s)


def evaluate(alerts: list[dict], period: str, data: str = "data/generated") -> dict:
    d = Path(data)
    attacks = [a for a in json.loads((d / "attacks.json").read_text()) if a["period"] == period]
    labels = list(csv.DictReader(open(d / "labels" / f"{period}.csv")))
    by_ip, by_user = defaultdict(list), defaultdict(list)
    for r in labels:
        r["t"] = _dt(r["ts"])
        by_ip[r["ip"]].append(r)
        by_user[r["user"]].append(r)

    for a in attacks:
        a["s"], a["e"] = _dt(a["start"]), _dt(a["end"])
    hit_times: dict[str, list[datetime]] = defaultdict(list)
    alert_rows = []
    for al in alerts:
        s, e = _dt(al["start"]), _dt(al["end"])
        ents = al["entity"].split(";") if al["entity_type"] == "ip_set" else [al["entity"]]
        field = "users" if al["entity_type"] == "user" else "ips"
        matched = [a["attack_id"] for a in attacks
                   if set(ents) & set(a[field]) and s <= a["e"] and e >= a["s"]]
        for m in matched:
            hit_times[m].append(e)
        if matched:
            kind, cause = "true", ",".join(matched)
        else:
            src = by_user if al["entity_type"] == "user" else by_ip
            evs = [r for ent in ents for r in src.get(ent, []) if s - timedelta(seconds=1) <= r["t"] <= e + timedelta(seconds=1)]
            labs = Counter(r["label"] for r in evs)
            if evs and set(labs) <= {"noise"}:
                kind, cause = "noise", "noise"
            else:
                kind = "false_alarm"
                hn = sorted({r["tag"] for r in evs if r["label"] == "hard_negative"})
                cause = ",".join(hn) if hn else ("attack_spillover" if labs.get("attack") else "normal")
        alert_rows.append({**al, "result": kind, "cause": cause})

    p0, p1 = PERIODS[period]
    days = (p1 - p0).total_seconds() / 86400
    per_type = defaultdict(lambda: {"instances": 0, "detected": 0, "ttd_min": []})
    for a in attacks:
        t = per_type[a["tag"]]
        t["instances"] += 1
        if hit_times[a["attack_id"]]:
            t["detected"] += 1
            t["ttd_min"].append((min(hit_times[a["attack_id"]]) - a["s"]).total_seconds() / 60)
    first_success = {}
    for r in labels:
        if r["label"] == "attack" and r["outcome"] == "success":
            first_success.setdefault(r["attack_id"], r["t"])
    # only guessing attacks (A4/E4 start with an already-stolen password, so "before compromise" is undefined)
    compromised = [a for a in attacks if a["attack_id"] in first_success and a["tag"] not in ("A4", "E4")]
    before = sum(1 for a in compromised if hit_times[a["attack_id"]]
                 and min(hit_times[a["attack_id"]]) < first_success[a["attack_id"]])
    n_true = sum(r["result"] == "true" for r in alert_rows)
    n_fa = sum(r["result"] == "false_alarm" for r in alert_rows)
    fam = {a["tag"]: a["family"] for a in attacks}
    fam_rate = defaultdict(lambda: [0, 0])
    for tag, t in per_type.items():
        fam_rate[fam[tag]][0] += t["detected"]
        fam_rate[fam[tag]][1] += t["instances"]
    return {
        "period": period, "alerts": len(alert_rows),
        "detection_rate": round(sum(t["detected"] for t in per_type.values()) / max(1, len(attacks)), 3),
        "detection_by_family": {k: f"{v[0]}/{v[1]}" for k, v in sorted(fam_rate.items())},
        "detection_by_type": {k: f"{v['detected']}/{v['instances']}" for k, v in sorted(per_type.items())},
        "median_time_to_detect_min": {k: round(median(v["ttd_min"]), 1) for k, v in sorted(per_type.items()) if v["ttd_min"]},
        "caught_before_compromise": f"{before}/{len(compromised)}",
        "alert_precision": round(n_true / max(1, n_true + n_fa), 3),
        "false_alarms": n_fa, "false_alarms_per_day": round(n_fa / days, 2),
        "false_alarm_causes": dict(Counter(r["cause"] for r in alert_rows if r["result"] == "false_alarm")),
        "noise_alerts": sum(r["result"] == "noise" for r in alert_rows),
        "alerts_by_rule": dict(Counter((r["rule"], r["result"]) for r in alert_rows).most_common()) if alert_rows and "rule" in alert_rows[0] else {},
        "_rows": alert_rows,
    }
