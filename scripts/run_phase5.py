"""Phase 5: ONE run of rules / model / hybrid on the TEST period, with bootstrap 95% CIs,
per-attack error analysis, and both detectors on the real Loghub sample.

    python scripts/run_phase5.py --confirm                        # the single test run (writes results/test/)
    python scripts/run_phase5.py --period dev --out /tmp/x        # dry run on dev; must reproduce comparison_dev.json

Only LOADS the frozen models; never trains or re-tunes. Refuses to run on test if the code no longer
matches the FROZEN hash, if results/test/ already exists, or without --confirm.
"""
import argparse
import csv
import hashlib
import json
import random
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from loginsentinel import features, model, realdata  # noqa: E402
from loginsentinel.evaluate import evaluate  # noqa: E402
from loginsentinel.rules import detect as rules_detect, load_period, profiles  # noqa: E402
from loginsentinel.simulate import PERIODS  # noqa: E402

KEYS = ["detection_rate", "detection_by_family", "detection_by_type", "median_time_to_detect_min",
        "caught_before_compromise", "alert_precision", "false_alarms_per_day", "false_alarm_causes", "noise_alerts"]
B, SEED = 2000, 7


def check_frozen() -> dict:
    manifest = json.loads(Path("FROZEN").read_text())
    code = hashlib.sha256(b"".join(p.read_bytes() for p in sorted(Path("loginsentinel").glob("*.py")))).hexdigest()
    if code != manifest["code_sha256"]:
        raise SystemExit(f"Code changed since freeze ({code[:12]} != {manifest['code_sha256'][:12]}). Refusing.")
    return manifest


def per_attack(rows, period, data="data/generated"):
    """Per attack instance: detected? caught before first successful login? (same definitions as evaluate.py)"""
    d = Path(data)
    attacks = [a for a in json.loads((d / "attacks.json").read_text()) if a["period"] == period]
    first = {}
    for r in rows:
        if r["result"] == "true":
            t = datetime.fromisoformat(r["end"])
            for aid in r["cause"].split(","):
                first[aid] = min(first.get(aid, t), t)
    success = {}
    for r in csv.DictReader(open(d / "labels" / f"{period}.csv")):
        if r["label"] == "attack" and r["outcome"] == "success":
            success.setdefault(r["attack_id"], datetime.fromisoformat(r["ts"]))
    out = []
    for a in attacks:
        aid = a["attack_id"]
        rel = aid in success and a["tag"] not in ("A4", "E4")
        out.append({"attack_id": aid, "tag": a["tag"], "family": a["family"], "detected": aid in first,
                    "compromise_relevant": rel, "before": bool(rel and aid in first and first[aid] < success[aid])})
    return out


def fa_by_day(rows, period):
    p0, p1 = PERIODS[period]
    days = [p0.date() + timedelta(days=i) for i in range((p1.date() - p0.date()).days)]
    c = dict.fromkeys(days, 0)
    for r in rows:
        day = datetime.fromisoformat(r["end"]).date()
        if r["result"] == "false_alarm" and day in c:
            c[day] += 1
    return [c[d] for d in days]


def bootstrap(att, fa):
    """Paired bootstrap: resample attack instances (detection) and days (false alarms) with replacement;
    the same resample is used for every detector, so model-rules / hybrid-rules differences are paired."""
    rng = random.Random(SEED)
    names = list(att)
    ids = [a["attack_id"] for a in att["rules"]]
    idx = {n: {a["attack_id"]: a for a in att[n]} for n in names}
    ndays = len(fa["rules"])
    stats = defaultdict(list)
    for _ in range(B):
        samp = [rng.choice(ids) for _ in ids]
        dsamp = [rng.randrange(ndays) for _ in range(ndays)]
        vals = {}
        for n in names:
            for fam in ("classic", "evasive"):
                s = [idx[n][i] for i in samp if idx[n][i]["family"] == fam]
                vals[(n, f"{fam}_detection")] = sum(a["detected"] for a in s) / len(s) if s else None
            s = [idx[n][i] for i in samp if idx[n][i]["compromise_relevant"]]
            vals[(n, "before_compromise")] = sum(a["before"] for a in s) / len(s) if s else None
            vals[(n, "fa_per_day")] = sum(fa[n][d] for d in dsamp) / ndays
        for n in names[1:]:
            for m in ("evasive_detection", "before_compromise", "fa_per_day"):
                if vals[(n, m)] is not None and vals[("rules", m)] is not None:
                    vals[(f"{n}-rules", m)] = vals[(n, m)] - vals[("rules", m)]
        for k, v in vals.items():
            if v is not None:
                stats[k].append(v)
    out = defaultdict(dict)
    for (n, m), v in stats.items():
        v.sort()
        out[n][m] = [round(v[int(0.025 * len(v))], 3), round(v[int(0.975 * len(v)) - 1], 3)]
    return out


def real_loghub(M, prof):
    """Both detectors on the genuine Loghub log (unlabelled: alert counts only)."""
    att = realdata.load()
    users = {d["user"] for d in json.loads(Path("data/generated/directory.json").read_text())}
    dfs = {"ip": features.ip_hour(att, prof, users), "user": features.user_hour(att, prof),
           "campaign": features.campaign_hour(att, prof, users)}
    dfs["user"] = dfs["user"][dfs["user"]["user"].notna()].reset_index(drop=True)   # as model.load()
    dfs["campaign"]["ips"] = dfs["campaign"]["ips"].fillna("")
    m_alerts = [x for v, vm in M.items() for x in model.alerts(vm, dfs[v])]
    r_alerts = [x.to_dict() for x in rules_detect(att, prof)]
    ents = lambda al: {x["entity"] for x in al}  # noqa: E731
    return {"rules": {"alerts": len(r_alerts), "entities": len(ents(r_alerts))},
            "model": {"alerts": len(m_alerts), "entities": len(ents(m_alerts))},
            "overlap_entities": len(ents(r_alerts) & ents(m_alerts)), "model_alerts": m_alerts}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--period", default="test", choices=["dev", "test"])
    ap.add_argument("--out", default=None)
    ap.add_argument("--confirm", action="store_true", help="required for the single test run")
    a = ap.parse_args()
    out = Path(a.out or f"results/{a.period}")
    if a.period == "test":
        if not a.confirm:
            raise SystemExit("The test period runs ONCE. Re-run with --confirm when you mean it.")
        if out.exists():
            raise SystemExit(f"{out} already exists - the test run has happened. Refusing to run again.")
    manifest = check_frozen()
    M = model.load_frozen()
    for v, vm in M.items():
        assert abs(vm.threshold - manifest["views"][v]["threshold"]) < 1e-12, f"{v} threshold != FROZEN"

    prof = profiles()
    rules_alerts = [x.to_dict() for x in rules_detect(load_period(a.period), prof)]
    model_alerts = model.detect(M, a.period)
    out.mkdir(parents=True, exist_ok=True)
    table, att, fa = {}, {}, {}
    for name, al in [("rules", rules_alerts), ("model", model_alerts), ("hybrid", rules_alerts + model_alerts)]:
        r = evaluate(al, a.period)
        rows = r.pop("_rows")
        r["alerts_by_rule"] = {f"{k[0]}:{k[1]}": v for k, v in r["alerts_by_rule"].items()}
        (out / f"{name}_alerts.json").write_text(json.dumps(rows, indent=1))
        (out / f"{name}_metrics.json").write_text(json.dumps(r, indent=1))
        table[name] = {k: r[k] for k in KEYS}
        att[name], fa[name] = per_attack(rows, a.period), fa_by_day(rows, a.period)
    (out / f"comparison_{a.period}.json").write_text(json.dumps(table, indent=1))

    errors = [{"attack_id": x["attack_id"], "tag": x["tag"], "family": x["family"],
               **{n: "before" if att[n][i]["before"] else "detected" if att[n][i]["detected"] else "MISSED"
                  for n in att}} for i, x in enumerate(att["rules"])]
    (out / "error_analysis.json").write_text(json.dumps(errors, indent=1))
    cis = bootstrap(att, fa)
    (out / "bootstrap_ci.json").write_text(json.dumps({"B": B, "seed": SEED, "ci95": cis}, indent=1))
    real = real_loghub(M, prof)
    (out / "real_loghub_both.json").write_text(json.dumps(real, indent=1))

    print(json.dumps(table, indent=1))
    print("bootstrap 95% CIs:", json.dumps(cis, indent=1))
    print("attacks missed by at least one detector:",
          json.dumps([e for e in errors if "MISSED" in e.values()], indent=1))
    print("real Loghub:", json.dumps({k: v for k, v in real.items() if k != "model_alerts"}))
    print(f"-> {out}/")


if __name__ == "__main__":
    main()
