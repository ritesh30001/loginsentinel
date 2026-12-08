"""Reproduce everything up to the halfway point (Phases 1-3).

    python scripts/run_halfway.py
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from loginsentinel import dataset, features, realdata  # noqa: E402
from loginsentinel.evaluate import evaluate  # noqa: E402
from loginsentinel.rules import detect, load_period, profiles  # noqa: E402

out = Path("results")
print("1/4 real-data calibration summary")
(out / "real").mkdir(parents=True, exist_ok=True)
(out / "real" / "loghub_summary.json").write_text(json.dumps(realdata.summary(), indent=1, default=str))
print("2/4 dataset");  print(json.dumps(dataset.build(), indent=1))
print("3/4 features"); features.build_all()
print("4/4 rules on baseline (alert volume check) and dev")
prof = profiles()
for period in ("baseline", "dev"):
    alerts = [a.to_dict() for a in detect(load_period(period), prof)]
    res = evaluate(alerts, period)
    rows = res.pop("_rows")
    res["alerts_by_rule"] = {f"{k[0]}:{k[1]}": v for k, v in res["alerts_by_rule"].items()}
    (out / period).mkdir(parents=True, exist_ok=True)
    (out / period / "rules_alerts.json").write_text(json.dumps(rows, indent=1))
    (out / period / "rules_metrics.json").write_text(json.dumps(res, indent=1))
    print(period, json.dumps({k: res[k] for k in ("detection_by_type", "caught_before_compromise",
                                                  "alert_precision", "false_alarms_per_day")}))
# real-traffic sanity check: what do the rules say about the genuine Loghub log?
real = realdata.load()
real_alerts = detect(real, prof)
(out / "real" / "rules_on_loghub.json").write_text(json.dumps([a.to_dict() for a in real_alerts], indent=1))
print(f"real Loghub sample: {len(real_alerts)} rule alerts from {len({a.entity for a in real_alerts})} entities")
