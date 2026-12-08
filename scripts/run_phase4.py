"""Phase 4: train on baseline, tune on dev, freeze, and compare rules / model / hybrid on DEV.

    python scripts/run_phase4.py
"""
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from loginsentinel import model  # noqa: E402
from loginsentinel.evaluate import evaluate  # noqa: E402

if not Path("FROZEN").exists():
    model.main()
M = model.load_frozen()
out = Path("results/dev")
model_alerts = model.detect(M, "dev")
rules_alerts = [{k: v for k, v in a.items() if k not in ("result", "cause")}
                for a in json.loads((out / "rules_alerts.json").read_text())]
KEYS = ["detection_rate", "detection_by_family", "detection_by_type", "median_time_to_detect_min",
        "caught_before_compromise", "alert_precision", "false_alarms_per_day", "false_alarm_causes", "noise_alerts"]
table = {}
for name, al in [("rules", rules_alerts), ("model", model_alerts), ("hybrid", rules_alerts + model_alerts)]:
    r = evaluate(al, "dev")
    rows = r.pop("_rows")
    r.pop("alerts_by_rule")
    if name != "rules":
        (out / f"{name}_alerts.json").write_text(json.dumps(rows, indent=1))
    (out / f"{name}_metrics.json").write_text(json.dumps(r, indent=1))
    table[name] = {k: r[k] for k in KEYS}
(out / "comparison_dev.json").write_text(json.dumps(table, indent=1))
print(json.dumps(table, indent=1))
