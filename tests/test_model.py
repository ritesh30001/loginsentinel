import json
import math
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from loginsentinel import model

FROZEN = Path(__file__).resolve().parents[1] / "FROZEN"
pytestmark = pytest.mark.skipif(not FROZEN.exists(), reason="run scripts/run_phase4.py first")


def test_manifest_and_models_load():
    m = json.loads(FROZEN.read_text())
    assert m["frozen"] and set(m["views"]) == set(model.VIEWS)
    models = model.load_frozen()
    assert all(math.isfinite(vm.threshold) for vm in models.values())


def test_models_trained_on_baseline_only():
    # every training row comes from Nov 1-10, which contains no injected attacks
    for v in model.VIEWS:
        b = model.load(v, "baseline")
        assert b["hour"].max() < pd.Timestamp("2026-11-11") and b["y_is_attack"].sum() == 0


def test_alerts_have_required_fields_and_entities():
    models = model.load_frozen()
    al = model.detect(models, "dev")
    assert al
    for a in al:
        assert {"rule", "entity_type", "entity", "start", "end", "detail"} <= set(a)
        assert a["entity"]
        if a["entity_type"] == "ip_set":
            assert all(a["entity"].split(";"))


def test_consecutive_hours_merge_into_one_alert():
    vm = model.load_frozen()["ip"]
    row = model.load("ip", "dev").iloc[[0]]
    two = pd.concat([row, row.assign(hour=row["hour"] + pd.Timedelta(hours=1))], ignore_index=True)
    assert len(model.alerts(vm, two, threshold=-1)) == 1


def test_isolation_forest_saturates_beyond_training_range():
    """Documented finding: 10x more failures than ever seen in training does not raise the score."""
    vm = model.load_frozen()["ip"]
    base = model.load("ip", "baseline")
    row = base.sort_values("n_fail").iloc[[-1]].copy()
    big = row.copy()
    for c in ("n", "n_fail"):
        big[c] = row[c] * 10
    assert abs(vm.score(big)[0] - vm.score(row)[0]) < 0.05
