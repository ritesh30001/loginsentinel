"""Phase 4 - Behavioural anomaly models (Isolation Forest), one per entity view.

  ip        - one row per (source IP, hour)       -> alert on that IP
  user      - one row per (account, hour)         -> alert on that account
  campaign  - one row per hour, across all IPs    -> alert on the set of unknown IPs
              failing against real accounts (distributed spraying)

Training uses the BASELINE period only (no attacks; it does contain internet noise and
benign oddities, like real life). Alert thresholds are tuned on DEV under a false-alarm
budget equal to the rule baseline's dev rate, split evenly across the three views.
`freeze()` writes models/ and the FROZEN manifest; after that, the test period unlocks.

    python -m loginsentinel.model            # train, tune, report dev, freeze
"""
from __future__ import annotations

import hashlib
import json
import pickle
import subprocess
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from .evaluate import evaluate

FEAT = Path("data/features")
MODELS = Path("models")
SEED = 7

VIEWS = {
    "ip": {"entity": "ip", "etype": "ip", "features": [
        "n", "n_fail", "n_invalid", "n_success", "n_users", "valid_user_share", "fail_ratio",
        "gap_mean_s", "gap_std_s", "gap_min_s", "ip_known", "org_country", "fail_hours_24h"]},
    "user": {"entity": "user", "etype": "user", "features": [
        "known_user", "n", "n_fail", "n_success", "n_ips", "n_new_ips", "new_country", "max_speed_kmh",
        "hour_outside_typical", "weekend", "fail_ips_24h", "role_admin"]},
    "campaign": {"entity": "ips", "etype": "ip_set", "features": [
        "n_fail", "n_fail_ips", "n_invalid", "n_valid_users_failed", "n_unknown_ips_on_valid",
        "n_valid_users_from_unknown", "share_fail_on_valid"]},
}
LOG_COLS = {"n", "n_fail", "n_invalid", "n_success", "n_users", "gap_mean_s", "gap_std_s", "gap_min_s",
            "fail_hours_24h", "n_ips", "n_new_ips", "max_speed_kmh", "fail_ips_24h", "n_fail_ips",
            "n_valid_users_failed", "n_unknown_ips_on_valid", "n_valid_users_from_unknown"}


def load(view: str, period: str) -> pd.DataFrame:
    df = pd.read_csv(FEAT / f"{view}_hour_{period}.csv", parse_dates=["hour"])
    if view == "user":
        df = df[df["user"].notna()]
    if view == "campaign":
        df["ips"] = df["ips"].fillna("")                  # every hour is scored; empty hours cannot alert
    return df.reset_index(drop=True)


def X(df: pd.DataFrame, view: str) -> np.ndarray:
    cols = VIEWS[view]["features"]
    m = df[cols].astype(float).copy()
    for c in cols:
        if c in LOG_COLS:
            m[c] = np.log1p(m[c].clip(lower=0))
    return m.to_numpy()


@dataclass
class ViewModel:
    view: str
    forest: IsolationForest
    median: np.ndarray
    iqr: np.ndarray
    threshold: float = float("inf")

    def score(self, df: pd.DataFrame) -> np.ndarray:
        return -self.forest.score_samples(X(df, self.view))     # higher = more unusual

    def explain(self, df: pd.DataFrame, k: int = 3) -> list[str]:
        """Top-k features furthest from baseline (robust z-score) - basis for Phase 6 explanations."""
        z = (X(df, self.view) - self.median) / self.iqr
        cols = VIEWS[self.view]["features"]
        out = []
        for row, raw in zip(z, df[cols].itertuples(index=False)):
            idx = np.argsort(-np.abs(row))[:k]
            out.append(", ".join(f"{cols[i]}={getattr(raw, cols[i]):.3g}" for i in idx))
        return out


def train(view: str) -> ViewModel:
    base = load(view, "baseline")
    xb = X(base, view)
    f = IsolationForest(n_estimators=300, max_samples=min(256, len(base)), random_state=SEED).fit(xb)
    q1, med, q3 = np.percentile(xb, [25, 50, 75], axis=0)
    return ViewModel(view, f, med, np.where(q3 - q1 > 0, q3 - q1, 1.0))


def alerts(vm: ViewModel, df: pd.DataFrame, threshold: float | None = None) -> list[dict]:
    """Rows above threshold -> alerts; consecutive hours for the same entity merge into one alert."""
    thr = vm.threshold if threshold is None else threshold
    sc = vm.score(df)
    keep = sc >= thr
    if vm.view == "campaign":
        keep &= df["ips"].to_numpy() != ""
    hit = df[keep].assign(score=sc[keep])
    if hit.empty:
        return []
    why = vm.explain(hit)
    spec = VIEWS[vm.view]
    rows = sorted(zip(hit[spec["entity"]], hit["hour"], hit["score"], why), key=lambda r: (str(r[0]), r[1]))
    out: list[dict] = []
    for ent, h, s, w in rows:
        end = h + timedelta(hours=1) - timedelta(seconds=1)    # model scores an hour once it closes
        if out and out[-1]["entity"] == ent and h - pd.Timestamp(out[-1]["end"]) <= timedelta(hours=1, seconds=1):
            out[-1]["end"] = end.isoformat()
            out[-1]["score"] = max(out[-1]["score"], float(s))
            continue
        out.append({"rule": f"M-{vm.view}", "technique": "anomaly", "severity": "medium",
                    "entity_type": spec["etype"], "entity": ent, "start": h.isoformat(), "end": end.isoformat(),
                    "score": float(s), "detail": w})
    return out


def tune(vm: ViewModel, budget_per_day: float) -> dict:
    """Lowest threshold whose DEV false alarms/day stay within budget (dev labels used here only)."""
    dev = load(vm.view, "dev")
    sc = vm.score(dev)
    cands = np.unique(np.quantile(sc, np.linspace(0.5, 0.999, 120)))
    best = {"threshold": float(sc.max() + 1), "detection_rate": 0.0, "false_alarms_per_day": 0.0}
    for t in sorted(cands, reverse=True):                     # strict -> lenient
        r = evaluate(alerts(vm, dev, t), "dev")
        if r["false_alarms_per_day"] > budget_per_day:
            break
        if r["detection_rate"] >= best["detection_rate"]:
            best = {"threshold": float(t), "detection_rate": r["detection_rate"],
                    "false_alarms_per_day": r["false_alarms_per_day"]}
    vm.threshold = best["threshold"]
    return best


def tune_joint(models: dict[str, ViewModel], budget_per_day: float, steps: int = 40) -> dict:
    """Greedy joint tuning on DEV: start strict on every view, then repeatedly lower the threshold of
    whichever view gains the most detected attack instances per extra false alarm, while the
    combined false alarms/day stay within budget. Dev labels are used here and nowhere else."""
    dev = {v: load(v, "dev") for v in models}
    scores = {v: models[v].score(dev[v]) for v in models}
    ladders = {v: sorted(np.unique(np.quantile(scores[v], np.linspace(0.50, 0.999, steps))), reverse=True) for v in models}
    pos = {v: -1 for v in models}                              # -1 = view switched off

    def thr(v, p):
        return float("inf") if p < 0 else float(ladders[v][p])

    def run(p):
        al = [a for v in models for a in alerts(models[v], dev[v], thr(v, p[v]))]
        r = evaluate(al, "dev")
        return r["detection_rate"], r["false_alarms_per_day"]

    cur_det, cur_fa = run(pos)
    while True:
        best = None
        for v in models:
            if pos[v] + 1 >= len(ladders[v]):
                continue
            trial = {**pos, v: pos[v] + 1}
            det, fa = run(trial)
            if fa > budget_per_day:
                continue
            gain = (det - cur_det, -(fa - cur_fa))             # more detection first, then fewer false alarms
            if best is None or gain > best[0]:
                best = (gain, v, det, fa)
        if best is None or best[0][0] < 0:
            break
        _, v, cur_det, cur_fa = best
        pos[v] += 1
    out = {}
    for v in models:
        models[v].threshold = thr(v, pos[v])
        out[v] = {"threshold": models[v].threshold, "enabled": pos[v] >= 0,
                  "dev_quantile": None if pos[v] < 0 else round(float((scores[v] < models[v].threshold).mean()), 4)}
    out["_dev"] = {"detection_rate": cur_det, "false_alarms_per_day": cur_fa}
    return out


def detect(models: dict[str, ViewModel], period: str) -> list[dict]:
    out = []
    for v, vm in models.items():
        out += alerts(vm, load(v, period))
    return sorted(out, key=lambda a: a["end"])


def freeze(models: dict[str, ViewModel], tuning: dict, rules_budget: float) -> dict:
    MODELS.mkdir(exist_ok=True)
    for v, vm in models.items():
        (MODELS / f"{v}.pkl").write_bytes(pickle.dumps(vm))
    code = hashlib.sha256(b"".join(p.read_bytes() for p in sorted(Path("loginsentinel").glob("*.py")))).hexdigest()
    try:
        commit = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    except Exception:  # noqa: BLE001
        commit = ""
    manifest = {"frozen": True, "code_sha256": code, "git_commit_before_freeze": commit, "seed": SEED,
                "fa_budget_per_day": rules_budget, "views": {v: {"features": VIEWS[v]["features"], **tuning[v]} for v in models}}
    Path("FROZEN").write_text(json.dumps(manifest, indent=1))
    return manifest


def load_frozen() -> dict[str, ViewModel]:
    if not Path("FROZEN").exists():
        raise SystemExit("No FROZEN manifest - run `python -m loginsentinel.model` first.")
    return {v: pickle.loads((MODELS / f"{v}.pkl").read_bytes()) for v in VIEWS}


def main():
    rules_dev = json.loads(Path("results/dev/rules_metrics.json").read_text())
    budget = rules_dev["false_alarms_per_day"]
    models = {v: train(v) for v in VIEWS}
    tuning = tune_joint(models, budget)
    dev_summary = tuning.pop("_dev")
    manifest = freeze(models, tuning, budget)
    manifest["dev_tuning_result"] = dev_summary
    Path("FROZEN").write_text(json.dumps(manifest, indent=1))
    print(json.dumps(manifest, indent=1))


if __name__ == "__main__":
    # re-import under the package name so pickled models reference loginsentinel.model.ViewModel
    from loginsentinel.model import main as _main
    _main()
