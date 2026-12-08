import csv
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from loginsentinel import geo, realdata
from loginsentinel.attacks import INJECTORS, TYPES
from loginsentinel.evaluate import evaluate
from loginsentinel.logformat import Attempt, parse_file, parse_lines, render
from loginsentinel.profile import Profiles, UserProfile
from loginsentinel.rules import detect
from loginsentinel.simulate import PERIODS, build_org

ROOT = Path(__file__).resolve().parents[1]
GEN = ROOT / "data/generated"
T0 = datetime(2026, 11, 12, 10, 0, 0)


def test_render_parse_roundtrip():
    for outcome, method in [("success", "password"), ("success", "publickey"), ("fail", "password"),
                            ("fail", "publickey"), ("invalid_user", "password")]:
        a = Attempt(T0, "203.0.113.5", "ali.khan", outcome, method, port=40000, pid=123)
        [b] = parse_lines(render(a))
        assert (b.ts, b.ip, b.user, b.outcome, b.method) == (a.ts, a.ip, a.user, a.outcome, a.method)


def test_real_loghub_sample_parses():
    a = realdata.load()
    assert len(a) > 500 and {"fail", "invalid_user"} <= {x.outcome for x in a}
    assert "183.62.140.253" in realdata.bursts(a)


def test_geo_lookup_and_sampling():
    rng = random.Random(1)
    for cc in ("AE", "PK", "GB"):
        assert geo.country(geo.random_ip(cc, rng)) == cc
    assert 1500 < geo.km("AE", "PK") < 2500


def test_attack_injectors_label_everything():
    rng, org = random.Random(3), build_org(random.Random(3))
    for tag, fn in INJECTORS.items():
        ev = fn(org, rng, T0, f"X-{tag}")
        mine = [e for e in ev if e.attack_id == f"X-{tag}"]
        assert mine and all(e.label == "attack" and e.tag == tag for e in mine)
    assert len(TYPES) == 9


def test_threshold_aware_attack_stays_under_r1_and_r4():
    rng, org = random.Random(5), build_org(random.Random(5))
    ev = [e for e in INJECTORS["E3"](org, rng, T0, "E3x") if e.outcome == "fail"]
    for e in ev:
        win = [x for x in ev if e.ts - timedelta(minutes=10) < x.ts <= e.ts]
        assert max(sum(x.ip == ip for x in win) for ip in {x.ip for x in win}) < 5
        assert max(sum(x.user == u for x in win) for u in {x.user for x in win}) < 10


def _prof(**kw):
    p = UserProfile("ali.khan", "staff", "AE", 4, {"1.1.1.1"}, {"AE"}, [9, 10, 11, 14, 15, 16])
    return Profiles({"ali.khan": p, "root": UserProfile("root", "service", "AE", 4)}, {"1.1.1.1"})


def test_rule_r1_fires_on_burst_once():
    ev = [Attempt(T0 + timedelta(seconds=5 * i), "203.0.113.9", "ali.khan", "fail") for i in range(30)]
    r1 = [a for a in detect(ev, _prof()) if a.rule == "R1"]
    assert len(r1) == 1 and r1[0].end == ev[-1].ts


def test_rule_r6_impossible_travel():
    ip_ae = geo.random_ip("AE", random.Random(2))
    ip_br = geo.random_ip("BR", random.Random(2))
    ev = [Attempt(T0, ip_ae, "ali.khan", "success"), Attempt(T0 + timedelta(hours=1), ip_br, "ali.khan", "success")]
    rules = {a.rule for a in detect(ev, _prof())}
    assert {"R6", "R7"} <= rules


def test_r7_alerts_once_per_new_country():
    ip = geo.random_ip("GB", random.Random(9))
    ev = [Attempt(T0 + timedelta(hours=i), ip, "ali.khan", "success") for i in range(5)]
    assert sum(a.rule == "R7" for a in detect(ev, _prof())) == 1


@pytest.mark.skipif(not GEN.exists(), reason="run scripts/run_halfway.py first")
def test_generated_logs_align_with_labels():
    for p in PERIODS:
        parsed = parse_file(GEN / "logs" / f"{p}.log")
        labels = list(csv.DictReader(open(GEN / "labels" / f"{p}.csv")))
        assert len(parsed) == len(labels)
        assert all((a.ts.isoformat(), a.ip, a.user) == (l["ts"], l["ip"], l["user"]) for a, l in zip(parsed, labels))


@pytest.mark.skipif(not GEN.exists(), reason="run scripts/run_halfway.py first")
def test_baseline_has_no_injected_attacks():
    assert not [a for a in json.loads((GEN / "attacks.json").read_text()) if a["period"] == "baseline"]


@pytest.mark.skipif(not GEN.exists(), reason="run scripts/run_halfway.py first")
def test_evaluate_counts_true_detection():
    atk = next(a for a in json.loads((GEN / "attacks.json").read_text()) if a["period"] == "dev" and a["tag"] == "A1")
    alert = {"rule": "R1", "entity_type": "ip", "entity": atk["ips"][0], "start": atk["start"], "end": atk["end"]}
    res = evaluate([alert], "dev")
    assert res["_rows"][0]["result"] == "true" and res["detection_by_type"]["A1"].startswith("1/")
