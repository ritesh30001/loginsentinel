"""Build the labelled dataset.

    python -m loginsentinel.dataset            # writes data/generated/

Outputs (per period: baseline, dev, test):
  logs/<period>.log        raw sshd syslog text - the ONLY thing detectors read
  labels/<period>.csv      one row per authentication attempt, in log order (ground truth)
  attacks.json             attack instances (IPs, users, span, ATT&CK technique)
  hard_negatives.json      benign-but-unusual events
  directory.json           HR-style user directory (role, home country, UTC offset) - detectors may read this
  org.json                 full simulator state (IPs etc.) - detectors must NOT read this
"""
from __future__ import annotations

import csv
import json
import random
from collections import Counter
from pathlib import Path

from .attacks import inject
from .logformat import render
from .simulate import PERIODS, background_noise, build_org, hard_negatives, normal_activity, org_to_json

OUT = Path("data/generated")
SEED = 20261101


def build(out: Path = OUT, seed: int = SEED) -> dict:
    rng = random.Random(seed)
    org = build_org(rng)
    events = normal_activity(org, rng)
    events += hard_negatives(org, events, rng)
    events += background_noise(rng)
    atk, instances = inject(org, rng, PERIODS)
    events += atk
    for e in events:
        e.ts = e.ts.replace(microsecond=0)        # syslog has 1-second resolution
    events.sort(key=lambda e: (e.ts, e.ip, e.user))
    pid = 20000
    for e in events:
        pid += rng.randint(1, 7)
        e.pid, e.port = pid, rng.randint(30000, 65000)

    (out / "logs").mkdir(parents=True, exist_ok=True)
    (out / "labels").mkdir(parents=True, exist_ok=True)
    stats = {}
    for period, (p0, p1) in PERIODS.items():
        part = [e for e in events if p0 <= e.ts < p1]
        with open(out / "logs" / f"{period}.log", "w") as fh:
            for e in part:
                fh.write("\n".join(render(e)) + "\n")
        with open(out / "labels" / f"{period}.csv", "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(part[0].to_dict()))
            w.writeheader()
            w.writerows(e.to_dict() for e in part)
        stats[period] = {"attempts": len(part), "labels": dict(Counter(e.label for e in part)),
                         "attacks": sum(i["period"] == period for i in instances),
                         "hard_negatives": sum(h["period"] == period for h in org.hard_negatives)}

    dump = lambda o: json.dumps(o, indent=1, default=str)  # noqa: E731
    (out / "attacks.json").write_text(dump(instances))
    (out / "hard_negatives.json").write_text(dump(org.hard_negatives))
    (out / "directory.json").write_text(dump(org.directory()))
    (out / "org.json").write_text(dump(org_to_json(org)))
    (out / "summary.json").write_text(dump(stats))
    return stats


if __name__ == "__main__":
    print(json.dumps(build(), indent=1))
