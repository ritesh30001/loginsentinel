"""Real SSH traffic (Loghub OpenSSH sample) used in two ways:

1. Calibration - the usernames real attackers try and how internet scanners pace
   their attempts feed the background-noise generator.
2. Replay - the heaviest real brute-force sources are replayed (time-shifted, same
   IPs, same usernames, same relative timing) as labelled attack instances "R0".

Source: Loghub, https://github.com/logpai/loghub (OpenSSH_2k.log), collected from a real
internet-facing server. IP->country uses today's DB-IP data, not the 2016 allocation.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from .logformat import Attempt, parse_file

REAL_LOG = Path(__file__).resolve().parents[1] / "data/real/OpenSSH_2k.log"
REAL_YEAR = 2016


def load() -> list[Attempt]:
    return parse_file(REAL_LOG, REAL_YEAR)


def username_weights(attempts: list[Attempt] | None = None) -> dict[str, int]:
    attempts = attempts or load()
    c = Counter(a.user for a in attempts if a.user not in ("<blank>",))
    return dict(c)


def bursts(attempts: list[Attempt] | None = None, min_attempts: int = 15) -> dict[str, list[Attempt]]:
    """Per-source-IP attempt sequences with at least ``min_attempts`` attempts."""
    attempts = attempts or load()
    by_ip: dict[str, list[Attempt]] = defaultdict(list)
    for a in attempts:
        by_ip[a.ip].append(a)
    return {ip: seq for ip, seq in sorted(by_ip.items(), key=lambda kv: -len(kv[1])) if len(seq) >= min_attempts}


def replay(seq: list[Attempt], start: datetime, attack_id: str) -> list[Attempt]:
    t0 = seq[0].ts
    return [Attempt(start + (a.ts - t0), a.ip, a.user, a.outcome, a.method, label="attack", tag="R0", attack_id=attack_id)
            for a in seq]


def summary() -> dict:
    a = load()
    b = bursts(a)
    return {"attempts": len(a), "outcomes": dict(Counter(x.outcome for x in a)),
            "span": [a[0].ts.isoformat(), a[-1].ts.isoformat()], "source_ips": len({x.ip for x in a}),
            "heavy_sources": {ip: len(s) for ip, s in b.items()},
            "top_usernames": Counter(x.user for x in a).most_common(15)}
