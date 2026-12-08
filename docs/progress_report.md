# Progress report: halfway (end of Phase 3)

## Completed
1. **Real data.** Parsed the Loghub OpenSSH sample: 533 authentication attempts over about 4 hours from 25 source IPs on a real internet-facing server. The six heaviest sources (18–286 attempts each) are replayed as labelled attacks. Real attacker usernames drive the background-noise generator.
2. **Simulated organisation.** 57 accounts: 28 Dubai staff, 14 Lahore engineers, 5 admins, 4 contractors (GB/IN) and 3 service accounts. Each has realistic working hours, home and office IPs (real country ranges from DB-IP), typing mistakes, weekends and automation.
3. **Labelled dataset, split by time:**

| Period | Dates (UTC) | Attempts | Attack instances | Benign-unusual events |
|---|---|---|---|---|
| Baseline | Nov 1–10 | 4,618 | 0 | 10 |
| Dev | Nov 11–20 | 8,264 | 26 | 10 |
| Test (locked) | Nov 21–30 | 8,506 | 35 | 10 |

4. **Ten SIEM-style rules** (R1–R10, mapped to ATT&CK), with behaviour profiles learned from the baseline only.
5. **Evaluation harness.** Per-type detection, median time to detect, *caught before compromise*, alert precision, false alarms per day with their causes, and noise alerts kept separate.
6. **Feature tables** for Phase 4: IP-hour and user-hour views for all three periods.
7. **11 automated tests.** One script reproduces everything: `python scripts/run_halfway.py`.

## Rule baseline: dev results (no tuning on attacks)

| Attack | Detected | Median time to detect |
|---|---|---|
| A1 brute force | 3/3 | 8.5 min |
| A2 spraying | 3/3 | 27 min |
| A3 credential stuffing | 3/3 | 7 min |
| A4 impossible travel | 3/3 | immediate |
| R0 real replay | 2/2 | 1 min |
| E1 low-and-slow | 2/3 | **~4.3 days** |
| E2 distributed spraying | 3/3 | 4.9 h |
| E3 threshold-aware | **1/3** | 11.8 h |
| E4 compromised blend | 3/3 | immediate (off-hours rule) |

- **Classic attacks:** 12/12 detected. **Evasive attacks:** 9/12.
- **Caught before compromise:** only **1 of the 6** guessing attacks where the attacker eventually got in. For the evasive ones, the rules mostly fired only *after* the successful login (new-country or impossible-travel rules).
- **Alert precision:** 0.85, with 1.2 false alarms a day. Causes: forgotten passwords (N1), the broken service key (N5) and business travel (N2).
- **Noise:** 65 alerts came from internet scanners hitting `root`. They are real but low-value, reported separately.
- **Baseline check:** 1.0 false alarm a day (forgotten passwords, broken service key) and no attacks. The thresholds are reasonable before any attack is seen.

**On the real Loghub traffic,** the rules raised 23 alerts on 8 entities (R1 brute force ×7, R2/R3/R4 ×5 each).

## What the halfway results mean
Rules handle classic attacks well, but evasive guessing slips under the thresholds, and they mostly catch it only once the attacker has already logged in. The feature tables already show the signal a model can use. Low-and-slow sources fail in about 21 separate hours a day, against 0–1 for normal IPs, and threshold-aware sources in about 11. That is the gap Phase 4 tests.

## Known limitations so far
- Geography is country-level, using DB-IP data from today, not from 2016.
- Background traffic is simulated, calibrated on a 4-hour real sample. Only the R0 replays are fully real attacks.
- The rules and the attack generator were written by the same author. To reduce bias, thresholds are common defaults fixed before any attack data existed, and evasive design is declared openly.

## Next (Phase 4)
1. Train Isolation Forest on the baseline IP-hour and user-hour tables.
2. Add a cross-IP hourly view for distributed spraying.
3. Tune alert thresholds on dev to at most the rules' false alarms per day.
4. Freeze.
