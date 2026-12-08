# Phase 5 report: test-period evaluation (single run)

Run once on 2026-12-08 with `python scripts/run_phase5.py --confirm` (commit `7ab227c`, models and `FROZEN` unchanged, code hash verified against `FROZEN`). Raw output: `results/test/`.

**Test period:** Nov 21–30, 35 attack instances (16 classic, 16 evasive, 3 real-traffic replays) and 10 benign-but-unusual events.

## Test results

| | Rules | Model | Rules + model |
|---|---|---|---|
| Classic attacks detected | **16/16** | 11/16 | **16/16** |
| Evasive attacks detected | 13/16 | **16/16** | **16/16** |
| Real brute-force replays | **3/3** | 0/3 | **3/3** |
| Caught before the attacker got in (all guessing attacks) | 5/9 | 6/9 | **8/9** |
| Evasive only: caught before the attacker got in | 3/6 | **6/6** | **6/6** |
| E1 low-and-slow: median time to detect | 2.0 days (only 1 of 4 detected) | **1.9 h** | 1.9 h |
| E2 distributed spraying: median time to detect | 1.5 h | **36 min** | 23 min |
| E3 threshold-aware: median time to detect | 15.9 h | **50 min** | 50 min |
| False alarms per day | 2.0 | **0.7** | 2.7 |
| Alert precision | 0.85 | **0.93** | 0.89 |

**Bootstrap 95% CIs** (2000 paired resamples of attack instances or days, seed 7), as differences against the rules:
- **Model:**
  - evasive detection [0.0, +0.4]
  - caught before compromise [−0.4, +0.67]
  - false alarms per day [−3.2, +0.1]
- **Hybrid:**
  - evasive detection [0.0, +0.4]
  - caught before compromise [0.0, +0.7]
  - false alarms per day **[+0.1, +1.4]**, which excludes 0

## Hypotheses (fixed before the test run)
- **H1: supported.** On evasive attacks the model caught 6/6 compromising attacks before the break-in; the rules caught 3/6. It never did worse on any instance. With n = 6 the confidence interval is wide, so this is a strong direction, not a precise effect size.
- **H2: supported.** The model raised 0.7 false alarms per day against 2.0 for the rules, and its precision was higher (0.93 vs 0.85). Most of the rules' false alarms come from forgotten passwords (N1: 15).
- **H3: supported.** The rules caught all classic attacks and replays (19/19); the model caught 11/19. The model missed every A4 (stolen-password) attack and every real replay. This matches the extrapolation limit documented in Phase 4.
- **H4: refuted.** Rules + model detect all 35 attacks and catch 8 of 9 before compromise, but raise 2.7 false alarms per day. That is above the rules' 2.0, and the CI on the difference excludes 0. The two sets of false alarms barely overlap, so they add up.

## Error analysis (`results/test/error_analysis.json`)
- **Model misses:** 1 A1 and all four A4 (a correct password from a new place looks too ordinary per hour), plus all three real replays (volume beyond the training range scores no higher than the baseline maximum).
- **Rule misses:** three of four E1 low-and-slow attacks, which never cross a per-window threshold.
- **Never caught before compromise by any detector:** ATK037-A3 (classic credential stuffing).

## Real Loghub sample (unlabelled)
- **Rules:** 23 alerts on 8 entities.
- **Model:** 1 alert, on an entity the rules also flagged.

The real traffic is high-volume brute force, which plays to the rules' strengths, as expected from H3.

## Dev vs test
The pattern on dev held on test. Detection on test was slightly better for every detector than on dev, and rule false alarms rose from 1.2 to 2.0 per day. The thresholds were not touched after freezing.

## Next (Phase 6)
Per-alert explanations in the UI, ATT&CK mapping, a results dashboard, the final report and a demo.
