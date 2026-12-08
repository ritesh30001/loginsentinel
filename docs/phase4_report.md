# Phase 4 report: anomaly models (frozen)

## What was built
- **Three behavioural views, each scored per hour:**
  - **IP:** one source IP. 13 features, e.g. failures, distinct usernames, share of real accounts, gaps between attempts, and in how many of the last 24 hours this IP failed.
  - **Account:** one username. 12 features, e.g. new IPs, new country, travel speed, login hour versus this user's usual hours, distinct failing IPs over 24 hours.
  - **Campaign (cross-IP):** the whole bastion in one hour. 7 features, e.g. how many *unknown* IPs failed against *real* accounts. Built for attacks that look harmless one IP at a time.
- **Isolation Forest** per view (300 trees, seed 7), trained only on the attack-free baseline period (Nov 1–10).
- **Joint threshold tuning on dev.** Start strict on every view, then keep lowering whichever view's threshold adds the most detected attacks, until combined false alarms reach the rules' dev rate (1.2/day). Final settings: IP view alerts on the top 1.4% of hours, account view the top 2.7%, campaign view the top 50%. The campaign view raised no false alarms at any threshold tried.
- **Explanations recorded per alert:** the 3 features furthest from baseline, e.g. `fail_hours_24h=21, ip_known=0, ...`. This is the starting point for Phase 6.
- **Frozen.** Models are in `models/*.pkl`. The `FROZEN` manifest holds the thresholds, features, seed and a code hash. The test period is now unlocked for one run in Phase 5.

## Dev results (dev was used for tuning, so these are optimistic; test decides)

| | Rules | Model | Rules + model |
|---|---|---|---|
| Classic attacks detected | **12/12** | 8/12 | **12/12** |
| Evasive attacks detected | 9/12 | **11/12** | **12/12** |
| Real brute-force replays | **2/2** | 0/2 | **2/2** |
| Caught **before** the attacker got in | 1/6 | 3/6 | **4/6** |
| Low-and-slow (E1): median time to detect | 4.3 days | **1.9 h** | 1.9 h |
| Threshold-aware (E3): median time to detect | 11.8 h | **23 min** | 23 min |
| Distributed spraying (E2): median time to detect | 4.9 h | **39 min** | 39 min |
| False alarms per day | 1.2 | **1.0** | 2.2 |
| Alert precision | 0.85 | **0.88** | 0.87 |

## Findings so far
1. **Evasive attacks:** the model sees them hours to days earlier, because it looks at *rhythm* (an IP failing in 21 of the last 24 hours) and *aggregate* behaviour (many unknown IPs against real accounts) rather than per-window counts. Supports H1 on dev.
2. **The model misses loud attacks.** Classic brute force and the real replays are missed or caught late. Cause: Isolation Forest cannot score beyond what it saw in training. The baseline never had more than 14 attempts from one IP in an hour, so 286 attempts score the same as 14. A unit test documents this. It is a known property of the method and the main argument for combining rules and model.
3. **H4 is at risk.** Rules + model detect everything, but false alarms roughly double (2.2/day against 1.2 for the rules), because the two sets of false alarms barely overlap. The hypotheses were fixed before these results and are not being changed; the test run decides.
4. **False-alarm causes differ:**
   - **Rules:** forgotten passwords and the broken service key (R5), and travel (R7).
   - **Model:** admin night maintenance and a few ordinary users.
   A security team would see different noise from each approach.

## Next (Phase 5)
1. Run rules, model and hybrid once on the test period.
2. Bootstrap 95% confidence intervals.
3. Error analysis for every miss and false alarm.
4. Run both on the real Loghub traffic.
