# LoginSentinel: project plan

**Title:** LoginSentinel: Detecting Evasive SSH Credential Attacks with Behavioural Anomaly Models versus SIEM-Style Rules

**Research question:** Attackers now pace and spread their password guessing to stay under fixed SIEM thresholds. Do per-entity behavioural anomaly models catch these evasive attacks earlier, ideally *before* the attacker gets in, at a false-alarm rate a small security team can live with?

**Hypotheses** (tested on the held-out test period only)
- **H1.** On evasive attacks (E1–E3), the anomaly model detects more instances *before compromise* than the rules.
- **H2.** The model's false alarms per day are no higher than the rules'.
- **H3.** On classic attacks (A1–A4, R0), the rules perform as well as the model.
- **H4.** Rules + model together give the best detection without exceeding the rules' false-alarm rate.

Any of these may be refuted, and every outcome is reported.

## Six phases

| Phase | Work | Status |
|---|---|---|
| 1 | **Data foundation:** sshd log format and parser; real Loghub SSH sample (calibration and replay); DB-IP country look-up; simulated organisation (57 accounts, 30 days); internet background noise; 5 kinds of benign-but-unusual events | **Done** |
| 2 | **Attack injection:** 4 classic + 4 evasive attack types + real-traffic replay, mapped to MITRE ATT&CK; labelled dataset split by time (baseline / dev / test) | **Done** |
| 3 | **Features + rule baseline:** IP-hour and user-hour feature tables; 10 SIEM-style rules; behaviour profiles from baseline only; evaluation harness (detection per type, time to detect, caught before compromise, false alarms per day); dev results | **Done** (halfway) |
| 4 | **Anomaly models:** Isolation Forest per entity view (IP, account, cross-IP campaign), trained on the baseline period; joint threshold tuning on dev within the rules' false-alarm budget; freeze (creates `FROZEN`) | **Done** |
| 5 | **Test evaluation:** single run on the test period; rules vs model vs hybrid; bootstrap 95% CIs; per-attack error analysis; rules and model on the real Loghub sample | **Done** |
| 6 | **Explain and present:** per-alert explanations (which features made it unusual), ATT&CK mapping, results dashboard, report, demo | |

## Protocol
- **Baseline period** (Nov 1–10): no injected attacks. Used to learn behaviour profiles and train models, and to check rule alert volume. Rules are never tuned on attacks.
- **Dev period** (Nov 11–20): used to tune model thresholds and debug.
- **Test period** (Nov 21–30): locked. `rules.py --period test` refuses to run until `FROZEN` exists.
- **Label isolation:** detectors read only the raw log text and the HR-style user directory. Labels and simulator state are used only for evaluation.
