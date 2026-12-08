# Attack and benign-event catalogue

## Attacks (labelled; injected into dev and test only)

| Tag | Name | MITRE ATT&CK | Family | What happens | Dev | Test |
|---|---|---|---|---|---|---|
| A1 | Brute force | T1110.001 Password Guessing | classic | One IP, one account (30% `root`), 50–250 guesses 1–6 s apart; 30% end in success | 3 | 4 |
| A2 | Password spraying | T1110.003 Password Spraying | classic | One IP, 20–45 real accounts + a few fake, 1–2 guesses each, 10–40 s apart | 3 | 4 |
| A3 | Credential stuffing | T1110.004 Credential Stuffing | classic | 1–3 IPs, 60–150 "leaked" usernames (mostly not ours), one try each; 40% hit a reused password | 3 | 4 |
| A4 | Impossible travel | T1078 Valid Accounts | classic | Real user logs in at home; 0.5–3 h later the same account logs in from a distant country | 3 | 4 |
| E1 | Low-and-slow brute force | T1110.001 | evasive | One guess every 20–90 min for 2–5 days against one account | 3 | 4 |
| E2 | Distributed spraying | T1110.003 | evasive | Botnet of 30–80 IPs, 1–2 guesses each, over 2–8 h, against 20–50 accounts | 3 | 4 |
| E3 | Threshold-aware brute force | T1110.001 | evasive | 3–6 rotating IPs, paced to stay under "5 per IP / 10 per user in 10 min" | 3 | 4 |
| E4 | Compromised-account blend | T1078 | evasive | Valid login from a new IP *in the victim's own country* at 01:00–04:00 local, then 3–6 sessions | 3 | 4 |
| R0 | Real brute-force replay | T1110.001 | real | Heaviest real attacking IPs from the Loghub sample, same usernames and timing, time-shifted | 2 | 3 |

**Total:** 26 attack instances in dev, 35 in test.

Evasive types are built to stay under common rule thresholds. That is the research question, not a trick. The report states it openly.

## Benign but unusual ("hard negatives"): in every period, never labelled as attacks

| Tag | Event | Why it is hard | Per period |
|---|---|---|---|
| N1 | Forgotten password | 6–12 failures then success from the usual IP | 3 |
| N2 | Business travel | Logins from GB/SA/IN/QA/TR/US for 2–5 days, with a realistic flight gap | 2 |
| N3 | Home ISP change | User's home IP changes permanently | 2 |
| N4 | Admin night maintenance | 10–20 admin logins between 22:00 and 03:00 | 2 |
| N5 | Service account with a broken key | `svc_deploy` fails every 5 min for 2–6 h until fixed | 1 |

## Internet background noise
About 120 scanner IPs a day, each making 1–4 quick attempts with usernames drawn from the real Loghub attacker list (35% `root`). Alerts caused only by noise are reported separately and not counted as false alarms.
