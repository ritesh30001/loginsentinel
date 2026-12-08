# LoginSentinel

Detecting evasive SSH credential attacks: SIEM-style rules versus behavioural anomaly models, on real-calibrated SSH logs with labelled attacks.

**Status:** Phases 1–5 of 6 done (test run complete, see `docs/phase5_report.md`). See `docs/PLAN.md`, `docs/progress_report.md` (halfway) and `docs/phase4_report.md`.

## Run

```bash
python -m venv .venv && source .venv/bin/activate      # Python 3.11+
pip install -r requirements.txt
python scripts/run_halfway.py                          # dataset -> features -> rules on baseline + dev (~20 s)
python scripts/run_phase4.py                           # train on baseline, tune on dev, freeze, compare (~20 s)
python -m pytest -q                                    # 16 tests
```

No services, GPU or internet needed. Everything runs offline from the files in `data/`.

## Layout

```
data/real/OpenSSH_2k.log          real SSH log sample (Loghub)
data/geo/dbip-country-ipv4.csv.gz DB-IP Lite country database
data/generated/                   logs/, labels/, attacks.json, hard_negatives.json, directory.json
data/features/                    ip_hour_*.csv, user_hour_*.csv (y_* columns = ground truth)
loginsentinel/
  logformat.py   sshd log rendering + parser (works on real and simulated logs)
  geo.py         IP -> country, country distances
  realdata.py    Loghub calibration + replay
  simulate.py    organisation, normal behaviour, noise, hard negatives
  attacks.py     A1-A4, E1-E4, R0 injectors (ATT&CK-mapped)
  dataset.py     builds the labelled dataset
  profile.py     behaviour profiles from the baseline period
  rules.py       R1-R10 rule baseline
  features.py    feature tables for Phase 4
  evaluate.py    alert -> attack matching and metrics
  model.py       Isolation Forest per view (ip / user / campaign), joint tuning, freeze
models/                           frozen models; FROZEN = manifest (thresholds, features, code hash)
results/                          alerts + metrics per period, real-sample results
docs/                             plan, attack catalogue, progress report
```

## Data sources and licences
- **Loghub OpenSSH sample:** https://github.com/logpai/loghub (J. Zhu, S. He, P. He, J. Liu, M. R. Lyu, *Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics*, ISSRE 2023). Check the repository's terms and cite it in the report.
- **IP geolocation:** DB-IP Lite, https://db-ip.com, licensed CC BY 4.0, via https://github.com/sapics/ip-location-db.
