# LoginSentinel Replay (demo)

Interactive replay of the one-time test period (Nov 21–30): 35 attacks, 290 alerts, rules vs model.
Built only from saved outputs in `results/test/` and `data/generated/`; nothing is re-run.

- Rebuild data: `python3 demo/extract.py . demo/data.json`
- View locally: `python3 -m http.server -d demo 8000`, then open http://localhost:8000
