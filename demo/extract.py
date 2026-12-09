# Reads LoginSentinel test results (read-only) and writes data.json for the demo page.
import csv, json, sys, collections
R = sys.argv[1]; OUT = sys.argv[2]
J = lambda p: json.load(open(f"{R}/{p}"))

atk = [a for a in J("data/generated/attacks.json") if a["period"] == "test"]
err = {e["attack_id"]: e for e in J("results/test/error_analysis.json")}
neg = {h["tag"]: h["name"] for h in J("data/generated/hard_negatives.json")}

hours = collections.defaultdict(lambda: [0, 0, 0])  # normal, noise, attack
events = collections.defaultdict(list); first_ok = {}
with open(f"{R}/data/generated/labels/test.csv") as f:
    for r in csv.DictReader(f):
        k = {"normal": 0, "noise": 1}.get(r["label"], 2)
        hours[r["ts"][:13]][k] += 1
        aid = r["attack_id"]
        if aid:
            if len(events[aid]) < 30: events[aid].append([r["ts"], r["ip"], r["user"], r["outcome"]])
            if r["outcome"] == "success" and aid not in first_ok: first_ok[aid] = r["ts"]

alerts = []
for det in ("rules", "model"):
    for a in J(f"results/test/{det}_alerts.json"):
        cause = a["cause"]
        alerts.append({"det": det, "rule": a["rule"], "t": a["start"], "sev": a["severity"],
                       "ent": a["entity"][:60], "detail": a["detail"], "result": a["result"],
                       "atk": cause.split(",") if a["result"] == "true" else [],
                       "why": neg.get(cause, cause) if a["result"] != "true" else ""})
alerts.sort(key=lambda x: x["t"])

attacks = []
for a in sorted(atk, key=lambda a: a["start"]):
    e = err.get(a["attack_id"], {})
    attacks.append({"id": a["attack_id"], "tag": a["tag"], "fam": a["family"], "name": a["name"].replace("_", " "),
                    "tech": a["technique"], "start": a["start"].replace(" ", "T")[:19], "end": a["end"].replace(" ", "T")[:19],
                    "ips": len(a["ips"]), "users": a["users"][:4], "n": a["n_attempts"],
                    "comp": first_ok.get(a["attack_id"]), "out": {d: e.get(d) for d in ("rules", "model", "hybrid")},
                    "ev": events[a["attack_id"]]})

cmp_ = J("results/test/comparison_test.json")
json.dump({"attacks": attacks, "alerts": alerts, "hours": sorted([k, *v] for k, v in hours.items()),
           "metrics": {d: cmp_[d] for d in ("rules", "model", "hybrid") if d in cmp_}}, open(OUT, "w"), separators=(",", ":"))
print(len(attacks), "attacks", len(alerts), "alerts", sum(1 for a in attacks if a["comp"]), "compromised")
