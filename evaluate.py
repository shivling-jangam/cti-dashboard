"""Measure how often the score agrees with known labels. Usage: python evaluate.py [--live]"""
import json, sys
from pathlib import Path
from score import enrich

def evaluate(path="data/eval_set.json", demo=True):
    rows = json.loads(Path(path).read_text())
    agree = wrong = undecided = 0
    for r in rows:
        v = enrich(r["ioc"], demo=demo)["score"]["verdict"]
        if v == "Unknown": undecided += 1
        elif (v in ("Malicious", "Suspicious")) == (r["label"] == "bad"): agree += 1
        else: wrong += 1
    return {"mode": "demo" if demo else "live", "total": len(rows), "agree": agree, "disagree": wrong, "undecided": undecided}

if __name__ == "__main__":
    out = evaluate(demo="--live" not in sys.argv)
    if out["mode"] == "demo":
        print("DEMO sample data: this checks the code, it is NOT a real accuracy figure.")
    print(out)
    Path("results").mkdir(exist_ok=True)
    Path(f"results/eval_{out['mode']}.json").write_text(json.dumps(out, indent=2))
