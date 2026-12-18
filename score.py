"""Transparent scoring: see README 'Scoring method'."""
from ioc import parse_ioc
from sources import attack_tags, lookup_demo, lookup_live

def score(results):
    ok = [r["verdict"] for r in results if r["status"] == "ok"]
    mal, sus, cl = ok.count("malicious"), ok.count("suspicious"), ok.count("clean")
    if mal >= 2: verdict = "Malicious"
    elif mal == 1 or sus >= 1: verdict = "Suspicious"
    elif cl >= 1: verdict = "Clean"
    else: verdict = "Unknown"
    why = f"{len(ok)} source(s) answered: {mal} malicious, {sus} suspicious, {cl} clean"
    if verdict == "Suspicious" and mal == 1:
        why += "; only one source flagged it, so no agreement"
    return {"verdict": verdict, "malicious": mal, "suspicious": sus, "clean": cl, "queried": len(ok), "why": why}

def enrich(raw, demo=True):
    ioc = parse_ioc(raw, allow_documentation=demo)
    results = lookup_demo(ioc) if demo else lookup_live(ioc)
    tags = sorted({t for r in results for t in r["tags"]})
    return {**ioc, "results": results, "score": score(results), "tags": tags, "attack": attack_tags(tags)}
