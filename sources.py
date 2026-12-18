"""Source lookups. Each returns {source,status,verdict,detail,tags}.
status: ok | no_key | rate_limited | error | unsupported"""
import base64, hashlib, json, os, time
from pathlib import Path
import requests

CACHE, TTL = Path(".cache"), 3600
KEYS = {"virustotal": "VT_API_KEY", "abuseipdb": "ABUSEIPDB_API_KEY", "urlhaus": "URLHAUS_AUTH_KEY"}
ATTACK = {"phishing": "T1566", "ransomware": "T1486", "botnet": "T1071", "c2": "T1071",
          "malware_download": "T1105", "stealer": "T1555", "trojan": "T1204"}

def get_key(source):
    name = KEYS[source]
    if os.environ.get(name):
        return os.environ[name]
    try:
        import streamlit as st
        return st.secrets.get(name)
    except Exception:
        return None

def attack_tags(tags):
    return sorted({t for tag in tags for k, t in ATTACK.items() if k in tag.lower()})

def res(source, status, verdict="unknown", detail="", tags=None):
    return {"source": source, "status": status, "verdict": verdict, "detail": detail, "tags": tags or []}

def _call(method, url, **kw):
    try:
        r = requests.request(method, url, timeout=15, **kw)
    except requests.RequestException as e:
        return None, "error: " + type(e).__name__
    if r.status_code == 429:
        return None, "rate_limited"
    if r.status_code == 404:
        return {}, "ok"
    if r.status_code != 200:
        return None, f"error: HTTP {r.status_code}"
    return r.json(), "ok"

def parse_vt(j):
    a = (j.get("data") or {}).get("attributes")
    if not a:
        return res("virustotal", "ok", "unknown", "not found")
    s = a.get("last_analysis_stats", {})
    m, sus, total = s.get("malicious", 0), s.get("suspicious", 0), sum(s.values())
    v = "malicious" if m >= 3 else "suspicious" if (m or sus) else "clean"
    tags = list(a.get("tags", [])) + [a.get("popular_threat_classification", {}).get("suggested_threat_label", "")]
    return res("virustotal", "ok", v, f"{m} malicious / {sus} suspicious of {total} engines", [t for t in tags if t])

def parse_abuse(j):
    d = j.get("data", {})
    sc = d.get("abuseConfidenceScore", 0)
    v = "malicious" if sc >= 75 else "suspicious" if sc >= 25 else "clean"
    return res("abuseipdb", "ok", v, f"confidence {sc}/100, {d.get('totalReports', 0)} reports (90 days)")

def parse_urlhaus(j):
    if j.get("query_status") == "ok":
        tags = list(j.get("tags") or [])
        for u in j.get("urls") or []:
            tags += u.get("tags") or []
        if j.get("signature"):
            tags.append(j["signature"])
        return res("urlhaus", "ok", "malicious", "listed in URLhaus", sorted(set(tags)))
    return res("urlhaus", "ok", "unknown", "not listed (absence is not proof of safety)")

def vt(ioc, key):
    t, v = ioc["type"], ioc["value"]
    path = {"ip": f"ip_addresses/{v}", "domain": f"domains/{v}", "hash": f"files/{v}",
            "url": "urls/" + base64.urlsafe_b64encode(v.encode()).decode().strip("=")}[t]
    j, st = _call("GET", "https://www.virustotal.com/api/v3/" + path, headers={"x-apikey": key})
    return parse_vt(j) if j is not None else res("virustotal", st)

def abuse(ioc, key):
    j, st = _call("GET", "https://api.abuseipdb.com/api/v2/check", headers={"Key": key, "Accept": "application/json"},
                  params={"ipAddress": ioc["value"], "maxAgeInDays": 90})
    return parse_abuse(j) if j else res("abuseipdb", st if j is None else "error: empty")

def urlhaus(ioc, key):
    t, v = ioc["type"], ioc["value"]
    ep, field = {"url": ("url", "url"), "ip": ("host", "host"), "domain": ("host", "host"),
                 "hash": ("payload", {32: "md5_hash", 64: "sha256_hash"}.get(len(v)))}[t]
    if field is None:
        return res("urlhaus", "unsupported", detail="SHA1 not supported")
    j, st = _call("POST", f"https://urlhaus-api.abuse.ch/v1/{ep}/", headers={"Auth-Key": key}, data={field: v})
    return parse_urlhaus(j) if j is not None else res("urlhaus", st)

LIVE = {"virustotal": (vt, {"ip", "domain", "url", "hash"}),
        "abuseipdb": (abuse, {"ip"}), "urlhaus": (urlhaus, {"ip", "domain", "url", "hash"})}

def lookup_live(ioc):
    CACHE.mkdir(exist_ok=True)
    out = []
    for name, (fn, types) in LIVE.items():
        if ioc["type"] not in types:
            out.append(res(name, "unsupported", detail=f"does not handle {ioc['type']}"))
            continue
        key = get_key(name)
        if not key:
            out.append(res(name, "no_key", detail="no API key set"))
            continue
        p = CACHE / (hashlib.sha256(f"{name}:{ioc['value']}".encode()).hexdigest()[:24] + ".json")
        if p.exists() and time.time() - p.stat().st_mtime < TTL:
            out.append(json.loads(p.read_text()))
            continue
        r = fn(ioc, key)
        if r["status"] == "ok":
            p.write_text(json.dumps(r))
        out.append(r)
    return out

def lookup_demo(ioc, path="data/demo_data.json"):
    data = json.loads(Path(path).read_text()).get(ioc["value"], {})
    return [res(n, "ok", *(data[n][:2]), tags=data[n][2] if len(data[n]) > 2 else []) if n in data
            else res(n, "ok", "unknown", "no sample data") for n in LIVE]
