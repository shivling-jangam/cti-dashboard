import pytest
from ioc import defang, parse_ioc, refang
from score import enrich, score
from sources import parse_abuse, parse_urlhaus, parse_vt
from exports import blocklist

def test_types():
    assert parse_ioc("8.8.8.8")["type"] == "ip"
    assert parse_ioc("Example.COM")["value"] == "example.com"
    assert parse_ioc("hxxps://a[.]com/x")["type"] == "url"
    assert parse_ioc("a" * 64)["type"] == "hash"

@pytest.mark.parametrize("bad", ["10.0.0.1", "127.0.0.1", "999.1.1.1", "", "not a thing", "203.0.113.9"])
def test_rejects(bad):
    with pytest.raises(ValueError):
        parse_ioc(bad)

def test_defang_roundtrip():
    u = "https://evil.example.com/a.exe"
    assert defang(u) == "hxxps://evil[.]example[.]com/a[.]exe"
    assert refang(defang(u)) == u

def r(v, s="ok"): return {"verdict": v, "status": s}

def test_scoring_rules():
    assert score([r("malicious"), r("malicious")])["verdict"] == "Malicious"
    assert score([r("malicious"), r("clean")])["verdict"] == "Suspicious"
    assert score([r("clean"), r("unknown")])["verdict"] == "Clean"
    assert score([r("malicious", "error")])["verdict"] == "Unknown"

def test_parsers():
    assert parse_vt({"data": {"attributes": {"last_analysis_stats": {"malicious": 5, "harmless": 80}}}})["verdict"] == "malicious"
    assert parse_vt({})["verdict"] == "unknown"
    assert parse_abuse({"data": {"abuseConfidenceScore": 80}})["verdict"] == "malicious"
    assert parse_urlhaus({"query_status": "no_results"})["verdict"] == "unknown"

def test_demo_and_blocklist():
    row = enrich("evil-login[.]example.com")
    assert row["score"]["verdict"] == "Malicious" and "T1566" in row["attack"]
    assert blocklist([row]) == "evil-login[.]example[.]com"
