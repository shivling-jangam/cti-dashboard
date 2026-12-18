"""IOC validation, type detection, defang and refang."""
import ipaddress, re

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
HASH_LEN = {32: "md5", 40: "sha1", 64: "sha256"}
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

def refang(s):
    s = s.strip()
    for a, b in (("[.]", "."), ("(.)", "."), ("[dot]", "."), ("[:]", ":")):
        s = s.replace(a, b)
    return re.sub(r"^hxxp", "http", s, flags=re.I)

def defang(s):
    return re.sub(r"^http", "hxxp", s, flags=re.I).replace(".", "[.]")

def parse_ioc(raw, allow_documentation=False):
    """Return {'value','type'} or raise ValueError with a clear reason."""
    v = refang(raw)
    if not v:
        raise ValueError("empty input")
    if re.match(r"^https?://", v, re.I):
        host = re.sub(r"^https?://", "", v, flags=re.I).split("/")[0].split(":")[0]
        if not host:
            raise ValueError("URL has no host")
        return {"value": v, "type": "url"}
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        ip = None
    if ip is not None:
        if not ip.is_global and not (allow_documentation and any(ip in n for n in DOC_NETS)):
            raise ValueError("private or reserved IP: not sent to public services")
        return {"value": str(ip), "type": "ip"}
    if re.fullmatch(r"[0-9a-fA-F]+", v) and len(v) in HASH_LEN:
        return {"value": v.lower(), "type": "hash"}
    if DOMAIN_RE.match(v.lower()):
        return {"value": v.lower(), "type": "domain"}
    raise ValueError("not a valid IP, domain, URL or MD5/SHA1/SHA256 hash")
