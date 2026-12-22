import http.client, ipaddress, json, re, urllib.request, urllib.parse
from datetime import datetime, timezone
import dns.resolver, dns.exception

def is_valid_domain(domain):
    if not domain or len(domain) > 253:
        return False

    if domain.startswith("www."):
        domain = domain[4:]

    if not domain or domain.endswith("."):
        return False

    try:
        ipaddress.ip_address(domain)
        return False
    except ValueError:
        pass

    labels = domain.split(".")

    if len(labels) < 2:
        return False

    for label in labels:
        if (
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not re.fullmatch(r"[a-z0-9-]+", label)
        ):
            return False

    return len(labels[-1]) >= 2



def generate_domain_variations(domain):
    domain = domain.lower().strip()

    if domain.startswith("www."):
        domain = domain[4:]

    parts = domain.split(".", 1)

    if len(parts) != 2:
        return []

    name, extension = parts
    extension = "." + extension

    variations = set()
    characters = "abcdefghijklmnopqrstuvwxyz0123456789"

    # Character deletion
    for i in range(len(name)):
        variations.add(name[:i] + name[i+1:] + extension)

    # Character insertion
    for i in range(len(name) + 1):
        for char in characters:
            variations.add(name[:i] + char + name[i:] + extension)

    # Character replacement
    for i in range(len(name)):
        for char in characters:
            if char != name[i]:
                variations.add(name[:i] + char + name[i+1:] + extension)

    # Adjacent character swapping
    for i in range(len(name) - 1):
        changed = list(name)
        changed[i], changed[i+1] = changed[i+1], changed[i]
        variations.add("".join(changed) + extension)

    # Hyphen insertion
    for i in range(1, len(name)):
        variations.add(name[:i] + "-" + name[i:] + extension)

    # Look-alike substitutions
    for old, new in (("o","0"),("l","1"),("i","1"),("e","3"),("a","4"),("s","5"),("m","rn"),("w","vv"),("d","cl")):
        for i in range(len(name)):
            if name[i] == old:
                variations.add(name[:i] + new + name[i+1:] + extension)

    variations.discard(domain)

    return sorted(
        variation for variation in variations
        if is_valid_domain(variation)
    )


def skeleton(text):
    for old, new in (("rn","m"),("vv","w"),("0","o"),("1","l"),("i","l"),("3","e"),("4","a"),("5","s"),("-","")):
        text = text.replace(old, new)
    return text


def similarity(a, b):
    """1 - edit distance / longest length (adjacent swaps cost 1)."""
    d = [[i + j if not i * j else 0 for j in range(len(b) + 1)] for i in range(len(a) + 1)]
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            d[i][j] = min(d[i-1][j] + 1, d[i][j-1] + 1, d[i-1][j-1] + (a[i-1] != b[j-1]))
            if i > 1 and j > 1 and a[i-1] == b[j-2] and a[i-2] == b[j-1]:
                d[i][j] = min(d[i][j], d[i-2][j-2] + 1)
    return round(1 - d[-1][-1] / max(len(a), len(b), 1), 3)


def dns_lookup(domain):
    try:
        resolver = dns.resolver.Resolver()
    except dns.exception.DNSException as e:
        return {"domain": domain, "status": "lookup_failed", "records": [], "errors": [type(e).__name__]}
    resolver.lifetime = 3
    records, errors = [], []
    for kind in ("A", "AAAA", "MX", "NS", "TXT"):
        try:
            answer = resolver.resolve(domain, kind)
            records += [{"type": kind, "value": r.to_text(), "ttl": answer.rrset.ttl} for r in answer]
        except dns.resolver.NXDOMAIN:
            return {"domain": domain, "status": "not_found", "records": [], "errors": []}
        except dns.resolver.NoAnswer:
            pass
        except dns.exception.DNSException as e:
            errors.append(f"{kind}: {type(e).__name__}")
    status = "resolved" if records else "lookup_failed" if errors else "no_records"
    return {"domain": domain, "status": status, "records": records, "errors": errors}


def certificate_status(not_before, not_after, now=None):
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    try:
        start = datetime.fromisoformat(not_before).replace(tzinfo=None)
        end = datetime.fromisoformat(not_after).replace(tzinfo=None)
    except (TypeError, ValueError):
        return "unknown"
    return "expired" if end < now else "not_yet_valid" if start > now else "current"


def certificates(domain):
    """Newest 50 unique crt.sh entries. Raises OSError or ValueError if crt.sh cannot be used."""
    request = urllib.request.Request(
        "https://crt.sh/?output=json&q=" + urllib.parse.quote(domain),
        headers={"User-Agent": "LOOKALIKE/1.1"})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            rows = json.load(response)
    except http.client.HTTPException as e:
        raise OSError("Incomplete response from crt.sh") from e
    if not isinstance(rows, list):
        raise ValueError("Unexpected response from crt.sh")
    found = {}
    for r in sorted((r for r in rows if isinstance(r, dict)),
                    key=lambda r: str(r.get("not_before") or ""), reverse=True):
        found.setdefault((r.get("name_value"), r.get("issuer_name")), {
            "names": r.get("name_value") or "unknown", "issuer": r.get("issuer_name") or "unknown",
            "not_before": r.get("not_before"), "not_after": r.get("not_after"),
            "status": certificate_status(r.get("not_before"), r.get("not_after"))})
    return list(found.values())[:50]
