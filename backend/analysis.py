import ipaddress, re, socket, unicodedata
from urllib.parse import urlsplit, urlunsplit
from intel import similarity, skeleton


def normalize_url(url):
    url = url.strip()
    # "://" may legitimately appear later, e.g. ?next=http://...
    if not re.match(r"[A-Za-z][A-Za-z0-9+.-]*://", url):
        url = "https://" + url
    p = urlsplit(url)
    host = p.hostname or ""
    if p.scheme not in ("http", "https") or len(url) > 2048 or re.search(r"\s", url) \
            or not ("." in host or ":" in host or host == "localhost" or check_ip_address(host)) \
            or ".." in host or not host.strip("."):
        raise ValueError("Please enter a valid http or https URL.")
    p.port  # raises ValueError for a bad port
    auth, at, hostport = p.netloc.rpartition("@")
    return urlunsplit((p.scheme, auth + at + hostport.lower(), p.path or "/", p.query, p.fragment))


def redact(url):
    """Drop credentials, query string and fragment before storing."""
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc.rpartition("@")[2], p.path, "", ""))


def check_ip_address(hostname):
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        pass
    # Browsers also accept integer, hex and octal IPv4 forms (http://3232235777/)
    if re.fullmatch(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}\.?", hostname or "", re.I):
        try:
            socket.inet_aton(hostname.rstrip("."))
            return True
        except OSError:
            pass
    return False


def check_url_length(url):
    return len(url) > 150


def check_at_symbol(parsed_url):
    return parsed_url.username is not None or parsed_url.password is not None


def check_punycode(hostname):
    return hostname is not None and ("xn--" in hostname.lower() or not hostname.isascii())


# Cyrillic and Greek letters that look like Latin ones (a subset, not the full Unicode list)
CONFUSABLES = str.maketrans("аеорсухіјѕԁԛԝӏһвкмнтαονρικ", "aeopcyxijsdqwlhbkmhtaovpik")
SECOND_LEVEL = {"co", "com", "net", "org", "gov", "ac", "edu"}


def to_unicode(host):
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except UnicodeError:
                pass
        labels.append(label)
    return ".".join(labels)


def visible_form(host):
    """What a user would think they are reading."""
    text = unicodedata.normalize("NFKD", to_unicode(host).translate(CONFUSABLES))
    return "".join(c for c in text if not unicodedata.combining(c))


def brand_label(host):
    """Name part of the registrable domain (approximation, no public suffix list)."""
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL:
        return parts[-3]
    return parts[-2] if len(parts) >= 2 else host


def impersonated_target(host, targets):
    """Return (target, points, reason) or None."""
    if not host or any(host == t or host.endswith("." + t) for t in targets):
        return None
    shown = visible_form(host)
    for t in targets:
        base = ".".join(shown.split(".")[-len(t.split(".")):])
        name = brand_label(t)
        # Fuzzy matching on very short names causes many false positives
        if shown == t or shown.endswith("." + t) or host.startswith(t + ".") \
                or skeleton(base) == skeleton(t) or (len(name) >= 5 and similarity(base, t) >= 0.8):
            return t, 35, f"Hostname resembles {t} but is not that domain."
    for t in targets:
        name = brand_label(t)
        # google.co.in is left alone; paypal-login.com and paypal.evil.ru are not
        if len(name) >= 5 and brand_label(shown) != name and name in re.split(r"[.-]", shown):
            return t, 30, f"Hostname contains the name '{name}' but is not {t}."
    return None


def check_suspicious_words(parsed_url):
    suspicious_words = [
        "login", "signin", "verify", "update", "secure",
        "account", "password", "banking", "confirm"
    ]

    path_and_query = (
        parsed_url.path + " " + parsed_url.query
    ).lower()

    found_words = []

    for word in suspicious_words:
        if re.search(r"\b" + re.escape(word) + r"\b", path_and_query):
            found_words.append(word)

    return found_words


def check_http_protocol(parsed_url):
    return parsed_url.scheme.lower() == "http"


def analyze_url(url, targets=()):
    parsed_url = urlsplit(url)
    hostname = parsed_url.hostname

    risk_score = 0
    reasons = []
    indicators = []

    if check_ip_address(hostname):
        risk_score += 25
        indicators.append("IP address detected")
        reasons.append("URL uses an IP address instead of a domain name.")

    if check_url_length(url):
        risk_score += 15
        indicators.append("Unusually long URL")
        reasons.append("URL is unusually long and may be hiding its destination.")

    if check_at_symbol(parsed_url):
        risk_score += 25
        indicators.append("@ symbol in URL credentials")
        reasons.append("URL contains user information before the hostname.")

    if check_punycode(hostname):
        risk_score += 15
        indicators.append("Punycode detected")
        reasons.append("Domain contains encoded international characters.")

    suspicious_words = check_suspicious_words(parsed_url)

    if suspicious_words:
        risk_score += 10
        indicators.append("Suspicious words in URL")
        reasons.append(
            "URL contains suspicious words: " + ", ".join(suspicious_words)
        )

    if check_http_protocol(parsed_url):
        risk_score += 5
        indicators.append("Unencrypted HTTP connection")
        reasons.append("URL uses HTTP instead of HTTPS.")

    host = (hostname or "").rstrip(".").removeprefix("www.")
    match = None if check_ip_address(host) else impersonated_target(host, targets)
    if match:
        _, points, reason = match
        risk_score += points
        indicators.append("Resembles a registered domain")
        reasons.append(reason)

    risk_score = min(risk_score, 100)

    if risk_score >= 50:
        risk_level = "High"
    elif risk_score >= 25:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    if not reasons:
        reasons.append("No suspicious indicators were detected by these checks.")

    return {
        "hostname": hostname,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "indicators": indicators,
        "reasons": reasons
    }
