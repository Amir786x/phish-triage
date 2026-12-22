"""Helpers for comparing web and email domains."""
import ipaddress
import re
import unicodedata
from urllib.parse import parse_qs, urlsplit

# Endings where the owner's name is one step further left (bbc.co.uk).
TWO_PART_ENDINGS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "nhs.uk", "me.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "co.nz", "co.in", "co.za", "co.jp", "com.br", "com.tr",
}

# Characters that look alike, turned into one common form.
LOOKS_LIKE = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("i", "l"),
              ("3", "e"), ("5", "s"), ("-", "")]
CYRILLIC = str.maketrans("аеорсухіѕјԁ", "aeopcyxisjd")


def unwrap(url):
    """Email filters replace links with their own. Get the original address back out."""
    for _ in range(3):
        try:
            parts = urlsplit(url.replace("&amp;", "&"))
            host = (parts.hostname or "").lower()
        except ValueError:
            return url
        name = {"safelinks.protection.outlook.com": "url", "www.google.com": "q", "google.com": "q"}.get(
            host if "google" in host else ".".join(host.split(".")[-4:]))
        inner = parse_qs(parts.query).get(name, [""])[0] if name else ""
        if not inner.lower().startswith(("http://", "https://")):
            return url
        url = inner
    return url


def looks_random(name):
    """True for names a computer made up, such as "li2s1itd" or "xkqzvbnrtw"."""
    letters = [c for c in name.lower() if c.isalnum()]
    if len(letters) < 8:
        return False
    switches = sum(a.isdigit() != b.isdigit() for a, b in zip(letters, letters[1:]))
    longest = max(len(run) for run in re.split(r"[aeiouy\d\W_]+", name.lower()))
    return switches >= 4 or longest >= 7


def host_of(url):
    try:
        return (urlsplit(url).hostname or "").rstrip(".").lower()
    except ValueError:
        return ""


def domain_of(address):
    return address.rpartition("@")[2].strip(".").lower()


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        # Browsers also accept an IP written as one number: http://3221226219
        return bool(re.fullmatch(r"\d+|0x[0-9a-f]+", host))


def main_domain(host):
    """login.mail.bank.co.uk becomes bank.co.uk"""
    if is_ip(host):
        return host
    parts = host.split(".")
    keep = 3 if ".".join(parts[-2:]) in TWO_PART_ENDINGS else 2
    return ".".join(parts[-keep:])


def readable(host):
    """Turn xn--... (punycode) back into the characters a person would see."""
    parts = []
    for part in host.split("."):
        if part.startswith("xn--"):
            try:
                part = part[4:].encode("ascii").decode("punycode")
            except (UnicodeError, ValueError):
                pass
        parts.append(part)
    return ".".join(parts)


def skeleton(name):
    name = unicodedata.normalize("NFKD", readable(name)).lower().translate(CYRILLIC)
    name = "".join(c for c in name if not unicodedata.combining(c))
    for old, new in LOOKS_LIKE:
        name = name.replace(old, new)
    return name


def one_edit_apart(a, b):
    """True if one added, removed, changed or swapped letter turns a into b."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    return (a[i + 1:] == b[i + 1:] or a[i:] == b[i + 1:] or a[i + 1:] == b[i:]
            or (a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:]))


def is_official(host, brands):
    return any(host == d or host.endswith("." + d) for ds in brands.values() for d in ds)


def imitates(host, brands):
    """Return the brand and reason if a domain is dressed up as a known one."""
    if not host or is_ip(host) or is_official(host, brands):
        return None
    name = main_domain(host).split(".")[0]
    for brand, domains in brands.items():
        for domain in domains:
            if f".{domain}." in f".{host}":
                return brand, f"puts {domain} at the front, but the real owner is {main_domain(host)}"
            real = main_domain(domain).split(".")[0]
            if len(real) < 5:
                continue
            if name != real and skeleton(name) == skeleton(real):
                return brand, f"uses look-alike characters to copy {domain}"
            if len(real) >= 6 and one_edit_apart(name, real):
                return brand, f"is one letter different from {domain}"
            if real in name.split("-") and name != real:
                return brand, f"adds extra words to the name in {domain}"
    return None
