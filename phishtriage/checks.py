"""Step 2: run each check and give it points. More points means more risk."""
import re
from dataclasses import dataclass

from phishtriage.domains import domain_of, host_of, imitates, is_ip, is_official, main_domain, readable

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rb.gy"}
PROGRAMS = {"exe", "scr", "com", "bat", "cmd", "ps1", "vbs", "js", "jse", "wsf", "hta", "msi",
            "lnk", "jar", "iso", "img", "vhd", "reg", "cpl"}
MACROS = {"docm", "xlsm", "pptm", "dotm", "xlam"}
WEB_PAGES = {"html", "htm", "shtml", "svg"}
ARCHIVES = {"zip", "rar", "7z", "gz"}
DOCUMENTS = {"pdf", "doc", "docx", "xls", "xlsx", "txt", "jpg", "jpeg", "png", "csv"}
FILE_STARTS = {"pdf": b"%PDF", "png": b"\x89PNG", "jpg": b"\xff\xd8", "jpeg": b"\xff\xd8",
               "docx": b"PK", "xlsx": b"PK", "zip": b"PK"}

URGENT = re.compile(
    r"\b(urgent(?:ly)?|immediately|within \d+ hours?|final (?:notice|warning)|act now|"
    r"(?:account|access) (?:has been |will be |is )?(?:suspended|locked|closed|limited)|"
    r"last chance)\b", re.I)
ASKS = re.compile(
    r"\b((?:confirm|verify|update|validate) your (?:\w+ )?(?:account|identity|details|password|"
    r"payment|card|information)|enter your password|gift cards?|"
    r"(?:new|updated|changed) bank details)\b", re.I)
SHOWN_DOMAIN = re.compile(r"^(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#]\S*)?$", re.I)


@dataclass
class Finding:
    points: int
    area: str
    title: str
    detail: str


def few(items):
    items = list(dict.fromkeys(items))
    return "; ".join(items[:5]) + (f"; and {len(items) - 5} more" if len(items) > 5 else "")


def check_sender(email, brands):
    found = []
    domain = domain_of(email.from_address)

    for name, bad in {"dmarc": {"fail": 25}, "spf": {"fail": 15, "softfail": 8},
                      "dkim": {"fail": 10}}.items():
        result = email.auth.get(name, "")
        if result in bad:
            found.append(Finding(bad[result], "Sender", f"{name.upper()} check failed",
                                 f"The receiving server recorded {name}={result}, so the sender "
                                 "could not be fully verified."))

    copy = imitates(domain, brands)
    if copy:
        found.append(Finding(35, "Sender", f"Sender domain imitates {copy[0]}",
                             f"{readable(domain)} {copy[1]}."))
    elif domain and not is_official(domain, brands):
        for brand in brands:
            if re.search(rf"\b{re.escape(brand)}\b", email.from_name, re.I):
                found.append(Finding(25, "Sender", f"Name says {brand}, address does not",
                                     f"The name shown is \"{email.from_name}\" but the email "
                                     f"came from {domain}."))
                break

    shown = re.search(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", email.from_name)
    if shown and domain and main_domain(shown[1].lower()) != main_domain(domain):
        found.append(Finding(25, "Sender", "A different address is used as the name",
                             f"The name shows {shown[0]} but the real address is "
                             f"{email.from_address}."))

    reply = domain_of(email.reply_to)
    if reply and domain and main_domain(reply) != main_domain(domain):
        found.append(Finding(15, "Sender", "Replies go somewhere else",
                             f"Sent from {domain}, but replies go to {email.reply_to}."))
    return found


def check_links(email, brands):
    copies, mismatches, ips, short, tricks, coded = [], [], [], [], [], []
    for link in email.links:
        host = host_of(link.url)
        if not host:
            continue
        copy = imitates(host, brands)
        if copy:
            copies.append(f"{readable(host)} {copy[1]}")
        shown = SHOWN_DOMAIN.match(link.text)
        if shown and main_domain(shown[1].lower()) != main_domain(host):
            mismatches.append(f"shows {shown[1]} but goes to {host}")
        if is_ip(host):
            ips.append(host)
        if main_domain(host) in SHORTENERS:
            short.append(host)
        if "@" in link.url.split("//", 1)[-1].split("/")[0]:
            tricks.append(f"the real site is {host}")
        if "xn--" in host:
            coded.append(f"{host} displays as {readable(host)}")

    rules = [
        (30, "Link imitates a known brand", copies),
        (30, "Link text hides the real address", mismatches),
        (25, "Link goes to a bare IP address", ips),
        (20, "Link uses @ to hide the real site", tricks),
        (15, "Link uses special look-alike characters", coded),
        (10, "Shortened link hides where it goes", short),
    ]
    return [Finding(points, "Links", title, few(items) + ".") for points, title, items in rules if items]


def check_attachments(email):
    programs, doubles, macros, pages, archives, fakes = [], [], [], [], [], []
    for file in email.attachments:
        parts = file.name.lower().rstrip(". ").split(".")
        ending = parts[-1].strip() if len(parts) > 1 else ""
        if ending in PROGRAMS or file.start.startswith(b"MZ"):
            programs.append(file.name)
        if len(parts) > 2 and parts[-2].strip() in DOCUMENTS and ending not in DOCUMENTS | ARCHIVES:
            doubles.append(file.name)
        if ending in MACROS:
            macros.append(file.name)
        if ending in WEB_PAGES:
            pages.append(file.name)
        if ending in ARCHIVES:
            archives.append(file.name)
        if ending in FILE_STARTS and file.size and not file.start.startswith(FILE_STARTS[ending]):
            fakes.append(f"{file.name} is not really a {ending} file")

    rules = [
        (45, "Attachment can run code", programs),
        (30, "Attachment can contain macros", macros),
        (25, "Attachment is a web page", pages),
        (20, "File name hides its real type", doubles),
        (20, "File contents do not match the name", fakes),
        (10, "Compressed attachment, check inside safely", archives),
    ]
    return [Finding(points, "Attachments", title, few(items) + ".") for points, title, items in rules if items]


def check_wording(email):
    text = f"{email.subject}\n{email.text}"
    found = []
    for points, title, pattern in [(10, "Pressure to act quickly", URGENT),
                                   (10, "Asks for account or payment details", ASKS)]:
        phrases = [" ".join(m[0].lower().split()) for m in pattern.finditer(text)]
        if phrases:
            found.append(Finding(points, "Wording", title, "Found: " + few(phrases) + "."))
    return found


def run_checks(email, brands):
    findings = (check_sender(email, brands) + check_links(email, brands)
                + check_attachments(email) + check_wording(email))
    return sorted(findings, key=lambda f: -f.points)
