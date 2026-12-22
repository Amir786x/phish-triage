"""Step 2: run each check and give it points. More points means more risk."""
import re
from dataclasses import dataclass

from phishtriage.domains import (domain_of, host_of, imitates, is_ip, is_official, looks_random,
                                main_domain, readable)

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rb.gy", "shorturl.at",
              "t.ly", "tiny.cc", "rebrand.ly", "s.id", "v.gd", "lnkd.in", "qrco.de"}
# Anyone can get an address on these in minutes, for free, so real companies do not send from them.
FREE_SENDERS = ("onmicrosoft.com", "firebaseapp.com", "web.app", "appspot.com", "zohocreatorportal.com")
# Real websites use these too, but a link in an email rarely needs to.
FREE_HOSTING = ("run.app", "web.app", "firebaseapp.com", "appspot.com", "cloudfunctions.net", "storage.googleapis.com",
                "storage.cloud.google.com", "sites.google.com", "blogspot.com", "amazonaws.com", "cloudfront.net",
                "azurewebsites.net", "windows.net", "azureedge.net", "workers.dev", "pages.dev", "r2.dev", "github.io",
                "netlify.app", "vercel.app", "herokuapp.com", "glitch.me", "weebly.com", "wixsite.com", "ipfs.io",
                "repl.co", "ngrok.io", "ngrok-free.app", "000webhostapp.com", "webflow.io", "framer.app", "godaddysites.com")
# Endings that spam-tracking groups such as Spamhaus often report as the most abused.
ABUSED_ENDINGS = {"icu", "site", "online", "store", "xyz", "top", "bond", "click", "live", "sbs", "cfd", "shop", "buzz",
                  "rest", "cyou", "monster", "quest", "lol", "beauty", "hair", "skin", "makeup", "autos", "boats", "pics",
                  "mom", "fun", "space", "website", "tokyo", "best", "pro", "life", "work", "link", "loan", "win", "bid",
                  "sa.com", "za.com", "ru.com", "cn.com", "eu.com", "uk.com", "us.com", "de.com"}
PROGRAMS = {"exe", "scr", "com", "bat", "cmd", "ps1", "vbs", "js", "jse", "wsf", "hta", "msi",
            "lnk", "jar", "iso", "img", "vhd", "reg", "cpl"}
MACROS = {"docm", "xlsm", "pptm", "dotm", "xlam"}
WEB_PAGES = {"html", "htm", "shtml", "svg"}
ARCHIVES = {"zip", "rar", "7z", "gz"}
DOCUMENTS = {"pdf", "doc", "docx", "xls", "xlsx", "txt", "jpg", "jpeg", "png", "csv"}
FILE_STARTS = {"pdf": b"%PDF", "png": b"\x89PNG", "jpg": b"\xff\xd8", "jpeg": b"\xff\xd8",
               "docx": b"PK", "xlsx": b"PK", "zip": b"PK"}

URGENT = re.compile(
    r"\b(urgent(?:ly)?|immediately|within \d+ hours?|final (?:notice|warning|reminder)|act now|"
    r"(?:account|access|mailbox|wallet) (?:has been |will be |is )?(?:suspended|locked|closed|limited|restricted|deactivated)|"
    r"last chance|expires? (?:today|soon|tonight)|dringend|sofort|letzte (?:chance|mahnung|erinnerung)|"
    r"derni[e\u00e8]re? (?:chance|rappel)|imm[e\u00e9]diatement|[u\u00fa]ltim[oa] (?:aviso|chance|oportunidad)|urgente|inmediatamente|imediatamente)\b", re.I)
ASKS = re.compile(
    r"\b((?:confirm|verify|update|validate|review) your (?:\w+ )?(?:account|identity|details|password|"
    r"payment|card|information|wallet)|enter your password|password (?:will )?expires?|gift cards?|"
    r"(?:new|updated|changed) bank details|(?:recovery|seed) phrase|unusual (?:sign-?in|activity|login)|"
    r"(?:delivery|customs|shipping) (?:fee|charge)|(?:parcel|package) (?:is |has been )?(?:waiting|on hold|held)|"
    r"konto (?:best[a\u00e4]tigen|gesperrt)|verificar? (?:su|sua) (?:cuenta|conta))\b", re.I)
PRIZES = re.compile(
    r"\b(you(?:'ve| have) (?:won|been (?:selected|chosen))|congratulations|claim your|free spins|winner|jackpot|"
    r"(?:gift card|voucher|prize|reward) (?:worth|of|is|for)|exclusive (?:bonus|reward|offer)|"
    r"gutschein\w*|gewinnen sie|herzlichen gl[u\u00fc]ckwunsch|gewonnen|verlosung|gewinnspiel|gratulieren ihnen|auserw[a\u00e4]hlten?|air-?drop|lottery|"
    r"f[e\u00e9]licitations|vous avez (?:gagn[e\u00e9]|[e\u00e9]t[e\u00e9] s[e\u00e9]lectionn[e\u00e9])|bon d'achat|"
    r"felicidades|has ganado|parab[e\u00e9]ns|voc[e\u00ea] (?:ganhou|foi selecionad[oa])|"
    r"bitcoin (?:wallet|payout|balance|auszahlung|konto)|double your|withdraw(?:al)? (?:now|request|pending))", re.I)
SPACED = re.compile(r"(?:\b\w +){12,}")  # l i k e  t h i s, to hide words from filters
FILLER = re.compile(r"\b(?=\w*[a-z])(?=\w*[A-Z])(?=\w*\d)[A-Za-z0-9]{60,}\b")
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


def names(brand, text):
    return re.search(rf"\b{re.escape(brand)}\b", text, re.I)


def ends_with(host, endings):
    return any(host == e or host.endswith("." + e) for e in endings)


def found_failure(found):
    return any(f.title.endswith("check failed") for f in found)


def check_sender(email, brands):
    found = []
    domain = domain_of(email.from_address)

    if not re.fullmatch(r"(?:[\w-]+\.)+[a-z][\w-]+", domain):
        found.append(Finding(25, "Sender", "The sender's address is not real",
                             f"The email says it is from \"{email.from_address or '(nothing)'}\", "
                             "which cannot be an email address."))
    elif ends_with(domain, FREE_SENDERS):
        found.append(Finding(25, "Sender", "Sent from a throwaway address",
                             f"{domain} is a free address that takes minutes to set up. "
                             "Real companies send from their own domain."))
    elif looks_random(domain.split(".")[0]) or looks_random(email.from_address.split("@")[0]):
        found.append(Finding(15, "Sender", "The sender's address looks computer-made",
                             f"{email.from_address} looks random, which is common when addresses are made in bulk."))
    if domain and domain == domain_of(email.to_address) and email.from_address == email.to_address:
        found.append(Finding(20, "Sender", "Pretends to be sent by you",
                             "The sender's address is the same as the address it was sent to."))

    for name, bad in {"dmarc": {"fail": 25}, "spf": {"fail": 20, "softfail": 10},
                      "dkim": {"fail": 10}}.items():
        result = email.auth.get(name, "")
        if result in bad:
            found.append(Finding(bad[result], "Sender", f"{name.upper()} check failed",
                                 f"The receiving server recorded {name}={result}, so the sender "
                                 "could not be fully verified."))
    if email.auth and not any(email.auth.get(name) in ("pass", "bestguesspass") for name in ("dmarc", "spf", "dkim")) \
            and not found_failure(found):
        found.append(Finding(15, "Sender", "Nothing proves who sent it",
                             "SPF, DKIM and DMARC did not confirm the sender. Most real companies pass at least one."))

    copy = imitates(domain, brands)
    if copy:
        found.append(Finding(35, "Sender", f"Sender domain imitates {copy[0]}",
                             f"{readable(domain)} {copy[1]}."))
    elif domain and not is_official(domain, brands):
        for brand in brands:
            if names(brand, email.from_name):
                found.append(Finding(25, "Sender", f"Name says {brand}, address does not",
                                     f"The name shown is \"{email.from_name}\" but the email "
                                     f"came from {domain}."))
                break
            if names(brand, email.subject) and email.links and not any(
                    is_official(host_of(link.url), {brand: brands[brand]}) for link in email.links):
                found.append(Finding(15, "Sender", f"Mentions {brand}, but nothing leads there",
                                     f"The subject mentions {brand}. The sender and every link belong to someone else."))
                break

    shown = re.search(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", email.from_name)
    if shown and domain and main_domain(shown[1].lower()) != main_domain(domain):
        found.append(Finding(25, "Sender", "A different address is used as the name",
                             f"The name shows {shown[0]} but the real address is "
                             f"{email.from_address}."))

    reply = domain_of(email.reply_to)
    if reply and domain and main_domain(reply) != main_domain(domain):
        found.append(Finding(10, "Sender", "Replies go somewhere else",
                             f"Sent from {domain}, but replies go to {email.reply_to}."))
    return found


def check_links(email, brands):
    copies, mismatches, ips, short, tricks, coded, free, abused, odd = ([] for _ in range(9))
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
        if ends_with(host, FREE_HOSTING):
            free.append(host)
        elif host.split(".")[-1] in ABUSED_ENDINGS or ".".join(host.split(".")[-2:]) in ABUSED_ENDINGS:
            abused.append(host)
        if any(looks_random(part) for part in host.split(".")[:-1]) and not ends_with(host, FREE_HOSTING):
            odd.append(host)

    codes = [host_of(link.url) for link in email.links if link.where == "QR code"]
    rules = [
        (25, "Link is hidden in a QR code", codes),
        (30, "Link imitates a known brand", copies),
        (30, "Link text hides the real address", mismatches),
        (25, "Link goes to a bare IP address", ips),
        (20, "Link uses @ to hide the real site", tricks),
        (15, "Link uses special look-alike characters", coded),
        (15, "Link goes to free hosting", free),
        (15, "Link has a computer-made address", odd),
        (15, "Shortened link hides where it goes", short),
        (10, "Link ending is often used for scams", abused),
    ]
    return [Finding(points, "Links", title, few(items) + ".") for points, title, items in rules if items]


def check_attachments(email):
    programs, doubles, macros, pages, archives, fakes = [], [], [], [], [], []
    for file in email.attachments:
        parts = file.name.lower().rstrip(". ").split(".")
        ending = parts[-1].strip() if len(parts) > 1 else ""
        if ending in PROGRAMS or file.start.startswith(b"MZ"):
            programs.append(file.name)
        programs += [f"{file.name} > {name}" for name in file.inside.names
                     if name.lower().rstrip(". ").rpartition(".")[2] in PROGRAMS]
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
        (30, "Document contains macros", macros),
        (25, "Attachment is a web page", pages),
        (20, "File name hides its real type", doubles),
        (20, "File contents do not match the name", fakes),
        (10, "Compressed attachment, check inside safely", archives),
    ]
    found = [Finding(points, "Attachments", title, few(items) + ".") for points, title, items in rules if items]
    inside = {}
    for file in email.attachments:
        for points, title, detail in file.inside.warnings:
            inside.setdefault((points, title), []).append(detail)
    known = {finding.title for finding in found}
    return found + [Finding(points, "Attachments", title, few(details) + ".")
                    for (points, title), details in inside.items() if title not in known]


def check_wording(email):
    text = f"{email.subject}\n{email.text}"
    found = []
    for points, title, pattern in [(10, "Pressure to act quickly", URGENT),
                                   (10, "Asks for account or payment details", ASKS),
                                   (15, "Offers a prize or money", PRIZES)]:
        phrases = [" ".join(m[0].lower().split()) for m in pattern.finditer(text)]
        if phrases:
            found.append(Finding(points, "Wording", title, "Found: " + few(phrases) + "."))
    if SPACED.search(text):
        found.append(Finding(20, "Wording", "Words are spaced out to hide them",
                             "Letters are s p a c e d  o u t so that filters cannot read the words."))
    if FILLER.search(text):
        found.append(Finding(20, "Wording", "Contains random filler text",
                             "Long runs of random letters are added to fool spam filters."))
    if email.asks_password:
        found.append(Finding(30, "Wording", "Has a password box inside the email",
                             "Real companies never ask you to type a password into an email."))
    return found


def run_checks(email, brands):
    findings = (check_sender(email, brands) + check_links(email, brands)
                + check_attachments(email) + check_wording(email))
    return sorted(findings, key=lambda f: -f.points)
