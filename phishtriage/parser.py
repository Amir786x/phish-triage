"""Step 1: pull the useful parts out of an email. Nothing is opened or run."""
import hashlib
import re
from dataclasses import dataclass, field
from email import message_from_bytes
from email.header import decode_header, make_header
from email.utils import parseaddr
from html.parser import HTMLParser

URL = re.compile(r"https?://[^\s<>\"']+", re.I)
AUTH = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)


@dataclass
class Link:
    url: str
    text: str = ""


@dataclass
class Attachment:
    name: str
    size: int
    sha256: str
    start: bytes  # the first few bytes, which show the real file type


@dataclass
class Email:
    subject: str = ""
    date: str = ""
    from_name: str = ""
    from_address: str = ""
    reply_to: str = ""
    auth: dict = field(default_factory=dict)
    text: str = ""
    links: list = field(default_factory=list)
    attachments: list = field(default_factory=list)


class PageReader(HTMLParser):
    """Collects the links and visible text from an HTML email."""

    def __init__(self):
        super().__init__()
        self.links, self.text = [], []
        self.current = None
        self.hidden = 0

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("script", "style"):
            self.hidden += 1
        elif tag in ("a", "area") and attrs.get("href"):
            self.current = Link(attrs["href"].strip())
            self.links.append(self.current)
        elif tag == "form" and attrs.get("action"):
            self.links.append(Link(attrs["action"].strip(), "(form)"))

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self.hidden:
            self.hidden -= 1
        elif tag == "a":
            self.current = None

    def handle_data(self, data):
        if self.hidden:
            return
        self.text.append(data)
        if self.current:
            self.current.text += data


def decode(value):
    """Turn an encoded header such as =?utf-8?B?...?= into normal text."""
    if value is None:
        return ""
    try:
        text = str(make_header(decode_header(str(value))))
    except (ValueError, LookupError):
        text = str(value)
    return " ".join(text.split())


def read_address(value):
    """Return (name, address) from a header like: Bank <help@bank.example>"""
    raw = str(value or "")
    name, address = parseaddr(raw)
    if "@" not in address:
        found = re.search(r"<([^<>\s]+@[^<>\s]+)>", raw)
        address = found[1] if found else ""
        name = raw.split("<")[0]
    return decode(name).strip('" '), address.lower()


def read_auth(message):
    """Read the SPF, DKIM and DMARC results.

    Only the top header is used. The receiving server adds its own at the top,
    while an attacker can put fake ones lower down.
    """
    results = {}
    headers = message.get_all("Authentication-Results") or []
    if headers:
        for name, result in AUTH.findall(str(headers[0])):
            name, result = name.lower(), result.lower()
            if results.get(name) != "pass":
                results[name] = result
    elif message.get("Received-SPF"):
        results["spf"] = str(message["Received-SPF"]).split()[0].lower()
    return results


def part_text(part, data):
    try:
        return data.decode(part.get_content_charset() or "utf-8", "replace")
    except LookupError:
        return data.decode("utf-8", "replace")


def parse_email(raw):
    message = message_from_bytes(raw)
    from_name, from_address = read_address(message["From"])
    email = Email(
        subject=decode(message["Subject"]),
        date=decode(message["Date"]),
        from_name=from_name,
        from_address=from_address,
        reply_to=read_address(message["Reply-To"])[1],
        auth=read_auth(message),
    )

    links = []
    for part in message.walk():
        if part.is_multipart():
            continue
        data = part.get_payload(decode=True) or b""
        name = decode(part.get_filename())
        if name or part.get_content_disposition() == "attachment":
            email.attachments.append(Attachment(
                name or "(no name)", len(data), hashlib.sha256(data).hexdigest(), data[:8]))
        elif part.get_content_type() == "text/html":
            reader = PageReader()
            reader.feed(part_text(part, data))
            reader.close()
            links = reader.links + links
            email.text += " ".join(reader.text) + "\n"
        elif part.get_content_type() == "text/plain":
            text = part_text(part, data)
            links += [Link(url.rstrip(".,;:!?)]")) for url in URL.findall(text)]
            email.text += text + "\n"

    seen = set()
    for link in links:
        link.text = " ".join(link.text.split())
        if link.url.lower().startswith(("http://", "https://", "//")) \
                and (link.url, link.text) not in seen \
                and not (not link.text and any(link.url == url for url, _ in seen)):
            seen.add((link.url, link.text))
            email.links.append(link)
    return email
