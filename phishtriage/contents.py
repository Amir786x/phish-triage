"""Look inside attachments for signs of an attack. Files are only read as data, never opened or run."""
import io
import re
import zipfile
import zlib
from dataclasses import dataclass, field

try:
    import cv2
    import numpy
    cv2.utils.logging.setLogLevel(cv2.utils.logging.LOG_LEVEL_SILENT)  # broken pictures are expected
except (ImportError, AttributeError):  # QR codes are an optional extra: pip install opencv-python-headless
    cv2 = None

BIGGEST_PART = 5 * 1024 * 1024  # stops a "zip bomb", a tiny file that unpacks to fill the memory
MOST_PARTS = 300
OLD_OFFICE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
WEB_LINK = re.compile(rb"https?://[^\s<>\"'()\\\x00-\x1f\x7f-\xff]{4,2000}", re.I)
# Addresses that name a file format, not a place to visit.
FORMATS = (b"schemas.", b"www.w3.org", b"ns.adobe.com", b"purl.org", b"iptc.org", b"www.aiim.org", b"cipa.jp")
SMUGGLING = re.compile(rb"\batob\s*\(|\bnew\s+Blob\s*\(|msSaveOrOpenBlob|\beval\s*\(|\bunescape\s*\(|String\.fromCharCode|"
                       rb"window\.location(?:\.href)?\s*=|http-equiv\s*=\s*[\"']?refresh", re.I)


@dataclass
class Contents:
    links: list = field(default_factory=list)     # addresses found inside the file
    names: list = field(default_factory=list)     # files packed inside it
    warnings: list = field(default_factory=list)  # (points, title, detail)
    qr_links: list = field(default_factory=list)

    def warn(self, points, title, detail):
        if (points, title, detail) not in self.warnings:
            self.warnings.append((points, title, detail))


def look_inside(name, data):
    found = Contents()
    if data.startswith(b"PK\x03\x04"):
        read_zip(name, data, found)
    elif data[:1024].lstrip().startswith(b"%PDF"):
        read_pdf(name, data, found)
    elif data.startswith(OLD_OFFICE):
        # Names inside old Office files are stored with two bytes for each letter.
        if "_VBA_PROJECT".encode("utf-16-le") in data:
            found.warn(30, "Document contains macros", f"{name} has code inside it that can run when it is opened")
    elif re.search(rb"<\s*(?:html|script|form|body|svg|meta)\b", data[:20000], re.I):
        read_page(name, data, found)
    elif is_picture(data):
        found.qr_links += read_qr(data)
    found.links = list(dict.fromkeys(found.links))[:50]
    return found


def add_links(data, found):
    for link in WEB_LINK.findall(data):
        if not any(link.split(b"//", 1)[1].lower().startswith(start) for start in FORMATS):
            found.links.append(link.decode("ascii", "replace").rstrip(".,;:!?)]"))


def read_zip(name, data, found):
    """A .docx or .xlsx file is really a ZIP too, so this reads both."""
    try:
        box = zipfile.ZipFile(io.BytesIO(data))
        parts = box.infolist()
    except (zipfile.BadZipFile, ValueError, NotImplementedError, OSError):
        found.warn(10, "Attachment is damaged or unusual", f"{name} could not be read")
        return
    office = any(part.filename == "[Content_Types].xml" for part in parts)
    if not office:
        found.names = [part.filename for part in parts if not part.is_dir()][:MOST_PARTS]
        if any(part.flag_bits & 1 for part in parts):
            found.warn(25, "Attachment is locked with a password",
                       f"{name} is encrypted, which stops virus scanners from looking inside")
        for part in parts[:MOST_PARTS]:
            if not part.is_dir() and part.filename.lower().endswith((".html", ".htm", ".svg", ".pdf", ".docx", ".xlsx")):
                inside = unpack(box, part)
                if inside and not inside.startswith(b"PK"):
                    more = look_inside(f"{name} > {part.filename}", inside)
                    found.links += more.links
                    found.warnings += more.warnings
        return
    for part in parts[:MOST_PARTS]:
        path = part.filename.lower()
        if path.endswith("vbaproject.bin"):
            found.warn(30, "Document contains macros", f"{name} has code inside it that can run when it is opened")
        elif "/embeddings/" in path and path.endswith((".bin", ".exe")):
            found.warn(15, "Document has a file hidden inside", f"{name} contains {part.filename}")
        elif path.endswith((".rels", "document.xml", "sharedstrings.xml", "slide1.xml")):
            text = unpack(box, part)
            for target in re.findall(rb'<Relationship\b[^>]*TargetMode="External"[^>]*>', text):
                add_links(re.sub(rb'\bType="[^"]*"', b"", target), found)
                if re.search(rb"/(?:attachedTemplate|oleObject|frame)\"", target):
                    found.warn(40, "Document fetches code from the internet",
                               f"{name} loads part of itself from another address when it is opened")
            if re.search(rb"<w:instrText[^>]*>[^<]*\bDDE(?:AUTO)?\b", text):
                found.warn(40, "Document can start a program", f"{name} uses DDE, an old feature that can run commands")
            if not path.endswith(".rels"):
                add_links(text, found)


def unpack(box, part):
    if part.file_size > BIGGEST_PART or part.flag_bits & 1:
        return b""
    try:
        with box.open(part) as file:
            return file.read(BIGGEST_PART)
    except (zipfile.BadZipFile, zlib.error, NotImplementedError, RuntimeError, EOFError, OSError):
        return b""


def read_pdf(name, data, found):
    """PDFs keep most of their text in squashed blocks, so those are unpacked first."""
    texts, left = [data], BIGGEST_PART
    for match in list(re.finditer(rb"stream\r?\n", data))[:2000]:
        if left <= 0:
            break
        try:
            text = zlib.decompressobj().decompress(data[match.end():], min(left, 1024 * 1024))
        except zlib.error:
            continue
        left -= len(text)
        texts.append(text)
    everything = b"\n".join(texts)
    # Names can be disguised by writing letters as #4a, so those are turned back first.
    plain = re.sub(rb"#([0-9a-fA-F]{2})", lambda m: bytes([int(m[1], 16)]), everything)
    if re.search(rb"/(?:JavaScript|JS)\b", plain):
        found.warn(20, "PDF contains code", f"{name} has JavaScript in it, which ordinary PDFs rarely need")
    if re.search(rb"/Launch\b", plain):
        found.warn(40, "PDF can start a program", f"{name} tries to launch something when it is opened")
    if re.search(rb"/EmbeddedFile\b", plain):
        found.warn(10, "PDF has a file hidden inside", f"{name} has another file attached to it")
    if re.search(rb"/Encrypt\b", data):
        found.warn(10, "PDF is encrypted", f"{name} could not be fully checked")
    for link in re.findall(rb"/URI\s*\(((?:[^()\\]|\\.)*)\)", plain):
        add_links(link.replace(b"\\", b""), found)


def read_page(name, data, found):
    if re.search(rb"type\s*=\s*[\"']?password", data, re.I):
        found.warn(40, "Attachment is a fake login page", f"{name} has a password box in it")
    if SMUGGLING.search(data):
        found.warn(30, "Attachment is a web page that hides what it does",
                   f"{name} builds or redirects to something else when it is opened")
    add_links(data, found)


def is_picture(data):
    return data.startswith((b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"BM")) or data[8:12] == b"WEBP"


def qr_ready():
    return cv2 is not None


def read_qr(data):
    """Return the web addresses in any QR codes. They are used to get past checks that only read text."""
    if cv2 is None or len(data) > BIGGEST_PART or not is_picture(data) or data.startswith(b"GIF"):
        return []
    try:
        picture = cv2.imdecode(numpy.frombuffer(data, numpy.uint8), cv2.IMREAD_REDUCED_GRAYSCALE_2
                               if len(data) > 1024 * 1024 else cv2.IMREAD_GRAYSCALE)
        if picture is None or min(picture.shape) < 20 or max(picture.shape) > 6000:
            return []
        picture = cv2.copyMakeBorder(picture, 20, 20, 20, 20, cv2.BORDER_CONSTANT, value=255)
        if max(picture.shape) < 500:  # small codes are easier to read when enlarged
            picture = cv2.resize(picture, None, fx=3, fy=3, interpolation=cv2.INTER_NEAREST)
        texts = cv2.QRCodeDetector().detectAndDecodeMulti(picture)[1]
    except cv2.error:
        return []
    links = [text.strip() for text in texts or [] if text]
    return [link if "://" in link else "http://" + link for link in links
            if re.match(r"(?:https?://|(?:[\w-]+\.)+[a-z]{2,}(?:/|$))", link, re.I)]
