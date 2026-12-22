"""Tests for looking inside attachments, the newer checks and online lookups."""
import base64
import io
import unittest
import zipfile
import zlib
from datetime import datetime, timezone

from phishtriage.contents import look_inside, qr_ready, read_qr
from phishtriage.domains import looks_random, unwrap
from phishtriage.lookup import look_up
from phishtriage.report import analyse
from tests.test_phishtriage import CONFIG, make, titles

NOW = datetime(2026, 12, 22, tzinfo=timezone.utc)


def zipped(files):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as box:
        for name, text in files.items():
            box.writestr(name, text)
    return data.getvalue()


def office(**files):
    return zipped({"[Content_Types].xml": "<Types/>", **{k.replace("__", "/"): v for k, v in files.items()}})


def attach(name, data):
    return (b"From: a@b.example\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=X\n\n--X\n"
            b"Content-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n"
            b'Content-Disposition: attachment; filename="' + name.encode() + b'"\n\n' + base64.encodebytes(data) + b"\n--X--\n")


def warnings(name, data):
    return " | ".join(title for _, title, _ in look_inside(name, data).warnings)


class ContentsTests(unittest.TestCase):
    def test_programs_inside_zips_are_found(self):
        self.assertIn("can run code", titles(attach("photos.zip", zipped({"a/holiday.jpg.exe": "x"}))))
        self.assertNotIn("can run code", titles(attach("photos.zip", zipped({"a/holiday.jpg": "x"}))))

    def test_locked_zips_are_found(self):
        data = bytearray(zipped({"a.txt": "x"}))
        data[6] |= 1
        data[data.index(b"PK\x01\x02") + 8] |= 1
        self.assertIn("locked with a password", warnings("a.zip", bytes(data)))

    def test_office_tricks(self):
        self.assertIn("macros", warnings("a.docx", office(word__vbaProject_bin="x").replace(b"vbaProject_bin", b"vbaProject.bin")))
        remote = ('<Relationships><Relationship Type="http://x/attachedTemplate" Target="https://bad.example/t.dotm" '
                  'TargetMode="External"/></Relationships>')
        found = look_inside("a.docx", zipped({"[Content_Types].xml": "", "word/_rels/settings.xml.rels": remote}))
        self.assertEqual([w[1] for w in found.warnings], ["Document fetches code from the internet"])
        self.assertEqual(found.links, ["https://bad.example/t.dotm"])
        self.assertIn("start a program", warnings("a.docx", zipped({
            "[Content_Types].xml": "", "word/document.xml": "<w:instrText>DDEAUTO c:\\\\cmd.exe</w:instrText>"})))
        self.assertEqual(warnings("a.docx", zipped({"[Content_Types].xml": "", "word/document.xml": "<w:t>Hello</w:t>"})), "")
        self.assertIn("macros", warnings("a.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + "_VBA_PROJECT".encode("utf-16-le")))

    def test_pdf_links_and_code_are_found_even_when_squashed(self):
        hidden = zlib.compress(b"<< /S /URI /URI (https://bad.example/login) >> << /S /J#61vaScript >>")
        found = look_inside("a.pdf", b"%PDF-1.7\n1 0 obj << >>\nstream\n" + hidden + b"\nendstream")
        self.assertEqual(found.links, ["https://bad.example/login"])
        self.assertEqual([w[1] for w in found.warnings], ["PDF contains code"])
        self.assertEqual(warnings("a.pdf", b"%PDF-1.7\nnothing odd"), "")

    def test_fake_login_pages_are_found(self):
        page = b'<html><form action="https://bad.example/x"><input type=password></form><script>eval(atob("eA=="))</script>'
        self.assertEqual(warnings("invoice.html", page),
                         "Attachment is a fake login page | Attachment is a web page that hides what it does")

    def test_bombs_and_rubbish_do_not_crash(self):
        bomb = zipped({"[Content_Types].xml": "", "word/document.xml": b"\0" * 60_000_000})
        for data in [b"", b"PK\x03\x04", b"PK\x03\x04" + b"\xff" * 500, bomb, b"%PDF" + b"stream\n" * 5000, b"\x89PNG broken",
                     zipped({"a.zip": zipped({"b.txt": "x"})}), b"<html" * 10_000]:
            with self.subTest(size=len(data)):
                look_inside("a", data)
                self.assertIn("verdict", analyse(attach("a", data), CONFIG))


@unittest.skipUnless(qr_ready(), "opencv is not installed")
class QrTests(unittest.TestCase):
    def picture(self, text):
        import cv2
        code = cv2.resize(cv2.QRCodeEncoder.create().encode(text), None, fx=5, fy=5, interpolation=cv2.INTER_NEAREST)
        return cv2.imencode(".png", code)[1].tobytes()

    def test_codes_are_read(self):
        self.assertEqual(read_qr(self.picture("https://bad.example/pay")), ["https://bad.example/pay"])
        self.assertEqual(read_qr(self.picture("just some words")), [])
        self.assertIn("QR code", titles(attach("code.png", self.picture("https://bad.example/pay"))))


class NewCheckTests(unittest.TestCase):
    def test_throwaway_and_impossible_senders(self):
        self.assertIn("throwaway", titles(make(sender="Shop <a@xyz.onmicrosoft.com>")))
        self.assertIn("not real", titles(make(sender="Bank <noreply@bank>")))
        self.assertIn("not real", titles(make(sender="Shop <a@shop,com>")))
        self.assertIn("computer-made", titles(make(sender="Shop <a@x7k2m9qp4z.example>")))

    def test_ordinary_names_do_not_look_random(self):
        for name in ["northumberland", "student2026", "accounts", "matchstick", "sam.jones1998", "parcelhop-delivery"]:
            self.assertFalse(looks_random(name), name)
        for name in ["li2s1itd9x", "xkqzvbnrtw", "a1b2c3d4e5"]:
            self.assertTrue(looks_random(name), name)

    def test_wrapped_links_are_unwrapped(self):
        safe = "https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fbad.example%2Fa%3Fb%3D1&data=05"
        self.assertEqual(unwrap(safe), "https://bad.example/a?b=1")
        self.assertEqual(unwrap("https://www.google.com/url?q=https://bad.example/"), "https://bad.example/")
        for plain in ["https://friend.example/?url=https://other.example", "https://www.google.com/search?q=cats", "http://[bad"]:
            self.assertEqual(unwrap(plain), plain)

    def test_links_and_wording(self):
        self.assertIn("free hosting", titles(make("https://login-abc.web.app/x")))
        self.assertIn("often used for scams", titles(make("https://prizes.icu/x")))
        self.assertIn("Offers a prize", titles(make("Congratulations, you have won")))
        self.assertIn("Offers a prize", titles(make("Herzlichen Gl\u00fcckwunsch!")))
        self.assertIn("spaced out", titles(make("C l i c k  h e r e  t o  w i n  n o w")))
        self.assertIn("password box", titles(make("<form><input type='password'></form>", kind="text/html")))

    def test_nothing_proves_who_sent_it(self):
        header = "Authentication-Results: mx; spf=none; dkim=none; dmarc=none\n"
        self.assertIn("Nothing proves", titles(make(headers=header)))
        self.assertNotIn("Nothing proves", titles(make(headers=header.replace("spf=none", "spf=pass"))))


class LookupTests(unittest.TestCase):
    def test_young_domains_are_bad(self):
        def get(url, headers=None):
            return 200, {"events": [{"eventAction": "registration", "eventDate": "2026-12-10T09:00:00Z"}]}
        result = look_up(["bad.example"], [], get, key="", now=NOW)["results"][0]
        self.assertEqual((result["verdict"], result["value"]), ("bad", "bad.example"))
        self.assertIn("only 11 days ago", result["detail"])

    def test_only_domains_and_fingerprints_can_be_sent(self):
        asked = []

        def get(url, headers=None):
            asked.append(url)
            return 404, {}
        look_up(["../../etc", "a b.example", "http://x.example", 5, "ok.example", "ok.example"], ["not a hash", "a" * 64, None],
                get, key="k", now=NOW)
        self.assertEqual(asked, ["https://rdap.org/domain/ok.example",
                                 "https://www.virustotal.com/api/v3/files/" + "a" * 64,
                                 "https://www.virustotal.com/api/v3/domains/ok.example"])

    def test_virustotal_is_only_asked_when_there_is_a_key(self):
        found = look_up([], ["a" * 64], lambda *a: self.fail("asked"), key="", now=NOW)
        self.assertEqual(found, {"results": [], "has_key": False})
        stats = {"data": {"attributes": {"last_analysis_stats": {"malicious": 40, "harmless": 30}}}}
        result = look_up([], ["a" * 64], lambda *a: (200, stats), key="k", now=NOW)["results"][0]
        self.assertEqual((result["verdict"], result["detail"]), ("bad", "40 of 70 security companies say it is dangerous."))

    def test_problems_are_explained(self):
        def broken(*args):
            raise OSError("offline")
        for get in [broken, lambda *a: (500, {}), lambda *a: (429, {}), lambda *a: (200, []), lambda *a: (200, {"events": [{}]})]:
            for result in look_up(["a.example"], ["a" * 64], get, key="k", now=NOW)["results"]:
                self.assertIn(result["verdict"], ("unknown", "ok"))


if __name__ == "__main__":
    unittest.main()
