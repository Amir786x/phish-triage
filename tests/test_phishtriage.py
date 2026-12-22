"""Run with: python -m unittest -v"""
import http.client
import json
import threading
import unittest

import app
from phishtriage.contents import qr_ready
from phishtriage.domains import imitates, main_domain, one_edit_apart
from phishtriage.parser import parse_email
from phishtriage.report import analyse, defang

CONFIG = {"high_risk_score": 60, "suspicious_score": 25, "protected_brands": {
    "PayPal": ["paypal.com", "paypal.co.uk"], "Microsoft": ["microsoft.com"]}}


def make(body="Hello", headers="", sender="Sam <sam@friend.example>", kind="text/plain"):
    return (f"From: {sender}\n{headers}Subject: Test\nContent-Type: {kind}; charset=utf-8\n\n{body}").encode()


def titles(raw):
    return " | ".join(f["title"] for f in analyse(raw, CONFIG)["findings"])


def with_file(name, content="hello"):
    return (f"From: a@b.example\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=X\n\n"
            f"--X\nContent-Type: application/octet-stream\n"
            f'Content-Disposition: attachment; filename="{name}"\n\n{content}\n--X--\n').encode()


class DomainTests(unittest.TestCase):
    def test_main_domain(self):
        self.assertEqual(main_domain("a.b.shop.co.uk"), "shop.co.uk")
        self.assertEqual(main_domain("mail.shop.com"), "shop.com")

    def test_copies_are_spotted(self):
        for host in ["paypa1.com", "paypall.com", "payapl.com", "paypal-login.net",
                     "paypal.com.evil.example", "rnicrosoft.com", "xn--pypal-4ve.com"]:
            with self.subTest(host):
                self.assertTrue(imitates(host, CONFIG["protected_brands"]))

    def test_real_and_unrelated_domains_are_not(self):
        for host in ["paypal.com", "www.paypal.co.uk", "friend.example", "papal.example.org", "notpaypal.com", "192.0.2.1"]:
            with self.subTest(host):
                self.assertIsNone(imitates(host, CONFIG["protected_brands"]))

    def test_one_edit(self):
        self.assertTrue(one_edit_apart("paypal", "payapl"))
        self.assertFalse(one_edit_apart("paypal", "paypal"))
        self.assertFalse(one_edit_apart("paypal", "people"))


class CheckTests(unittest.TestCase):
    def test_ordinary_email_scores_zero(self):
        self.assertEqual(analyse(make("Lunch at 1? https://friend.example/menu"), CONFIG)["score"], 0)

    def test_failed_sender_checks(self):
        raw = make(headers="Authentication-Results: mx; spf=fail; dkim=fail; dmarc=fail\n")
        self.assertEqual(analyse(raw, CONFIG)["score"], 55)

    def test_only_the_top_result_is_trusted(self):
        raw = make(headers="Authentication-Results: mx; dmarc=fail\n"
                           "Authentication-Results: fake; dmarc=pass\n")
        self.assertIn("DMARC check failed", titles(raw))

    def test_sender_tricks(self):
        self.assertIn("Name says PayPal", titles(make(sender="PayPal Support <x@random.example>")))
        self.assertIn("different address", titles(make(sender='"boss@work.example" <x@random.example>')))
        self.assertIn("Replies go somewhere else", titles(make(headers="Reply-To: x@other.example\n")))

    def test_link_tricks(self):
        for html, title in [
            ('<a href="http://bad.example/x">https://friend.example</a>', "hides the real address"),
            ('<a href="http://192.0.2.5/x">Open</a>', "bare IP"),
            ('<a href="http://friend.example@bad.example/">Open</a>', "uses @"),
            ('<a href="https://bit.ly/abc">Open</a>', "Shortened"),
            ('<a href="https://paypal.com.bad.example/">Open</a>', "imitates"),
        ]:
            with self.subTest(html):
                self.assertIn(title, titles(make(html, kind="text/html")))

    def test_matching_link_text_is_fine(self):
        html = '<a href="https://www.friend.example/a">friend.example</a>'
        self.assertEqual(titles(make(html, kind="text/html")), "")

    def test_attachment_tricks(self):
        for name, content, title in [
            ("run.exe", "x", "can run code"), ("bill.pdf.js", "x", "hides its real type"),
            ("sheet.xlsm", "x", "macros"), ("login.html", "x", "web page"),
            ("photo.png", "not a png", "do not match"), ("notes.txt", "MZ", "can run code"),
        ]:
            with self.subTest(name):
                self.assertIn(title, titles(with_file(name, content)))

    def test_normal_attachment_is_fine(self):
        self.assertEqual(titles(with_file("report.v2.pdf", "%PDF-1.7")), "")

    def test_wording(self):
        found = titles(make("Act now and confirm your password"))
        self.assertIn("Pressure", found)
        self.assertIn("Asks for account", found)


class SafetyTests(unittest.TestCase):
    def test_links_are_made_unclickable(self):
        self.assertEqual(defang("https://bad.example/a"), "hxxps://bad[.]example/a")

    def test_broken_emails_do_not_crash(self):
        for raw in [b"", b"\x00\xff\xfe", b"From: <<>>\nSubject: =?bad?Q?x?=\n\nhi",
                    make('<a href="http://[bad/">x</a>', kind="text/html"),
                    b"Content-Type: text/plain; charset=nonsense\n\nhi",
                    b"Content-Type: multipart/mixed\n\nno boundary"]:
            with self.subTest(raw):
                self.assertIn("verdict", analyse(raw, CONFIG))

    def test_encoded_names_are_read(self):
        email = parse_email(make(sender="=?utf-8?B?UGF5UGFs?= <x@random.example>"))
        self.assertEqual(email.from_name, "PayPal")


class SampleTests(unittest.TestCase):
    def test_sample_verdicts(self):
        expected = {"fake-bank-alert": "High risk", "fake-invoice": "High risk",
                    "normal-delivery": "Low risk"}
        if qr_ready():
            expected["fake-parcel-qr"] = "High risk"
        found = {name: analyse(path.read_bytes(), app.load_config())["verdict"]
                 for name, path in app.SAMPLES.items() if name in expected}
        self.assertEqual(found, expected)


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.server = app.Server(("127.0.0.1", 0), app.Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def ask(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        connection.request(method, path, body, headers or {})
        response = connection.getresponse()
        data = response.read()
        connection.close()
        return response.status, data

    def test_page_and_analysis(self):
        self.assertEqual(self.ask("GET", "/")[0], 200)
        status, data = self.ask("POST", "/api/analyse", make(), {"X-Phish-Triage": "1"})
        self.assertEqual((status, json.loads(data)["verdict"]), (200, "Low risk"))

    def test_other_websites_are_refused(self):
        self.assertEqual(self.ask("POST", "/api/analyse", make())[0], 403)
        self.assertEqual(self.ask("GET", "/", headers={"Host": "evil.example"})[0], 403)

    def test_other_files_cannot_be_read(self):
        for path in ["/api/samples/../config", "/../app.py", "/config.json"]:
            self.assertEqual(self.ask("GET", path)[0], 404)

    def test_lookups_need_the_header_and_good_data(self):
        self.assertEqual(self.ask("POST", "/api/lookup", b"{}")[0], 403)
        for body in [b"{}", b"nonsense", b"[]", b'{"domains": 5, "hashes": []}']:
            self.assertEqual(self.ask("POST", "/api/lookup", body, {"X-Phish-Triage": "1"})[0], 400)

    def test_huge_uploads_are_refused(self):
        headers = {"X-Phish-Triage": "1", "Content-Length": str(app.MAX_SIZE + 1)}
        self.assertEqual(self.ask("POST", "/api/analyse", b"", headers)[0], 413)


if __name__ == "__main__":
    unittest.main()
