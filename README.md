# phish-triage

[![Tests](https://github.com/Amir786x/phish-triage/actions/workflows/tests.yml/badge.svg)](https://github.com/Amir786x/phish-triage/actions/workflows/tests.yml)

A phishing email checker that runs on your own computer. Drop in a suspicious email and it gives a risk score, explains why, and writes a report ready for a ticket.

It never opens links or runs attachments, and the email never leaves your computer.

![A fake bank email scored as high risk, with the reasons](docs/high-risk.png)

## How well it works

I tested it on real phishing emails from the public [Phishing Pot](https://github.com/rf-peixoto/phishing_pot) collection, and on normal emails from the SpamAssassin collection.

| | Phishing flagged | Normal emails wrongly flagged |
|---|---|---|
| Version 1 | 26% (643 of 2,500) | 0.8% (17 of 2,075) |
| Version 2 | **75%** (1,884 of 2,500) | **1.3%** (27 of 2,075) |

Version 1 looked perfect on my own made-up samples, and then missed most real phishing. Finding that out is why version 2 exists. To keep the test fair, I improved it using the older half of the phishing emails and scored both versions on 2,500 from the newer half.

Two things to know about these numbers: the normal emails are from 2002, so modern ones may be flagged more often, and the phishing collection also includes scams such as fake prizes.

## Run it

You need Python 3.10 or newer.

```
python app.py
```

The page opens in your browser. Try one of the made-up examples, or drop in your own `.eml` file. To print a report without the web page:

```
python app.py samples/fake-bank-alert.eml
```

Reading QR codes needs one extra package. Everything else works without it:

```
pip install -r requirements.txt
```

## What it checks

| Area | Examples |
|---|---|
| Sender | SPF, DKIM and DMARC failures, copied brand names, look-alike domains, throwaway and impossible addresses |
| Links | Text that hides the real address, free hosting, shortened links, links wrapped by Microsoft Safe Links |
| QR codes | Links hidden in pictures, to get past checks that only read text |
| Attachments | Programs, even inside zip files. Macros, password-locked zips, fake login pages, and PDFs or Office files that run code or fetch it |
| Wording | Pressure, requests for passwords or payment, prizes, in five languages |

Each finding adds points. A score of 25 or more is Suspicious and 60 or more is High risk. You can change these limits, and the list of protected brands, in `config.json`.

## Look things up online

The **Look up** button is the only part that uses the internet, and only when you click it. It sends domain names and file fingerprints, never the email or its attachments.

- **Domain age**, from the official registration records. Most scam domains are only days old.
- **VirusTotal**, if you save your own free key in a file called `virustotal-key.txt`. Git ignores this file, so the key is never uploaded.

## How it works

1. `phishtriage/parser.py` reads the sender, links, attachments and text.
2. `phishtriage/contents.py` looks inside attachments and reads QR codes.
3. `phishtriage/checks.py` runs the checks, using `phishtriage/domains.py` to compare domains.
4. `phishtriage/report.py` adds up the score and writes the report.
5. `app.py` runs the local web page in `web/`, and `phishtriage/lookup.py` does the online lookups.

## Keeping the tool itself safe

Emails are untrusted, so the app is built to handle hostile ones:

- Email text is always shown as plain text and a Content Security Policy blocks other scripts.
- Attachments are only read as data. Size limits stop "zip bombs", tiny files that unpack to fill the memory.
- Only this computer can connect, and requests from other websites are refused.
- Links are rewritten as `hxxp` and `[.]` in reports so nobody clicks them by accident.

## Tests

```
python -m unittest -v
```

There are 38.

## Limits

- It misses about 1 in 4 real phishing emails, so low risk does not mean safe.
- A careful attacker using a hacked real account can score low.
- It trusts the top `Authentication-Results` header, so use the original email from your own mailbox, not a forwarded copy.
- It reads `.eml` files, not Outlook's `.msg` files.
- QR codes inside PDFs are not read.

## Sample data

The emails in `samples/` are made up. They use invented companies and `.example` addresses, which can never be real websites.
