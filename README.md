# phish-triage

[![Tests](https://github.com/Amir786x/phish-triage/actions/workflows/tests.yml/badge.svg)](https://github.com/Amir786x/phish-triage/actions/workflows/tests.yml)

A phishing email checker that runs on your own computer. Drop in a suspicious email and it gives a risk score, explains why, and writes a report ready for a ticket.

It never opens links or attachments, and it sends nothing over the internet. It uses only Python's standard library, so there is nothing extra to install.

![A fake bank email scored as high risk, with the reasons](docs/high-risk.png)

## Run it

You need Python 3.10 or newer.

```
python app.py
```

The page opens in your browser. Try one of the made-up examples, or drop in your own `.eml` file.

To print a report without the web page:

```
python app.py samples/fake-bank-alert.eml
```

## What it checks

| Area | Examples |
|---|---|
| Sender | SPF, DKIM and DMARC failures, copied brand names, look-alike domains, a different reply address |
| Links | Text that hides the real address, bare IP addresses, shortened links, look-alike characters |
| Attachments | Programs, macros, double endings such as `invoice.pdf.exe`, contents that do not match the name |
| Wording | Pressure to act quickly, requests for passwords or payment details |

Each finding adds points. A score of 25 or more is Suspicious and 60 or more is High risk. You can change these limits, and the list of protected brands, in `config.json`.

Risky emails are linked to MITRE ATT&CK techniques T1566.001 and T1566.002.

## How it works

1. `phishtriage/parser.py` reads the sender, links, attachments and text.
2. `phishtriage/checks.py` runs the checks, using `phishtriage/domains.py` to compare domains.
3. `phishtriage/report.py` adds up the score and writes the report.
4. `app.py` runs the local web page in `web/`.

## Keeping the tool itself safe

Emails are untrusted, so the app is built to handle hostile ones:

- Email text is always shown as plain text and a Content Security Policy blocks other scripts.
- Only this computer can connect, and requests from other websites are refused.
- Links are rewritten as `hxxp` and `[.]` in reports so nobody clicks them by accident.

## Tests

```
python -m unittest -v
```

## Limits

- Low risk does not mean safe. A careful attacker using a hacked real account can score low.
- The points are a judgement call, not taken from real attack data.
- It trusts the top `Authentication-Results` header, so use the original email from your own mailbox, not a forwarded copy.
- It does not look up domains or files in online threat databases.

## Sample data

The emails in `samples/` are made up. They use invented companies and `.example` addresses, which can never be real websites.
