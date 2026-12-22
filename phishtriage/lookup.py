"""Look up domains and files online. This only happens when the user clicks the button.

Only domain names and file fingerprints are sent. The email and its attachments never are.
"""
import json
import os
import re
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

DOMAIN = re.compile(r"(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}", re.I)
SHA256 = re.compile(r"[0-9a-f]{64}")
MOST = 4  # VirusTotal's free plan allows 4 lookups a minute
YOUNG_DAYS = 60
KEY_FILE = Path(__file__).resolve().parent.parent / "virustotal-key.txt"


def fetch(url, headers=None):
    """Return (status, data) from a website that replies with JSON."""
    request = urllib.request.Request(url, headers={"User-Agent": "phish-triage", "Accept": "application/json",
                                                   **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=12) as response:
            return response.status, json.loads(response.read(2_000_000))
    except urllib.error.HTTPError as error:
        return error.code, {}


def virustotal_key():
    key = os.environ.get("VIRUSTOTAL_KEY", "")
    if not key and KEY_FILE.exists():
        key = KEY_FILE.read_text(encoding="utf-8")
    return key.strip()


def domain_age(domain, get, now):
    """Ask RDAP, the official public record of who registered a domain and when."""
    status, data = get(f"https://rdap.org/domain/{domain}")
    if status == 404:
        return "unknown", "No registration record was found."
    if status != 200:
        return "unknown", f"The registry replied with error {status}."
    for event in data.get("events", []):
        if event.get("eventAction") == "registration":
            try:
                made = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
            except (KeyError, ValueError):
                break
            if made.tzinfo is None:
                made = made.replace(tzinfo=timezone.utc)
            days = (now - made).days
            shown = f"{made.day} {made:%b %Y}"
            if days < YOUNG_DAYS:
                return "bad", f"Registered {shown}, only {max(days, 0)} days ago. Most scam domains are new."
            return "ok", f"Registered {shown}."
    return "unknown", "The record does not say when it was registered."


def virustotal(kind, value, key, get):
    status, data = get(f"https://www.virustotal.com/api/v3/{kind}/{value}", {"x-apikey": key})
    if status == 404:
        return "unknown", "VirusTotal has never seen it. That does not make it safe."
    if status in (401, 403):
        return "unknown", "VirusTotal did not accept your key."
    if status == 429:
        return "unknown", "You have used up your free VirusTotal lookups for now."
    if status != 200:
        return "unknown", f"VirusTotal replied with error {status}."
    counts = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    bad = counts.get("malicious", 0) + counts.get("suspicious", 0)
    total = sum(counts.values())
    if bad:
        return "bad", f"{bad} of {total} security companies say it is dangerous."
    return "ok", f"None of {total} security companies say it is dangerous."


def look_up(domains, hashes, get=fetch, key=None, now=None):
    now = now or datetime.now(timezone.utc)
    key = virustotal_key() if key is None else key
    domains = [d.lower() for d in dict.fromkeys(domains) if isinstance(d, str) and DOMAIN.fullmatch(d)][:MOST]
    hashes = [h for h in dict.fromkeys(hashes) if isinstance(h, str) and SHA256.fullmatch(h)][:MOST]
    jobs = [(d, "Domain age", lambda d=d: domain_age(d, get, now)) for d in domains]
    if key:
        checks = [("files", h) for h in hashes] + [("domains", d) for d in domains]
        jobs += [(v, "VirusTotal", lambda k=k, v=v: virustotal(k, v, key, get)) for k, v in checks[:MOST]]
    results = []
    for value, source, job in jobs:
        try:
            verdict, detail = job()
        except (OSError, ValueError, AttributeError, TypeError):
            verdict, detail = "unknown", "It could not be checked. Are you online?"
        results.append({"value": value, "source": source, "verdict": verdict, "detail": detail})
    return {"results": results, "has_key": bool(key)}
