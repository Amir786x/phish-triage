"""Step 3: turn the findings into a score, a verdict and a report."""
from dataclasses import asdict

from phishtriage.checks import run_checks
from phishtriage.domains import domain_of, host_of
from phishtriage.parser import parse_email

NEXT_STEPS = {
    "High risk": [
        "Do not click the links or open the attachments.",
        "Block the sender and the domains listed below.",
        "Search for the same email in other mailboxes and remove it.",
        "If anyone clicked or replied, reset their password and end their sessions.",
    ],
    "Suspicious": [
        "Do not click anything yet.",
        "Contact the sender using details you already trust, not the ones in the email.",
        "Look up the domains and file hashes below in a threat intelligence tool.",
    ],
    "Low risk": [
        "No strong warning signs were found, but this does not prove the email is safe.",
        "If you were not expecting it, check with the sender another way.",
    ],
}


def defang(value):
    """Make an address unclickable, so it is safe to paste into a ticket."""
    if value.lower().startswith("http"):
        value = "hxxp" + value[4:]
    return value.replace(".", "[.]")


def analyse(raw, config):
    email = parse_email(raw)
    findings = run_checks(email, config["protected_brands"])
    score = min(100, sum(f.points for f in findings))
    if score >= config["high_risk_score"]:
        verdict = "High risk"
    elif score >= config["suspicious_score"]:
        verdict = "Suspicious"
    else:
        verdict = "Low risk"

    techniques = []
    if verdict != "Low risk":
        if email.attachments:
            techniques.append("T1566.001 Spearphishing Attachment")
        if email.links:
            techniques.append("T1566.002 Spearphishing Link")

    domains = [domain_of(email.from_address), domain_of(email.reply_to)]
    domains += [host_of(link.url) for link in email.links]
    result = {
        "verdict": verdict,
        "score": score,
        "subject": email.subject or "(no subject)",
        "date": email.date or "(no date)",
        "from_name": email.from_name,
        "from_address": email.from_address or "(missing)",
        "reply_to": email.reply_to,
        "auth": {name: email.auth.get(name, "not recorded") for name in ("spf", "dkim", "dmarc")},
        "findings": [asdict(f) for f in findings],
        "links": [{"text": link.text, "url": defang(link.url)} for link in email.links],
        "attachments": [{"name": f.name, "size": f.size, "sha256": f.sha256}
                        for f in email.attachments],
        "domains": [defang(d) for d in dict.fromkeys(domains) if d],
        "techniques": techniques,
        "next_steps": NEXT_STEPS[verdict],
    }
    result["report"] = as_text(result)
    return result


def as_text(r):
    lines = [
        "PHISHING TRIAGE REPORT",
        f"Verdict:  {r['verdict']} ({r['score']}/100)",
        f"Subject:  {r['subject']}",
        f"From:     {r['from_name']} <{defang(r['from_address'])}>",
        f"Reply-To: {defang(r['reply_to']) or 'same as sender'}",
        f"Date:     {r['date']}",
        "Checks:   " + ", ".join(f"{k.upper()} {v}" for k, v in r["auth"].items()),
        "", "FINDINGS",
    ]
    lines += [f"+{f['points']:<3} {f['title']}: {f['detail']}" for f in r["findings"]] or ["None"]
    lines += ["", "INDICATORS"]
    lines += [f"Domain: {d}" for d in r["domains"]]
    lines += [f"URL:    {link['url']}" for link in r["links"]]
    lines += [f"SHA256: {a['sha256']} ({a['name']})" for a in r["attachments"]]
    if r["techniques"]:
        lines += ["", "MITRE ATT&CK", *r["techniques"]]
    lines += ["", "NEXT STEPS", *[f"- {step}" for step in r["next_steps"]]]
    # Emails are untrusted, so remove control characters.
    return "\n".join("".join(c if c.isprintable() else "?" for c in line) for line in lines)
