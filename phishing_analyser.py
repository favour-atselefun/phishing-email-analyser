#!/usr/bin/env python3
"""Phishing email analyser - header and URL checks for triage.

Portfolio project by Favour Gbubemi Atselefun. Sample emails are fictional.
Reads a raw .eml file and scores common phishing indicators:
  - SPF/DKIM/DMARC authentication results in headers
  - From vs Reply-To / Return-Path domain mismatch
  - Display-name spoofing (brand name, unrelated domain)
  - Lookalike domains (edit distance to known brands, digit swaps)
  - URL tricks: IP-address hosts, @ in URL, punycode, URL shorteners,
    brand name in subdomain of unrelated domain
  - Urgency / credential-harvesting language
Outputs a risk score, verdict and the evidence behind it.
"""
import argparse, json, re, sys
from email import policy
from email.parser import BytesParser
from urllib.parse import urlparse

BRANDS = {"microsoft": "microsoft.com", "paypal": "paypal.com", "amazon": "amazon.co.uk",
          "apple": "apple.com", "hmrc": "gov.uk", "netflix": "netflix.com",
          "barclays": "barclays.co.uk", "lloyds": "lloydsbank.com"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly"}
URGENCY = ["urgent", "immediately", "verify your account", "account suspended",
           "confirm your password", "unusual activity", "act now", "expires today",
           "final notice", "login to secure"]

def domain(addr):
    m = re.search(r"@([\w.-]+)", addr or "")
    return m.group(1).lower().strip(">.") if m else ""

def edit_distance(a, b):
    dp = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        prev, dp[0] = dp[0], i
        for j, cb in enumerate(b, 1):
            cur = dp[j]
            dp[j] = min(dp[j] + 1, dp[j-1] + 1, prev + (ca != cb))
            prev = cur
    return dp[-1]

def analyse(path):
    with open(path, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)
    findings, score = [], 0
    def flag(points, text):
        nonlocal score; score += points; findings.append(f"(+{points}) {text}")
    frm, reply, ret = str(msg["From"] or ""), str(msg["Reply-To"] or ""), str(msg["Return-Path"] or "")
    from_dom = domain(frm)
    auth = str(msg["Authentication-Results"] or "").lower()
    for mech in ("spf", "dkim", "dmarc"):
        if f"{mech}=fail" in auth: flag(25, f"{mech.upper()} authentication failed")
        elif f"{mech}=pass" in auth: findings.append(f"(0) {mech.upper()} passed")
        else: flag(5, f"No {mech.upper()} result in headers")
    if reply and domain(reply) != from_dom:
        flag(20, f"Reply-To domain ({domain(reply)}) differs from From domain ({from_dom})")
    if ret and domain(ret) != from_dom:
        flag(10, f"Return-Path domain ({domain(ret)}) differs from From domain ({from_dom})")
    display = frm.split("<")[0].lower()
    for brand, real in BRANDS.items():
        if brand in display and not from_dom.endswith(real):
            flag(25, f"Display name claims '{brand}' but sender domain is {from_dom}")
        core = from_dom.split(".")[0]
        if from_dom and not from_dom.endswith(real) and 0 < edit_distance(core, brand) <= 2:
            flag(25, f"Sender domain {from_dom} looks like a lookalike of {real}")
    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                body += part.get_payload(decode=True).decode("utf-8", "ignore")
    else:
        payload = msg.get_payload(decode=True)
        body = payload.decode("utf-8", "ignore") if payload else str(msg.get_payload())
    for url in re.findall(r"https?://[^\s\"'<>]+", body):
        host = urlparse(url).hostname or ""
        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host): flag(25, f"URL uses raw IP address: {url}")
        if "@" in url.split("://", 1)[1].split("/")[0]: flag(20, f"URL hides real host behind @: {url}")
        if host.startswith("xn--") or ".xn--" in host: flag(20, f"Punycode domain in URL: {host}")
        if host in SHORTENERS: flag(10, f"Shortened URL hides destination: {url}")
        for brand, real in BRANDS.items():
            if brand in host and not host.endswith(real):
                flag(25, f"URL mentions '{brand}' but host is {host}")
    hits = [w for w in URGENCY if w in (str(msg["Subject"] or "") + body).lower()]
    if hits: flag(min(20, 5 * len(hits)), f"Urgency/credential language: {', '.join(hits)}")
    score = min(score, 100)
    verdict = "LIKELY PHISHING" if score >= 50 else "SUSPICIOUS - verify before acting" if score >= 25 else "No strong phishing indicators"
    return {"from": frm, "subject": str(msg["Subject"] or ""), "score": score,
            "verdict": verdict, "findings": findings}

def main(argv=None):
    p = argparse.ArgumentParser(description="Analyse a .eml file for phishing indicators.")
    p.add_argument("emlfile"); p.add_argument("--json", action="store_true")
    a = p.parse_args(argv); r = analyse(a.emlfile)
    if a.json: print(json.dumps(r, indent=2)); return 0
    print(f"From: {r['from']}\nSubject: {r['subject']}\nRisk score: {r['score']}/100 - {r['verdict']}\n")
    for f in r["findings"]: print(" ", f)
    return 0

if __name__ == "__main__":
    sys.exit(main())
