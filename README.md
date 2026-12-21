# Phishing Email Analyser

A Python tool I built to practise email triage. Give it a raw `.eml` file and it checks the headers and links, then gives a risk score with the evidence behind it — the same checks I'd work through before escalating a suspicious email.

> Both sample emails are fictional and use `.example` domains. Nothing here is a real message.

## What it checks

- **Authentication** — SPF, DKIM and DMARC results in the headers
- **Sender mismatch** — From vs Reply-To vs Return-Path domains
- **Display-name spoofing** — a brand name sent from an unrelated domain
- **Lookalike domains** — edit-distance comparison against known brands (e.g. `micros0ft`)
- **URL tricks** — raw IP hosts, `@` hiding the real host, punycode, shorteners, brand names in unrelated hosts
- **Language** — urgency and credential-harvesting phrases

## Run it

```bash
python3 phishing_analyser.py sample_data/phish.eml
python3 phishing_analyser.py sample_data/legit.eml --json
```

Example output:

```
Risk score: 100/100 - LIKELY PHISHING
  (+25) SPF authentication failed
  (+25) Display name claims 'microsoft' but sender domain is micros0ft-verify.example
  (+25) URL uses raw IP address: https://microsoft.com@203.0.113.99/login
```

## Tests

```bash
python3 -m pytest tests/
```

## Skills this shows

Python (`email`, `re`, `urllib`), email security fundamentals (SPF/DKIM/DMARC), phishing triage, and explaining findings clearly enough for a non-technical user or an escalation note.

## Next steps I'd add

Attachment hashing, checking domains against threat-intel feeds, and a report format that drops straight into an incident ticket.
