# Phishing Email Analyzer

A Python tool that automates phishing email triage -- the #1 daily task for
Tier-1 SOC analysts. Feed it a `.eml` file and it parses headers, checks
authentication, extracts IOCs, optionally enriches against threat intel APIs,
and outputs a triage verdict with a structured report.

---

## Highlights

- **Full .eml parsing** -- headers, authentication results, body (plain + HTML), attachments with SHA256 hashes
- **9 header analysis checks** -- SPF/DKIM/DMARC verification, reply-to mismatches, display name spoofing, dangerous attachments, urgency language detection
- **IOC extraction** -- URLs, domains, IPs, file hashes, link display/URL mismatches, URL shortener detection
- **Threat intel enrichment** (optional) -- VirusTotal, URLhaus, AbuseIPDB
- **Automated verdict** -- MALICIOUS / SUSPICIOUS / CLEAN with confidence level and reasons
- **Multi-format output** -- human-readable report, JSON (for SIEM), CSV (for ticketing)
- **49 unit tests** covering phishing detection, legitimate email handling, and false-positive suppression

---

## Architecture

```
.eml file
    |
    v
[parser.py]            Parse email structure
    |                  Headers, auth, body, attachments
    v
[header_analyzer.py]   Check for red flags
    |                  SPF/DKIM/DMARC, reply-to mismatch,
    |                  display name spoofing, dangerous attachments,
    |                  urgency language
    v
[ioc_extractor.py]     Extract IOCs
    |                  URLs, domains, IPs, file hashes,
    |                  link mismatches, URL shorteners
    v
[enricher.py]          Threat intel lookup (optional)
    |                  VirusTotal, URLhaus, AbuseIPDB
    v
[analyzer.py]          Calculate verdict + output report
                       MALICIOUS / SUSPICIOUS / CLEAN
```

---

## Detection Checks

| Check | What it catches | Severity |
|-------|----------------|----------|
| SPF Authentication | Sending server not authorized for sender domain | HIGH |
| DKIM Authentication | Email content tampered with or signature forged | HIGH |
| DMARC Authentication | Email violates sender domain's authentication policy | CRITICAL |
| Reply-To Mismatch | Reply-To goes to a different domain than From | HIGH |
| Return-Path Mismatch | Envelope sender differs from displayed sender | HIGH |
| Display Name Spoofing | Display name shows fake email to trick recipient | CRITICAL |
| Free Email Provider | "Corporate" email from gmail.com / yahoo.com | MEDIUM |
| Dangerous Attachment | .exe, .xlsm, .doc, .zip, .iso and other risky extensions | CRITICAL |
| Urgency Language | "Account suspended", "verify immediately", "within 24 hours" | HIGH / MEDIUM |

---

## Installation

```bash
git clone https://github.com/chefxx1/phishing-analyzer.git
cd phishing-analyzer
pip install -r requirements.txt
```

## Usage

```bash
# Analyze a phishing email
python analyzer.py samples/phishing_paypal.eml

# Analyze with threat intel enrichment
python analyzer.py samples/phishing_paypal.eml --enrich --vt-key YOUR_KEY

# JSON output for SIEM ingestion
python analyzer.py samples/phishing_paypal.eml -o json -f report.json

# CSV output for ticketing
python analyzer.py samples/phishing_paypal.eml -o csv -f findings.csv

# Full help
python analyzer.py --help
```

### Environment Variables (for enrichment)

```bash
export VT_API_KEY="your-virustotal-api-key"
export ABUSEIPDB_API_KEY="your-abuseipdb-api-key"
```

---

## Sample Output (phishing email)

```
======================================================================
  PHISHING EMAIL ANALYZER - Triage Report
======================================================================

  File     : phishing_paypal.eml
  From     : PayPal Security Team <security@paypal.com>
  Reply-To : paypal-verify@secure-paypa1.com
  To       : employee@company.com
  Subject  : Unauthorized transaction detected - Verify your account immediately

======================================================================
  [!!!] VERDICT: MALICIOUS (Confidence: HIGH)
======================================================================
    - 2 critical finding(s)
    - 5 high-severity finding(s)
    - 1 link display/URL mismatch(es)

----------------------------------------------------------------------
  HEADER ANALYSIS
----------------------------------------------------------------------
  [X] SPF Authentication (HIGH)
      SPF check FAILED -- the sending server is NOT authorized
  [X] DKIM Authentication (HIGH)
      DKIM check FAILED -- email content may have been tampered with
  [X] DMARC Authentication (CRITICAL)
      DMARC check FAILED -- very likely spoofed
  [X] Reply-To Mismatch (HIGH)
      Reply-To domain (secure-paypa1.com) differs from From domain (paypal.com)
  [X] Dangerous Attachment (CRITICAL)
      Attachment 'transaction_details.xlsm' has dangerous extension '.xlsm'
  [X] Urgency Language (HIGH)
      5 urgency phrases detected: account will be suspended, verify your
      account, unauthorized transaction, within 24 hours...

----------------------------------------------------------------------
  INDICATORS OF COMPROMISE (IOCs)
----------------------------------------------------------------------
  URLs: 2  |  Domains: 2  |  IPs: 1  |  Attachments: 1

  [!] LINK MISMATCHES:
    - Shows: www.paypal.com  ->  Goes to: secure-paypa1.com

======================================================================
  RECOMMENDED ACTIONS
======================================================================
  [!] ESCALATE IMMEDIATELY
      -> Block sender domain and any malicious URLs
      -> Search mailboxes for other recipients
      -> Isolate endpoints that clicked links
```

## Sample Output (legitimate email)

```
======================================================================
  [ OK] VERDICT: CLEAN (Confidence: HIGH)
======================================================================
    - No significant indicators detected

  [+] No immediate action required
      -> File as benign if reporter confirms the email was expected
```

---

## Verdict Logic

| Verdict | When | Analyst Action |
|---------|------|---------------|
| MALICIOUS | Any CRITICAL finding, or known malicious IOCs, or 2+ HIGH findings | Escalate immediately, block IOCs |
| SUSPICIOUS | 1 HIGH finding, or 3+ MEDIUM findings | Investigate further, verify with sender |
| CLEAN | No significant indicators | Log and close |

---

## Running the Tests

```bash
python -m pytest tests/ -v
```

**49 tests** covering:
- Email parsing (headers, auth, body, attachments)
- Phishing detection (all 9 checks trigger on malicious samples)
- False-positive suppression (legitimate emails produce zero HIGH/CRITICAL findings)
- Verdict accuracy (phishing = MALICIOUS, legitimate = CLEAN)

---

## Project Structure

```
phishing-analyzer/
|-- analyzer.py              # Main CLI + verdict logic + report formatting
|-- parser.py                # .eml file parser
|-- header_analyzer.py       # Header red flag checks (9 checks)
|-- ioc_extractor.py         # IOC extraction (URLs, IPs, hashes, link mismatches)
|-- enricher.py              # Threat intel API integration (VT, URLhaus, AbuseIPDB)
|-- samples/                 # Sample .eml files
|   |-- phishing_paypal.eml     # Fake PayPal phishing (SPF/DKIM/DMARC fail, macro attachment)
|   |-- phishing_microsoft.eml  # Fake Microsoft phishing (display name spoofing, URL shortener)
|   |-- legitimate_newsletter.eml  # Clean internal newsletter (all auth passes)
|-- tests/                   # pytest suite (49 tests)
|   |-- test_parser.py
|   |-- test_header_analyzer.py
|   |-- test_ioc_extractor.py
|   |-- test_verdict.py
|   |-- conftest.py
|-- requirements.txt
`-- README.md
```

---

## Skills Demonstrated

- **Phishing analysis** -- the #1 daily task for SOC Tier-1 analysts
- **Email authentication** -- SPF, DKIM, DMARC verification and interpretation
- **IOC extraction and enrichment** -- URLs, domains, IPs, file hashes checked against threat intel
- **Social engineering detection** -- urgency language patterns, display name spoofing, link mismatches
- **Threat intelligence integration** -- VirusTotal, URLhaus, AbuseIPDB API usage
- **Python software engineering** -- modular architecture, argparse CLI, pytest, multi-format output
- **SOC triage workflow** -- automated verdict with confidence level and recommended analyst actions
