"""
Phishing Email Analyzer - Automated phishing triage for SOC analysts.

Parses .eml files, analyzes headers for red flags, extracts IOCs,
optionally enriches against threat intel APIs, and produces a
triage verdict with a structured report.

This is what a Tier-1 SOC analyst does when an employee reports
a suspicious email --this tool automates that entire workflow.
"""

import argparse
import csv
import json
import sys
from pathlib import Path

from parser import parse_eml
from header_analyzer import analyze_headers
from ioc_extractor import extract_iocs
from enricher import enrich_iocs


# ──────────────────────────────────────────────
# Verdict logic
# ──────────────────────────────────────────────

def calculate_verdict(findings, iocs, enrichment=None):
    """
    Produce a triage verdict based on all collected evidence.

    Verdict levels (same as what a SOC analyst would assign):
      MALICIOUS  --high confidence phishing, escalate immediately
      SUSPICIOUS --multiple warning signs, needs deeper investigation
      CLEAN      --no significant indicators found

    The scoring is deliberately conservative: one CRITICAL finding
    or multiple HIGH findings = MALICIOUS. This matches real SOC
    playbooks where you'd rather over-escalate than miss a threat.
    """
    critical_count = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high_count = sum(1 for f in findings if f["severity"] == "HIGH")
    medium_count = sum(1 for f in findings if f["severity"] == "MEDIUM")

    # Enrichment signals
    malicious_iocs = 0
    if enrichment:
        for category in ("urls", "file_hashes", "ip_addresses"):
            for result in enrichment.get(category, []):
                if result.get("threat_level") == "malicious":
                    malicious_iocs += 1

    # Link mismatches are a strong phishing signal
    has_link_mismatches = len(iocs.get("link_mismatches", [])) > 0

    # ── Scoring ──
    if critical_count >= 1 or malicious_iocs >= 1:
        verdict = "MALICIOUS"
        confidence = "HIGH"
    elif high_count >= 2 or (high_count >= 1 and has_link_mismatches):
        verdict = "MALICIOUS"
        confidence = "MEDIUM"
    elif high_count >= 1 or medium_count >= 3:
        verdict = "SUSPICIOUS"
        confidence = "MEDIUM"
    elif medium_count >= 1:
        verdict = "SUSPICIOUS"
        confidence = "LOW"
    else:
        verdict = "CLEAN"
        confidence = "HIGH"

    reasons = []
    if critical_count:
        reasons.append(f"{critical_count} critical finding(s)")
    if high_count:
        reasons.append(f"{high_count} high-severity finding(s)")
    if malicious_iocs:
        reasons.append(f"{malicious_iocs} IOC(s) flagged as malicious by threat intel")
    if has_link_mismatches:
        reasons.append(f"{len(iocs['link_mismatches'])} link display/URL mismatch(es)")
    if not reasons:
        reasons.append("No significant indicators detected")

    return {
        "verdict": verdict,
        "confidence": confidence,
        "reasons": reasons,
        "score": {
            "critical": critical_count,
            "high": high_count,
            "medium": medium_count,
            "malicious_iocs": malicious_iocs,
        },
    }


# ──────────────────────────────────────────────
# Output formatting
# ──────────────────────────────────────────────

VERDICT_ICONS = {
    "MALICIOUS": "[!!!]",
    "SUSPICIOUS": "[!! ]",
    "CLEAN": "[ OK]",
}


def print_report(parsed, findings, iocs, verdict, enrichment=None, stream=sys.stdout):
    """Render the human-readable triage report."""
    headers = parsed["headers"]

    print("=" * 70, file=stream)
    print("  PHISHING EMAIL ANALYZER - Triage Report", file=stream)
    print("=" * 70, file=stream)

    # ── Email overview ──
    print(f"\n  File     : {parsed['file']}", file=stream)
    print(f"  From     : {headers['from_name']} <{headers['from_address']}>", file=stream)
    if headers["reply_to_address"]:
        print(f"  Reply-To : {headers['reply_to_address']}", file=stream)
    print(f"  To       : {headers['to_address']}", file=stream)
    print(f"  Subject  : {headers['subject']}", file=stream)
    print(f"  Date     : {headers['date']}", file=stream)

    # ── Verdict ──
    icon = VERDICT_ICONS.get(verdict["verdict"], "")
    print(f"\n{'=' * 70}", file=stream)
    print(f"  {icon} VERDICT: {verdict['verdict']} (Confidence: {verdict['confidence']})", file=stream)
    print(f"{'=' * 70}", file=stream)
    for reason in verdict["reasons"]:
        print(f"    - {reason}", file=stream)

    # ── Header analysis findings ──
    print(f"\n{'-' * 70}", file=stream)
    print("  HEADER ANALYSIS", file=stream)
    print(f"{'-' * 70}", file=stream)

    for f in findings:
        if f["result"] in ("PASS", "INFO") and f["severity"] == "INFO":
            continue  # Skip passing checks to reduce noise
        icon = {"FAIL": "[X]", "WARN": "[!]", "PASS": "[+]", "INFO": "[i]"}.get(f["result"], "[?]")
        print(f"  {icon} {f['check']} ({f['severity']})", file=stream)
        print(f"      {f['detail']}", file=stream)

    # ── IOCs ──
    print(f"\n{'-' * 70}", file=stream)
    print("  INDICATORS OF COMPROMISE (IOCs)", file=stream)
    print(f"{'-' * 70}", file=stream)

    summary = iocs["summary"]
    print(f"  URLs: {summary['total_urls']}  |  Domains: {summary['total_domains']}  |  "
          f"IPs: {summary['total_ips']}  |  Attachments: {summary['total_attachments']}", file=stream)

    if iocs["urls"]:
        print(f"\n  URLs found:", file=stream)
        for url in iocs["urls"][:15]:
            print(f"    - {url}", file=stream)

    if iocs["link_mismatches"]:
        print(f"\n  [!] LINK MISMATCHES (display text vs actual URL):", file=stream)
        for mismatch in iocs["link_mismatches"]:
            print(f"    - Shows: {mismatch['display_domain']}  ->  Goes to: {mismatch['actual_domain']}", file=stream)

    if iocs["shortened_urls"]:
        print(f"\n  [!] SHORTENED URLs (hiding real destination):", file=stream)
        for url in iocs["shortened_urls"]:
            print(f"    - {url}", file=stream)

    if iocs["file_hashes"]:
        print(f"\n  Attachment hashes:", file=stream)
        for fh in iocs["file_hashes"]:
            print(f"    - {fh['filename']}: {fh['sha256']}", file=stream)

    if iocs["ip_addresses"]:
        print(f"\n  IP addresses:", file=stream)
        for ip in iocs["ip_addresses"][:10]:
            print(f"    - {ip}", file=stream)

    # ── Enrichment results ──
    if enrichment and enrichment["summary"]["total_checked"] > 0:
        print(f"\n{'-' * 70}", file=stream)
        print("  THREAT INTELLIGENCE ENRICHMENT", file=stream)
        print(f"{'-' * 70}", file=stream)
        print(f"  APIs used: {', '.join(enrichment['summary']['apis_used'])}", file=stream)
        print(f"  IOCs checked: {enrichment['summary']['total_checked']}  |  "
              f"Flagged malicious: {enrichment['summary']['total_malicious']}", file=stream)

        for category in ("urls", "file_hashes", "ip_addresses"):
            for result in enrichment.get(category, []):
                if result["threat_level"] in ("malicious", "suspicious"):
                    icon = "[!!!]" if result["threat_level"] == "malicious" else "[!! ]"
                    print(f"\n  {icon} {result['source']}: {result['ioc_type']} --{result['ioc'][:60]}", file=stream)
                    print(f"        {result['detail']}", file=stream)

    # ── Recommended actions ──
    print(f"\n{'=' * 70}", file=stream)
    print("  RECOMMENDED ACTIONS", file=stream)
    print(f"{'=' * 70}", file=stream)

    if verdict["verdict"] == "MALICIOUS":
        print("  [!] ESCALATE IMMEDIATELY", file=stream)
        print("      -> Block sender domain and any malicious URLs in proxy/firewall", file=stream)
        print("      -> Search mailboxes for other recipients of this campaign", file=stream)
        print("      -> If any user clicked links or opened attachments:", file=stream)
        print("        -> Isolate their endpoint", file=stream)
        print("        -> Force password reset", file=stream)
        print("        -> Check for signs of compromise", file=stream)
    elif verdict["verdict"] == "SUSPICIOUS":
        print("  [*] INVESTIGATE FURTHER", file=stream)
        print("      -> Check sender reputation and domain age", file=stream)
        print("      -> Verify with the supposed sender via a separate channel", file=stream)
        print("      -> Search SIEM for related activity from same sender/IP", file=stream)
        print("      -> If in doubt, treat as malicious", file=stream)
    else:
        print("  [+] No immediate action required", file=stream)
        print("      -> File as benign if reporter confirms the email was expected", file=stream)
        print("      -> Log for trend analysis", file=stream)

    print("=" * 70, file=stream)


def write_json(parsed, findings, iocs, verdict, enrichment=None, output_path="report.json"):
    """Write the full analysis as JSON for SIEM ingestion or ticketing."""
    payload = {
        "email": {
            "file": parsed["file"],
            "headers": parsed["headers"],
            "authentication": parsed["authentication"],
            "attachment_count": len(parsed["attachments"]),
        },
        "findings": findings,
        "iocs": iocs,
        "enrichment": enrichment,
        "verdict": verdict,
    }
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, default=str)


def write_csv(findings, output_path="findings.csv"):
    """Write findings as CSV for spreadsheet / ticketing import."""
    fields = ["check", "result", "severity", "detail"]
    with open(output_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for finding in findings:
            writer.writerow(finding)


# ──────────────────────────────────────────────
# CLI
# ──────────────────────────────────────────────

def analyze(eml_path, output_format="stdout", output_file=None, enrich=False, config=None):
    """Run the full phishing analysis pipeline."""
    # Step 1: Parse the email
    parsed = parse_eml(eml_path)

    # Step 2: Analyze headers for red flags
    findings = analyze_headers(parsed)

    # Step 3: Extract IOCs
    iocs = extract_iocs(parsed)

    # Step 4: Enrich IOCs (optional)
    enrichment = None
    if enrich:
        enrichment = enrich_iocs(iocs, config=config)

    # Step 5: Calculate verdict
    verdict = calculate_verdict(findings, iocs, enrichment)

    # Step 6: Output
    if output_format == "stdout":
        print_report(parsed, findings, iocs, verdict, enrichment)
    elif output_format == "json":
        target = output_file or "report.json"
        write_json(parsed, findings, iocs, verdict, enrichment, target)
        print(f"[+] Report written to {target}", file=sys.stderr)
    elif output_format == "csv":
        target = output_file or "findings.csv"
        write_csv(findings, target)
        print(f"[+] Findings written to {target}", file=sys.stderr)

    return verdict


def build_parser():
    ap = argparse.ArgumentParser(
        prog="phishing-analyzer",
        description="Analyze .eml files for phishing indicators --automated SOC triage.",
    )
    ap.add_argument(
        "eml_file",
        help="Path to the .eml file to analyze.",
    )
    ap.add_argument(
        "-o", "--output",
        choices=["stdout", "json", "csv"],
        default="stdout",
        help="Output format. Default: stdout (human-readable report).",
    )
    ap.add_argument(
        "-f", "--output-file",
        default=None,
        help="Output file path (used with --output json|csv).",
    )
    ap.add_argument(
        "--enrich",
        action="store_true",
        help="Enable threat intel enrichment (checks IOCs against VirusTotal, URLhaus, AbuseIPDB).",
    )
    ap.add_argument(
        "--vt-key",
        default=None,
        help="VirusTotal API key (or set VT_API_KEY env var).",
    )
    ap.add_argument(
        "--abuseipdb-key",
        default=None,
        help="AbuseIPDB API key (or set ABUSEIPDB_API_KEY env var).",
    )
    return ap


def main(argv=None):
    args = build_parser().parse_args(argv)

    if not Path(args.eml_file).exists():
        print(f"[!] File not found: {args.eml_file}", file=sys.stderr)
        return 2

    config = {}
    if args.vt_key:
        config["virustotal_api_key"] = args.vt_key
    if args.abuseipdb_key:
        config["abuseipdb_api_key"] = args.abuseipdb_key

    analyze(
        args.eml_file,
        output_format=args.output,
        output_file=args.output_file,
        enrich=args.enrich,
        config=config,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
