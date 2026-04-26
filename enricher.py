"""
Threat Intel Enricher - Checks IOCs against free threat intelligence APIs.

This is the "second opinion" step in phishing triage: after extracting IOCs
from the email, check them against databases of known malicious indicators.

Supported APIs (all free tier):
  - VirusTotal: URL and file hash reputation (4 req/min free)
  - URLhaus: Malware URL database (unlimited, no key needed)
  - AbuseIPDB: IP reputation (1000 req/day free)

All enrichment is OPTIONAL — the analyzer works without any API keys.
This is intentional: a portfolio project should run out of the box,
and not everyone has API keys on hand.
"""

import json
import os
import time
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError
from urllib.parse import quote


# Rate limiting: VirusTotal free tier = 4 requests/minute
_VT_DELAY = 16  # seconds between VT requests to stay under limit


def enrich_iocs(iocs, config=None):
    """
    Enrich extracted IOCs with threat intelligence data.

    config: dict with optional API keys:
      {"virustotal_api_key": "...", "abuseipdb_api_key": "..."}

    Returns enrichment results for each IOC type.
    """
    config = config or {}
    results = {
        "urls": [],
        "file_hashes": [],
        "ip_addresses": [],
        "summary": {
            "total_checked": 0,
            "total_malicious": 0,
            "apis_used": [],
        },
    }

    vt_key = config.get("virustotal_api_key") or os.environ.get("VT_API_KEY")
    abuseipdb_key = config.get("abuseipdb_api_key") or os.environ.get("ABUSEIPDB_API_KEY")

    # ── URLhaus (no key needed) ──
    for url in iocs.get("urls", [])[:10]:  # Limit to 10 to avoid hammering
        result = _check_urlhaus(url)
        if result:
            results["urls"].append(result)
            results["summary"]["total_checked"] += 1
            if result.get("threat_level") == "malicious":
                results["summary"]["total_malicious"] += 1

    if iocs.get("urls"):
        results["summary"]["apis_used"].append("URLhaus")

    # ── VirusTotal (key required) ──
    if vt_key:
        for url in iocs.get("urls", [])[:5]:
            result = _check_virustotal_url(url, vt_key)
            if result:
                results["urls"].append(result)
                results["summary"]["total_checked"] += 1
                if result.get("threat_level") == "malicious":
                    results["summary"]["total_malicious"] += 1

        for fh in iocs.get("file_hashes", [])[:5]:
            result = _check_virustotal_hash(fh["sha256"], fh["filename"], vt_key)
            if result:
                results["file_hashes"].append(result)
                results["summary"]["total_checked"] += 1
                if result.get("threat_level") == "malicious":
                    results["summary"]["total_malicious"] += 1

        results["summary"]["apis_used"].append("VirusTotal")

    # ── AbuseIPDB (key required) ──
    if abuseipdb_key:
        for ip in iocs.get("ip_addresses", [])[:10]:
            result = _check_abuseipdb(ip, abuseipdb_key)
            if result:
                results["ip_addresses"].append(result)
                results["summary"]["total_checked"] += 1
                if result.get("threat_level") == "malicious":
                    results["summary"]["total_malicious"] += 1

        results["summary"]["apis_used"].append("AbuseIPDB")

    if not vt_key and not abuseipdb_key:
        results["summary"]["note"] = (
            "Only URLhaus was checked (no API key needed). "
            "Set VT_API_KEY and/or ABUSEIPDB_API_KEY environment variables "
            "for deeper enrichment."
        )

    return results


def _check_urlhaus(url):
    """
    Check a URL against URLhaus — a free, community-driven database of
    malware distribution URLs. No API key needed.
    """
    try:
        data = f"url={quote(url, safe='')}".encode("utf-8")
        req = Request(
            "https://urlhaus-api.abuse.ch/v1/url/",
            data=data,
            method="POST",
        )
        req.add_header("Content-Type", "application/x-www-form-urlencoded")

        with urlopen(req, timeout=10) as resp:
            result = json.loads(resp.read().decode())

        if result.get("query_status") == "no_results":
            return {
                "source": "URLhaus",
                "ioc": url,
                "ioc_type": "url",
                "threat_level": "clean",
                "detail": "Not found in URLhaus database.",
            }

        return {
            "source": "URLhaus",
            "ioc": url,
            "ioc_type": "url",
            "threat_level": "malicious",
            "detail": f"LISTED in URLhaus — threat: {result.get('threat', 'unknown')}, "
                      f"status: {result.get('url_status', 'unknown')}, "
                      f"tags: {', '.join(result.get('tags', []) or [])}",
            "reference": result.get("urlhaus_reference", ""),
        }

    except (URLError, HTTPError, Exception) as e:
        return {
            "source": "URLhaus",
            "ioc": url,
            "ioc_type": "url",
            "threat_level": "error",
            "detail": f"URLhaus lookup failed: {str(e)}",
        }


def _check_virustotal_url(url, api_key):
    """
    Check a URL against VirusTotal's database. VT aggregates results from
    70+ security vendors — if multiple vendors flag a URL, it's very likely
    malicious.
    """
    try:
        # URL must be base64-encoded for VT API v3
        import base64
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")

        req = Request(f"https://www.virustotal.com/api/v3/urls/{url_id}")
        req.add_header("x-apikey", api_key)

        time.sleep(_VT_DELAY)
        with urlopen(req, timeout=15) as resp:
            result = json.loads(resp.read().decode())

        stats = result.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(stats.values()) if stats else 0

        if malicious > 0:
            threat_level = "malicious"
        elif suspicious > 0:
            threat_level = "suspicious"
        else:
            threat_level = "clean"

        return {
            "source": "VirusTotal",
            "ioc": url,
            "ioc_type": "url",
            "threat_level": threat_level,
            "detail": f"VT score: {malicious} malicious, {suspicious} suspicious out of {total} vendors.",
            "malicious_count": malicious,
            "suspicious_count": suspicious,
            "total_vendors": total,
        }

    except (URLError, HTTPError, Exception) as e:
        return {
            "source": "VirusTotal",
            "ioc": url,
            "ioc_type": "url",
            "threat_level": "error",
            "detail": f"VirusTotal lookup failed: {str(e)}",
        }


def _check_virustotal_hash(sha256, filename, api_key):
    """
    Check a file hash against VirusTotal. This is how analysts determine
    if an attachment is known malware without opening it.
    """
    try:
        req = Request(f"https://www.virustotal.com/api/v3/files/{sha256}")
        req.add_header("x-apikey", api_key)

        time.sleep(_VT_DELAY)
        with urlopen(req, timeout=15) as resp:
            result = json.loads(resp.read().decode())

        stats = result.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(stats.values()) if stats else 0

        if malicious > 0:
            threat_level = "malicious"
        elif suspicious > 0:
            threat_level = "suspicious"
        else:
            threat_level = "clean"

        return {
            "source": "VirusTotal",
            "ioc": sha256,
            "ioc_type": "file_hash",
            "filename": filename,
            "threat_level": threat_level,
            "detail": f"File '{filename}' — VT score: {malicious}/{total} vendors flagged as malicious.",
            "malicious_count": malicious,
            "total_vendors": total,
        }

    except HTTPError as e:
        if e.code == 404:
            return {
                "source": "VirusTotal",
                "ioc": sha256,
                "ioc_type": "file_hash",
                "filename": filename,
                "threat_level": "unknown",
                "detail": f"File '{filename}' not found in VirusTotal database (never uploaded).",
            }
        return {
            "source": "VirusTotal",
            "ioc": sha256,
            "ioc_type": "file_hash",
            "filename": filename,
            "threat_level": "error",
            "detail": f"VirusTotal lookup failed: {str(e)}",
        }

    except (URLError, Exception) as e:
        return {
            "source": "VirusTotal",
            "ioc": sha256,
            "ioc_type": "file_hash",
            "filename": filename,
            "threat_level": "error",
            "detail": f"VirusTotal lookup failed: {str(e)}",
        }


def _check_abuseipdb(ip, api_key):
    """
    Check an IP against AbuseIPDB — a community database of reported
    malicious IPs. High abuse confidence score = known bad actor.
    """
    try:
        req = Request(
            f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
        )
        req.add_header("Key", api_key)
        req.add_header("Accept", "application/json")

        with urlopen(req, timeout=10) as resp:
            result = json.loads(resp.read().decode())

        data = result.get("data", {})
        abuse_score = data.get("abuseConfidenceScore", 0)
        total_reports = data.get("totalReports", 0)
        country = data.get("countryCode", "unknown")
        isp = data.get("isp", "unknown")

        if abuse_score >= 75:
            threat_level = "malicious"
        elif abuse_score >= 25:
            threat_level = "suspicious"
        else:
            threat_level = "clean"

        return {
            "source": "AbuseIPDB",
            "ioc": ip,
            "ioc_type": "ip",
            "threat_level": threat_level,
            "detail": f"Abuse score: {abuse_score}%, {total_reports} reports, "
                      f"Country: {country}, ISP: {isp}",
            "abuse_score": abuse_score,
            "total_reports": total_reports,
            "country": country,
        }

    except (URLError, HTTPError, Exception) as e:
        return {
            "source": "AbuseIPDB",
            "ioc": ip,
            "ioc_type": "ip",
            "threat_level": "error",
            "detail": f"AbuseIPDB lookup failed: {str(e)}",
        }
