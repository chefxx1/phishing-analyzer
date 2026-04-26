"""
IOC Extractor - Pulls Indicators of Compromise from email content.

IOCs are the atomic pieces of evidence an analyst uses to determine if
an email is part of a known attack campaign:
  - URLs: where the phishing link sends the victim
  - Domains: the infrastructure the attacker controls
  - IP addresses: server locations in headers or body
  - File hashes: attachment fingerprints to check against threat intel

These IOCs are what you'd feed into VirusTotal, URLhaus, or your SIEM
to check for known malicious activity.
"""

import re
from urllib.parse import urlparse


# Match URLs in plain text and HTML (href="..." or raw https://...)
URL_PATTERN = re.compile(
    r'https?://[^\s<>"\')\]}>]+',
    re.IGNORECASE,
)

# Match href attributes in HTML separately to catch obfuscated links
HREF_PATTERN = re.compile(
    r'href\s*=\s*["\']?(https?://[^\s"\'<>]+)',
    re.IGNORECASE,
)

# Match IPv4 addresses
IPV4_PATTERN = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
)

# Common URL shorteners used to hide the real destination
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd",
    "buff.ly", "ow.ly", "rebrand.ly", "bl.ink", "short.io",
    "cutt.ly", "rb.gy",
}

# Domains to ignore — these appear in almost every email and are not IOCs
SAFE_DOMAINS = {
    "schemas.microsoft.com", "www.w3.org", "fonts.googleapis.com",
    "fonts.gstatic.com",
}


def extract_iocs(parsed_email):
    """
    Extract all IOCs from a parsed email and return a structured dict.

    The analyst workflow: extract IOCs → deduplicate → enrich via threat
    intel APIs → decide if the email is malicious.
    """
    body = parsed_email["body"]
    headers = parsed_email["headers"]
    received_chain = parsed_email["received_chain"]
    attachments = parsed_email["attachments"]

    # Combine all text sources for scanning
    all_text = (
        body.get("plain", "") + "\n" +
        body.get("html", "") + "\n" +
        headers.get("subject", "")
    )

    urls = _extract_urls(all_text)
    domains = _extract_domains(urls)
    ips = _extract_ips(all_text, received_chain)
    file_hashes = _extract_file_hashes(attachments)

    # Analyze URL vs display text mismatches in HTML
    link_mismatches = _find_link_mismatches(body.get("html", ""))

    # Check for URL shorteners
    shortened_urls = [u for u in urls if _is_shortened_url(u)]

    return {
        "urls": sorted(set(urls)),
        "domains": sorted(set(domains)),
        "ip_addresses": sorted(set(ips)),
        "file_hashes": file_hashes,
        "link_mismatches": link_mismatches,
        "shortened_urls": shortened_urls,
        "summary": {
            "total_urls": len(set(urls)),
            "total_domains": len(set(domains)),
            "total_ips": len(set(ips)),
            "total_attachments": len(attachments),
            "has_shortened_urls": len(shortened_urls) > 0,
            "has_link_mismatches": len(link_mismatches) > 0,
        },
    }


def _extract_urls(text):
    """
    Extract all URLs from email text. Check both raw text and HTML href
    attributes — phishing emails often hide the real URL inside an href
    while showing a legitimate-looking URL as the display text.
    """
    raw_urls = URL_PATTERN.findall(text)
    href_urls = HREF_PATTERN.findall(text)

    all_urls = []
    for url in raw_urls + href_urls:
        # Clean trailing punctuation that gets captured
        url = url.rstrip(".,;:!?)")
        parsed = urlparse(url)
        if parsed.hostname and parsed.hostname not in SAFE_DOMAINS:
            all_urls.append(url)

    return all_urls


def _extract_domains(urls):
    """Extract unique domains from collected URLs."""
    domains = []
    for url in urls:
        parsed = urlparse(url)
        if parsed.hostname:
            domain = parsed.hostname.lower()
            if domain not in SAFE_DOMAINS:
                domains.append(domain)
    return domains


def _extract_ips(text, received_chain):
    """
    Extract IP addresses from email body and Received headers.
    The Received chain often contains the real origin IP of a spoofed email.
    """
    # IPs from body text
    body_ips = IPV4_PATTERN.findall(text)

    # IPs from Received headers (more reliable for tracing origin)
    header_ips = []
    for received in received_chain:
        header_ips.extend(IPV4_PATTERN.findall(received))

    all_ips = []
    for ip in body_ips + header_ips:
        # Skip private/loopback — not useful as IOCs
        if ip.startswith(("10.", "172.16.", "192.168.", "127.", "0.")):
            continue
        all_ips.append(ip)

    return all_ips


def _extract_file_hashes(attachments):
    """
    Return SHA256 hashes of all attachments. These are the primary way to
    check if an attachment is known malware — look up the hash on VirusTotal
    without ever opening the file.
    """
    return [
        {"filename": att["filename"], "sha256": att["sha256"]}
        for att in attachments
    ]


def _find_link_mismatches(html):
    """
    Find cases where the display text of a link shows one URL but the href
    points somewhere else. This is the most common phishing technique:
      <a href="http://evil.com/steal">http://yourbank.com/secure</a>

    The victim sees "yourbank.com" but clicks through to "evil.com".
    """
    if not html:
        return []

    # Match <a href="URL">DISPLAY_TEXT</a>
    link_pattern = re.compile(
        r'<a\s[^>]*href\s*=\s*["\']?(https?://[^\s"\'<>]+)["\']?[^>]*>(.*?)</a>',
        re.IGNORECASE | re.DOTALL,
    )

    mismatches = []
    for match in link_pattern.finditer(html):
        href_url = match.group(1).rstrip(".,;:!?)")
        display_text = re.sub(r'<[^>]+>', '', match.group(2)).strip()

        # Check if display text looks like a URL
        if not re.match(r'https?://', display_text, re.IGNORECASE):
            continue

        href_domain = urlparse(href_url).hostname or ""
        display_domain = urlparse(display_text).hostname or ""

        if href_domain and display_domain and href_domain.lower() != display_domain.lower():
            mismatches.append({
                "display_text": display_text,
                "display_domain": display_domain,
                "actual_url": href_url,
                "actual_domain": href_domain,
                "detail": f"Link shows '{display_domain}' but goes to '{href_domain}'",
            })

    return mismatches


def _is_shortened_url(url):
    """Check if a URL uses a known URL shortener service."""
    parsed = urlparse(url)
    if parsed.hostname:
        return parsed.hostname.lower() in URL_SHORTENERS
    return False
