"""
Email Parser - Extracts structured data from .eml files for phishing analysis.

Parses the full email structure:
  - Envelope headers (From, To, Reply-To, Subject, Date)
  - Authentication headers (SPF, DKIM, DMARC from Authentication-Results)
  - Received chain (trace the email's path through mail servers)
  - Body content (plain text and HTML)
  - Attachments (filename, content type, size, SHA256 hash)
"""

import email
import hashlib
from email import policy
from email.utils import parseaddr, parsedate_to_datetime
from pathlib import Path


def parse_eml(filepath):
    """
    Parse a .eml file and return a structured dict with all fields
    needed for phishing analysis.

    Why we extract each field:
      - From/Reply-To mismatch: classic phishing trick — display "support@bank.com"
        but replies go to "attacker@evil.com"
      - Authentication headers: SPF/DKIM/DMARC failures mean the sender domain
        didn't authorize this email — strong phishing signal
      - Received chain: shows the real origin servers, not the spoofed From header
      - Attachments: malicious docs, executables, or password-protected zips
    """
    path = Path(filepath)
    with open(path, "rb") as f:
        msg = email.message_from_binary_file(f, policy=policy.default)

    parsed = {
        "file": path.name,
        "headers": _extract_headers(msg),
        "authentication": _extract_auth_results(msg),
        "received_chain": _extract_received_chain(msg),
        "body": _extract_body(msg),
        "attachments": _extract_attachments(msg),
    }

    return parsed


def _extract_headers(msg):
    """Extract envelope headers that analysts check first during triage."""
    from_name, from_addr = parseaddr(msg.get("From", ""))
    reply_name, reply_addr = parseaddr(msg.get("Reply-To", ""))
    to_name, to_addr = parseaddr(msg.get("To", ""))
    return_path = msg.get("Return-Path", "").strip("<>")

    date = None
    date_raw = msg.get("Date")
    if date_raw:
        try:
            date = parsedate_to_datetime(date_raw).isoformat()
        except Exception:
            date = date_raw

    return {
        "from_name": from_name,
        "from_address": from_addr.lower(),
        "reply_to_name": reply_name,
        "reply_to_address": reply_addr.lower() if reply_addr else "",
        "return_path": return_path.lower(),
        "to_name": to_name,
        "to_address": to_addr.lower(),
        "subject": msg.get("Subject", ""),
        "date": date,
        "message_id": msg.get("Message-ID", ""),
        "x_mailer": msg.get("X-Mailer", ""),
    }


def _extract_auth_results(msg):
    """
    Parse Authentication-Results header for SPF, DKIM, and DMARC verdicts.

    Why this matters: these three protocols verify that an email actually came
    from who it claims to be from. Failures are the #1 technical indicator
    of phishing/spoofing. A real SOC analyst checks these before anything else.
    """
    auth_header = msg.get("Authentication-Results", "")
    results = {
        "raw": auth_header,
        "spf": "none",
        "dkim": "none",
        "dmarc": "none",
    }

    if not auth_header:
        return results

    auth_lower = auth_header.lower()

    for protocol in ("spf", "dkim", "dmarc"):
        for verdict in ("pass", "fail", "softfail", "neutral", "temperror", "permerror", "none"):
            if f"{protocol}={verdict}" in auth_lower:
                results[protocol] = verdict
                break

    return results


def _extract_received_chain(msg):
    """
    Extract the Received headers — these trace the email's path from origin
    to destination. Read bottom-to-top: the last Received header is the first
    server that handled the email (closest to the real sender).

    Analysts use this to find the true origin IP when the From header is spoofed.
    """
    received_headers = msg.get_all("Received", [])
    chain = []
    for header in received_headers:
        # Clean up whitespace
        cleaned = " ".join(header.split())
        chain.append(cleaned)
    return chain


def _extract_body(msg):
    """
    Extract plain text and HTML body content.
    Both are needed: plain text for quick reading, HTML for finding hidden
    links where the display text says "bank.com" but the href goes to "evil.com".
    """
    body = {
        "plain": "",
        "html": "",
    }

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            if part.get_content_disposition() == "attachment":
                continue
            try:
                payload = part.get_content()
            except Exception:
                continue

            if content_type == "text/plain" and isinstance(payload, str):
                body["plain"] += payload
            elif content_type == "text/html" and isinstance(payload, str):
                body["html"] += payload
    else:
        content_type = msg.get_content_type()
        try:
            payload = msg.get_content()
        except Exception:
            payload = ""
        if isinstance(payload, str):
            if content_type == "text/html":
                body["html"] = payload
            else:
                body["plain"] = payload

    return body


def _extract_attachments(msg):
    """
    Extract attachment metadata and compute SHA256 hashes.

    Why SHA256: analysts look up file hashes on VirusTotal to check if
    the attachment is known malware — without having to open/execute it.
    """
    attachments = []

    if not msg.is_multipart():
        return attachments

    for part in msg.walk():
        if part.get_content_disposition() != "attachment":
            continue

        filename = part.get_filename() or "unnamed"
        payload = part.get_payload(decode=True)

        if payload is None:
            continue

        sha256 = hashlib.sha256(payload).hexdigest()

        attachments.append({
            "filename": filename,
            "content_type": part.get_content_type(),
            "size_bytes": len(payload),
            "sha256": sha256,
        })

    return attachments
