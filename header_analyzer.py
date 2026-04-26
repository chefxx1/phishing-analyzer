"""
Header Analyzer - Checks email headers for phishing red flags.

Each check maps to a real indicator that SOC analysts look for during
phishing triage. The checks are ordered by severity: authentication
failures first (strongest signal), then header anomalies.
"""


# Suspicious file extensions commonly used in phishing attachments.
# These either execute code directly or exploit document macro features.
DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".wsf",
    ".msi", ".dll", ".hta", ".lnk",
    ".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm",
    ".iso", ".img", ".zip", ".rar", ".7z",
}

# Free email providers --not inherently suspicious, but a "bank notification"
# coming from @gmail.com is a red flag.
FREE_EMAIL_PROVIDERS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com",
    "aol.com", "protonmail.com", "mail.com", "yandex.com",
    "zoho.com", "icloud.com", "gmx.com", "tutanota.com",
}


def analyze_headers(parsed_email):
    """
    Run all header checks against a parsed email and return a list of findings.

    Each finding is a dict with:
      - check: name of the check
      - result: FAIL / WARN / PASS / INFO
      - detail: human-readable explanation
      - severity: CRITICAL / HIGH / MEDIUM / LOW / INFO

    An analyst reads these top-to-bottom to form a triage verdict.
    """
    findings = []
    headers = parsed_email["headers"]
    auth = parsed_email["authentication"]
    attachments = parsed_email["attachments"]
    body = parsed_email["body"]

    # ── Authentication checks (strongest phishing signals) ──

    findings.append(_check_spf(auth))
    findings.append(_check_dkim(auth))
    findings.append(_check_dmarc(auth))

    # ── Header anomaly checks ──

    findings.append(_check_reply_to_mismatch(headers))
    findings.append(_check_return_path_mismatch(headers))
    findings.append(_check_from_display_vs_address(headers))
    findings.append(_check_free_email_provider(headers))

    # ── Attachment checks ──

    findings.extend(_check_dangerous_attachments(attachments))

    # ── Body checks ──

    findings.extend(_check_urgency_language(headers, body))

    return findings


def _check_spf(auth):
    """
    SPF (Sender Policy Framework) verifies the sending server is authorized
    to send email for that domain. A FAIL means the email came from an
    unauthorized server --strong spoofing indicator.
    """
    spf = auth.get("spf", "none")
    if spf == "fail":
        return {
            "check": "SPF Authentication",
            "result": "FAIL",
            "severity": "HIGH",
            "detail": "SPF check FAILED --the sending server is NOT authorized to send email for this domain. Strong spoofing indicator.",
        }
    elif spf in ("softfail", "neutral"):
        return {
            "check": "SPF Authentication",
            "result": "WARN",
            "severity": "MEDIUM",
            "detail": f"SPF returned '{spf}' --the domain's SPF policy does not clearly authorize this server.",
        }
    elif spf == "pass":
        return {
            "check": "SPF Authentication",
            "result": "PASS",
            "severity": "INFO",
            "detail": "SPF passed --the sending server is authorized for this domain.",
        }
    else:
        return {
            "check": "SPF Authentication",
            "result": "WARN",
            "severity": "MEDIUM",
            "detail": f"SPF result is '{spf}' --no SPF record found or could not be evaluated.",
        }


def _check_dkim(auth):
    """
    DKIM (DomainKeys Identified Mail) verifies the email content hasn't been
    tampered with in transit. A FAIL means the signature doesn't match —
    either the email was modified or the signature was forged.
    """
    dkim = auth.get("dkim", "none")
    if dkim == "fail":
        return {
            "check": "DKIM Authentication",
            "result": "FAIL",
            "severity": "HIGH",
            "detail": "DKIM check FAILED --email content may have been tampered with or signature is forged.",
        }
    elif dkim == "pass":
        return {
            "check": "DKIM Authentication",
            "result": "PASS",
            "severity": "INFO",
            "detail": "DKIM passed --email content integrity verified.",
        }
    else:
        return {
            "check": "DKIM Authentication",
            "result": "WARN",
            "severity": "LOW",
            "detail": f"DKIM result is '{dkim}' --no DKIM signature present or could not be verified.",
        }


def _check_dmarc(auth):
    """
    DMARC ties SPF and DKIM together with a policy. A FAIL means the email
    failed the domain's authentication policy --the domain owner says
    this email should not be trusted.
    """
    dmarc = auth.get("dmarc", "none")
    if dmarc == "fail":
        return {
            "check": "DMARC Authentication",
            "result": "FAIL",
            "severity": "CRITICAL",
            "detail": "DMARC check FAILED --this email violates the sender domain's authentication policy. Very likely spoofed.",
        }
    elif dmarc == "pass":
        return {
            "check": "DMARC Authentication",
            "result": "PASS",
            "severity": "INFO",
            "detail": "DMARC passed --email aligns with the sender domain's authentication policy.",
        }
    else:
        return {
            "check": "DMARC Authentication",
            "result": "WARN",
            "severity": "LOW",
            "detail": f"DMARC result is '{dmarc}' --no DMARC policy found for this domain.",
        }


def _check_reply_to_mismatch(headers):
    """
    If Reply-To differs from From, replies go somewhere other than the
    apparent sender. Classic phishing trick: display "bank@secure.com"
    but harvest replies at "attacker@evil.com".
    """
    from_addr = headers["from_address"]
    reply_to = headers["reply_to_address"]

    if not reply_to or reply_to == from_addr:
        return {
            "check": "Reply-To Mismatch",
            "result": "PASS",
            "severity": "INFO",
            "detail": "Reply-To matches From address (or is not set).",
        }

    # Check if just different addresses at the same domain
    from_domain = from_addr.split("@")[-1] if "@" in from_addr else ""
    reply_domain = reply_to.split("@")[-1] if "@" in reply_to else ""

    if from_domain != reply_domain:
        return {
            "check": "Reply-To Mismatch",
            "result": "FAIL",
            "severity": "HIGH",
            "detail": f"Reply-To domain ({reply_domain}) differs from From domain ({from_domain}). "
                      f"Replies would go to a different organization --classic phishing indicator.",
        }

    return {
        "check": "Reply-To Mismatch",
        "result": "WARN",
        "severity": "MEDIUM",
        "detail": f"Reply-To ({reply_to}) differs from From ({from_addr}) but same domain.",
    }


def _check_return_path_mismatch(headers):
    """
    Return-Path is the actual bounce address set by the sending server.
    If it differs from the From address, the email may be spoofed —
    the envelope sender doesn't match the displayed sender.
    """
    from_addr = headers["from_address"]
    return_path = headers["return_path"]

    if not return_path or return_path == from_addr:
        return {
            "check": "Return-Path Mismatch",
            "result": "PASS",
            "severity": "INFO",
            "detail": "Return-Path matches From address (or is not set).",
        }

    from_domain = from_addr.split("@")[-1] if "@" in from_addr else ""
    return_domain = return_path.split("@")[-1] if "@" in return_path else ""

    if from_domain != return_domain:
        return {
            "check": "Return-Path Mismatch",
            "result": "FAIL",
            "severity": "HIGH",
            "detail": f"Return-Path domain ({return_domain}) differs from From domain ({from_domain}). "
                      f"Envelope sender doesn't match displayed sender --possible spoofing.",
        }

    return {
        "check": "Return-Path Mismatch",
        "result": "WARN",
        "severity": "LOW",
        "detail": f"Return-Path ({return_path}) differs from From ({from_addr}) but same domain.",
    }


def _check_from_display_vs_address(headers):
    """
    Check if the display name tries to impersonate a different domain.
    Example: From: "security@microsoft.com" <attacker@evil.com>
    The user sees "security@microsoft.com" but the real address is different.
    """
    from_name = headers["from_name"].lower()
    from_addr = headers["from_address"]

    if not from_name or "@" not in from_name:
        return {
            "check": "Display Name Spoofing",
            "result": "PASS",
            "severity": "INFO",
            "detail": "Display name does not contain an email address.",
        }

    # Display name contains an @ --might be trying to look like an email
    name_domain = from_name.split("@")[-1].strip(">").strip()
    addr_domain = from_addr.split("@")[-1] if "@" in from_addr else ""

    if name_domain != addr_domain:
        return {
            "check": "Display Name Spoofing",
            "result": "FAIL",
            "severity": "CRITICAL",
            "detail": f"Display name shows '{from_name}' but actual address is '{from_addr}'. "
                      f"This is a display name spoofing attack --the recipient sees a fake sender.",
        }

    return {
        "check": "Display Name Spoofing",
        "result": "PASS",
        "severity": "INFO",
        "detail": "Display name and actual address domains match.",
    }


def _check_free_email_provider(headers):
    """
    A 'corporate notification' from @gmail.com or @yahoo.com is suspicious.
    Legitimate organizations send from their own domains, not free providers.
    """
    from_addr = headers["from_address"]
    from_domain = from_addr.split("@")[-1] if "@" in from_addr else ""

    if from_domain in FREE_EMAIL_PROVIDERS:
        return {
            "check": "Free Email Provider",
            "result": "WARN",
            "severity": "MEDIUM",
            "detail": f"Sender uses free email provider ({from_domain}). "
                      f"Legitimate organizations typically send from their own domain.",
        }

    return {
        "check": "Free Email Provider",
        "result": "PASS",
        "severity": "INFO",
        "detail": f"Sender domain ({from_domain}) is not a known free email provider.",
    }


def _check_dangerous_attachments(attachments):
    """
    Flag attachments with extensions commonly used in phishing payloads.
    Executables, macro-enabled documents, disk images, and archives
    are the most common delivery mechanisms for malware.
    """
    findings = []
    for att in attachments:
        filename = att["filename"].lower()
        ext = ""
        if "." in filename:
            ext = "." + filename.rsplit(".", 1)[-1]

        if ext in DANGEROUS_EXTENSIONS:
            findings.append({
                "check": "Dangerous Attachment",
                "result": "FAIL",
                "severity": "CRITICAL",
                "detail": f"Attachment '{att['filename']}' has dangerous extension '{ext}'. "
                          f"Type: {att['content_type']}, Size: {att['size_bytes']} bytes, "
                          f"SHA256: {att['sha256']}",
            })
        elif attachments:
            findings.append({
                "check": "Attachment Present",
                "result": "INFO",
                "severity": "INFO",
                "detail": f"Attachment '{att['filename']}' ({att['content_type']}, "
                          f"{att['size_bytes']} bytes). SHA256: {att['sha256']}",
            })

    return findings


def _check_urgency_language(headers, body):
    """
    Phishing emails use urgent language to pressure victims into acting
    without thinking: "Your account will be suspended", "Verify immediately",
    "Unauthorized transaction detected". This is social engineering 101.
    """
    findings = []

    urgency_phrases = [
        "account will be suspended",
        "account has been compromised",
        "verify your account",
        "verify your identity",
        "confirm your identity",
        "unauthorized transaction",
        "unauthorized activity",
        "suspicious activity",
        "action required immediately",
        "immediate action required",
        "your account is at risk",
        "click here to verify",
        "click here to confirm",
        "failure to respond will result",
        "within 24 hours",
        "within 48 hours",
        "update your payment",
        "update your billing",
        "unusual sign-in activity",
        "password has expired",
        "reset your password immediately",
    ]

    text_to_scan = (
        headers.get("subject", "") + " " +
        body.get("plain", "") + " " +
        body.get("html", "")
    ).lower()

    matched = [phrase for phrase in urgency_phrases if phrase in text_to_scan]

    if len(matched) >= 3:
        findings.append({
            "check": "Urgency Language",
            "result": "FAIL",
            "severity": "HIGH",
            "detail": f"Multiple urgency/pressure phrases detected ({len(matched)}): "
                      f"{', '.join(matched[:5])}. Heavy social engineering indicators.",
        })
    elif len(matched) >= 1:
        findings.append({
            "check": "Urgency Language",
            "result": "WARN",
            "severity": "MEDIUM",
            "detail": f"Urgency/pressure phrase detected: {', '.join(matched)}. "
                      f"Common in phishing but can appear in legitimate emails too.",
        })

    return findings
