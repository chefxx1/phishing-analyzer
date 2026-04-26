"""Tests for header analysis — red flag detection."""

import pytest
from header_analyzer import analyze_headers


class TestPhishingDetection:
    """Phishing emails should trigger multiple red flags."""

    def test_spf_fails(self, phishing_paypal):
        findings = analyze_headers(phishing_paypal)
        spf = next(f for f in findings if f["check"] == "SPF Authentication")
        assert spf["result"] == "FAIL"
        assert spf["severity"] == "HIGH"

    def test_dkim_fails(self, phishing_paypal):
        findings = analyze_headers(phishing_paypal)
        dkim = next(f for f in findings if f["check"] == "DKIM Authentication")
        assert dkim["result"] == "FAIL"
        assert dkim["severity"] == "HIGH"

    def test_dmarc_fails(self, phishing_paypal):
        findings = analyze_headers(phishing_paypal)
        dmarc = next(f for f in findings if f["check"] == "DMARC Authentication")
        assert dmarc["result"] == "FAIL"
        assert dmarc["severity"] == "CRITICAL"

    def test_reply_to_mismatch_detected(self, phishing_paypal):
        findings = analyze_headers(phishing_paypal)
        reply = next(f for f in findings if f["check"] == "Reply-To Mismatch")
        assert reply["result"] == "FAIL"
        assert reply["severity"] == "HIGH"

    def test_return_path_mismatch_detected(self, phishing_paypal):
        findings = analyze_headers(phishing_paypal)
        rpath = next(f for f in findings if f["check"] == "Return-Path Mismatch")
        assert rpath["result"] == "FAIL"

    def test_dangerous_attachment_flagged(self, phishing_paypal):
        findings = analyze_headers(phishing_paypal)
        dangerous = [f for f in findings if f["check"] == "Dangerous Attachment"]
        assert len(dangerous) == 1
        assert dangerous[0]["severity"] == "CRITICAL"
        assert ".xlsm" in dangerous[0]["detail"]

    def test_urgency_language_detected(self, phishing_paypal):
        findings = analyze_headers(phishing_paypal)
        urgency = [f for f in findings if f["check"] == "Urgency Language"]
        assert len(urgency) >= 1

    def test_display_name_spoofing_microsoft(self, phishing_microsoft):
        """The Microsoft phishing email puts an email in the display name."""
        findings = analyze_headers(phishing_microsoft)
        spoof = next(f for f in findings if f["check"] == "Display Name Spoofing")
        assert spoof["result"] == "FAIL"
        assert spoof["severity"] == "CRITICAL"


class TestLegitimateEmail:
    """Legitimate emails should NOT trigger red flags."""

    def test_spf_passes(self, legitimate_email):
        findings = analyze_headers(legitimate_email)
        spf = next(f for f in findings if f["check"] == "SPF Authentication")
        assert spf["result"] == "PASS"

    def test_dkim_passes(self, legitimate_email):
        findings = analyze_headers(legitimate_email)
        dkim = next(f for f in findings if f["check"] == "DKIM Authentication")
        assert dkim["result"] == "PASS"

    def test_dmarc_passes(self, legitimate_email):
        findings = analyze_headers(legitimate_email)
        dmarc = next(f for f in findings if f["check"] == "DMARC Authentication")
        assert dmarc["result"] == "PASS"

    def test_no_reply_to_mismatch(self, legitimate_email):
        findings = analyze_headers(legitimate_email)
        reply = next(f for f in findings if f["check"] == "Reply-To Mismatch")
        assert reply["result"] == "PASS"

    def test_no_dangerous_attachments(self, legitimate_email):
        findings = analyze_headers(legitimate_email)
        dangerous = [f for f in findings if f["check"] == "Dangerous Attachment"]
        assert len(dangerous) == 0

    def test_no_urgency_language(self, legitimate_email):
        findings = analyze_headers(legitimate_email)
        urgency = [f for f in findings if f["check"] == "Urgency Language"]
        assert len(urgency) == 0


class TestEdgeCases:
    """False positive suppression — ensure clean emails aren't flagged."""

    def test_no_high_severity_on_legitimate(self, legitimate_email):
        findings = analyze_headers(legitimate_email)
        high_or_above = [f for f in findings if f["severity"] in ("HIGH", "CRITICAL")]
        assert len(high_or_above) == 0
