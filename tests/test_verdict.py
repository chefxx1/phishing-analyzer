"""Tests for verdict calculation — the triage decision."""

import pytest
from header_analyzer import analyze_headers
from ioc_extractor import extract_iocs
from analyzer import calculate_verdict


class TestPhishingVerdict:
    """Phishing emails must be classified as MALICIOUS."""

    def test_paypal_phishing_is_malicious(self, phishing_paypal):
        findings = analyze_headers(phishing_paypal)
        iocs = extract_iocs(phishing_paypal)
        verdict = calculate_verdict(findings, iocs)
        assert verdict["verdict"] == "MALICIOUS"

    def test_microsoft_phishing_is_malicious(self, phishing_microsoft):
        findings = analyze_headers(phishing_microsoft)
        iocs = extract_iocs(phishing_microsoft)
        verdict = calculate_verdict(findings, iocs)
        assert verdict["verdict"] == "MALICIOUS"

    def test_phishing_has_reasons(self, phishing_paypal):
        findings = analyze_headers(phishing_paypal)
        iocs = extract_iocs(phishing_paypal)
        verdict = calculate_verdict(findings, iocs)
        assert len(verdict["reasons"]) > 0


class TestLegitimateVerdict:
    """Legitimate emails must NOT be classified as malicious."""

    def test_legitimate_is_clean(self, legitimate_email):
        findings = analyze_headers(legitimate_email)
        iocs = extract_iocs(legitimate_email)
        verdict = calculate_verdict(findings, iocs)
        assert verdict["verdict"] == "CLEAN"

    def test_clean_has_high_confidence(self, legitimate_email):
        findings = analyze_headers(legitimate_email)
        iocs = extract_iocs(legitimate_email)
        verdict = calculate_verdict(findings, iocs)
        assert verdict["confidence"] == "HIGH"
