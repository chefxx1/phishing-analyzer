"""Tests for IOC extraction."""

import pytest
from ioc_extractor import extract_iocs


class TestPhishingIOCs:
    """Phishing emails should yield actionable IOCs."""

    def test_extracts_phishing_url(self, phishing_paypal):
        iocs = extract_iocs(phishing_paypal)
        urls = iocs["urls"]
        assert any("secure-paypa1.com" in u for u in urls)

    def test_extracts_domain(self, phishing_paypal):
        iocs = extract_iocs(phishing_paypal)
        assert "secure-paypa1.com" in iocs["domains"]

    def test_extracts_external_ip(self, phishing_paypal):
        iocs = extract_iocs(phishing_paypal)
        assert "198.51.100.77" in iocs["ip_addresses"]

    def test_extracts_attachment_hash(self, phishing_paypal):
        iocs = extract_iocs(phishing_paypal)
        assert len(iocs["file_hashes"]) == 1
        assert iocs["file_hashes"][0]["filename"] == "transaction_details.xlsm"
        assert len(iocs["file_hashes"][0]["sha256"]) == 64

    def test_finds_link_mismatch(self, phishing_paypal):
        """The PayPal email shows paypal.com in display text but links to secure-paypa1.com."""
        iocs = extract_iocs(phishing_paypal)
        assert len(iocs["link_mismatches"]) >= 1
        mismatch = iocs["link_mismatches"][0]
        assert "paypal.com" in mismatch["display_domain"]
        assert "secure-paypa1.com" in mismatch["actual_domain"]

    def test_microsoft_shortened_url(self, phishing_microsoft):
        """The Microsoft phishing email uses bit.ly."""
        iocs = extract_iocs(phishing_microsoft)
        assert len(iocs["shortened_urls"]) >= 1
        assert any("bit.ly" in u for u in iocs["shortened_urls"])

    def test_microsoft_link_mismatch(self, phishing_microsoft):
        """Shows login.microsoft.com but goes to m1crosoft-security.com."""
        iocs = extract_iocs(phishing_microsoft)
        assert len(iocs["link_mismatches"]) >= 1


class TestLegitimateIOCs:
    """Legitimate emails should have minimal/clean IOCs."""

    def test_no_link_mismatches(self, legitimate_email):
        iocs = extract_iocs(legitimate_email)
        assert len(iocs["link_mismatches"]) == 0

    def test_no_shortened_urls(self, legitimate_email):
        iocs = extract_iocs(legitimate_email)
        assert len(iocs["shortened_urls"]) == 0

    def test_no_file_hashes(self, legitimate_email):
        iocs = extract_iocs(legitimate_email)
        assert len(iocs["file_hashes"]) == 0

    def test_no_external_ips(self, legitimate_email):
        """Internal email from 10.0.0.5 should not produce external IP IOCs."""
        iocs = extract_iocs(legitimate_email)
        assert len(iocs["ip_addresses"]) == 0
