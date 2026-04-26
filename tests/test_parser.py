"""Tests for the .eml parser."""

import pytest


class TestParserPhishing:
    """Verify parser correctly extracts fields from a phishing email."""

    def test_extracts_from_address(self, phishing_paypal):
        assert phishing_paypal["headers"]["from_address"] == "security@paypal.com"

    def test_extracts_reply_to(self, phishing_paypal):
        assert phishing_paypal["headers"]["reply_to_address"] == "paypal-verify@secure-paypa1.com"

    def test_extracts_subject(self, phishing_paypal):
        assert "unauthorized transaction" in phishing_paypal["headers"]["subject"].lower()

    def test_extracts_return_path(self, phishing_paypal):
        assert phishing_paypal["headers"]["return_path"] == "alerts-noreply@secure-paypa1.com"

    def test_extracts_spf_fail(self, phishing_paypal):
        assert phishing_paypal["authentication"]["spf"] == "fail"

    def test_extracts_dkim_fail(self, phishing_paypal):
        assert phishing_paypal["authentication"]["dkim"] == "fail"

    def test_extracts_dmarc_fail(self, phishing_paypal):
        assert phishing_paypal["authentication"]["dmarc"] == "fail"

    def test_extracts_plain_body(self, phishing_paypal):
        assert "unauthorized transaction" in phishing_paypal["body"]["plain"].lower()

    def test_extracts_html_body(self, phishing_paypal):
        assert "<html>" in phishing_paypal["body"]["html"].lower()

    def test_extracts_attachment(self, phishing_paypal):
        assert len(phishing_paypal["attachments"]) == 1
        att = phishing_paypal["attachments"][0]
        assert att["filename"] == "transaction_details.xlsm"
        assert att["sha256"]  # hash should exist

    def test_extracts_received_chain(self, phishing_paypal):
        assert len(phishing_paypal["received_chain"]) >= 1


class TestParserLegitimate:
    """Verify parser handles legitimate emails correctly."""

    def test_extracts_from_address(self, legitimate_email):
        assert legitimate_email["headers"]["from_address"] == "newsletter@company.com"

    def test_no_reply_to(self, legitimate_email):
        assert legitimate_email["headers"]["reply_to_address"] == ""

    def test_spf_pass(self, legitimate_email):
        assert legitimate_email["authentication"]["spf"] == "pass"

    def test_dkim_pass(self, legitimate_email):
        assert legitimate_email["authentication"]["dkim"] == "pass"

    def test_dmarc_pass(self, legitimate_email):
        assert legitimate_email["authentication"]["dmarc"] == "pass"

    def test_no_attachments(self, legitimate_email):
        assert len(legitimate_email["attachments"]) == 0

    def test_plain_body_present(self, legitimate_email):
        assert "engineering update" in legitimate_email["body"]["plain"].lower()
