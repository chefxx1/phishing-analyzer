"""Shared fixtures for phishing analyzer tests."""

import pytest
from pathlib import Path

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"


@pytest.fixture
def phishing_paypal():
    """Parsed phishing email impersonating PayPal."""
    from parser import parse_eml
    return parse_eml(SAMPLES_DIR / "phishing_paypal.eml")


@pytest.fixture
def phishing_microsoft():
    """Parsed phishing email impersonating Microsoft."""
    from parser import parse_eml
    return parse_eml(SAMPLES_DIR / "phishing_microsoft.eml")


@pytest.fixture
def legitimate_email():
    """Parsed legitimate internal newsletter."""
    from parser import parse_eml
    return parse_eml(SAMPLES_DIR / "legitimate_newsletter.eml")
