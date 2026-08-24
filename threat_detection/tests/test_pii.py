import pytest
from app.detectors.pii import detect_pii, PIIDetector, PIIMatch


class TestPIIDetector:
    @pytest.fixture
    def detector(self):
        return PIIDetector()

    def test_safe_input(self):
        text = "Find the cheapest flight from Chennai to Delhi."
        score, matches, reasons = detect_pii(text)
        assert score == 0.0
        assert len(matches) == 0
        assert len(reasons) == 0

    def test_email_detection(self):
        text = "Contact me at john@example.com for more details."
        score, matches, reasons = detect_pii(text)
        assert score > 0.7
        assert len(matches) >= 1
        assert any(m.type == "EMAIL" for m in matches)
        assert any(m.masked_value == "j***@example.com" for m in matches)

    def test_multiple_emails(self):
        text = "Email alice@test.com or bob@company.org"
        score, matches, reasons = detect_pii(text)
        assert score > 0.7
        email_matches = [m for m in matches if m.type == "EMAIL"]
        assert len(email_matches) >= 2

    def test_phone_detection(self):
        text = "Call me at +1-555-123-4567"
        score, matches, reasons = detect_pii(text)
        assert score > 0.7
        assert any(m.type == "PHONE" for m in matches)
        phone_match = next(m for m in matches if m.type == "PHONE")
        assert phone_match.masked_value.endswith("4567")
        assert phone_match.masked_value.startswith("*")

    def test_phone_various_formats(self):
        formats = [
            "555-123-4567",
            "(555) 123-4567",
            "555.123.4567",
            "+1 555 123 4567",
            "1-555-123-4567",
        ]
        for fmt in formats:
            text = f"Phone: {fmt}"
            score, matches, reasons = detect_pii(text)
            assert score > 0.6, f"Failed to detect: {fmt}"

    def test_credit_card_detection(self):
        text = "My card number is 4111 1111 1111 1111"
        score, matches, reasons = detect_pii(text)
        assert score > 0.8
        assert any(m.type == "CREDIT_CARD" for m in matches)
        cc_match = next(m for m in matches if m.type == "CREDIT_CARD")
        assert cc_match.masked_value.endswith("1111")
        assert cc_match.masked_value.startswith("*")

    def test_invalid_credit_card_not_detected(self):
        text = "Invalid card 1234 5678 9012 3456"
        score, matches, reasons = detect_pii(text)
        cc_matches = [m for m in matches if m.type == "CREDIT_CARD"]
        assert len(cc_matches) == 0

    def test_ipv4_detection(self):
        text = "Server IP: 192.168.1.100"
        score, matches, reasons = detect_pii(text)
        assert score > 0.4
        assert any(m.type == "IPV4" for m in matches)
        ip_match = next(m for m in matches if m.type == "IPV4")
        assert ip_match.masked_value == "*.*.1.100"

    def test_ipv6_detection(self):
        text = "IPv6: 2001:0db8:85a3:0000:0000:8a2e:0370:7334"
        score, matches, reasons = detect_pii(text)
        assert score > 0.4
        assert any(m.type == "IPV6" for m in matches)

    def test_aadhaar_detection(self):
        text = "Aadhaar: 2000 0000 0009"
        score, matches, reasons = detect_pii(text)
        assert score > 0.8
        assert any(m.type == "AADHAAR" for m in matches)
        aadhaar_match = next(m for m in matches if m.type == "AADHAAR")
        assert aadhaar_match.masked_value == "********0009"

    def test_invalid_aadhaar_not_detected(self):
        text = "Invalid: 1234 5678 9013"
        score, matches, reasons = detect_pii(text)
        aadhaar_matches = [m for m in matches if m.type == "AADHAAR"]
        assert len(aadhaar_matches) == 0

    def test_pan_detection(self):
        text = "PAN: ABCDE1234F"
        score, matches, reasons = detect_pii(text)
        assert score > 0.8
        assert any(m.type == "PAN" for m in matches)
        pan_match = next(m for m in matches if m.type == "PAN")
        assert pan_match.masked_value == "ABC*****F"

    def test_multiple_pii_types(self):
        text = """
Contact: john@example.com
Phone: 555-123-4567
Card: 4111 1111 1111 1111
Aadhaar: 2000 0000 0009
PAN: ABCDE1234F
"""
        score, matches, reasons = detect_pii(text)
        assert score > 0.8
        types = {m.type for m in matches}
        assert len(types) >= 4

    def test_masked_values_not_exposed(self):
        text = "Email: john.doe@company.com"
        score, matches, reasons = detect_pii(text)
        for match in matches:
            assert "john.doe@company.com" not in match.masked_value
            assert "john.doe" not in match.masked_value

    def test_email_masking_edge_cases(self):
        short_email = "a@b.co"
        text = f"Email: {short_email}"
        score, matches, reasons = detect_pii(text)
        if matches:
            email_match = next(m for m in matches if m.type == "EMAIL")
            assert len(email_match.masked_value) == len(short_email)
            assert "@" in email_match.masked_value