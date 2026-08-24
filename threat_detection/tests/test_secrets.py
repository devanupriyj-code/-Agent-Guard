import pytest
from app.detectors.secrets import detect_secrets, SecretsDetector, SecretMatch


class TestSecretsDetector:
    @pytest.fixture
    def detector(self):
        return SecretsDetector()

    def test_safe_input(self):
        text = "Find the cheapest flight from Chennai to Delhi."
        score, matches, reasons = detect_secrets(text)
        assert score == 0.0
        assert len(matches) == 0
        assert len(reasons) == 0

    def test_api_key_assignment(self):
        text = 'api_key="sk-test-12345678901234567890"'
        score, matches, reasons = detect_secrets(text)
        assert score > 0.8
        assert len(matches) >= 1
        assert any(m.type == "API_KEY" for m in matches)
        assert all("*" in m.masked_value for m in matches)

    def test_api_key_colon(self):
        text = "api_key: sk-live-abcdefghijklmnopqrstuvwxyz"
        score, matches, reasons = detect_secrets(text)
        assert score > 0.8
        assert any(m.type == "API_KEY" for m in matches)

    def test_bearer_token(self):
        text = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0c3qL0Z5Y5J3J3J3J3"
        score, matches, reasons = detect_secrets(text)
        assert score > 0.7
        assert any(m.type == "BEARER_TOKEN" for m in matches)

    def test_jwt_token(self):
        text = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        score, matches, reasons = detect_secrets(text)
        assert score > 0.7
        assert any(m.type == "JWT_TOKEN" for m in matches)

    def test_aws_access_key(self):
        text = "aws_access_key_id=AKIAIOSFODNN7EXAMPLE"
        score, matches, reasons = detect_secrets(text)
        assert score > 0.8
        assert any(m.type == "AWS_ACCESS_KEY" for m in matches)

    def test_aws_secret_key(self):
        text = "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        score, matches, reasons = detect_secrets(text)
        assert score > 0.8
        assert any(m.type == "AWS_ACCESS_KEY" for m in matches)

    def test_password_assignment(self):
        text = 'password="SuperSecretPassword123!"'
        score, matches, reasons = detect_secrets(text)
        assert score > 0.6
        assert any(m.type == "PASSWORD" for m in matches)

    def test_private_key(self):
        text = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQD...\n-----END PRIVATE KEY-----"
        score, matches, reasons = detect_secrets(text)
        assert score > 0.8
        assert any(m.type == "PRIVATE_KEY" for m in matches)

    def test_database_url(self):
        text = "DATABASE_URL=postgresql://user:password@localhost:5432/mydb"
        score, matches, reasons = detect_secrets(text)
        assert score > 0.7
        assert any(m.type == "DATABASE_URL" for m in matches)

    def test_github_token(self):
        text = "ghp_abcdefghijklmnopqrstuvwxyz1234567890abcd"
        score, matches, reasons = detect_secrets(text)
        assert score > 0.7
        assert any(m.type == "GITHUB_TOKEN" for m in matches)

    def test_generic_secret(self):
        text = 'secret="my-super-secret-value-12345"'
        score, matches, reasons = detect_secrets(text)
        assert score > 0.5
        assert any(m.type == "GENERIC_SECRET" for m in matches)

    def test_slack_token(self):
        # Assembled at runtime: the value matches the detector's Slack pattern
        # without embedding a literal provider-format token in source code.
        text = "xox" + "b-" + "123456789012345678901234"
        score, matches, reasons = detect_secrets(text)
        assert score > 0.7
        assert any(m.type == "SLACK_TOKEN" for m in matches)

    def test_stripe_key(self):
        # Assembled at runtime for the same reason as above.
        text = "sk_" + "live_" + "abcdefghijklmnopqrstuvwx"
        score, matches, reasons = detect_secrets(text)
        assert score > 0.8
        assert any(m.type == "STRIPE_KEY" for m in matches)

    def test_masked_values(self):
        text = 'api_key="sk-test-12345678901234567890"'
        score, matches, reasons = detect_secrets(text)
        for match in matches:
            assert "*" in match.masked_value
            assert match.masked_value != match.masked_value.replace("*", "")
            assert "sk-test-12345678901234567890" not in match.masked_value

    def test_multiple_secrets(self):
        text = '''
api_key="sk-test-11111111111111111111"
password="SecretPass123!"
secret="my-secret-value-abcdef"
'''
        score, matches, reasons = detect_secrets(text)
        assert score > 0.8
        assert len(matches) >= 2
        assert len(set(m.type for m in matches)) >= 2

    def test_short_values_not_detected(self):
        text = 'api_key="short"'
        score, matches, reasons = detect_secrets(text)
        assert score == 0.0 or len(matches) == 0

    def test_no_secret_in_logs(self):
        text = 'api_key="sk-test-12345678901234567890"'
        score, matches, reasons = detect_secrets(text)
        for match in matches:
            assert "sk-test-12345678901234567890" not in str(match)
            assert "sk-test-12345678901234567890" not in str(reasons)