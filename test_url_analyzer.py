import unittest
from unittest.mock import patch

from url_analyzer import analyze_url, check_google, normalize_url, validate_url


class UrlValidationTests(unittest.TestCase):
    def test_normalizes_domain_to_https_url(self):
        self.assertEqual(normalize_url("google.com"), "https://google.com")

    def test_preserves_explicit_http_url(self):
        self.assertEqual(
            normalize_url("http://example.com/file.exe"),
            "http://example.com/file.exe",
        )

    def test_accepts_valid_https_url(self):
        parsed, uses_ip_address = validate_url("https://example.com/download/file.zip")

        self.assertEqual(parsed.hostname, "example.com")
        self.assertFalse(uses_ip_address)

    def test_accepts_valid_ipv4_url(self):
        parsed, uses_ip_address = validate_url("http://127.0.0.1:8080/file.exe")

        self.assertEqual(parsed.hostname, "127.0.0.1")
        self.assertTrue(uses_ip_address)

    def test_rejects_backslash(self):
        with self.assertRaisesRegex(ValueError, "backslash"):
            validate_url("https://example.com\\evil")

    def test_rejects_credentials(self):
        with self.assertRaisesRegex(ValueError, "pengguna atau password"):
            validate_url("https://user:pass@example.com/file")

    def test_rejects_empty_port(self):
        with self.assertRaisesRegex(ValueError, "(?i)port"):
            validate_url("https://example.com:")

    def test_rejects_invalid_percent_escape(self):
        with self.assertRaisesRegex(ValueError, "escape persen"):
            validate_url("https://example.com/file%ZZ")


class UrlAnalysisTests(unittest.TestCase):
    @patch("url_analyzer.get_api_key", return_value=None)
    def test_analyzes_domain_without_scheme(self, _get_api_key):
        result = analyze_url("google.com")

        self.assertEqual(result["url"], "https://google.com")
        self.assertEqual(result["status"], "CLEAN")

    @patch("url_analyzer.get_api_key", return_value=None)
    def test_risky_extension_increases_score(self, _get_api_key):
        result = analyze_url("http://203.0.113.10/download/file.exe")

        self.assertEqual(result["score"], 50)
        self.assertEqual(result["status"], "HIGH")

    @patch("url_analyzer.get_json", return_value=[])
    def test_google_response_must_be_object(self, _request_json):
        detected, message = check_google("https://example.com", "key")

        self.assertIsNone(detected)
        self.assertEqual(message, "scan statistics unavailable")


if __name__ == "__main__":
    unittest.main()
