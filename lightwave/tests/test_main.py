import unittest
from unittest.mock import patch

from lightwave.safe_inspector import inspect_target, normalize_host, resolve_addresses


class NormalizeHostTests(unittest.TestCase):
    def test_normalizes_url_and_case(self):
        self.assertEqual(normalize_host("HTTPS://Example.COM/path"), "example.com")

    def test_accepts_ipv6(self):
        self.assertEqual(normalize_host("2001:4860:4860::8888"), "2001:4860:4860::8888")

    def test_rejects_credentials_and_nonstandard_port(self):
        with self.assertRaises(ValueError):
            normalize_host("https://user:pass@example.com")
        with self.assertRaises(ValueError):
            normalize_host("https://example.com:8080")

    def test_rejects_invalid_name(self):
        with self.assertRaises(ValueError):
            normalize_host("not a domain")


class ResolveTests(unittest.TestCase):
    @patch("lightwave.safe_inspector.socket.getaddrinfo")
    def test_deduplicates_addresses(self, getaddrinfo):
        getaddrinfo.return_value = [
            (2, 1, 6, "", ("203.0.113.5", 443)),
            (2, 1, 6, "", ("203.0.113.5", 443)),
        ]
        self.assertEqual(resolve_addresses("example.com"), ["203.0.113.5"])

    @patch("lightwave.safe_inspector.inspect_tls")
    @patch("lightwave.safe_inspector.resolve_addresses", return_value=["127.0.0.1"])
    def test_private_ip_never_connects(self, _resolve, inspect_tls):
        report = inspect_target("localhost")
        inspect_tls.assert_not_called()
        self.assertEqual(report["addresses"][0]["scope"], "локальный/служебный")


if __name__ == "__main__":
    unittest.main()
