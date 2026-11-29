import unittest
from http_security_headers_audit.cli import audit, parse_headers

class HeaderAuditTests(unittest.TestCase):
    def test_case_insensitive_headers(self):
        headers = parse_headers("Strict-Transport-Security: max-age=31536000\nX-Content-Type-Options: nosniff\n")
        report = {item["header"]: item for item in audit(headers)}
        self.assertEqual(report["strict-transport-security"]["status"], "present")
        self.assertEqual(report["x-content-type-options"]["status"], "present")

    def test_duplicate_headers_are_reported(self):
        headers = parse_headers("Referrer-Policy: no-referrer\nreferrer-policy: origin\n")
        report = {item["header"]: item for item in audit(headers)}
        self.assertEqual(report["referrer-policy"]["status"], "duplicate")

if __name__ == "__main__":
    unittest.main()
