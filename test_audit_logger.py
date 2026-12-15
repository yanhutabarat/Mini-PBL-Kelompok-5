import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import audit_logger


class AuditLoggerTests(unittest.TestCase):
    def test_logs_url_and_file_analyses_for_history(self):
        with tempfile.TemporaryDirectory() as folder:
            log_path = Path(folder) / "audit.jsonl"
            with patch.object(audit_logger, "AUDIT_LOG_PATH", log_path):
                audit_logger.log_analysis(
                    "url",
                    {
                        "url": "https://example.com",
                        "score": 15,
                        "status": "LOW",
                        "findings": ["HTTP indicator"],
                        "reputation_checks": ["VirusTotal: unavailable"],
                        "recommendation": "Verify source",
                    },
                )
                audit_logger.log_analysis(
                    "file",
                    {
                        "file_path": "sample.exe",
                        "size_bytes": 4,
                        "extension": ".exe",
                        "sha256": "abc123",
                        "score": 15,
                        "status": "LOW",
                        "findings": ["Risky extension"],
                        "reputation": "VirusTotal: skipped",
                        "recommendation": "Verify source",
                    },
                )

                entries = audit_logger.read_audit_log()

            self.assertEqual([entry["type"] for entry in entries], ["URL", "File"])
            self.assertEqual(entries[0]["input"], "https://example.com")
            self.assertEqual(entries[0]["reputation"], ["VirusTotal: unavailable"])
            self.assertEqual(entries[1]["sha256"], "abc123")
            self.assertEqual(entries[1]["size_bytes"], 4)
            self.assertTrue(entries[0]["timestamp"])

    def test_reports_corrupt_history_instead_of_skipping_it(self):
        with tempfile.TemporaryDirectory() as folder:
            log_path = Path(folder) / "audit.jsonl"
            log_path.write_text("{invalid json}\n", encoding="utf-8")
            with patch.object(audit_logger, "AUDIT_LOG_PATH", log_path):
                with self.assertRaisesRegex(RuntimeError, "line 1"):
                    audit_logger.read_audit_log()

    def test_missing_history_is_empty(self):
        with tempfile.TemporaryDirectory() as folder:
            log_path = Path(folder) / "missing.jsonl"
            with patch.object(audit_logger, "AUDIT_LOG_PATH", log_path):
                self.assertEqual(audit_logger.read_audit_log(), [])


if __name__ == "__main__":
    unittest.main()
