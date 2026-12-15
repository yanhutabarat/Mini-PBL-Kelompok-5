import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from file_analyzer import analyze_file


class FileAnalyzerTests(unittest.TestCase):
    @patch("file_analyzer.get_api_key", return_value=None)
    def test_hashes_file_and_reports_extension(self, _get_api_key):
        content = b"example file"
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sample.exe"
            path.write_bytes(content)

            result = analyze_file(str(path))

        self.assertEqual(result["sha256"], hashlib.sha256(content).hexdigest())
        self.assertEqual(result["size_bytes"], len(content))
        self.assertEqual(result["extension"], ".exe")
        self.assertEqual(result["score"], 15)
        self.assertEqual(result["status"], "LOW")

    @patch("file_analyzer._check_virustotal_hash")
    @patch("file_analyzer.get_api_key", return_value="test-key")
    def test_unavailable_scan_is_reported_without_adding_detections(
        self, _get_api_key, check_hash
    ):
        check_hash.return_value = (None, "VirusTotal: scan statistics unavailable.")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sample.pdf"
            path.write_bytes(b"example file")

            result = analyze_file(str(path))

        self.assertEqual(result["score"], 0)
        self.assertIn("unavailable", result["reputation"])
        self.assertIn("data yang tersedia", result["recommendation"])

    def test_missing_file_raises_error(self):
        with self.assertRaises(FileNotFoundError):
            analyze_file("missing-file-for-test.exe")


if __name__ == "__main__":
    unittest.main()
