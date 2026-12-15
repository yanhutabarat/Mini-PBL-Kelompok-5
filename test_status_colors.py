import unittest
from unittest.mock import patch

from status_colors import format_status


class StatusColorTests(unittest.TestCase):
    @patch("status_colors.sys.stdout")
    def test_colors_safe_and_warning_statuses_in_a_terminal(self, stdout):
        stdout.isatty.return_value = True

        self.assertEqual(format_status("SAFE"), "\033[92mSAFE\033[0m")
        self.assertEqual(format_status("WARNING"), "\033[91mWARNING\033[0m")
        self.assertEqual(format_status("CLEAN"), "\033[92mCLEAN\033[0m")
        self.assertEqual(format_status("HIGH"), "\033[91mHIGH\033[0m")

    @patch("status_colors.sys.stdout")
    def test_does_not_color_status_when_output_is_not_a_terminal(self, stdout):
        stdout.isatty.return_value = False

        self.assertEqual(format_status("MEDIUM"), "MEDIUM")
        self.assertEqual(format_status("UNKNOWN"), "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
