import unittest
from unittest.mock import call, patch

import Main


class MainMenuTests(unittest.TestCase):
    @patch("Main.log_analysis")
    @patch("Main.analyze_url")
    @patch("Main.analyze_file")
    @patch("Main.print_url_report")
    @patch("Main.print_file_report")
    @patch("Main.banner")
    @patch("builtins.input", side_effect=["1", "google.com", "2", "sample.pdf", "5"])
    def test_records_both_url_and_file_analyses(
        self,
        _input,
        _banner,
        _print_file_report,
        _print_url_report,
        analyze_file,
        analyze_url,
        log_analysis,
    ):
        url_result = {"url": "https://google.com"}
        file_result = {"file_path": "sample.pdf"}
        analyze_url.return_value = url_result
        analyze_file.return_value = file_result

        Main.main_menu()

        self.assertEqual(
            log_analysis.call_args_list,
            [call("url", url_result), call("file", file_result)],
        )


if __name__ == "__main__":
    unittest.main()
