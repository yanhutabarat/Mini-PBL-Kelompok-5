import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import api_config


class ApiConfigTests(unittest.TestCase):
    def test_save_get_and_clear_key(self):
        with tempfile.TemporaryDirectory() as folder:
            config_path = Path(folder) / "keys.json"
            with patch.object(api_config, "CONFIG_PATH", config_path):
                with patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("VIRUSTOTAL_API_KEY", None)
                    api_config.set_api_key("virustotal", "test-key")
                    self.assertEqual(api_config.get_api_key("virustotal"), "test-key")

                    api_config.clear_api_key("virustotal")

                    self.assertIsNone(api_config.get_api_key("virustotal"))
                    self.assertEqual(json.loads(config_path.read_text()), {})


if __name__ == "__main__":
    unittest.main()
