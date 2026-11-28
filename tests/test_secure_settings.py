import os
import tempfile
import unittest
from pathlib import Path

from secure_settings import load_protected_settings, save_protected_settings


@unittest.skipUnless(os.name == "nt", "Windows DPAPI test")
class SecureSettingsTest(unittest.TestCase):
    def test_dpapi_round_trip_does_not_serialize_plaintext(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "secrets.json"
            secret = "a-unique-test-token-123"
            save_protected_settings(path, {"hmac_key": secret})
            self.assertNotIn(secret.encode("utf-8"), path.read_bytes())
            self.assertEqual(load_protected_settings(path), {"hmac_key": secret})


if __name__ == "__main__":
    unittest.main()
