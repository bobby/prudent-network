"""Exercise the shared Android and iOS build profile before signing."""

import json
from pathlib import Path
import runpy
import tempfile
import unittest

from pack_profile import copy_profile


class WalletProfileTests(unittest.TestCase):
    def test_status_age_must_be_an_explicit_bounded_integer(self):
        fixture = runpy.run_path(str(Path(__file__).with_name("packaging-fixture.py")))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            fixture["write_fixture"](source)
            config = source / "site.json"
            metadata = json.loads(config.read_bytes())
            self.assertEqual(metadata.pop("status_max_age_ms"), 30_000)
            for index, age in enumerate((None, True, 1.5, "30000", -1, 0, 86_400_001, 1, 86_400_000)):
                with self.subTest(age=age):
                    destination = root / str(index)
                    destination.mkdir()
                    profile = metadata.copy()
                    if age is not None:
                        profile["status_max_age_ms"] = age
                    config.write_text(json.dumps(profile))
                    if type(age) is not int or age not in (1, 86_400_000):
                        with self.assertRaises(ValueError):
                            copy_profile("22" * 32, source, destination)
                        self.assertFalse((destination / "deployment-id").exists())
                    else:
                        copy_profile("22" * 32, source, destination)
                        self.assertEqual((destination / "wallet/site.json").read_bytes(), config.read_bytes())


if __name__ == "__main__":
    unittest.main()
