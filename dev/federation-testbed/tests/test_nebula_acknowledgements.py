import json
from pathlib import Path
import runpy
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
try:
    checker = runpy.run_path(str(SCRIPTS / "nebula-check-acknowledgements.py"))
finally:
    sys.path.pop(0)


class ReceiverAcknowledgementTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "receipt.json"
        self.target = {"generation": 4}
        self.digest = "ab" * 32
        self.binding = "cd" * 32
        self.collection_id = "05" * 32
        self.receipt = {
            "receiver": "site-a",
            "collection_id": self.collection_id,
            "target_generation": 4,
            "last_acknowledged_generation": 4,
            "reload_pending": False,
            "withdrawn_subjects_without_records": 0,
            "inventory_sha256": self.digest,
            "publisher_deployment_sha256": self.binding,
        }

    def evaluate(self, **updates):
        self.path.write_text(json.dumps(self.receipt | updates), encoding="utf-8")
        return checker["evaluate_receipt"]("site-a", self.path, self.target,
                                           self.digest, self.binding, self.collection_id)

    def test_exact_inventory_and_receiver_are_required(self):
        self.assertEqual(self.evaluate(), "acknowledged")
        self.assertEqual(self.evaluate(inventory_sha256="ba" * 32), "different_inventory")
        self.assertEqual(self.evaluate(receiver="site-b"), "wrong_receiver")
        self.assertEqual(self.evaluate(publisher_deployment_sha256="ef" * 32),
                         "wrong_publisher_or_deployment")

    def test_identical_inventory_from_another_collection_is_rejected(self):
        self.assertEqual(self.evaluate(collection_id="12" * 32), "wrong_collection")

    def test_target_without_live_acknowledgement_remains_incomplete(self):
        self.assertEqual(self.evaluate(reload_pending=True), "reload_unconfirmed")
        self.assertEqual(self.evaluate(last_acknowledged_generation=3), "reload_unconfirmed")
        self.assertEqual(self.evaluate(withdrawn_subjects_without_records=1), "incomplete_inventory")


if __name__ == "__main__":
    unittest.main()
