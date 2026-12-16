"""Synthetic SimpleX API replies for the isolated lab."""

from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from simplex_lab import private_group_pq_ratchet, verify_direct_pq_ratchet


def client(flags):
    peer = Mock()
    connection = {"activeConn": {"connectionCode": "private", **flags}}
    peer.command.return_value = {"member": connection, "contact": connection, "connectionCode": "private"}
    return peer


class RatchetTests(unittest.TestCase):
    def group(self, left, right):
        first, second = client(left), client(right)
        report = private_group_pq_ratchet(first, second, "#sample", "Alice", "Carol")
        first.command.assert_called_once_with("/info #sample @Carol")
        second.command.assert_called_once_with("/info #sample @Alice")
        self.assertNotIn("private", str(report))
        return report

    def test_capability_does_not_supply_missing_directions(self):
        left = {"pqSupport": False, "pqSndEnabled": None, "pqRcvEnabled": False}
        right = {"pqSupport": True, "pqSndEnabled": True}
        report = self.group(left, right)
        self.assertEqual(report["sampled_group_pair_pq_support"], {"first": "off", "second": "on"})
        self.assertEqual(report["sampled_group_pair_endpoint_states"], {
            "first": {"send": "unreported", "receive": "off"},
            "second": {"send": "on", "receive": "unreported"},
        })
        self.assertEqual(report["sampled_group_pair_reported_pq_ratchet"], "unreported")

    def test_complete_observations(self):
        on = {"pqSndEnabled": True, "pqRcvEnabled": True}
        off = {"pqSndEnabled": False, "pqRcvEnabled": False}
        for left, right, expected in [
            (on, on, "enabled_in_both_directions_at_both_endpoints"),
            (off, off, "disabled_in_both_directions_at_both_endpoints"),
            (on, off, "mixed"),
            (on, {**on, "pqRcvEnabled": False}, "mixed"),
        ]:
            self.assertEqual(self.group(left, right)["sampled_group_pair_reported_pq_ratchet"], expected)

    def test_direct_requires_four_active_directions(self):
        for flags in ({"pqSupport": True}, {"pqSndEnabled": True, "pqRcvEnabled": False}):
            with self.assertRaisesRegex(RuntimeError, "bidirectional PQ"):
                verify_direct_pq_ratchet(client(flags), client(flags), "Alice", "Bob")

    def test_malformed_flags_are_rejected_without_echo(self):
        for flags in ({"pqSndEnabled": 1}, {"pqRcvEnabled": "true"}, {"pqSupport": {}}):
            with self.assertRaisesRegex(RuntimeError, "^invalid SimpleX PQ flag$"):
                self.group(flags, {})
