#!/usr/bin/env python3
"""Verify fleet authorization and release reconciliation without SSH or systemd."""
import ipaddress
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import scout_reporting_worker as worker


class ScoutReportingTest(unittest.TestCase):
    def setUp(self):
        self.net = [ipaddress.ip_network("192.0.2.0/24")]
        self.host = {"agent": "fixture", "host_key": "ssh-ed25519 YWJj"}

    def test_only_exact_unique_unprotected_enrollments(self):
        self.assertEqual(
            worker.enrolled_hosts({"192.0.2.5": self.host}, self.net, set()),
            {"192.0.2.5": ("fixture", "ssh-ed25519 YWJj")},
        )
        for addresses, protected in (
            (["192.0.2.5"], {"192.0.2.5"}),
            (["192.0.2.0"], set()),
            (["198.51.100.5"], set()),
            (["192.0.2.5", "192.0.2.6"], set()),
        ):
            with self.subTest(addresses=addresses), self.assertRaises(ValueError):
                worker.enrolled_hosts(dict.fromkeys(addresses, self.host), self.net, protected)
        with self.assertRaises(ValueError):
            worker.enrolled_hosts({"192.0.2.5": self.host | {"host_key": "ssh-ed25519 YWJj\nextra"}}, self.net, set())

    def test_discovery_cannot_expand_fleet_and_release_changes_trigger_updates(self):
        targets = worker.enrolled_hosts({"192.0.2.5": self.host}, self.net, set())
        status = {"install": False, "update": False, "addresses": ["198.51.100.4", "192.0.2.5"]}
        with (
            tempfile.TemporaryDirectory() as folder,
            patch.object(worker, "stage_release", return_value="release-one") as stage,
            patch.object(worker, "install", return_value=0) as install,
        ):
            private = Path(folder)
            state_file = private / "state.json"
            state = {}
            worker.reconcile(targets, status, state, state_file, private)
            stage.assert_not_called()
            status["install"] = True
            worker.reconcile(targets, status, state, state_file, private)
            worker.reconcile(targets, status, state, state_file, private)
            self.assertEqual(install.call_count, 1)
            self.assertEqual(install.call_args.args[1:5], ("192.0.2.5", "fixture", self.host["host_key"], "install"))
            stage.return_value = "release-two"
            status.update(install=False, update=True)
            worker.reconcile(targets, status, state, state_file, private)
            self.assertEqual(install.call_count, 2)
            self.assertEqual(install.call_args.args[4], "update")

    def test_failed_upgrade_is_retried_and_policy_changes_take_effect(self):
        targets = worker.enrolled_hosts({"192.0.2.5": self.host}, self.net, set())
        status = {"install": False, "update": True, "addresses": ["192.0.2.5"]}
        with (
            tempfile.TemporaryDirectory() as folder,
            patch.object(worker, "stage_release", return_value="release-one"),
            patch.object(worker, "install", side_effect=[20, 0]) as install,
        ):
            private = Path(folder)
            state_file = private / "state.json"
            state = {}
            worker.reconcile(targets, status, state, state_file, private)
            worker.reconcile(targets, status, state, state_file, private)
            self.assertEqual(install.call_count, 1)
            status["install"] = True
            worker.reconcile(targets, status, state, state_file, private)
            self.assertEqual(install.call_args.args[4], "both")
            self.assertIn("applied", state["192.0.2.5"])


if __name__ == "__main__":
    unittest.main()
