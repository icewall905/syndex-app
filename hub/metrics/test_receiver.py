"""Regression coverage for ingestion and Prometheus exposition."""

from datetime import datetime, timezone
import hashlib
import hmac
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from hub.metrics import receiver


class ReceiverTest(unittest.TestCase):
    def setUp(self):
        staging = tempfile.TemporaryDirectory()
        self.addCleanup(staging.cleanup)
        data = Path(staging.name)
        for directory in ("agents", "snapshots"):
            (data / directory).mkdir()
        settings = patch.object(receiver, "DATA", data)
        settings.start()
        self.addCleanup(settings.stop)
        self.token = "A" * 43
        (data / "agents" / "pilot").write_text(receiver.digest(self.token))
        self.now = 1_800_000_000

    def test_authentication(self):
        token = "Bearer " + self.token
        self.assertTrue(receiver.authenticate("pilot", token))
        self.assertFalse(receiver.authenticate("pilot", "Bearer " + "B" * 43))
        self.assertFalse(receiver.authenticate("other", token))
        self.assertFalse(receiver.authenticate("../pilot", token))

    def test_device_grant_registers_one_credential(self):
        key = b"x" * 32
        (receiver.DATA / "reporting-enrollment.key").write_bytes(key)
        name = "device-" + "a" * 24
        prefix = f"{name}.{self.now + 900}"
        signature = hmac.new(key, f"reporting-enrollment:{prefix}".encode(), hashlib.sha256).hexdigest()
        code = f"{prefix}.{signature}"
        token_hash = receiver.digest(self.token)
        self.assertEqual(receiver.register_device(code, token_hash, self.now), (200, {"agent": name}))
        self.assertTrue(receiver.authenticate(name, "Bearer " + self.token))
        self.assertEqual(receiver.register_device(code, token_hash, self.now)[0], 200)
        self.assertEqual(receiver.register_device(code, receiver.digest("B" * 43), self.now)[0], 409)
        self.assertEqual(receiver.register_device(code, token_hash, self.now + 900)[0], 403)
        self.assertEqual(receiver.register_device(code[:-1] + ("0" if code[-1] != "0" else "1"), token_hash, self.now)[0], 403)

    def test_exposition_and_staleness(self):
        snapshot = {
            "schema_version": 1,
            "sampled_at": datetime.fromtimestamp(self.now, timezone.utc).isoformat(),
            "docker": {"status": "ok", "data": [{"name": 'example"name', "cpu_percent": 20}]},
            "pve_storage": {"status": "ok", "data": [
                {"storage": "local", "type": "dir", "used": 80, "total": 100}
            ]},
            "systemd": {"status": "ok", "data": [{"unit": "example.service", "active": "failed"}]},
            "pve_details": {"status": "ok", "data": {
                "node": {"status": "ok", "sampled_at": self.now, "data": [
                    {"version": "8.4", "kernel": "example", "subscription": "none", "iowait": 0.1},
                ]},
                "backup_guests": {"status": "ok", "data": [
                    {"storage": "pbs", "vmid": 101, "latest_verified": True},
                ]},
                "guest_filesystem": {"status": "ok", "data": [
                    {"vmid": 101, "type": "qemu", "mount": "/", "fstype": "ext4", "used_percent": 94},
                ]},
                "ceph": {"status": "unsupported"},
            }},
        }
        self.assertTrue(receiver.ingest("pilot", snapshot, self.now))
        self.assertFalse(receiver.ingest("pilot", snapshot, self.now + 1))
        fresh = receiver.scrape(self.now).decode()
        self.assertIn('syndex_probe_docker_cpu_percent{agent="pilot",name="example\\"name"} 20', fresh)
        self.assertIn('syndex_probe_pve_storage_used_percent{agent="pilot",storage="local",type="dir"} 80.0', fresh)
        self.assertIn('syndex_probe_systemd_unit_failed{agent="pilot",unit="example.service"} 1', fresh)
        self.assertIn('syndex_probe_pve_node_iowait{agent="pilot"} 0.1', fresh)
        self.assertIn('syndex_probe_pve_backup_guests_latest_verified{agent="pilot",storage="pbs",vmid="101"} 1', fresh)
        self.assertIn('syndex_probe_pve_collection_supported{agent="pilot",group="ceph"} 0', fresh)
        self.assertIn(
            'syndex_probe_pve_guest_filesystem_used_percent{agent="pilot",vmid="101",type="qemu",mount="/",fstype="ext4"} 94',
            fresh,
        )
        stale = receiver.scrape(self.now + receiver.STALE_AFTER + 1).decode()
        self.assertIn('syndex_probe_up{agent="pilot"} 0', stale)
        self.assertNotIn("syndex_probe_docker_cpu_percent", stale)
        with self.assertRaises(ValueError):
            receiver.ingest("pilot", snapshot, self.now + receiver.STALE_AFTER + 1)
