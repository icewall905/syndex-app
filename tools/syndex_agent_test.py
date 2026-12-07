#!/usr/bin/env python3
"""Verify the Reporting Client release, bootstrap and daily update contract."""
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import publish_reporting_client as publisher
import syndex_agent as agent


ORIGIN = "https://syndex.example.net"


class SyndexAgentTest(unittest.TestCase):
    def test_release_integrity_and_bootstrap_origin(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            output = root / "dist"
            digest = publisher.publish(publisher.ROOT, output, ORIGIN)
            self.assertEqual(publisher.publish(publisher.ROOT, output, ORIGIN), digest)
            manifest = json.loads((output / "manifest.json").read_text())
            self.assertEqual(manifest, {"sha256": digest})
            script = output / "syndexagent.sh"
            self.assertIn(f"--origin {ORIGIN}", script.read_text())
            subprocess.run(["sh", "-n", str(script)], check=True)
            help_text = subprocess.check_output(["sh", str(script), "--help"], text=True)
            self.assertIn("--config", help_text)
            stage = root / "stage"
            package = (output / f"{digest}.tar.gz").read_bytes()
            with self.assertRaisesRegex(ValueError, "checksum"):
                agent.unpack_release(package + b"bad", digest, stage)
            self.assertFalse(stage.exists())
            agent.unpack_release(package, digest, stage)
            self.assertEqual({str(p.relative_to(stage)) for p in stage.rglob("*") if p.is_file()}, set(agent.FILES))
            self.assertIn("OnCalendar=daily", (stage / "tools/systemd/syndex-agent-update.timer").read_text())

    def test_existing_enrollment_is_reused_and_bound_to_hub(self):
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder) / "metrics.json"
            config.touch()
            data = {"agent": "fixture", "url": ORIGIN, "token": "a" * 43}
            with patch.object(agent, "METRICS", config), patch.object(agent, "private_json", return_value=data):
                self.assertEqual(agent.enrollment(ORIGIN, None), ("fixture", None))
                with self.assertRaisesRegex(ValueError, "belong to this"):
                    agent.enrollment("https://other.example.net", None)
            config.unlink()
            with patch.object(agent, "METRICS", config), patch.object(agent, "private_json", return_value=data):
                self.assertEqual(agent.enrollment(ORIGIN, config), ("fixture", data))

    def test_release_manifest_and_redirects(self):
        opener = Mock()
        opener.open.return_value = io.BytesIO(b'{"sha256":"../secret"}')
        with patch.object(agent.urllib.request, "build_opener", return_value=opener) as factory:
            with self.assertRaisesRegex(ValueError, "manifest"):
                agent.available_release(ORIGIN)
            self.assertIsInstance(factory.call_args.args[0], agent.NoRedirect)
        self.assertIsNone(agent.NoRedirect().redirect_request(None, None, 301, None, {}, "https://other.example.net"))
        with self.assertRaises(ValueError):
            agent.https_origin("http://syndex.example.net")

    def test_non_interactive_enrollment_creates_a_local_credential(self):
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder) / "config"
            metrics = config / "metrics.json"
            name = "device-" + "a" * 24
            code = f"{name}.1800000900." + "a" * 64
            opener = Mock()
            opener.open.return_value = io.BytesIO(json.dumps({"agent": name}).encode())
            with patch.object(agent, "CONFIG", config), patch.object(agent, "METRICS", metrics), (
                patch.object(agent.urllib.request, "build_opener", return_value=opener)
            ):
                agent.redeem_enrollment(ORIGIN, code)
            credential = json.loads(metrics.read_text())
            payload = json.loads(opener.open.call_args.args[0].data)
            self.assertEqual(payload, {"code": code, "token_hash": agent.hashlib.sha256(credential["token"].encode()).hexdigest()})
            self.assertEqual(credential["agent"], name)
            self.assertEqual(credential["url"], ORIGIN)
            self.assertEqual(metrics.stat().st_mode & 0o777, 0o600)

    def test_installer_and_updater_use_distinct_managed_modes(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            release_dir = root / "release"
            digest = publisher.publish(publisher.ROOT, release_dir, ORIGIN)
            package = (release_dir / f"{digest}.tar.gz").read_bytes()
            with (
                patch.object(agent, "UPDATER", root / "updater"),
                patch.object(agent, "SYSTEMD", root),
                patch.object(agent, "POLICY", root / "updates.json"),
                patch.object(agent, "download", return_value=package),
                patch.object(agent, "systemctl") as control,
                patch.object(agent.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run,
            ):
                agent.apply_release(ORIGIN, digest, "fixture", {"token": "fixture"}, update=False)
                self.assertEqual(run.call_args.args[0][-4:], ["--managed", "both", "fixture", "--self-managed"])
                control.assert_any_call("enable", "--now", agent.UPDATE_UNITS[1])
                self.assertEqual(json.loads((root / "updates.json").read_text()), {"origin": ORIGIN, "sha256": digest})
                self.assertEqual((root / "updates.json").stat().st_mode & 0o777, 0o600)
                control.reset_mock()
                agent.apply_release(ORIGIN, digest, "fixture", None, update=True)
                self.assertEqual(run.call_args.args[0][-4:], ["--managed", "update", "fixture", "--self-managed"])
                self.assertNotIn("--config", run.call_args.args[0])
                control.assert_called_once_with("daemon-reload")


if __name__ == "__main__":
    unittest.main()
