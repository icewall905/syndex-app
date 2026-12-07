#!/usr/bin/env python3
"""Exercise opt-in configuration discovery, redaction, and the health check scope."""

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "hub"))
os.environ.update(LAB_TOKEN="test-token", WAZUH_AGENT_TOKEN="test-wazuh", DASHBOARD_USER="owner",
                  DASHBOARD_PASSWORD="fixture", SYNDEX_DB_DSN="", SITE_CONFIG="/nonexistent")
import server  # noqa: E402
import syndex_reporting as reporting  # noqa: E402
from native_agents import run_dispatcher_investigation  # noqa: E402


class ReportingConfigTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.store = reporting.ReportingStore(self.root / "state.json")
        self.path = "/etc/example-web/app.json"
        self.ref = reporting.file_id(self.path)
        self.catalog = {self.ref: self.path}
        self.entity = "service:192.0.2.30:example-web"
        self.check = self.entity + "#http"

    def configure(self, files, *, check=None, agent="pilot"):
        check = check or self.check
        revision = self.store.details(check, agent)["revision"]
        return self.store.configure(check, self.entity, agent, files, revision)

    def test_projection_and_secret_paths(self):
        raw = json.dumps({
            "port": 9457, "enabled": True, "timeout": "30s",
            "logLevel": "debug", "api_key": "fixture-long-secret",
            "headers": {"port": "2394"}, "command": "private text", "read_timeout": "some-token",
        })
        fields = reporting.project(self.path, raw, ["log_level"])
        self.assertEqual(fields, [["port", "9457"], ["enabled", "true"], ["timeout", "30s"],
                                  ["log_level", "***"], ["read_timeout", "***"], ["redacted", "***"]])
        self.assertEqual(reporting.project("/etc/example-web/app.yml", """
server:
  port: "1234"
  token: |
    timeout: 2345
  access_key:
    read_timeout: 8888
  retries: 4
""", []), [["port", "1234"], ["retries", "4"], ["redacted", "***"]])
        for path in ("/proc/self/environ", "/etc/shadow", "/etc/app/.env.json", "/etc/../private.cfg",
                     "/etc/app/credentials.yml", "/etc/app/private-key.json",
                     "/etc/syndex-resource-probe/metrics.json"):
            self.assertFalse(reporting.allowed_path(path))
        self.assertTrue(reporting.allowed_path("/etc/systemd/system/syndex-resource-probe.service"))

    def test_local_discovery_and_change_only_delivery(self):
        config = self.root / "app"
        config.mkdir()
        main = config / "main.json"
        main.write_text('{"port": 443, "secret": "first"}')
        (config / "link.json").symlink_to(main)
        (config / "passwords.json").write_text('{"port": 1234}')
        policy = json.dumps({"directories": [str(config)]})
        with (
            patch.object(reporting, "ROOTS", (str(self.root) + "/",)),
            patch.object(reporting, "read_regular", return_value=policy),
        ):
            candidates = reporting.discover(self.root / "reporting.json")
        ref = reporting.file_id(str(main))
        self.assertEqual(candidates, {ref: str(main)})
        plan = [{"id": ref, "redact": []}]
        first = reporting.collect_changes(candidates, plan)[ref]
        plan[0]["digest"] = reporting.fingerprint(first)
        main.write_text('{"port": 443, "secret": "second"}')
        self.assertEqual(reporting.collect_changes(candidates, plan), {})
        main.write_text('{"port": 444}')
        self.assertEqual(reporting.collect_changes(candidates, plan)[ref]["fields"], [["port", "444"]])
        main.unlink()
        main.symlink_to(config / "passwords.json")
        self.assertEqual(reporting.collect_changes(candidates, plan)[ref]["state"], "unavailable")

    def test_selection_binding_revision_and_union_redaction(self):
        request = {"candidates": self.catalog}
        self.assertEqual(self.store.exchange("pilot", request, set()), {"files": []})
        first_revision = self.store.details(self.check, "pilot")["revision"]
        self.assertTrue(self.configure({self.ref: []}))
        self.assertFalse(self.store.configure(self.check, self.entity, "pilot", {}, first_revision))
        self.assertEqual(self.store.exchange("pilot", request, {self.check})["files"][0]["id"], self.ref)
        report = {"state": "ok", "fields": [["port", "443"]]}
        self.store.exchange("pilot", request | {"reports": {self.ref: report}}, {self.check})
        self.assertEqual(self.store.details(self.check, "pilot")["candidates"][0]["snapshot"]["report"], report)
        sibling = self.entity + "#systemd"
        self.assertTrue(self.configure({self.ref: ["port"]}, check=sibling))
        self.assertIsNone(self.store.details(self.check, "pilot")["candidates"][0]["snapshot"])
        with self.assertRaises(ValueError):
            self.store.exchange("pilot", request | {"reports": {self.ref: report}}, {self.check, sibling})
        with self.assertRaises(ValueError):
            self.store.exchange("other", request | {"reports": {self.ref: report}}, {self.check})
        self.assertEqual(self.store.exchange("pilot", request, set()), {"files": []})
        self.assertEqual(self.store.path.stat().st_mode & 0o777, 0o600)

    def test_suggestion_and_evidence_are_scoped(self):
        mappings = {"server:192.0.2.30": "pilot", "server:192.0.2.31": "other"}
        self.store.exchange("pilot", {"candidates": self.catalog}, set())
        self.configure({self.ref: ["port"]})
        report = {"state": "ok", "fields": [["port", "***"], ["timeout", "20s"]]}
        self.store.exchange("pilot", {"candidates": self.catalog, "reports": {self.ref: report}}, {self.check})
        context = {"evidence": {"check_id": self.check, "ci": self.entity, "enabled": True}}
        with (
            patch.object(server, "resource_agents", return_value=mappings),
            patch.object(server, "_reporting", self.store),
            patch.object(server, "METRICS_PROMETHEUS", ""),
        ):
            enriched = server.reporting_investigation_context(context)
            self.assertEqual(enriched["reporting_client_evidence"]["configuration"][0]["fields"], report["fields"])
            unrelated = {"evidence": {"check_id": self.check + "x", "ci": self.entity}}
            self.assertEqual(server.reporting_investigation_context(unrelated), unrelated)
            calls = []

            def action(request):
                if request["action"] == "native_dispatch_claim":
                    return {"kind": "dispatch", "exec_id": "1"}
                if request["action"] == "native_dispatch_context":
                    return {"evidence": context}
                return {"ok": True}

            def complete(messages, tools):
                calls.append(json.loads(messages[1]["content"]))
                answer = {"summary": "Check the upstream", "root_cause": "Unknown", "checks": [],
                          "recommendations": [], "needs_action": [], "fix_status": "needs_human", "proposed_fix": None}
                return {"choices": [{"message": {"content": json.dumps(answer)}}]}

            run_dispatcher_investigation(action, complete, None, None, enrich=server.reporting_investigation_context)
            self.assertEqual(calls[0]["evidence"], context["evidence"])
            self.assertEqual(calls[0]["reporting_client_evidence"]["configuration"][0]["fields"], report["fields"])
        check = {"id": self.check, "kind": "http", "name": "HTTPS"}
        response = {"choices": [{"message": {"content": json.dumps({"files": [{"id": self.ref, "redact": ["port"]}]})}}]}
        with patch.object(server, "local_agent_completion", return_value=response) as model:
            result = server.suggest_reporting_files(self.entity, check, self.store.details(self.check, "pilot")["candidates"])
            self.assertEqual(result, {self.ref: ["port"]})
            self.assertNotIn("20s", model.call_args.args[1][-1]["content"])

    def test_asset_snapshots_show_only_selected_files_for_active_mapped_checks(self):
        extra_path = "/etc/example-web/unselected.json"
        catalogue = self.catalog | {reporting.file_id(extra_path): extra_path}
        self.store.exchange("pilot", {"candidates": catalogue}, set())
        self.configure({self.ref: []})
        disabled = self.entity + "#disabled"
        rebound = self.entity + "#rebound"
        self.configure({self.ref: []}, check=disabled)
        self.configure({self.ref: []}, check=rebound)
        report = {"state": "ok", "fields": [["port", "443"]]}
        self.store.exchange("pilot", {"candidates": catalogue, "reports": {self.ref: report}},
                            {self.check, disabled, rebound})
        rows = [
            {"id": self.check, "name": "HTTPS", "kind": "http", "enabled": True},
            {"id": disabled, "name": "Old", "kind": "http", "enabled": False},
            {"id": rebound, "name": "Rebound", "kind": "http", "enabled": True},
        ]
        handler = Mock()
        params = {"entity": self.entity, "view": "snapshots"}
        with (
            patch.object(server, "lab_view", return_value={"checks": rows}),
            patch.object(server, "reporting_client_for", side_effect=["pilot", "other"]),
            patch.object(server, "_reporting", self.store),
        ):
            server.Handler.reporting_config(handler, "robin", "viewer", params)
            self.assertEqual(handler.send_json.call_args.args[0], 403)
            server.Handler.reporting_config(handler, "robin", "admin", params)
        status, body = handler.send_json.call_args.args
        self.assertEqual(status, 200)
        checks = json.loads(body)["checks"]
        self.assertEqual([check["id"] for check in checks], [self.check, rebound])
        self.assertEqual(checks[1]["files"], [])
        self.assertEqual(len(checks[0]["files"]), 1)
        self.assertEqual(checks[0]["files"][0]["path"], self.path)
        self.assertEqual(checks[0]["files"][0]["snapshot"]["report"], report)


if __name__ == "__main__":
    unittest.main()
