#!/usr/bin/env python3
"""Exercise opt-in configuration discovery, redaction, and the health check scope."""

import json
import io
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

    def test_public_installer_is_limited_to_published_release_files(self):
        downloads = self.root / "reporting-client"
        downloads.mkdir()
        (downloads / "syndexagent.sh").write_bytes(b"#!/bin/sh\n")
        (downloads / "manifest.json").symlink_to(self.root / "users.json")
        digest = "a" * 64
        (downloads / f"{digest}.tar.gz").write_bytes(b"fixture")
        with patch.object(server, "USERS_FILE", str(self.root / "users.json")):
            for path, error, expected in (
                ("/syndexagent.sh", None, b"#!/bin/sh\n"),
                (f"/reporting-client/{digest}.tar.gz", None, b"fixture"),
                ("/reporting-client/../users.json", 404, b""),
                ("/reporting-client/manifest.json", 404, b""),
            ):
                with self.subTest(path=path):
                    handler = Mock(path=path, headers={"Host": "syndex.example.net"}, wfile=io.BytesIO())
                    handler.authorized.side_effect = AssertionError("Published files should not require sign-in")
                    handler.reporting_client_release.side_effect = lambda value: server.Handler.reporting_client_release(handler, value)
                    server.Handler.do_GET(handler)
                    self.assertEqual(handler.wfile.getvalue(), expected)
                    if error:
                        self.assertEqual(handler.send_json.call_args.args[0], error)
                    else:
                        handler.send_response.assert_called_once_with(200)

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

    def test_traefik_yaml_keeps_routes_and_masks_sensitive_values(self):
        source = """http:
  routers:
    example-router:
      rule: "Host(`example.net`) || Host(`www.example.net`)"
      entryPoints:
      - web
      - websecure
      service: example
      tls: {}
  services:
    example:
      loadBalancer:
        servers:
          - url: http://192.0.2.2:3000
  middlewares:
    login:
      basicAuth:
        users: [fixture-secret]
"""
        path = "/opt/example-proxy/dynamic/example.yml"
        expected = [
            ["router", "example-router"],
            ["rule", "Host(`example.net`) || Host(`www.example.net`)"],
            ["entry_points", "web"], ["entry_points", "websecure"],
            ["service", "example"], ["tls", "true"], ["service", "example"],
            ["url", "http://192.0.2.2:3000"],
        ]
        self.assertEqual(reporting.project(path, source.split("  middlewares:")[0], []), expected)
        expected += [["redacted", "***"]]
        self.assertEqual(reporting.project(path, source, []), expected)
        for unsafe in ("http://user:" + "fixture-secret@192.0.2.2:3000",
                       "http://192.0.2.2:3000?key=fixture-secret"):
            self.assertEqual(reporting.project(path, source.replace("http://192.0.2.2:3000", unsafe), []),
                             expected[:-2] + [["url", "***"], expected[-1]])
            forged = {"state": "ok", "fields": [["url", unsafe]]}
            self.assertFalse(reporting.valid_report(forged, []))
        redacted = reporting.project(path, source, ["rule"])
        self.assertEqual(redacted[1], ["rule", "***"])
        self.assertTrue(reporting.valid_report({"state": "ok", "fields": redacted}, ["rule"]))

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
            patch.object(server, "reporting_client_for", side_effect=["pilot", "other", None]),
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

    def test_discovery_uses_bind_mounts_and_declared_route_names(self):
        mounts = self.root / "services"
        config = mounts / "example" / "config"
        config.mkdir(parents=True)
        main = config / "app.yml"
        main.write_text("port: 9000\n")
        (config / "registration.yaml").write_text("port: 9001\n")
        (config / "other.yml").symlink_to(main)
        outside = self.root / "services-other"
        outside.mkdir()
        (outside / "app.yml").write_text("port: 9002\n")
        routes = self.root / "routes"
        routes.mkdir()
        route_file = routes / "different-name.yml"
        route_file.write_text("""http:
  routers:
    'public-app':
      service: app
    app-secure:
      service: app
  middlewares:
    ignored:
      redirectScheme:
        scheme: https
tcp:
  routers:
    turn:
      service: turn
""")
        tcp_file = routes / "other.toml"
        tcp_file.write_text('[udp.routers."media"]\nservice = "media"\n')
        (routes / "acme.json").write_text("{}")
        policy = json.dumps({"service_roots": [str(mounts)], "traefik_directories": [str(routes)]})
        read_regular = reporting.read_regular

        def read(path, limit, *, policy=False):
            return policy_data if policy else read_regular(path, limit)

        policy_data = policy
        with (
            patch.object(reporting, "AUTOMATIC_DENIED_ROOTS", set()),
            patch.object(reporting, "read_regular", side_effect=read),
        ):
            candidates, associations = reporting.discover_catalogue(
                self.root / "policy.json", lambda: {"example": [str(config), str(outside)]},
            )
        self.assertEqual(set(candidates.values()), {str(main), str(route_file), str(tcp_file)})
        self.assertEqual(associations, {
            "service:example": [reporting.file_id(str(main))],
            "route:public-app": [reporting.file_id(str(route_file))],
            "route:app-secure": [reporting.file_id(str(route_file))],
            "route:turn": [reporting.file_id(str(route_file))],
            "route:media": [reporting.file_id(str(tcp_file))],
        })

    def test_automatic_reports_do_not_need_a_check_and_respect_manual_redaction(self):
        automatic = {"route:example": [self.ref]}
        body = {"candidates": self.catalog, "associations": automatic}
        plan = self.store.exchange("proxy", body, set())["files"]
        self.assertEqual([item["id"] for item in plan], [self.ref])
        report = {"state": "ok", "fields": [["port", "443"]]}
        self.store.exchange("proxy", body | {"reports": {self.ref: report}}, set())
        route = "group:route:192.0.2.31:example"
        mappings = {"server:192.0.2.31": "proxy", "server:192.0.2.30": "app"}
        handler = Mock()
        with (
            patch.object(server, "lab_view", return_value={"checks": []}),
            patch.object(server, "resource_agents", return_value=mappings),
            patch.object(server, "_reporting", self.store),
            patch.object(server, "METRICS_PROMETHEUS", ""),
        ):
            server.Handler.reporting_config(handler, "robin", "admin", {"entity": route, "view": "snapshots"})
            status, data = handler.send_json.call_args.args
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(data)["discovered"][0]["snapshot"]["report"], report)
            server.Handler.reporting_config(handler, "robin", "viewer", {"view": "coverage"})
            self.assertEqual(handler.send_json.call_args.args[0], 403)
            server.Handler.reporting_config(handler, "robin", "admin", {"view": "coverage"})
            status, data = handler.send_json.call_args.args
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(data), {"items": {route: "server:192.0.2.31"}})
            self.assertEqual(server.reporting_discovered_files(route.replace(".31:", ".30:"), mappings), [])
            evidence = server.reporting_investigation_context({"source": "ci", "ref": route})
            self.assertEqual(evidence["reporting_client_evidence"]["configuration"][0]["fields"], report["fields"])
        self.configure({self.ref: ["port"]}, agent="proxy")
        self.assertIsNone(self.store.discovered_files("proxy", "route:example")[0]["snapshot"])
        with self.assertRaises(ValueError):
            self.store.exchange("proxy", body | {"reports": {self.ref: report}}, {self.check})
        self.assertEqual(self.store.exchange("proxy", {"candidates": {}}, set())["files"], [])
        self.assertEqual(self.store.discovered_files("proxy", "route:example"), [])


if __name__ == "__main__":
    unittest.main()
