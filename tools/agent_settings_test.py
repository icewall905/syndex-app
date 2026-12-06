#!/usr/bin/env python3
"""Verify native agent settings with an isolated hub and a stub model."""
import base64
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from unittest.mock import patch

os.environ.update(LAB_TOKEN="test-token", WAZUH_AGENT_TOKEN="test-wazuh", DASHBOARD_USER="owner",
                  DASHBOARD_PASSWORD="test-password", SYNDEX_DB_DSN="", SITE_CONFIG="/nonexistent")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "hub"))
import server  # noqa: E402


class AgentSettingsTest(unittest.TestCase):
    def setUp(self):
        state = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(server, "AGENT_SETTINGS_FILE", str(Path(state) / "agent-settings.json")))
        self.enterContext(patch.object(server, "USERS_FILE", str(Path(state) / "users.json")))
        self.enterContext(patch.object(server, "token_user", lambda token: {
            "read": ("token:read", "viewer"), "write": ("token:write", "admin"),
        }.get(token)))
        self.httpd = self.enterContext(ThreadingHTTPServer(("127.0.0.1", 0), server.Handler))
        thread = threading.Thread(target=self.httpd.serve_forever)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.httpd.shutdown)

    def request(self, body=None, auth="Basic " + base64.b64encode(b"owner:test-password").decode()):
        port = self.httpd.server_address[1]
        headers = {"Authorization": auth, "Content-Type": "application/json"}
        request = urllib.request.Request(f"http://127.0.0.1:{port}/api/agent-settings", headers=headers,
                                         data=json.dumps(body).encode() if body is not None else None)
        try:
            response = urllib.request.urlopen(request, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, json.load(response)

    def test_permissions_validation_and_revision(self):
        code, result = self.request()
        self.assertEqual(code, 200)
        self.assertEqual({agent["slug"] for agent in result["agents"]}, {
            "assistant", "dispatcher", "matrix", "overseer", "scout", "status", "wazuh", "wiki",
        })
        body = {"agent": "assistant", "instructions": "Use short summaries.", "revision": None,
                "disabled_tools": ["wiki_search"]}
        self.assertEqual(self.request(auth="")[0], 401)
        for token in ("read", "write"):
            self.assertEqual(self.request(auth=f"Bearer {token}")[0], 403)
            self.assertEqual(self.request(body, auth=f"Bearer {token}")[0], 403)
        self.assertEqual(self.request(body | {"disabled_tools": ["ssh_check"]})[0], 400)
        self.assertEqual(self.request(body | {"instructions": "x" * 8001})[0], 400)
        code, saved = self.request(body)
        self.assertEqual(code, 200)
        self.assertEqual(Path(server.AGENT_SETTINGS_FILE).stat().st_mode & 0o777, 0o600)
        self.assertEqual(server.load_agent_settings()["assistant"], saved)
        self.assertEqual(self.request(body)[0], 409)
        code, reset = self.request(body | {"revision": saved["revision"], "instructions": "", "disabled_tools": []})
        self.assertEqual(code, 200)
        self.assertFalse(reset["instructions"])
        self.assertFalse(reset["disabled_tools"])

    def test_model_settings_are_enforced_for_the_run(self):
        system = {"role": "system", "content": "Built-in prompt."}
        tools = [{"function": {"name": name}} for name in ("wiki_search", "cmdb_search")]
        before_save = server.configured_agent_completion("assistant", 45)
        self.assertEqual(self.request({"agent": "assistant", "revision": None, "instructions": "Use short summaries.",
                                       "disabled_tools": ["wiki_search"]})[0], 200)
        with patch.object(server, "local_agent_completion", return_value={"choices": []}) as model:
            before_save([system], tools)
            model.assert_called_once_with("assistant", [system], 45, tools, extra=None)
            complete = server.configured_agent_completion("assistant", 45, serial=True)
            complete([system], tools)
            args, kwargs = model.call_args
            self.assertIn("Use short summaries.", args[1][0]["content"])
            self.assertEqual(system["content"], "Built-in prompt.")
            self.assertEqual(args[3], tools[1:])
            self.assertEqual(kwargs["extra"], {"parallel_tool_calls": False})
            model.return_value = {"choices": [{"message": {"tool_calls": [{"function": {"name": "wiki_search"}}]}}]}
            with self.assertRaisesRegex(ValueError, "unavailable tool"):
                complete([system], tools)


if __name__ == "__main__":
    unittest.main()
