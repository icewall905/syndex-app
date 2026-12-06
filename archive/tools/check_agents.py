#!/usr/bin/env python3
"""Read-only watchdog for running outside n8n. Exit nonzero when a check fails."""
# real site values: when run from a repo checkout, run a rendered copy instead (tools/sitevals.py run)
if __name__ == "__main__" and not __import__("os").environ.get("SYNDEX_RENDERED") and __import__("os").path.exists(__import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "site", "values.tsv")):
    __import__("os").execv(__import__("sys").executable, [__import__("sys").executable, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "tools", "sitevals.py"), "run", __import__("os").path.abspath(__file__), *__import__("sys").argv[1:]])

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[2]
import sys  # noqa: E402
sys.path.insert(0, str(ROOT / "archive" / "n8n"))
import n8nids  # noqa: E402

# label -> (workflow name, minutes between runs); the n8n id comes from site/n8n/ids.json
SCHEDULERS = {
    "Wazuh scheduler": ("wazuh-alert-agent", 20),
}


def fetch(url, headers=None):
    with urlopen(Request(url, headers=headers or {}), timeout=10) as response:
        return json.load(response)


def scheduler(base, key, workflow_id, minutes):
    api = f"{base}/api/v1"
    headers = {"X-N8N-API-KEY": key}
    workflow = fetch(f"{api}/workflows/{workflow_id}", headers)
    if not workflow.get("active"):
        raise RuntimeError("workflow is inactive")
    body = fetch(f"{api}/executions?workflowId={workflow_id}&limit=100", headers)
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=minutes)
    for row in body["data"]:
        started = datetime.fromisoformat(row["startedAt"].replace("Z", "+00:00"))
        if started < cutoff:
            break
        if row["mode"] in {"trigger", "schedule"} and row["status"] not in {"running", "new"}:
            if row["status"] != "success":
                raise RuntimeError(f"scheduled run {row['id']} ended with status {row['status']}")
            return f"scheduled run {row['id']} succeeded"
    raise RuntimeError(f"no completed scheduled run in the last {minutes} minutes among the last 100 executions")


def collector(base, token):
    body = fetch(f"{base}/webhook/labagent-view?view=watchdog", {"X-Lab-Token": token})
    agents = body["agents"]
    if not agents:
        raise RuntimeError("no enabled agents")
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=10)
    for agent in agents:
        sync = agent["last_sync"]
        if not sync or datetime.fromisoformat(sync.replace("Z", "+00:00")) < cutoff:
            raise RuntimeError(f"{agent['slug']} has stale collector data")
        if agent["error"] or agent["active"] is False:
            raise RuntimeError(f"{agent['slug']} is inactive or the collector could not read it")
    return f"synced {len(agents)} enabled agents in the past 10 minutes"


def check_payload(url, headers, keys):
    body = fetch(url, headers)
    if not isinstance(body, dict) or not keys <= body.keys() or body.get("ok") is False:
        raise RuntimeError("unexpected response")
    return "returned expected data"


def run_check(check):
    label, callback, args = check
    try:
        return True, f"OK {label}: {callback(*args)}"
    except (OSError, ValueError, KeyError, RuntimeError) as error:
        return False, f"FAIL {label}: {error}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--n8n", default="https://n8n.example.net")
    parser.add_argument("--hub", default="https://agents.example.net")
    parser.add_argument("--api-key-file", type=Path, default=Path.home() / ".n8n-api-key")
    parser.add_argument("--lab-token-file", type=Path, default=ROOT / ".secrets/lab_token")
    parser.add_argument("--wazuh-token-file", type=Path, default=ROOT / ".secrets/wazuh_token")
    args = parser.parse_args()
    try:
        key, lab, wazuh = [
            path.read_text().strip() for path in (args.api_key_file, args.lab_token_file, args.wazuh_token_file)
        ]
        if not all((key, lab, wazuh)):
            raise ValueError("an authentication file is empty")
    except (OSError, ValueError) as error:
        parser.exit(2, f"{error}\n")

    base = args.n8n.rstrip("/")
    checks = [
        (label, scheduler, (base, key, n8nids.load_ids()["workflows"][workflow], minutes))
        for label, (workflow, minutes) in SCHEDULERS.items() if workflow in n8nids.load_ids()["workflows"]
    ]
    checks.extend([
        ("Agents collector", collector, (base, lab)),
        ("Agents dashboard", check_payload, (f"{args.hub.rstrip('/')}/healthz", {}, {"ok"})),
        ("Syndex readiness", check_payload, (f"{args.hub.rstrip('/')}/readyz", {}, {"ok"})),
        ("Agents incident data", check_payload, (
            f"{base}/webhook/labagent-view?view=incidents", {"X-Lab-Token": lab}, {"total", "rows"}
        )),
        ("Wazuh stats", check_payload, (
            f"{base}/webhook/wazuh-agent-stats", {"X-Wazuh-Token": wazuh}, {"kpi", "groups"}
        )),
        ("Kuma dashboard data", check_payload, (
            f"{base}/webhook/labagent-view?view=kuma", {"X-Lab-Token": lab}, {"agent_view"}
        )),
    ])
    with ThreadPoolExecutor() as pool:
        results = list(pool.map(run_check, checks))
    for _, message in results:
        print(message)
    return int(not all(ok for ok, _ in results))


if __name__ == "__main__":
    raise SystemExit(main())
