#!/usr/bin/env python3
"""One bounded recovery for the public Jellyfin container after a recent OOM kill."""
# real site values: when run from a repo checkout, run a rendered copy instead (tools/sitevals.py run)
if __name__ == "__main__" and not __import__("os").environ.get("SYNDEX_RENDERED") and __import__("os").path.exists(__import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "site", "values.tsv")):
    __import__("os").execv(__import__("sys").executable, [__import__("sys").executable, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "tools", "sitevals.py"), "run", __import__("os").path.abspath(__file__), *__import__("sys").argv[1:]])

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), "/usr/local/lib/agents-cmdb"]
from siteconf import get  # noqa: E402

HEALTH = get("jellyfin_recovery.health_url")
WATCHDOG = get("site.hub_url").rstrip("/") + "/api/lab/view?view=watchdog&fresh=1"
COOLDOWN = 6 * 3600


def inspect(container):
    fields = '{"Id": {{json .Id}}, "Name": {{json .Name}}, "State": {{json .State}}, "RestartPolicy": {{json .HostConfig.RestartPolicy.Name}}}'
    output = subprocess.check_output(["docker", "inspect", "--type", "container", "--format", fields, container], timeout=8)
    return json.loads(output)


def eligible(container, now):
    state = container["State"]
    if (container["Name"] != "/jellyfin" or container["RestartPolicy"] != "unless-stopped"
            or state["Status"] != "exited" or state.get("Restarting") or not state["OOMKilled"] or state["ExitCode"] != 137):
        return False
    finished = datetime.fromisoformat(state["FinishedAt"].replace("Z", "+00:00"))
    return 0 <= (now - finished).total_seconds() <= 20 * 60


def probe():
    try:
        with urlopen(HEALTH, timeout=4) as response:
            return response.status == 200 and response.geturl() == HEALTH and response.read(32).strip() == b"Healthy"
    except OSError:
        return False


def allowed(token_file):
    token = token_file.read_text().strip()
    request = Request(WATCHDOG)
    request.add_unredirected_header("Authorization", f"Bearer {token}")
    try:
        with urlopen(request, timeout=5) as response:
            status = json.loads(response.read(16_384))
            return status.get("ready") is True and status.get("maintenance") is False
    except (OSError, ValueError, AttributeError):
        return False


def recover(token_file, cooldown_file, apply):
    first = inspect("jellyfin")
    now = datetime.now(timezone.utc)
    if not eligible(first, now):
        return "No recent OOM-stopped Jellyfin container"
    if probe():
        return "Public Jellyfin health is passing"
    if cooldown_file.exists() and time.time() - cooldown_file.stat().st_mtime < COOLDOWN:
        return "Jellyfin recovery is on cooldown"
    if not allowed(token_file):
        return "Syndex is unavailable or maintenance is active"
    target = first["Id"]
    current = inspect(target)
    if current["State"]["FinishedAt"] != first["State"]["FinishedAt"] or not eligible(current, datetime.now(timezone.utc)):
        return "Jellyfin state changed before recovery"
    if not apply:
        return "A bounded Jellyfin start would be eligible"
    cooldown_file.touch()
    subprocess.run(["docker", "start", target], check=True, timeout=15, stdout=subprocess.DEVNULL)
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        if probe():
            return "Jellyfin recovered after one start and the public health check passed"
        time.sleep(5)
    raise SystemExit("Jellyfin did not pass its public health check after one start")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--check-gate", action="store_true")
    args = parser.parse_args()
    credentials = Path(os.environ["CREDENTIALS_DIRECTORY"])
    token = credentials / "syndex-read"
    if args.check_gate:
        print("Syndex permits routine recovery" if allowed(token) else "Syndex recovery gate is closed")
    else:
        print(recover(token, Path(os.environ["STATE_DIRECTORY"]) / "last-attempt", args.apply))


if __name__ == "__main__":
    main()
