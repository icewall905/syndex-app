#!/usr/bin/env python3
"""Check Syndex from a host outside it (the one running Uptime Kuma) and send state transitions through its Kuma Pushover channel."""
# real site values: when run from a repo checkout, run a rendered copy instead (tools/sitevals.py run)
if __name__ == "__main__" and not __import__("os").environ.get("SYNDEX_RENDERED") and __import__("os").path.exists(__import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "site", "values.tsv")):
    __import__("os").execv(__import__("sys").executable, [__import__("sys").executable, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "tools", "sitevals.py"), "run", __import__("os").path.abspath(__file__), *__import__("sys").argv[1:]])

import argparse
import json
import os
import sqlite3
import sys
import tempfile
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), "/usr/local/lib/agents-cmdb"]
from siteconf import get  # noqa: E402

HUB_URL = get("site.hub_url").rstrip("/")
TARGET = HUB_URL + "/readyz"
PUSHOVER = "https://api.pushover.net/1/"
KUMA_DB = Path(get("watchdog.kuma_db"))          # [watchdog] in the site config
NOTIFICATION = get("watchdog.notification")      # name of the Kuma Pushover notification to reuse


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


def probe():
    try:
        with build_opener(NoRedirect()).open(TARGET, timeout=8) as response:
            data = json.loads(response.read(512))
            if response.status == 200 and isinstance(data, dict) and data.get("ok") is True:
                return None
            return "Unexpected readiness response"
    except HTTPError as error:
        return f"HTTP {error.code} from Syndex readiness"
    except (OSError, ValueError) as error:
        return f"Readiness check failed ({type(error).__name__})"


def notification_parameters():
    with sqlite3.connect(KUMA_DB.as_uri() + "?mode=ro", uri=True, timeout=3) as db:
        row = db.execute("SELECT config FROM notification WHERE name = ? AND active = 1", (NOTIFICATION,)).fetchone()
    config = json.loads(row[0]) if row else {}
    if config.get("type") != "pushover" or not all(config.get(key) for key in ("pushoverapptoken", "pushoveruserkey")):
        raise ValueError("Off-site Kuma Pushover channel is unavailable")
    return {"token": config["pushoverapptoken"], "user": config["pushoveruserkey"]}


def push(path, parameters):
    data = urlencode(notification_parameters() | parameters).encode()
    with build_opener(NoRedirect()).open(Request(PUSHOVER + path, data=data), timeout=10) as response:
        if json.load(response).get("status") != 1:
            raise ValueError("Pushover did not accept the request")


def save(path, state):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            json.dump(state, stream)
            stream.flush()
            tmp.replace(path)
        finally:
            tmp.unlink(missing_ok=True)


def monitor(path):
    state = json.loads(path.read_text()) if path.is_file() else {"failures": 0, "alerted": False}
    failure = probe()
    state["failures"] = min(state["failures"] + 1, 2) if failure else 0
    save(path, state)
    if failure and state["failures"] == 2 and not state["alerted"]:
        push("messages.json", {"title": "Syndex is unavailable", "message": failure, "url": HUB_URL + "/"})
        state["alerted"] = True
    elif not failure and state["alerted"]:
        push("messages.json", {"title": "Syndex recovered", "message": "The off-site readiness check is passing again.",
                               "url": HUB_URL + "/"})
        state["alerted"] = False
    save(path, state)
    print(failure or "Syndex ready")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--validate-channel", action="store_true")
    mode.add_argument("--state", type=Path)
    args = parser.parse_args()
    if args.validate_channel:
        push("users/validate.json", {})
        print("Pushover accepted the off-site Kuma channel")
    else:
        monitor(args.state)


if __name__ == "__main__":
    main()
