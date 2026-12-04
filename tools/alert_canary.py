#!/usr/bin/env python3
"""Exercise resource recovery through an independently hosted HTTP probe."""
import argparse
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
from urllib.parse import urlencode
from urllib.request import Request, urlopen


def read(url, token=None):
    if not url.startswith("https://"):
        raise ValueError("Monitoring API URLs must use HTTPS")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    with urlopen(Request(url, headers=headers), timeout=10) as response:
        return response.read()


class Probe(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/canary":
            self.send_error(404)
            return
        now = datetime.now(timezone.utc)
        firing = now.hour == 0 and now.minute < 10
        data = json.dumps({"alerts": ["Synthetic canary"] if firing else []}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)


def verify(hub, entity, topic):
    now = datetime.now(timezone.utc)
    cycle = now.replace(hour=0, minute=0, second=0, microsecond=0)
    if now < cycle + timedelta(minutes=25):
        cycle -= timedelta(days=1)
    query = urlencode({"view": "health_ci", "slug": entity, "fresh": "1"})
    state = json.loads(read(hub.rstrip("/") + "/api/lab/view?" + query, os.environ["SYNDEX_CANARY_TOKEN"]))
    def timestamp(value):
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    matching = {
        row["ticket"] for row in state["incidents"]
        if row["check_name"] == "resource-thresholds" and row["resolution"] == "recovered"
        and cycle <= timestamp(row["opened_at"]) < cycle + timedelta(minutes=10)
        and cycle + timedelta(minutes=10) <= timestamp(row["resolved_at"]) < cycle + timedelta(minutes=25)
    }
    if not matching:
        raise ValueError("Synthetic incident did not open and recover on schedule")
    feed = read(topic.rstrip("/") + "/json?poll=1&since=48h", os.getenv("SYNDEX_CANARY_NTFY_TOKEN"))
    for line in feed.splitlines():
        message = json.loads(line)
        if message.get("event") == "message" and message.get("time", 0) >= cycle.timestamp():
            if matching.intersection(re.findall(r"\bINC-H-\d+\b", message.get("message", ""))):
                print("Synthetic recovery notification received")
                return
    raise ValueError("Synthetic incident recovered but its notification was not found")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    serve = modes.add_parser("serve")
    serve.add_argument("--bind", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    check = modes.add_parser("verify")
    check.add_argument("hub")
    check.add_argument("entity")
    check.add_argument("topic")
    args = parser.parse_args()
    if args.mode == "serve":
        ThreadingHTTPServer((args.bind, args.port), Probe).serve_forever()
    else:
        try:
            verify(args.hub, args.entity, args.topic)
        except (OSError, ValueError, KeyError) as error:
            parser.exit(1, f"Canary failed: {error}\n")


if __name__ == "__main__":
    main()
