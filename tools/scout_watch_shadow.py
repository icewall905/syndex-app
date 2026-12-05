#!/usr/bin/env python3
"""Opt-in passive Scout Watch poll. Prints counts and timing, without writing inventory."""
import argparse
import json
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "hub"))
from scout_watch import MAX_OUTPUT, collect_router

def shadow_poll(read, *, now=None):
    started = time.monotonic()
    parsed, sources = collect_router(read, now=now)
    counts = dict.fromkeys(("arp", "dhcp", "wg"), 0)
    for observation in parsed["hosts"]:
        counts[observation["src"]] += 1
    completed = sum(source["status"] == "ok" for source in sources.values())
    if completed != len(sources) or parsed["errors"]:
        state = "partial" if 0 < completed < len(sources) else "failed"
    else:
        state = "ok" if parsed["hosts"] else "empty"
    return {"status": state, "observations": sum(counts.values()), "by_source": counts,
            "sources": sources, "parse_errors": len(parsed["errors"]),
            "ms": round((time.monotonic() - started) * 1000)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--poll", action="store_true", help="read the configured router once over the topology SSH path")
    args = parser.parse_args()
    if not args.poll:
        parser.error("Pass --poll to read the router.")
    from topology_refresh import LOCAL, ROUTER, run_ssh

    if not ROUTER:
        parser.error("No router is configured in network.router.")
    result = shadow_poll(lambda script: run_ssh(LOCAL, ROUTER, "root", "sh -s", timeout=20, stdin=script))
    print(json.dumps(result), flush=True)
    return 0 if result["status"] == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
