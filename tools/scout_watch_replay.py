#!/usr/bin/env python3
"""Compare a private n8n Scout Watch execution export without printing router data."""
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "hub"))
from scout_watch import parse_router


def compare_execution(execution):
    data = execution.get("data") or {}
    result = data.get("resultData") or {}
    runs = result.get("runData") or {}
    if not runs.get("Router (read-only)") or not runs.get("Parse router"):
        return None

    def rows(run):
        return [item["json"] for branch in run["data"]["main"] for item in (branch or [])]

    expected_run, = runs["Parse router"]
    expected, = rows(expected_run)
    outputs = [str(row.get("result") or "") for run in runs["Router (read-only)"] for row in rows(run)]
    actual = parse_router(outputs, expected_run["startTime"] / 1000)
    # The SSH guard can splice head and tail around a marker. Parser parity on
    # that input does not establish parity with the full router response.
    trimmed = [int(match) for output in outputs
               for match in re.findall(r"^\.\.\. \[(\d+) chars cut:", output, re.MULTILINE)]
    return {
        "execution_id": execution.get("id"), "exact_match": actual == expected["obs"],
        "expected_observations": len(expected["obs"]["hosts"]), "actual_observations": len(actual["hosts"]),
        "expected_errors": len(expected["obs"]["errors"]), "actual_errors": len(actual["errors"]),
        "guard_trimmed_responses": len(trimmed), "guard_trimmed_chars": sum(trimmed),
    }


def main():
    report = compare_execution(json.load(sys.stdin))
    if report is None:
        print("Execution has no saved router inputs and parser output.", file=sys.stderr)
        return 2
    print(json.dumps(report))
    return 0 if report["exact_match"] else 1


if __name__ == "__main__":
    sys.exit(main())
