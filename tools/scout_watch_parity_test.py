"""Compare the native preview with the existing n8n Scout Watch parser."""
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "hub"))
from scout_watch import parse_router

now = 2000
outputs = [
    "==ARP\n(192.0.2.2) A:b:0c:0D:ee:ff\n(192.0.2.3) incomplete\n"
    "==KEA\n192.0.2.2,0A:0B:0C:0D:EE:FF,2200, fixture \n"
    "192.0.2.4,00:00:00:00:00:00,2000,expired\n192.0.2.5,00:00:00:00:00:01,2200,\n"
    "192.0.2.6,00:00:00:00:00:02,invalid,no\n",
    "==WG\npeerfixture1 1990\npeerfixture2 1100\npeerfixture3 1999\n"
    "==AL\npeerfixture1 198.51.100.1/32\npeerfixture2 198.51.100.2/32\npeerfixture3 198.51.100.0/24\n",
    "BLOCKED: unavailable\n==ARP\n(192.0.2.7) 00:01:02:03:04:05",
    "SSH tool error",
    "[exit code 1]",
]
workflow = json.loads((ROOT / "archive/n8n/workflows/syndex-scout-watch.json").read_text())
source = next(n["parameters"]["jsCode"] for n in workflow["nodes"] if n["name"] == "Parse router")
runner = """
const fs = require('node:fs');
const {source, outputs, now} = JSON.parse(fs.readFileSync(0, 'utf8'));
Date.now = () => now * 1000;
const input = { all: () => outputs.map(result => ({json: {result}})) };
console.log(JSON.stringify(new Function('$input', source)(input)[0].json.obs));
"""
process = subprocess.run(["node", "-e", runner], text=True, check=True, capture_output=True,
                         input=json.dumps({"source": source, "outputs": outputs, "now": now}))
assert parse_router(outputs, now) == json.loads(process.stdout)
assert parse_router(["==ARP\ninvalid"], now) == {"hosts": [], "errors": []}
print("Scout Watch parser matches n8n on the observation fixture.")

# Compare a saved execution shape and verify evidence stays out of the report.
from scout_watch_replay import compare_execution

expected = json.loads(process.stdout)
saved = {"id": "fixture", "data": {"resultData": {"runData": {
    "Router (read-only)": [{"data": {"main": [[{"json": {"result": out}} for out in outputs]]}}],
    "Parse router": [{"startTime": now * 1000, "data": {"main": [[{"json": {"obs": expected}}]]}}],
}}}}
report = compare_execution(saved)
assert report["exact_match"] and report["actual_observations"] == len(expected["hosts"])
assert "192.0.2." not in json.dumps(report)
assert compare_execution({"data": {"resultData": {}}}) is None
last_source = saved["data"]["resultData"]["runData"]["Router (read-only)"][0]["data"]["main"][0][-1]
last_source["json"]["result"] += "\n... [20 chars cut: narrow the command] ..."
report = compare_execution(saved)
assert report["guard_trimmed_responses"] == 1 and report["guard_trimmed_chars"] == 20
