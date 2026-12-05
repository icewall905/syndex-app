"""Shadow check for the native safety judge: ask it again about commands n8n's syndex-judge already decided and
compare. Nothing is recorded (judge_verdict only, never kuma_judge_record).

Runs where the hub runs (it calls the hub's own model gateway, role "judge"):
  docker cp judge_log.json <hub>:/tmp/ && docker cp tools/judge_shadow.py <hub>:/tmp/
  docker exec <hub> python3 /tmp/judge_shadow.py /tmp/judge_log.json
judge_log.json: rows of kuma_judge_log as JSON ({kind, agent, host, command, reason, verdict, risk, allowed}).
A row "passes" when verdict = allow and risk = low (eligibility and limits are SQL's and are not judged again).
"""
import json
import os
import sys

sys.path.insert(0, "/app")
os.environ.setdefault("OVERSEER_OFF", "1")
os.chdir("/app")
import server  # noqa: E402

rows = json.load(open(sys.argv[1]))
same = 0
for r in rows:
    v = server.judge_verdict(r["kind"], r["host"], r["command"], r.get("agent", ""), r.get("reason", ""))
    old = r["verdict"] == "allow" and r["risk"] == "low"
    new = v["verdict"] == "allow" and v["risk"] == "low"
    same += old == new
    print(f"{'same' if old == new else 'DIFF'} {r['kind']:8} n8n={r['verdict']}/{r['risk']} native={v['verdict']}/{v['risk']} "
          f"{r['command'][:90]!r} -- {v['why'][:120]}")
print(f"{same}/{len(rows)} same pass/no-pass decisions")
