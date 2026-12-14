#!/usr/bin/env python3
"""Replay story (hub/run_story.py): native and legacy runs become the same plain-language steps."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "hub"))
from run_story import build_story  # noqa: E402

GRAPH = {"nodes": [{"name": "Build prompt", "type": "postgres", "x": 0, "y": 0},
                   {"name": "CVE research", "type": "httpRequest", "x": 240, "y": -120},
                   {"name": "Analyze alert", "type": "lmChatOpenAi", "x": 480, "y": 0},
                   {"name": "Check host", "type": "ssh", "x": 720, "y": -120},
                   {"name": "Search web", "type": "httpRequest", "x": 720, "y": 0},
                   {"name": "Read Syndex data", "type": "postgres", "x": 720, "y": 120},
                   {"name": "Queue repair proposal", "type": "postgres", "x": 960, "y": -120},
                   {"name": "Store verdict", "type": "postgres", "x": 1200, "y": 0}], "edges": []}
T = 1_800_000_000_000


def native(path, **extra):
    return {"slug": "wazuh", "id": 1, "runtime": "native", "status": "success", "at": T, "stopped": T + 60_000,
            "trigger": "Wazuh alert group #1: CVE-2026-0001 affects demo", "path": path, **extra}


# 1. A finished native run: thoughts, decisions, commands with CMDB host names, the guard, the answer.
run = native([
    {"n": "Build prompt", "s": "success", "type": "postgres", "t": T, "ms": 5},
    {"n": "CVE research", "s": "success", "type": "httpRequest", "t": T + 10, "ms": 0, "cached": "2026-12-04T10:00"},
    {"n": "Analyze alert", "s": "success", "type": "lmChatOpenAi", "t": T + 20, "ms": 4000},
    {"n": "Check host", "s": "success", "type": "ssh", "tool": "ssh_check", "t": T + 4100, "ms": 900},
    {"n": "Analyze alert", "s": "success", "type": "lmChatOpenAi", "t": T + 5000, "ms": 3000},
    {"n": "Check host", "s": "error", "type": "ssh", "tool": "ssh_check", "t": T + 8100, "ms": 50},
    {"n": "Analyze alert", "s": "success", "type": "lmChatOpenAi", "t": T + 8200, "ms": 2000},
    {"n": "Search web", "s": "success", "type": "httpRequest", "tool": "web_search", "t": T + 10300, "ms": 700},
    {"n": "Analyze alert", "s": "success", "type": "lmChatOpenAi", "t": T + 11000, "ms": 5000},
    {"n": "Store verdict", "s": "success", "type": "postgres", "t": T + 16100, "ms": 3}],
    models=[{"node": "Analyze alert", "t": T + 20, "in": 1000, "out": 50, "text": "Check the installed build first.",
             "calls": ["ssh_check"]},
            {"node": "Analyze alert", "t": T + 5000, "in": 1500, "out": 40, "calls": ["ssh_check"]},
            {"node": "Analyze alert", "t": T + 8200, "in": 1600, "out": 30, "calls": ["web_search"]},
            {"node": "Analyze alert", "t": T + 11000, "in": 2000, "out": 300}],
    tools=[{"tool": "ssh_check", "input": {"host": "192.0.2.20", "command": "dpkg -l demo"}, "output": "ii demo 1.0",
            "ok": True},
           {"tool": "ssh_check", "input": {"host": "192.0.2.20", "command": "python3 -V"},
            "output": "BLOCKED: no interpreters", "ok": False},
           {"tool": "web_search", "input": {"query": "demo CVE-2026-0001 fix"}, "output": "[]", "ok": True}],
    hosts={"192.0.2.20": "demo-host"}, output='{"summary": "Not exploitable here."}')
story = build_story(run, GRAPH, now_ms=T + 70_000)
kinds = [s["kind"] for s in story["steps"]]
assert kinds == ["start", "prepare", "research", "think", "command", "think", "command", "think", "search", "think",
                 "store", "answer"], kinds
s = story["steps"]
cited_run = {**run, "output": '{"summary": "The check returned a concrete observation."}',
             "tools": [*run["tools"][:2], {**run["tools"][2], "output": "a concrete observation"}]}
assert build_story(cited_run, GRAPH)["beats"] == [0, 8, 11]
metadata_run = {**run, "models": [{**run["models"][0], "model_metadata": {
    "local": True, "parameters": 7_000_000_000}}, *run["models"][1:]]}
model_step = build_story(metadata_run, GRAPH)["steps"][3]
assert (model_step["local"], model_step["parameters"]) == (True, 7_000_000_000)
assert story["beats"] == [0, 4, 8, 11], story["beats"]
assert build_story(run, GRAPH, live=True, now_ms=T + 70000)["beats"] == []
assert s[0]["title"] == "Wazuh raised a security alert" and "CVE-2026-0001" in s[0]["text"]
assert s[2]["cached"] == "2026-12-04T10:00" and s[2]["query"] == "CVE-2026-0001" and s[2]["title"].startswith("Reused")
assert s[3]["title"] == "Decided to check demo-host (192.0.2.20)" and s[3]["thought"] == "Check the installed build first."
assert s[3]["tokens_in"] == 1000 and s[3]["phase"] == "Analyze alert"
assert s[4]["command"] == "dpkg -l demo" and s[4]["actor"] == "host:192.0.2.20" and s[4]["output"] == "ii demo 1.0"
assert s[6]["blocked"] and s[6]["state"] == "error" and "guard" in s[6]["title"]
assert s[7]["title"] == "Decided to search the web" and s[8]["query"] == "demo CVE-2026-0001 fix"
assert s[9]["title"] == "Wrote the conclusion" and s[11]["text"] == "Not exploitable here."
assert {a["id"] for a in story["actors"]} == {"agent", "model", "host:192.0.2.20", "web", "syndex"}
assert [p["state"] for p in story["phases"]] == ["done", "done", "done", "skipped", "done"], story["phases"]
assert story["stats"]["model_calls"] == 4 and story["stats"]["tool_calls"] == 3 and story["stats"]["blocked"] == 1
assert story["stats"]["hosts"] == ["192.0.2.20"] and story["expect_ms"]["think"] == 3500
assert all(x["i"] == k for k, x in enumerate(s))

# 2. Live: the last step is still running, with the command already visible; no answer yet.
live = native([
    {"n": "Build prompt", "s": "success", "type": "postgres", "t": T, "ms": 5},
    {"n": "Analyze alert", "s": "success", "type": "lmChatOpenAi", "t": T + 20, "ms": 4000},
    {"n": "Check host", "s": "running", "type": "ssh", "tool": "ssh_check", "t": T + 4100,
     "in": {"host": "192.0.2.21", "command": "journalctl -n 50"}}], status="running", stopped=None,
    models=[{"node": "Analyze alert", "t": T + 20, "in": 10, "out": 1, "calls": ["ssh_check"]}])
story = build_story(live, GRAPH, live=True, now_ms=T + 9000)
last = story["steps"][-1]
assert last["kind"] == "command" and last["state"] == "running" and last["command"] == "journalctl -n 50"
assert last["title"] == "Running a command on 192.0.2.21" and "ms" not in last
assert story["live"] and story["now"] == T + 9000 and story["stats"]["elapsed_ms"] == 9000
assert [p["state"] for p in story["phases"]][:3] == ["done", "todo", "now"]
think = build_story(native(live["path"][:2] + [{"n": "Analyze alert", "s": "running", "type": "lmChatOpenAi",
                                                "t": T + 4100}], status="running", stopped=None), GRAPH, live=True)
assert think["steps"][-1]["title"] == "Thinking it over" and think["steps"][-1]["state"] == "running"

# 3. A run that ended while a step was running: the step is closed as the run ended, not shown as running.
crashed = native(live["path"], status="crashed", error="Worker lease expired")
story = build_story(crashed, GRAPH)
assert story["steps"][-2]["state"] == "error" and story["steps"][-1]["kind"] == "error"
assert story["steps"][-1]["title"] == "The worker stopped before the run finished"
canceled = build_story(native(live["path"], status="canceled", trace={"end": "Canceled by an operator"}), GRAPH)
assert canceled["steps"][-1]["kind"] == "canceled" and canceled["steps"][-2]["state"] == "canceled"

# 4. Legacy n8n: the trigger becomes the start, plumbing nodes collapse, LangChain tool args are unwrapped.
legacy = {"slug": "dispatcher", "id": 7, "runtime": "n8n", "status": "success", "at": T, "stopped": T + 9000,
          "output": "Fixed.", "path": [
              {"n": "Webhook", "type": "n8n-nodes-base.webhook", "t": T, "ms": 1},
              {"n": "Claim", "type": "n8n-nodes-base.postgres", "t": T + 1, "ms": 5},
              {"n": "Claimed?", "type": "n8n-nodes-base.if", "t": T + 6, "ms": 1},
              {"n": "Fix Agent", "type": "@n8n/n8n-nodes-langchain.agent", "t": T + 10, "ms": 8000},
              {"n": "Local LLM", "type": "@n8n/n8n-nodes-langchain.lmChatOpenAi", "t": T + 10, "ms": 3000},
              {"n": "SSH", "type": "@n8n/n8n-nodes-langchain.toolWorkflow", "t": T + 3100, "ms": 500}],
          "models": [{"node": "Local LLM", "t": T + 10, "in": 5, "out": 6, "text": "Look at the service."}],
          "tools": [{"tool": "SSH", "at": T + 3100, "ok": True, "output": "active",
                     "input": {"query": '{"host": "192.0.2.30", "command": "systemctl is-active demo"}'}}]}
story = build_story(legacy, {"nodes": [{"name": f"n{k}", "type": "x"} for k in range(20)]})
kinds = [s["kind"] for s in story["steps"]]
assert kinds == ["start", "step", "think", "command", "answer"], kinds
assert story["steps"][1]["nodes"] == ["Claim", "Claimed?"] and story["steps"][1]["title"] == "Workflow steps: Claim → Claimed?"
assert story["steps"][2]["thought"] == "Look at the service." and story["steps"][2]["title"] == "Decided to check 192.0.2.30"
assert story["steps"][3]["command"] == "systemctl is-active demo" and story["phases"] == []

# 5. Runs collected before step tracing: tool calls only.
story = build_story({"slug": "kuma", "status": "success", "at": T, "tools": [
    {"tool": "ssh", "at": T + 5, "ok": True, "input": {"host": "192.0.2.40", "command": "uptime"}}]})
assert [s["kind"] for s in story["steps"]] == ["start", "command"]
print("Replay story: native, live, crashed, canceled, legacy n8n and tool-only runs passed.")
