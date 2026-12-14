"""Replay story: one agent run as a list of plain-language steps, for the web theater and the Android app.

The hub stores a run as lab_activity.path (every step in order, the last one possibly still running), models (model
calls with tokens and, for native runs, the model's reasoning and chosen tools) and tools (tool calls with input and
output). build_story() joins them into steps that say what happened, who was involved (the model, a host, the web,
Syndex itself) and how long it took, so both clients render the same story. Legacy n8n runs replay the same way.
"""
import json
import re

# Native nodes that are tool calls inside an agent loop rather than stages of the run.
TOOL_NODES = {"Check host", "Search web", "Read Syndex data", "Save memory", "Delete memory", "Save wiki page",
              "Save runbook note"}
PREPARE = {"Build prompt": "Gathering the alert details", "Build check prompt": "Reading the question",
           "Claim case": "Picking up the case", "Collect evidence": "Collecting the evidence",
           "Select Wiki pages": "Choosing the wiki pages to review", "Status tick": "Checking every service",
           "Stage reply": "Preparing the reply", "Collect inventory evidence": "Collecting inventory from the network"}
STORE = {"Store verdict": "Saving the verdict", "Store report": "Saving the report", "Record verdict": "Saving the review",
         "Publish wording": "Publishing the status wording", "Store check": "Saving the answer",
         "Await repair review": "Waiting for the repair decision",
         "Run automatic repair": "Running the repair under the automatic repair policy"}
WAKE = {"wazuh": "Wazuh raised a security alert", "kuma": "Uptime Kuma reported a monitor change",
        "dispatcher": "An investigation was dispatched", "overseer": "The Overseer picked up a case",
        "wiki": "The wiki review started", "assistant": "A question arrived", "matrix": "A chat message arrived",
        "status": "The status check started", "scout": "The Scout started an inventory run"}
WAKE_WHY = {"wazuh": "The SIEM groups alerts and hands each new group to the analyst.",
            "kuma": "The monitoring system called the agent when a monitor changed state.",
            "dispatcher": "Someone, or an automatic rule, asked an agent to look into an Inbox item.",
            "overseer": "Hub errors and CMDB patrol findings become Overseer cases.",
            "wiki": "Wiki pages are checked against what the CMDB knows.",
            "assistant": "Someone asked the Assistant in the web app.",
            "matrix": "Someone wrote to the bot in Matrix.",
            "status": "The public status page is refreshed from the health checks.",
            "scout": "The Scout keeps the device inventory current."}
READ_TITLES = {"howto": "Reading the runbook for {}", "wiki_search": "Searching the wiki for “{}”",
               "wiki_page": "Reading the wiki page {}", "cmdb_search": "Searching the CMDB for “{}”",
               "cmdb_item": "Reading the CMDB item {}", "incident": "Reading incident {}",
               "lab_brief": "Reading the lab brief", "health_summary": "Counting failing checks",
               "memory_save": "Saving a memory", "memory_delete": "Deleting a memory",
               "wiki_save": "Saving the wiki page {}", "howto_note": "Saving a runbook note for {}"}
VERBS = {"ssh_check": "check {host}", "host_diagnostics": "check {host}", "web_search": "search the web",
         "howto": "read the runbook", "wiki_search": "search the wiki", "wiki_page": "read the wiki",
         "cmdb_search": "search the CMDB", "cmdb_item": "read the CMDB", "incident": "read an incident",
         "propose_repair": "propose a repair", "lab_brief": "read the lab brief"}
STAGES = {"Analyze alert": "Analysis", "Investigate": "Investigation", "Review page": "Page review",
          "Public wording": "Public wording", "Answer question": "Answer", "Polish inventory": "Inventory polish",
          "Queue repair proposal": "Repair proposal", "CVE research": "CVE research", "Deliver reply": "Delivery",
          "Investigate retry": "Second investigation"}


def _num(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _ms(value):
    """ISO time or epoch ms -> epoch ms."""
    if _num(value) is not None:
        return int(value)
    if isinstance(value, str) and value:
        from datetime import datetime
        try:
            return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp() * 1000)
        except ValueError:
            return None
    return None


def _args(tool):
    """Tool input as a flat dict; n8n LangChain tools wrap their arguments as {query: "<json>"}."""
    data = tool.get("input") if isinstance(tool, dict) else None
    data = data if isinstance(data, dict) else {}
    if isinstance(data.get("query"), str) and data["query"].lstrip().startswith("{"):
        try:
            inner = json.loads(data["query"])
            if isinstance(inner, dict):
                data = inner
        except ValueError:
            pass
    return data


def _first(data, *keys):
    for key in keys:
        if isinstance(data.get(key), str) and data[key].strip():
            return data[key].strip()
    return ""


def _short(text, limit):
    text = " ".join(str(text or "").split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _answer_text(output):
    """Agents answer as {"reply": ...}, a verdict JSON or plain text; return the readable part."""
    if not isinstance(output, str):
        return ""
    stripped = output.strip()
    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
            if isinstance(data, dict):
                for key in ("reply", "summary", "answer", "output", "text"):
                    if isinstance(data.get(key), str) and data[key].strip():
                        return data[key].strip()
        except ValueError:
            pass
    return stripped


def _role(node_type, name):
    t = (node_type or "").lower()
    if "lmchat" in t or t == "model":
        return "think"
    if name in TOOL_NODES or t == "ssh":
        return "tool"
    if t.endswith("agent"):
        return "agent"
    if re.search(r"tool|vectorstore", t):
        return "tool"
    if re.search(r"trigger|webhook", t):
        return "trigger"
    if re.search(r"embeddings|memory", t):
        return "aux"
    return "node"


def _phases(graph, steps_seen, finished=False):
    nodes = (graph or {}).get("nodes") or []
    if not nodes or len(nodes) > 12:   # legacy n8n graphs are too large to read as stages
        return []
    stages = [n for n in nodes if isinstance(n, dict) and n.get("name") not in TOOL_NODES
              and _role(n.get("type"), n.get("name")) not in ("tool", "aux")]
    stages.sort(key=lambda n: (n.get("x") or 0, n.get("y") or 0))
    out = []
    for n in stages:
        name = n["name"]
        state = steps_seen.get(name, "skipped" if finished else "todo")
        out.append({"name": name, "label": STAGES.get(name) or PREPARE.get(name) or STORE.get(name) or name,
                    "state": state})
    return out


class _Pairs:
    """Match path entries to recorded tool and model calls: by name and start time, else by order."""

    def __init__(self, items, name_key, time_key):
        self.items, self.used, self.name_key, self.time_key = list(items or []), set(), name_key, time_key

    def take(self, name, t, ordered):
        for k, item in enumerate(self.items):
            if k not in self.used and isinstance(item, dict) and item.get(self.name_key) == name \
                    and t is not None and item.get(self.time_key) == t:
                self.used.add(k)
                return item
        if ordered:
            for k, item in enumerate(self.items):
                if k not in self.used and isinstance(item, dict) and (not name or item.get(self.name_key) == name):
                    self.used.add(k)
                    return item
        return None


def build_story(run, graph=None, *, live=False, now_ms=None, hosts=None):
    run = run if isinstance(run, dict) else {}
    slug = run.get("slug") or ""
    native = run.get("runtime") == "native"
    hosts = hosts if isinstance(hosts, dict) else run.get("hosts") if isinstance(run.get("hosts"), dict) else {}
    path = [p for p in run.get("path") or [] if isinstance(p, dict)]
    t0 = _ms(run.get("at")) or (path[0].get("t") if path else None) or 0
    end = _ms(run.get("stopped"))
    tools = _Pairs(run.get("tools"), "tool", "at")
    models = _Pairs(run.get("models"), "node", "t")
    actors = {"agent": {"id": "agent", "kind": "agent", "label": slug}}

    def actor(kind, key=None, label=None):
        ident = f"{kind}:{key}" if key else kind
        if ident not in actors:
            actors[ident] = {"id": ident, "kind": kind, "label": label or key or kind}
        return ident

    def host_label(ip):
        name = hosts.get(ip)
        return f"{name} ({ip})" if name and name != ip else ip

    steps = [{"kind": "start", "actor": "agent", "t": t0, "ms": 0, "state": "ok",
              "title": WAKE.get(slug, "The run started"), "why": WAKE_WHY.get(slug, ""),
              "text": run.get("trigger") or ""}]
    seen = {}
    phase = None
    stage_names = {p["name"] for p in _phases(graph, {})}
    for k, p in enumerate(path):
        name, ntype, state = p.get("n") or "", p.get("type") or "", p.get("s") or "success"
        running = state == "running" and live and k == len(path) - 1
        if state == "running" and not running:
            state = "crashed" if run.get("status") == "crashed" else "canceled" if run.get("status") == "canceled" \
                else "running" if live else "unknown"
        st = "running" if running else "error" if state in ("error", "crashed") else \
            "canceled" if state == "canceled" else "ok"
        t, ms = _num(p.get("t")), _num(p.get("ms"))
        role = _role(ntype, name)
        if k == 0 and role == "trigger":
            steps[0].update(t=t or t0, ms=ms)
            continue
        if role == "agent":   # n8n agent nodes contain the model and tool calls around them
            continue
        if name in stage_names:
            phase = name
        seen[name] = "now" if running else "error" if st == "error" else seen.get(name) if seen.get(name) == "error" \
            else "done"
        step = {"node": name, "t": t, "ms": None if running else ms, "state": st, "phase": phase}
        if role == "think":
            m = None if running else models.take(name, t, native) or {}
            step.update(kind="think", actor=actor("model", None, "Language model"))
            if m:
                step.update(model=m.get("model"), tokens_in=_num(m.get("in")), tokens_out=_num(m.get("out")))
                metadata = m.get("model_metadata") or {}
                if metadata.get("local") is True:
                    step["local"] = True
                if type(metadata.get("parameters")) is int and metadata["parameters"] > 0:
                    step["parameters"] = metadata["parameters"]
                for field in ("wait_ms", "generation_ms"):
                    if field in m:
                        step[field] = _num(m[field])
                if isinstance(m.get("text"), str) and m["text"].strip():
                    step["thought"] = m["text"].strip()
                if isinstance(m.get("calls"), list):
                    step["calls"] = [str(c)[:60] for c in m["calls"]]
                if m.get("fallback"):
                    step["fallback"] = True
            if p.get("target"):
                step["target"] = p["target"]
            steps.append(step)
            continue
        tool = None
        if not running and (p.get("tool") or role == "tool"):
            tool = tools.take(p.get("tool") or name, t, native)
        if tool is None and not running and not native and role != "node":
            tool = tools.take(name, t, True)
        tname = p.get("tool") or (tool or {}).get("tool") or ""
        args = p.get("in") if running and isinstance(p.get("in"), dict) else _args(tool or {})
        output = (tool or {}).get("output")
        if tool is not None:
            step["output"] = _short_output(output)
            if tool.get("ok") is False and st == "ok":
                step["state"] = st = "error"
        host = _first(args, "host")
        command = _first(args, "command", "check")
        if name == "Check host" or tname in ("ssh_check", "host_diagnostics") or (host and command):
            step.update(kind="command", actor=actor("host", host or "?", host_label(host) if host else "a host"),
                        host=host, host_label=host_label(host) if host else "", command=command)
            blocked = isinstance(output, str) and output.startswith("BLOCKED:")
            step["blocked"] = blocked or None
            step["title"] = ("Command blocked by the read-only guard" if blocked else
                             ("Running a command on " if running else "Ran a command on ") + (host_label(host) or "a host"))
            if tname == "host_diagnostics" or not command:
                step["title"] = (f"Checking {command} on " if command else "Checking ") + (host_label(host) or "a host")
        elif name == "Search web" or tname == "web_search":
            q = _first(args, "query")
            step.update(kind="search", actor=actor("web", None, "The web"), query=q,
                        title=f"Searching the web for “{_short(q, 80)}”" if q else "Searching the web")
        elif name == "CVE research":
            cve = _first(args, "cve") or _cve(run.get("trigger"))
            step.update(kind="research", actor=actor("web", None, "The web"), query=cve,
                        title=(f"Reused the research on {cve or 'the CVE'} from {p['cached']}" if p.get("cached") else
                               f"Researching {cve or 'the CVE'} in vendor advisories"))
            if p.get("cached"):
                step["cached"] = p["cached"]
        elif name == "Queue repair proposal" or tname == "propose_repair":
            step.update(kind="propose", actor=actor("syndex", None, "Syndex"),
                        title="Proposing a repair for your approval", host=host, query=_first(args, "template"))
        elif name in TOOL_NODES or tname or role == "tool":
            q = _first(args, "target", "query", "slug", "key", "ticket", "input")
            tmpl = READ_TITLES.get(tname)
            title = tmpl.format(_short(q, 70)) if tmpl and ("{}" not in tmpl or q) else \
                f"Using {tname or name}" + (f": {_short(q, 70)}" if q else "")
            is_write = name.startswith(("Save", "Delete")) or tname in ("memory_save", "memory_delete", "wiki_save",
                                                                          "howto_note")
            step.update(kind="write" if is_write else "read", actor=actor("syndex", None, "Syndex"), query=q, tool=tname,
                        title=title)
        elif name in PREPARE or re.search(r"postgres|redis|code|set$", ntype, re.I) and k == 0:
            step.update(kind="prepare", actor=actor("syndex", None, "Syndex"), title=PREPARE.get(name, name))
        elif name in STORE:
            step.update(kind="store", actor=actor("syndex", None, "Syndex"), title=STORE[name])
        elif re.search(r"gotify|matrix|email|telegram|respondtowebhook|ntfy", ntype, re.I) or name == "Deliver reply":
            step.update(kind="deliver", actor=actor("notify", None, "Notification"),
                        title="Sending the reply" if name == "Deliver reply" else f"Notifying: {name}")
        else:
            step.update(kind="step", actor="agent", title=PREPARE.get(name) or STORE.get(name) or name, type=ntype)
        step = {k2: v for k2, v in step.items() if v is not None and v != ""}
        steps.append(step)
    # legacy runs collected before step tracing: tool calls only
    if not path:
        for tool in run.get("tools") or []:
            if not isinstance(tool, dict):
                continue
            args = _args(tool)
            host, command = _first(args, "host"), _first(args, "command")
            step = {"node": tool.get("tool"), "t": _num(tool.get("at")), "ms": _num(tool.get("ms")),
                    "state": "ok" if tool.get("ok", True) else "error", "output": _short_output(tool.get("output"))}
            if host and command:
                step.update(kind="command", actor=actor("host", host, host_label(host)), host=host,
                            host_label=host_label(host), command=command, title=f"Ran a command on {host_label(host)}")
            else:
                q = _first(args, "query", "input")
                step.update(kind="read", actor=actor("syndex", None, "Syndex"), query=q,
                            title=f"Using {tool.get('tool')}" + (f": {_short(q, 70)}" if q else ""))
            steps.append(step)

    if live and steps[-1].get("phase") and seen.get(steps[-1]["phase"]) != "error":
        seen[steps[-1]["phase"]] = "now"   # the stage the agent is in, also while one of its tool calls runs
    steps = _collapse(steps)
    _decide(steps)
    status = run.get("status") or ""
    last = steps[-1]
    finish_at = end or ((last.get("t") or t0) + (last.get("ms") or 0))
    answer = _answer_text(run.get("output"))
    if answer and status != "running":
        steps.append({"kind": "answer", "actor": "agent", "t": finish_at, "ms": 0, "state": "ok",
                      "title": "The agent's conclusion", "text": answer})
    if run.get("error") and status != "running":
        steps.append({"kind": "error", "actor": "agent", "t": finish_at, "ms": 0, "state": "error",
                      "title": "The worker stopped before the run finished" if status == "crashed" else
                      f"The run failed in {run.get('error_node') or 'a step'}", "text": run.get("error")})
    if status == "canceled":
        steps.append({"kind": "canceled", "actor": "agent", "t": finish_at, "ms": 0, "state": "canceled",
                      "title": "An operator canceled the run", "text": (run.get("trace") or {}).get("end") or ""})
    for i, s in enumerate(steps):
        s["i"] = i
        if "why" not in s:
            s["why"] = _why(s, slug)
    beats = []
    if not live and status == "success" and steps and steps[-1]["kind"] == "answer":
        evidence = [
            step for step in steps
            if step["kind"] in ("read", "command", "search")
            and step.get("state") == "ok" and step.get("output") and not step.get("blocked")
        ]
        if evidence:
            # A verbatim evidence excerpt in the report is stronger than call order.
            normalized_answer = " ".join(answer.split()).casefold()
            cited = []
            for step in evidence:
                excerpt = " ".join(step["output"].split()).casefold()
                if 20 <= len(excerpt) <= 400 and excerpt in normalized_answer:
                    cited.append(step)
            selected = [steps[0], *(cited[:3] or [evidence[0], evidence[-1]]), steps[-1]]
            beats = list(dict.fromkeys(step["i"] for step in selected))
    return {"v": 1, "slug": slug, "id": run.get("id"), "runtime": run.get("runtime"), "status": status,
            "live": bool(live), "now": now_ms, "t0": t0, "end": end,
            "actors": list(actors.values()), "phases": _phases(graph, seen, status != "running"), "steps": steps,
            "beats": beats, "expect_ms": _expect(steps), "stats": _stats(steps, t0, end, now_ms)}


def _collapse(steps):
    """Runs of plain workflow plumbing (legacy n8n IF, Code and Set nodes) read as one step."""
    out = []
    for s in steps:
        prev = out[-1] if out else None
        if s.get("kind") == "step" and prev and prev.get("kind") == "step" and s["state"] == prev["state"] == "ok":
            prev.setdefault("nodes", [prev["node"]]).append(s["node"])
            prev["ms"] = (s.get("t") or 0) + (s.get("ms") or 0) - (prev.get("t") or 0) if prev.get("t") else None
            prev["title"] = "Workflow steps: " + " → ".join(_short(n, 24) for n in prev["nodes"][:4]) + \
                (f" +{len(prev['nodes']) - 4}" if len(prev["nodes"]) > 4 else "")
            continue
        out.append(s)
    return out


def _cve(text):
    m = re.search(r"CVE-\d{4}-\d{4,}", text or "", re.I)
    return m[0].upper() if m else ""


def _short_output(output):
    if output is None:
        return None
    text = output if isinstance(output, str) else json.dumps(output, ensure_ascii=False)
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    if '"pageContent"' in text:   # vector-store hits: the documents, not the JSON envelope
        docs = re.findall(r'"pageContent":"((?:[^"\\]|\\.)*)', text)
        if docs:
            text = "\n".join(f"[doc {k + 1}] {_short(d, 300)}" for k, d in enumerate(docs))
    return text if len(text) <= 4000 else text[:4000] + "\n…"


def _decide(steps):
    """Give each model turn a headline: what it decided to do next."""
    for k, s in enumerate(steps):
        if s.get("kind") != "think":
            continue
        nxt = steps[k + 1] if k + 1 < len(steps) else None
        acts = ("command", "search", "read", "write", "propose")
        later_think = any(x.get("kind") == "think" for x in steps[k + 1:])
        if s["state"] == "running":
            s["title"] = f"Reviewing {s['target']}" if s.get("target") else "Thinking it over"
            continue
        calls = s.get("calls") or []
        if s["state"] == "error":
            s["title"] = "The model call failed"
        elif calls or (nxt and nxt.get("kind") in acts):
            if nxt and nxt.get("kind") in acts:
                verb = VERBS.get(calls[0] if calls else nxt.get("tool") or "", "")
                host = nxt.get("host_label") or nxt.get("host") or "a host"
                if nxt["kind"] == "command":
                    verb = f"check {host}"
                elif not verb:
                    verb = {"search": "search the web", "read": "look something up in Syndex", "write": "save to Syndex",
                            "propose": "propose a repair"}.get(nxt["kind"], "use a tool")
                s["title"] = "Decided to " + verb.format(host=host)
            else:
                s["title"] = "Chose a tool"
            if len(calls) > 1:
                s["title"] += f" (+{len(calls) - 1} more)"
        elif not later_think:
            s["title"] = f"Reviewed {s['target']}" if s.get("target") else "Wrote the conclusion"
        else:
            s["title"] = "Thought it over"


def _why(s, slug):
    kind = s.get("kind")
    if kind == "think":
        tin, tout = s.get("tokens_in"), s.get("tokens_out")
        if s["state"] == "running":
            return "The model reads everything gathered so far and decides the next move."
        if tin or tout:
            return f"Read {tin or 0:,} tokens, wrote {tout or 0:,}."
        return "One turn of the agent loop: read everything so far, decide the next move."
    if kind == "command":
        if s.get("blocked"):
            return "The guard only lets read-only commands through; the agent must find another way."
        return "Read-only: the SSH guard blocks anything that would change the host."
    return {"search": "For advisories and documentation the lab's own data does not cover.",
            "research": "Vendor and distribution trackers say whether a fixed build exists.",
            "read": "Syndex holds the CMDB, the runbooks, the wiki and past incidents.",
            "write": "A change to Syndex data, recorded in the audit log.",
            "propose": "Nothing changes until you approve it in Needs you.",
            "prepare": "Plain code, no AI: the evidence is collected before the model sees it.",
            "store": "The result is stored and shows up in the Inbox and History.",
            "step": "Ordinary automation around the AI part.",
            "deliver": "The answer goes back to where the request came from.",
            "answer": "The final answer, as stored and shown in the Inbox.",
            "error": "Failed runs are flagged in the Inbox so nobody misses them.",
            "canceled": "Syndex accepts no further results from this run."}.get(kind, "")


def _expect(steps):
    """Typical duration of each kind of step so far, so a running step can show a soft progress estimate."""
    out = {}
    for kind in ("think", "command", "search", "read", "research"):
        done = [s["ms"] for s in steps if s.get("kind") == kind and s.get("state") != "running"
                and _num(s.get("ms")) is not None and s["ms"] > 0]
        if done:
            out[kind] = round(sum(done) / len(done))
    return out


def _stats(steps, t0, end, now_ms):
    model_ms = sum(s.get("ms") or 0 for s in steps if s.get("kind") == "think")
    tool_ms = sum(s.get("ms") or 0 for s in steps if s.get("kind") in ("command", "search", "read", "write", "research",
                                                                     "propose"))
    hosts = sorted({s["host"] for s in steps if s.get("kind") == "command" and s.get("host")})
    last = steps[-1] if steps else {}
    stop = end or now_ms or ((last.get("t") or t0) + (last.get("ms") or 0))
    return {"elapsed_ms": max(0, (stop or t0) - t0) if t0 else None, "model_ms": model_ms, "tool_ms": tool_ms,
            "model_calls": sum(1 for s in steps if s.get("kind") == "think"),
            "tool_calls": sum(1 for s in steps if s.get("kind") in ("command", "search", "read", "write", "propose")),
            "tokens": sum((s.get("tokens_in") or 0) + (s.get("tokens_out") or 0) for s in steps),
            "blocked": sum(1 for s in steps if s.get("blocked")), "hosts": hosts}
