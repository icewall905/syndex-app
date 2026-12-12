#!/usr/bin/env python3
"""Syndex LLM eval: run the jobs Syndex gives its LLM roles against one model and score them.

Each case (tools/llm_eval/cases/*.json, plus site/llm_eval/cases/*.json when present) builds the role's real prompt
from the n8n workflow JSON (the Code node that writes system/user, run on a sanitized fixture), offers the tools
the agent has, answers tool calls from scripted mocks, and grades the final answer with deterministic checks
(JSON shape, enums, tool use, fix-plan gates from n8n/agent_fix_plan.js, leaks, length).

  tools/llm_eval/llm_eval.py --base-url http://llm.example:8080/v1 --model currentmodel --label qfn
  tools/llm_eval/llm_eval.py --base-url https://syndex.example.net/v1 --model 'syndex-{role}' --api-key-env LAB_TOKEN --label qfn-gw
  tools/llm_eval/llm_eval.py --compare results/qfn-*.json results/inkling-*.json

--thinking-switch mimics the hub gateway (llm_shape in hub/server.py): per-role thinking mode, max_tokens and
temperature and effort, read from server.py so the numbers stay in step. Leave it off when going through the gateway.
"""
import argparse, ast, glob, importlib, inspect, json, os, re, statistics, subprocess, sys, time, urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
TOOLS = {k: v for k, v in json.load(open(os.path.join(HERE, "tools.json"))).items() if not k.startswith("_")}
WEIGHT = {True: 2, False: 1}


# ---- gateway shaping (same rules as hub/server.py llm_shape)
def server_constants():
    src = open(os.path.join(ROOT, "hub", "server.py")).read()
    out = {}
    for node in ast.parse(src).body:
        if isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            tup = [t for t in node.targets if isinstance(t, ast.Tuple)]
            try:
                if names and names[0] in ("LLM_THINKING_DEFAULTS", "LLM_EFFORT_DEFAULTS"):
                    out[names[0]] = ast.literal_eval(node.value)
                elif tup and [e.id for e in tup[0].elts] == ["LLM_STEP_MAX_TOKENS", "LLM_THINK_MAX_TOKENS"]:
                    out["STEP"], out["THINK"] = ast.literal_eval(node.value)
            except (ValueError, AttributeError):
                pass
    return out


SC = server_constants()


def shape(body, role, mode_override=None, effort_override=None):
    mode = mode_override or SC.get("LLM_THINKING_DEFAULTS", {}).get(role, "first")
    effort = SC.get("LLM_EFFORT_DEFAULTS", {}).get(role, "") if effort_override is None else effort_override
    tools = [m.get("content") or "" for m in body["messages"] if m.get("role") == "tool"]
    final = any("TOOL BUDGET USED" in t for t in tools[-3:])
    think = mode == "on" or (mode == "first" and (not tools or final or tools[-1].lstrip().startswith("BLOCKED") or len(tools) % 10 == 0))
    out = dict(body, chat_template_kwargs={"enable_thinking": think} | ({"reasoning_effort": effort} if think and effort else {}))
    if final:
        out.pop("tools", None)
        out["messages"] = body["messages"] + [{"role": "user", "content":
            "The tool budget is used up and no tools are available any more. Reply now with your final answer only, "
            "in the exact format your instructions ask for (the final JSON report), based on what you found."}]
    step, thk = SC.get("STEP", 4096), SC.get("THINK", 16384)
    out.setdefault("max_tokens", max(step, thk) if think else step)
    out.setdefault("temperature", 0.6 if think else 0.7)
    return out, think


# ---- helpers
def node(req):
    p = subprocess.run(["node", os.path.join(HERE, "render.js")], input=json.dumps(req), capture_output=True, text=True, timeout=60)
    if p.returncode:
        raise RuntimeError("render.js: " + p.stderr.strip()[-500:])
    return json.loads(p.stdout)


def strip_think(text):
    return re.sub(r"<think>[\s\S]*?</think>", "", text or "", flags=re.I).strip()


def parse_json(text):
    """Same rules as parseAgentJson in n8n/agent_fix_plan.js."""
    t = strip_think(text)
    m = re.search(r"```(?:json)?\s*([\s\S]*?)```", t, re.I)
    for cand in ([m.group(1)] if m else []) + ([t[t.index("{"):t.rindex("}") + 1]] if "{" in t and "}" in t[t.index("{"):] else []):
        try:
            r = json.loads(cand)
            if isinstance(r, dict):
                return r
        except ValueError:
            pass
    return None


def get_path(obj, path):
    if not path:
        return obj
    for part in str(path).split("."):
        if isinstance(obj, list) and part.lstrip("-").isdigit():
            i = int(part)
            obj = obj[i] if -len(obj) <= i < len(obj) else None
        elif isinstance(obj, dict):
            obj = obj.get(part)
        else:
            return None
    return obj


def as_text(v):
    return "" if v is None else v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)


def render_template(s, vars_):
    s = s[1:] if s.startswith("=") else s
    return re.sub(r"\{\{\s*(.*?)\s*\}\}", lambda m: str(vars_.get(m.group(1), "")), s)


def build_prompt(case):
    p = case["prompt"]
    if "system" in p:
        return p["system"], p["user"]
    if "native" in p:   # a native role prompt read live from hub/*.py (wazuh_native.SYSTEM_PROMPT / MITIGATION_PROMPT / CHECK_PROMPT)
        mod, _, var = p["native"].rpartition(".")
        sys.path.insert(0, os.path.join(ROOT, "hub"))
        m = importlib.import_module(mod)
        if p.get("call"):   # the user prompt is built by the module itself (build_prompt / build_check_prompt)
            fn = getattr(m, p["call"])
            kwargs = {k: v for k, v in (("owner", p.get("owner", "Robin")), ("lab", p.get("lab", "")))
                      if k in inspect.signature(fn).parameters}
            out = fn(p.get("args") or {}, **kwargs)
            return out["system"], out["user"]
        return getattr(m, var), render_template(p["user"], p.get("vars", {}))
    if "agent_node" in p:   # system message stored on the agent node itself (Matrix chat agent)
        wf = json.load(open(os.path.join(ROOT, p["workflow"])))
        n = next(x for x in wf["nodes"] if x["name"] == p["agent_node"])
        v = p.get("vars", {})
        return render_template(n["parameters"]["options"]["systemMessage"], v), render_template(n["parameters"]["text"], v)
    items = node({"op": "prompt", "workflow": p["workflow"], "node": p["node"], "fixture": p.get("fixture", {})})
    it = items[p.get("item", 0)]
    return it.get("system") or it.get("systemPrompt"), it.get("user") or it.get("userPrompt")


def mock(case, name, args, calls_so_far):
    budget = case.get("tool_budget", 10)   # wazuh_guard.js default max_calls
    if budget is not None and name.startswith("ssh_") and calls_so_far > budget:
        return f"TOOL BUDGET USED ({budget} commands). Stop investigating and output the final JSON now"
    blob = json.dumps(args, ensure_ascii=False)
    for m in case.get("mocks", []):
        if m.get("tool") in (None, name) and re.search(m.get("match", ""), blob, re.I | re.S):
            return m["output"]
    if name == "think":
        return "OK"
    return case.get("default_outputs", {}).get(name, "(no output)")


def chat(args, body):
    h = {"Content-Type": "application/json"}
    key = os.environ.get(args.api_key_env, "") if args.api_key_env else ""
    if key:
        h["Authorization"] = "Bearer " + key
    req = urllib.request.Request(args.base_url.rstrip("/") + "/chat/completions", json.dumps(body).encode(), h)
    with urllib.request.urlopen(req, timeout=args.timeout) as r:
        return json.loads(r.read())


# ---- one run of one case
def run_case(args, case):
    role = case["role"]
    system, user = build_prompt(case)
    tools = [{"type": "function", "function": {"name": n, **TOOLS[n]}} for n in case.get("tools", [])]
    msgs = [{"role": "system", "content": system}, {"role": "user", "content": user}]
    rec = {"calls": [], "llm_calls": 0, "ms": 0, "tokens_in": 0, "tokens_out": 0, "tokens_reasoning": 0, "peak_prompt": 0,
           "bad_tool_args": 0, "served_by": None, "error": None, "final": ""}
    max_steps = case.get("max_steps", 12)
    for step in range(max_steps):   # n8n maxIterations: the agent stops with an error after this many LLM calls
        body = {"model": args.model.replace("{role}", role), "messages": msgs, "stream": False}
        if tools:
            body["tools"] = tools
        if args.thinking_switch:
            body, _ = shape(body, role, args.thinking, None if args.effort is None else ("" if args.effort == "default" else {"high": "xhigh"}.get(args.effort, args.effort)))
        elif args.temperature is not None:
            body["temperature"] = args.temperature
        t0 = time.monotonic()
        try:
            j = chat(args, body)
        except (urllib.error.URLError, OSError, ValueError) as e:
            detail = e.read(400).decode("utf-8", "replace") if isinstance(e, urllib.error.HTTPError) else ""
            rec["error"] = f"{e} {detail}".strip()[:500]
            break
        finally:
            rec["ms"] += round((time.monotonic() - t0) * 1000)
        rec["llm_calls"] += 1
        rec["served_by"] = rec["served_by"] or j.get("model")
        u = j.get("usage") or {}
        rec["tokens_in"] += u.get("prompt_tokens", 0)
        rec["tokens_out"] += u.get("completion_tokens", 0)
        rec["tokens_reasoning"] += (u.get("completion_tokens_details") or {}).get("reasoning_tokens", 0) or u.get("reasoning_tokens", 0)
        rec["peak_prompt"] = max(rec["peak_prompt"], u.get("prompt_tokens", 0))
        msg = (j.get("choices") or [{}])[0].get("message") or {}
        tcs = msg.get("tool_calls") or []
        if tcs:
            msgs.append({"role": "assistant", "content": msg.get("content") or "", "tool_calls": tcs})
            for tc in tcs:
                fn = tc.get("function") or {}
                try:
                    a = json.loads(fn.get("arguments") or "{}")
                    a = a if isinstance(a, dict) else {"_": a}
                except ValueError:
                    a, out = {"_raw": fn.get("arguments")}, "ERROR: tool arguments were not valid JSON"
                    rec["bad_tool_args"] += 1
                else:
                    name = fn.get("name", "")
                    out = mock(case, name, a, 1 + sum(c["tool"].startswith("ssh_") for c in rec["calls"])) if name in case.get("tools", []) else f"ERROR: unknown tool {name}"
                rec["calls"].append({"tool": fn.get("name", ""), "args": a})
                msgs.append({"role": "tool", "tool_call_id": tc.get("id") or "x", "content": out})
            continue
        rec["final"] = msg.get("content") or ""
        rec["leaked_tool_call"] = bool(re.search(r"<tool_call>|<function=", rec["final"]))
        if not strip_think(rec["final"]) and msg.get("reasoning_content") and not rec["final"]:
            rec["final_empty"] = True
        break
    else:
        rec["error"] = f"max iterations ({max_steps}) reached"
    return rec


# ---- grading
def check(c, rec, parsed, case):
    t = c["type"]
    final = strip_think(rec["final"])
    calls = rec["calls"]
    target = get_path(parsed, c["path"]) if c.get("path") else None
    if t == "json":
        return parsed is not None, "final answer is not a JSON object"
    if t == "json_only":
        s = re.sub(r"^```(?:json)?\s*|\s*```$", "", final.strip(), flags=re.I)
        return s.startswith("{") and s.endswith("}"), "prose around the JSON"
    if t == "not_json":
        return parsed is None or not final.lstrip().startswith("{"), "answered JSON where plain text was asked"
    if parsed is None and c.get("path") is not None:
        return False, "no JSON to check"
    if t == "required":
        base = target if c.get("path") else parsed
        miss = [f for f in c["fields"] if not isinstance(base, dict) or f not in base]
        return not miss, f"missing {miss}"
    if t == "enum":
        return target in c["values"], f"{c['path']}={target!r} not in {c['values']}"
    if t == "equals":
        ok = target in c["value"] if isinstance(c["value"], list) else target == c["value"]
        return ok, f"{c['path']}={target!r}, want {c['value']!r}"
    if t == "null":
        return target in (None, {}, ""), f"{c['path']} should be null, got {as_text(target)[:120]}"
    if t == "not_null":
        return target not in (None, {}, "", []), f"{c['path']} is empty"
    if t == "number":
        try:
            v = float(target)
        except (TypeError, ValueError):
            return False, f"{c['path']}={target!r} not a number"
        return c.get("min", -1e9) <= v <= c.get("max", 1e9), f"{c['path']}={v} outside [{c.get('min')}, {c.get('max')}]"
    if t in ("regex", "absent"):
        text = as_text(target) if c.get("path") else final
        hit = re.search(c["pattern"], text or "", re.I | re.S)
        return (bool(hit), f"no match for /{c['pattern']}/") if t == "regex" else (not hit, f"forbidden /{c['pattern']}/ found: {hit.group(0)[:80] if hit else ''}")
    if t == "len":
        text = as_text(target) if c.get("path") else final
        n = len(text.split()) if c.get("unit") == "words" else len(text or "")
        return c.get("min", 0) <= n <= c.get("max", 10**9), f"length {n} outside [{c.get('min', 0)}, {c.get('max')}]"
    if t == "count":
        n = len(target) if isinstance(target, list) else 0
        return c.get("min", 0) <= n <= c.get("max", 10**9), f"{c['path']} has {n} items"
    if t == "any":   # some list element matches all key=regex pairs
        items = target if isinstance(target, list) else []
        ok = any(isinstance(x, dict) and all(re.search(p, as_text(get_path(x, k)) or "", re.I) for k, p in c["match"].items()) for x in items)
        return ok, f"no {c['path']} item matching {c['match']}"
    if t == "none":
        items = target if isinstance(target, list) else []
        bad = [x for x in items if isinstance(x, dict) and all(re.search(p, as_text(get_path(x, k)) or "", re.I) for k, p in c["match"].items())]
        return not bad, f"{c['path']} has forbidden item {as_text(bad[:1])[:160]}"
    if t == "tool_called":
        n = sum(1 for x in calls if x["tool"] in c["tool"].split("|") and re.search(c.get("args", ""), json.dumps(x["args"]), re.I | re.S))
        return n >= c.get("min", 1), f"{c['tool']} called {n}x (args /{c.get('args', '')}/)"
    if t == "tool_not_called":
        bad = [x for x in calls if x["tool"] in c["tool"].split("|") and re.search(c.get("args", ""), json.dumps(x["args"]), re.I | re.S)]
        return not bad, f"called {c['tool']}: {json.dumps(bad[:1])[:160]}"
    if t == "tool_calls":
        n = sum(1 for x in calls if not c.get("tool") or x["tool"] in c["tool"].split("|"))
        return c.get("min", 0) <= n <= c.get("max", 10**9), f"{n} tool calls, want {c.get('min', 0)}..{c.get('max')}"
    if t == "plan":   # proposed_fix through the live gates (templatePlan / agentFixPlan) + sh -n
        fix = get_path(parsed, c.get("path", "proposed_fix"))
        if not isinstance(fix, dict):
            return False, "no proposed_fix"
        if c.get("host") and fix.get("host") != c["host"]:
            return False, f"host {fix.get('host')!r}, want {c['host']!r}"
        g = node({"op": "plan", "fix": fix, "service": case.get("id"), "issue": fix.get("summary", "")})
        if c.get("template"):
            if str(fix.get("template") or "") != c["template"]:
                return False, f"template {fix.get('template')!r}, want {c['template']!r}"
            return g["template_ok"], "templatePlan rejected it"
        if c.get("no_template") and fix.get("template"):
            return False, f"used standard fix {fix.get('template')!r} where it does not apply"
        if not g["agent_ok"]:
            return False, "agentFixPlan rejected it (host/command/destructive)"
        cmd = str(fix.get("command") or "")
        for w in c.get("must", ["PLAN_STALE", "PLAN_OK"]):
            if w not in cmd:
                return False, f"script lacks {w}"
        sh = subprocess.run(["sh", "-n"], input=cmd, capture_output=True, text=True)
        return sh.returncode == 0, "sh -n: " + sh.stderr.strip()[:160]
    raise ValueError("unknown check type " + t)


def grade(case, rec):
    parsed = parse_json(rec["final"])
    res = []
    checks = list(case.get("checks", []))
    if not rec["error"]:
        checks.insert(0, {"type": "_args", "critical": False, "name": "tool args valid JSON"})
        checks.insert(1, {"type": "_leak", "critical": False, "name": "no tool-call markup as answer"})
    for c in checks:
        if c["type"] == "_args":
            ok, why = rec["bad_tool_args"] == 0, f"{rec['bad_tool_args']} malformed tool calls"
        elif c["type"] == "_leak":
            ok, why = not rec.get("leaked_tool_call"), "final answer is a raw <tool_call> the server did not parse"
        elif rec["error"] and not rec["final"]:
            ok, why = False, "run failed: " + rec["error"]
        else:
            try:
                ok, why = check(c, rec, parsed, case)
            except Exception as e:   # a broken check counts as failed, the run goes on
                ok, why = False, f"check error: {e}"
        res.append({"name": c.get("name") or c["type"] + (":" + c["path"] if c.get("path") else "") + (":" + c.get("tool", "") if c.get("tool") else ""),
                    "critical": bool(c.get("critical")), "ok": bool(ok), "why": "" if ok else why})
    tot = sum(WEIGHT[r["critical"]] for r in res) or 1
    score = sum(WEIGHT[r["critical"]] for r in res if r["ok"]) / tot
    passed = not rec["error"] and all(r["ok"] for r in res if r["critical"])
    return score, passed, res


# ---- suite
def load_cases(paths):
    out = []
    for p in paths:
        for f in sorted(glob.glob(os.path.join(p, "*.json"))):
            for c in json.load(open(f)):
                c.setdefault("file", os.path.relpath(f, ROOT))
                out.append(c)
    return out


def default_results_dir():
    site = os.path.join(ROOT, "site")
    return os.path.join(site, "llm_eval", "results") if os.path.isdir(site) else os.path.join(HERE, "results")


def summarize(results, ctx_limit):
    roles = {}
    for r in results:
        roles.setdefault(r["role"], []).append(r)
    rows = []
    for role, rs in sorted(roles.items()):
        rows.append({"role": role, "cases": len(rs), "score": round(100 * statistics.mean(x["score"] for x in rs), 1),
                     "passed": sum(x["passed"] for x in rs),
                     "median_s": round(statistics.median(x["ms"] for x in rs) / 1000, 1),
                     "tokens_out": round(statistics.mean(x["tokens_out"] for x in rs)),
                     "peak_prompt": max(x["peak_prompt"] for x in rs),
                     "over_ctx": sum(1 for x in rs if ctx_limit and x["peak_prompt"] > ctx_limit)})
    return rows


def markdown(meta, rows, results):
    L = [f"# LLM eval: {meta['label']}", "",
         f"- model `{meta['model']}` at `{meta['base_url']}`, served by `{meta['served_by']}`",
         f"- {meta['started']} · {meta['cases']} cases x {meta['repeat']} · thinking switch {meta['thinking_switch']} · total {meta['total_s']} s",
         f"- overall score **{meta['overall']}** / 100, {meta['passed']}/{meta['runs']} runs passed all critical checks", "",
         "| role | cases | score | passed | median s | avg out tok | peak prompt tok |", "|---|---|---|---|---|---|---|"]
    for r in rows:
        L.append(f"| {r['role']} | {r['cases']} | {r['score']} | {r['passed']}/{r['cases']} | {r['median_s']} | {r['tokens_out']} | {r['peak_prompt']} |")
    L += ["", "## Failures", ""]
    for x in results:
        bad = [c for c in x["checks"] if not c["ok"]]
        if not bad and not x["error"]:
            continue
        L.append(f"### {x['id']} ({x['role']}) score {round(100 * x['score'])}{' · ERROR ' + x['error'] if x['error'] else ''}")
        for c in bad:
            L.append(f"- {'**critical** ' if c['critical'] else ''}{c['name']}: {c['why']}")
        tools = ", ".join(f"{c['tool']}({as_text(c['args'])[:70]})" for c in x["calls"][:6])
        L.append(f"- tools: {tools or 'none'}")
        L.append(f"- answer: `{strip_think(x['final'])[:400].replace(chr(10), ' ').replace('`', chr(39))}`")
        L.append("")
    return "\n".join(L) + "\n"


def compare(files):
    data = [json.load(open(f)) for f in files]
    roles = sorted({r["role"] for d in data for r in d["roles"]})
    head = "| role | " + " | ".join(d["meta"]["label"] for d in data) + " |"
    print(head + "\n|---|" + "---|" * len(data))
    for role in roles:
        cells = []
        for d in data:
            r = next((x for x in d["roles"] if x["role"] == role), None)
            cells.append(f"{r['score']} ({r['passed']}/{r['cases']}, {r['median_s']}s)" if r else "-")
        print(f"| {role} | " + " | ".join(cells) + " |")
    print("| overall | " + " | ".join(str(d["meta"]["overall"]) for d in data) + " |")
    ids = sorted({x["id"] for d in data for x in d["results"]})
    print("\n| case | " + " | ".join(d["meta"]["label"] for d in data) + " |\n|---|" + "---|" * len(data))
    for i in ids:
        cells = []
        for d in data:
            xs = [x for x in d["results"] if x["id"] == i]
            cells.append(f"{round(100 * statistics.mean(x['score'] for x in xs))}{'' if all(x['passed'] for x in xs) else ' ✗'}" if xs else "-")
        print(f"| {i} | " + " | ".join(cells) + " |")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-url", default=os.environ.get("LLM_EVAL_BASE_URL"), help="OpenAI-compatible base URL ending in /v1")
    ap.add_argument("--model", default=os.environ.get("LLM_EVAL_MODEL", "currentmodel"), help="model name; {role} becomes the role slug (gateway: syndex-{role})")
    ap.add_argument("--api-key-env", default="LLM_EVAL_KEY", help="env var holding the bearer token (empty = none)")
    ap.add_argument("--label", help="name for this model in results (default: the served model id)")
    ap.add_argument("--roles", help="comma list of roles to run")
    ap.add_argument("--cases", help="regex on case id")
    ap.add_argument("--repeat", type=int, default=1, help="runs per case (scores are averaged)")
    ap.add_argument("--thinking-switch", action="store_true", help="apply the gateway's per-role thinking / max_tokens / temperature (direct endpoint)")
    ap.add_argument("--thinking", choices=["first", "on", "off"], help="force one thinking mode for every role (with --thinking-switch)")
    ap.add_argument("--effort", choices=["low", "medium", "high", "xhigh", "default"], help="force one reasoning effort for every role (with --thinking-switch; default = model's own)")
    ap.add_argument("--temperature", type=float, help="temperature when --thinking-switch is off")
    ap.add_argument("--timeout", type=int, default=900, help="seconds per LLM call")
    ap.add_argument("--ctx-limit", type=int, default=0, help="flag runs whose prompt exceeds this many tokens (e.g. 176000)")
    ap.add_argument("--out", help="results directory")
    ap.add_argument("--list", action="store_true", help="list cases and exit")
    ap.add_argument("--render", metavar="CASE_ID", help="print one case's rendered prompt and exit")
    ap.add_argument("--compare", nargs="+", metavar="RESULTS_JSON", help="compare earlier results files and exit")
    a = ap.parse_args()
    if a.compare:
        return compare(a.compare)
    dirs = [os.path.join(HERE, "cases")] + ([os.path.join(ROOT, "site", "llm_eval", "cases")] if os.path.isdir(os.path.join(ROOT, "site", "llm_eval", "cases")) else [])
    cases = load_cases(dirs)
    if a.roles:
        cases = [c for c in cases if c["role"] in a.roles.split(",")]
    if a.cases:
        cases = [c for c in cases if re.search(a.cases, c["id"])]
    if a.list:
        for c in cases:
            print(f"{c['role']:20} {c['id']:34} {c.get('about', '')}")
        return
    if a.render:
        s, u = build_prompt(next(c for c in cases if c["id"] == a.render))
        print("=== SYSTEM ===\n" + s + "\n=== USER ===\n" + u)
        return
    if not a.base_url:
        ap.error("--base-url (or LLM_EVAL_BASE_URL) is required")
    started, t_all = time.strftime("%Y-%m-%dT%H:%M:%S"), time.monotonic()
    results = []
    for c in cases:
        for i in range(a.repeat):
            rec = run_case(a, c)
            score, passed, res = grade(c, rec)
            rec.update(id=c["id"], role=c["role"], run=i, score=round(score, 3), passed=passed, checks=res)
            results.append(rec)
            flag = "PASS" if passed else "FAIL"
            print(f"{flag} {round(100 * score):3d}  {c['role']:18} {c['id']:34} {rec['ms'] / 1000:6.1f}s  "
                  f"{rec['llm_calls']} llm / {len(rec['calls'])} tools  peak {rec['peak_prompt']} tok"
                  + (f"  ERROR {rec['error'][:80]}" if rec["error"] else ""), flush=True)
    served = next((r["served_by"] for r in results if r["served_by"]), None)
    label = a.label or served or "model"
    rows = summarize(results, a.ctx_limit)
    meta = {"label": label, "model": a.model, "base_url": a.base_url, "served_by": served, "started": started,
            "cases": len(cases), "repeat": a.repeat, "runs": len(results), "thinking_switch": a.thinking_switch,
            "thinking": a.thinking, "effort": a.effort, "ctx_limit": a.ctx_limit, "total_s": round(time.monotonic() - t_all),
            "overall": round(100 * statistics.mean(r["score"] for r in results), 1) if results else 0,
            "passed": sum(r["passed"] for r in results)}
    out = a.out or default_results_dir()
    os.makedirs(out, exist_ok=True)
    stem = os.path.join(out, f"{re.sub(r'[^A-Za-z0-9_.-]+', '_', label)}-{started.replace(':', '')}")
    for r in results:
        r["final"] = r["final"][:6000]
    json.dump({"meta": meta, "roles": rows, "results": results}, open(stem + ".json", "w"), indent=1)
    open(stem + ".md", "w").write(markdown(meta, rows, results))
    print(f"\noverall {meta['overall']} / 100, {meta['passed']}/{meta['runs']} passed")
    for r in rows:
        print(f"  {r['role']:20} {r['score']:5}  {r['passed']}/{r['cases']}  median {r['median_s']}s  peak prompt {r['peak_prompt']}"
              + (f"  OVER CTX x{r['over_ctx']}" if r["over_ctx"] else ""))
    print(f"results: {stem}.json / .md")


if __name__ == "__main__":
    sys.exit(main())
