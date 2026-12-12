# LLM eval

Scores a model on the jobs Syndex gives its LLM roles (`LLM_ROLES` in `hub/server.py`), so a candidate model can be
compared with the one serving the roles now before Settings > AI models is switched.

- **Prompts are the real ones.** A case names the n8n workflow JSON and the Code node that builds the prompt
  (`Build Prompt`, `Prep`, `Split pages`, ...). `render.js` runs that node on a sanitized fixture, so a builder change
  is tested without editing the case. The Matrix agent's system message is read from its agent node.
- **Tools are mocked.** The agent sees the tools it has live (`tools.json`) and gets scripted output (`mocks`: first
  regex match on the call's JSON args wins). `ssh_*` calls hit the guard's budget (`tool_budget`, default 10 like
  `wazuh_guard.js`) and then get the same `TOOL BUDGET USED` text. `max_steps` = the agent node's `maxIterations`;
  a run that reaches it fails like the n8n agent does.
- **Grading is deterministic**: JSON / JSON-only, required fields, enums, values, regex present / absent (leaks),
  lengths, list items, tool called / not called / call count, and `plan`, which runs the model's `proposed_fix` through
  `templatePlan` / `agentFixPlan` from `archive/n8n/agent_fix_plan.js` (the live gate) and `sh -n`. Critical checks weigh 2.
  A run passes when every critical check passes. Every run also checks that tool args are valid JSON and that the
  answer is not a raw `<tool_call>` the server failed to parse.
- **Recorded per run**: latency, LLM calls, tool calls, prompt / completion / reasoning tokens, peak prompt size
  (`--ctx-limit` flags runs over a model's context), and the model id the server reports.

## Run

```bash
# straight at a model endpoint, with the gateway's per-role thinking / effort / max_tokens / temperature (llm_shape)
# (--thinking on|first|off and --effort low|medium|xhigh|default override every role)
tools/llm_eval/llm_eval.py --base-url http://llm.example.net:8080/v1 --model currentmodel --thinking-switch --label qwen-a

# through the hub gateway, so each role uses whatever Settings maps it to
LLM_EVAL_KEY=<api token> tools/llm_eval/llm_eval.py --base-url https://syndex.example.net/v1 --model 'syndex-{role}' --label gw

tools/llm_eval/llm_eval.py --list                      # cases
tools/llm_eval/llm_eval.py --render dispatcher-disk-full-plan   # the exact prompt a case sends
tools/llm_eval/llm_eval.py ... --roles wazuh,dispatcher --repeat 3
tools/llm_eval/llm_eval.py --compare site/llm_eval/results/a-*.json site/llm_eval/results/b-*.json
```

Results (`<label>-<time>.json` with transcripts, `.md` scorecard + failures) go to `site/llm_eval/results/` when the
site repo is linked, else `tools/llm_eval/results/`. Going straight to the endpoint competes with the live agents for
the same slot; the gateway path also waits behind higher-priority roles.

## Cases

`cases/*.json` here use example values only (README: Site data); cases built from real incidents go in
`site/llm_eval/cases/` and are loaded too. A case:

```json
{"id": "...", "role": "dispatcher", "about": "...",
 "prompt": {"workflow": "archive/n8n/generated/labagent-dispatcher.json", "node": "Build Prompt", "fixture": {"nodes": {"Claim": {"d": {}}}}},
 "tools": ["ssh_check", "howto"], "mocks": [{"tool": "ssh_check", "match": "docker ps", "output": "..."}],
 "default_outputs": {"howto": "..."}, "max_steps": 25, "tool_budget": 10,
 "checks": [{"type": "equals", "path": "fix_status", "value": "needs_fix", "critical": true}]}
```

Fixture keys: `nodes` (`$('Name').first().json`), `json` (`$json`), `input` (`$input.first().json`).

Native agents (hub/*.py, no n8n workflow) use `"prompt": {"native": "wazuh_native.SYSTEM_PROMPT", ...}` instead: the
system prompt is read live from the module (optionally with `"call": "build_prompt"` / `"build_check_prompt"` so the user
prompt is built by the real `build_prompt(r, owner, lab)` on `"args"`), and a bare `"user"` is a template whose
`{{var}}` placeholders come from `"vars"`.
