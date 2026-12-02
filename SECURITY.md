# Security

Syndex runs agents that can reach every host in your lab over SSH, so treat a Syndex install like an admin account.

## Reporting a vulnerability

Please use GitHub's **private vulnerability reporting** (Security → Report a vulnerability) on this repository rather
than a public issue. Expect a first reply within a week. Fixes land on `main`; there are no maintained release branches.

## What this repo never contains

No real addresses, domains, tokens, keys or n8n ids: they live in each installation's private `site/` repo, the
hub `.env`, `/etc/agents-cmdb/*.env` and n8n credentials. `tools/leakscan.py` runs in CI on every push and pull
request. If you find something real in the history, report it the same way.

## Design notes for operators

- General host repair plans wait for the owner's approval (`lab-ssh-guard`). Automatic approval is available
  for exact supported templates and starts disabled. The separate patch timer starts in dry-run mode.
  Read-only investigation goes through `wazuh-ssh-guard`'s allowlist.
- `SSH_jumphost_tool` is raw SSH without approval, used only by fixed, code-built probes, never by a model.
- Put the hub behind TLS and keep `/api` tokens per tool (Settings → API tokens); viewers cannot POST.
- The `agent` account has NOPASSWD sudo on purpose (everything is logged by sudo); hosts in `ssh.root_hosts` keep root.
