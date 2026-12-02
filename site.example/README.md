# Your Syndex site (private)

Copy of `site.example/` from the Syndex repo: `cp -r site.example site`, then make it its own private git repo.

| path | what |
|---|---|
| `syndex.toml` | every value that belongs to your installation (hosts, networks, lists) |
| `n8n/ids.json` | n8n workflow and credential ids (`tools/push_workflow.py` fills in workflows) |
| `n8n/secrets.json` | tokens a workflow needs that n8n credentials can't hold (create it, mode 600) |
| `n8n/live/` | snapshots of the running workflows (`tools/pull.sh`) |
| `health/checks/` | your health checks, one file per host |
| `sql/` | your seed data and migrations |
| `CLAUDE.md` | notes for coding agents |
| `values.tsv` | optional, only for contributors: example↔real map (`tools/sitevals.py`, README "Site data") |
