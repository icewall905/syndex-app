# Your Syndex site (private)

Copy of `site.example/` from the Syndex repo: `cp -r site.example site`, then make it its own private git repo.

| path | what |
|---|---|
| `syndex.toml` | every value that belongs to your installation (hosts, networks, lists) |
| `n8n/ids.json` | historical n8n workflow and credential IDs for a migrated site |
| `n8n/secrets.json` | private historical workflow inputs, if retained |
| `n8n/live/` | private workflow snapshots retained for rollback |
| `health/checks/` | your health checks, one file per host |
| `sql/` | your seed data and migrations |
| `CLAUDE.md` | notes for coding agents |
| `values.tsv` | optional, only for contributors: example↔real map (`tools/sitevals.py`, README "Site data") |
