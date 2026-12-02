# Site notes for coding agents (private)

Link it so agents load it: `ln -s site/CLAUDE.md CLAUDE.local.md` (and `AGENTS.local.md`) in the repo root.

- Hosts: see syndex.toml. Add here what is not in it: how to reach the hub host when it is down, which services
  must never be restarted without asking, maintenance windows, quirks of particular hosts.
- Infrastructure work goes in this repo (site/); only software changes go to the public repo.
