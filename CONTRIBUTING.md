# Contributing

Thanks for helping. Syndex is built for one homelab first, but every change here should work for any installation.

1. `tools/install-hooks.sh` once. The pre-commit hook runs `tools/leakscan.py`. Never commit real addresses, domains,
   names, tokens or n8n ids: use the example values (README, "Site data") and put installation values in
   `site.example/syndex.toml` as a new key read via `tools/siteconf.py` (or `site()` in `hub/server.py`).
2. Keep SQL idempotent (`CREATE OR REPLACE`, `IF NOT EXISTS`, `ON CONFLICT DO NOTHING`); data about one installation
   belongs in `site/sql/`, not `sql/`.
3. Workflows: change the builder (`n8n/lab_build.py`, `n8n/wazuh_build.py`) and commit the rebuilt
   `n8n/generated/*.json`; references stay `@@wf:…@@` / `@@cred:…@@`.
4. Run the tests you touched:
   - `node n8n/wazuh_guard_test.js`, `node n8n/wazuh_mitigation_selftest.js`
   - `python3 tools/health_selftest.py`, `python3 tools/health.py validate --offline`
   - `python3 -m py_compile tools/*.py n8n/*.py hub/server.py`
5. Every number in the UI links to the list behind it, and KPI tiles count with the same predicate as that list.

By contributing you agree your work is released under the MIT License (see LICENSE).
