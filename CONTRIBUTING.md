# Contributing

This is the public Syndex source repository. Use synthetic examples in source, tests, bug reports and build logs.
Keep private site data and deployment changes on your internal infrastructure. See [Day to day](docs/SETUP.md#day-to-day).

1. Run `tools/install-hooks.sh` once. The pre-commit hook checks staged content with `tools/leakscan.py` and, when
   available locally, the private value map. Add configuration keys with example values in `site.example/syndex.toml`.
   Read them through `tools/siteconf.py` or `site()` in `hub/server.py`.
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
