# Contributing

This is the public Syndex source repository. Use synthetic examples in source, tests, bug reports and build logs.
Keep private site data and deployment changes on your internal infrastructure. See [Day to day](docs/SETUP.md#day-to-day).

Capture public screenshots from the actual UI using fictional API data and documentation addresses. Keep hostnames,
logs, IDs, account details and private browser state out of the image. Link the image from the guide that explains
the pictured workflow and include descriptive alt text.

1. Run `tools/install-hooks.sh` once. The pre-commit hook checks staged content with `tools/leakscan.py` and, when
   available locally, the private value map. Add configuration keys with example values in `site.example/syndex.toml`.
   Read them through `tools/siteconf.py` or `site()` in `hub/server.py`.
2. Keep SQL idempotent (`CREATE OR REPLACE`, `IF NOT EXISTS`, `ON CONFLICT DO NOTHING`); data about one installation
   belongs in `site/sql/`, not `sql/`.
3. Agent runtime changes belong in `hub/` and `sql/`. Historical workflow and parity fixtures live in `archive/n8n/`.
4. Run the tests you touched:
   - `node archive/n8n/wazuh_guard_test.js`, `node archive/n8n/wazuh_mitigation_selftest.js`
   - `python3 tools/health_selftest.py`, `python3 tools/health.py validate --offline`
   - `python3 -m py_compile tools/*.py hub/*.py archive/n8n/*.py`
5. Every number in the UI links to the list behind it, and KPI tiles count with the same predicate as that list.

By contributing you agree your work is released under the MIT License (see LICENSE).
