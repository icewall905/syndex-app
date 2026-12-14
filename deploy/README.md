# Syndex on one Docker host

`deploy/up.sh` creates a private `deploy/.env` and starts the hub, PostgreSQL, SearXNG, the CMDB worker and metrics
services. The hub binds to loopback by default at `http://localhost:9457`. Use a TLS reverse proxy for remote access.

1. On a host with Git, Docker Engine and the Compose plugin, clone the public repo and create your private site directory:

   ```bash
   git clone https://github.com/icewall905/syndex-app.git
   cd syndex-app
   cp -r site.example site
   ```

   Set your owner, allowed networks and domains in `site/syndex.toml`. Replace the example addresses in any
   health checks you intend to run. Check `SYNDEX_SITE` in `deploy/.env` if you created the site directory after
   the first launch. Compose supplies PostgreSQL and SearXNG. Configure a model for AI investigations and
   enroll a jumphost when you want agents to use SSH.
2. If Python 3.11 or newer is available, run `python3 tools/preflight.py` to validate the private configuration and Docker setup.
   Then run `deploy/up.sh`. Database initialization applies the schema and enables native ownership and schedules
   where unset. An existing site's overrides are preserved.
3. Sign in with the generated dashboard credentials and set the model backend in Settings → AI models. For optional
   Ollama, start the `llm` profile and configure the model at `http://ollama:11434/v1`.
4. Put the worker's probe key and any check credentials under the host's `WORKER_ETC` directory. Configure
   native SSH and optional Matrix and Wazuh feeds using the [split guide](../docs/SETUP.md) and
   [worker and webhook runbooks](../docs/OPERATIONS.md#worker-transport).
5. From the Docker host, run `curl -fsS http://localhost:9457/healthz` to check that the hub is serving requests.
   To enable monitoring, replace the example TOML files in `site/health/checks/` with your own checks
   using the [health check guide](../health/README.md). Each check's `entity` must already exist in the Index.
   If you're starting with an empty Index, seed a host by adding `site/sql/010-inventory.sql` with a statement
   like this, using your first check target's address and name:

   ```sql
   INSERT INTO lab_cmdb_entity (entity, details)
   VALUES ('server:192.0.2.20', '{"name":"example-host"}')
   ON CONFLICT (entity) DO NOTHING;
   ```

   Run `deploy/up.sh` again to apply the seed. Then run these commands from the checkout:

   ```bash
   deploy/up.sh exec -T worker python3 /opt/syndex/tools/health.py validate
   deploy/up.sh exec -T worker python3 /opt/syndex/tools/health.py sync
   ```

   Sync mirrors the configured check files into Syndex. After the worker posts its first check result,
   `curl -fsS http://localhost:9457/readyz` should succeed. Use your configured port in both curl commands.
   See `deploy/up.sh logs worker` and **Index → Service health** for check results.

After the first check is visible, open **Overview** to see agents, Inbox items and approvals. Run a read-only
investigation from a disposable test incident before enrolling executable repairs.
See the [illustrated overview](../README.md#see-it-in-use) and [approval runbook](../docs/OPERATIONS.md#repair-approvals).

The hub verifies private worker requests using both their lab token and source IP. The default Compose network
uses `198.51.100.224/27` with the worker at `198.51.100.226`. If that overlaps another Docker network, configure
`SYNDEX_COMPOSE_SUBNET`, `SYNDEX_COMPOSE_DYNAMIC_RANGE` and `SYNDEX_COMPOSE_WORKER_IP` in `deploy/.env`. Keep the
worker address inside the subnet and outside the dynamic range. For an existing Compose project
with a different network, recreate its network during a maintenance window and preserve its named volumes.

## Operating the stack

The public GitHub repository distributes generic source. Pull that source onto a trusted checkout on your
internal network, then run Compose there with your private `site/` and `deploy/.env`. Keep your resolved
configuration and operational data on that network.

Use `deploy/up.sh logs -f hub worker` to inspect logs and `deploy/up.sh restart hub worker` after updating
their source files. `deploy/up.sh` reapplies the schema after a code update. PostgreSQL and SearXNG stay
on the Compose network. Optional Ollama runs with `deploy/up.sh --profile llm up -d`; pull a model before
using `http://ollama:11434/v1`. Patching requires `WORKER_PATCH=1` and a separate policy change before it
applies changes. Automatic repairs start disabled on a fresh install.

For the private metrics receiver and Prometheus, see the [resource probe runbook](../docs/OPERATIONS.md#host-resource-probe).

Back up `site/`, `deploy/.env`, and the `postgres`, `worker-state` and `hub-data` volumes. Include `metrics-inbox` and `metrics-tsdb` if you use resource metrics.
`deploy/up.sh down -v` deletes the named volumes.
