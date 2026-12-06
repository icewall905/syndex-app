# Syndex on one Docker host

`deploy/up.sh` creates a private `deploy/.env` and starts the hub, PostgreSQL, SearXNG, the CMDB worker and metrics
services. The hub binds to loopback by default at `http://localhost:9457`. Use a TLS reverse proxy for remote access.

1. Copy `site.example` to `site` and configure the site. Check `SYNDEX_SITE` in `deploy/.env` if you created the
   site directory after the first launch.
2. Run `deploy/up.sh`. Database initialization applies the schema and enables native ownership and schedules
   where unset. An existing site's overrides are preserved.
3. Sign in with the generated dashboard credentials and set the model backend in Settings → AI models. For optional
   Ollama, start the `llm` profile and configure the model at `http://ollama:11434/v1`.
4. Put the worker's probe key and any check credentials under the host's `WORKER_ETC` directory. Configure
   native SSH and optional Matrix and Wazuh feeds using the [split guide](../docs/SETUP.md) and
   [worker and webhook runbooks](../docs/OPERATIONS.md#worker-transport).
5. Verify `/healthz`, then `/readyz` after the first worker pass. Review worker output with
   `deploy/up.sh logs worker`.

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
