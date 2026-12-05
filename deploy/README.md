# Install Syndex on one Docker host

Use this route for a fresh host with Docker and the Compose plugin. You also need Python 3.11+, Node.js, a
SearXNG credential in n8n, and access to an OpenAI-compatible chat model and an SSH jumphost. For existing
Postgres or n8n installations, see the [split installation guide](../docs/SETUP.md).

## Start the stack

From the repository root:

```bash
cp -r site.example site
deploy/up.sh
```

`deploy/up.sh` generates `deploy/.env` with mode 600 and starts the stack. Keep the password it prints private.
The hub and n8n bind to loopback by default. From the Docker host, use `http://localhost:9457` for the hub
and `http://localhost:5678` for n8n. The two ports can be forwarded over SSH for remote setup. Use TLS and keep
direct access to the ports restricted if serving other operators. Set `N8N_SECURE_COOKIE=true` behind TLS.

Edit the copy of `site/syndex.toml` before connecting to real targets. Set `[site] owner`, `networks`, `domains`
and `hub_url`, plus `[jumphost] ssh` and `[worker] ssh`. Set `[db] name` to match `SYNDEX_DB` in `deploy/.env`
(default `syndex`). Set `[n8n] url` to the URL the workstation uses for the n8n API, and set `N8N_URL` in
`deploy/.env` to the public or operator-facing n8n URL. Keep `[n8n] internal_api` at
`http://n8n:5678/api/v1` and set `syndex_mcp_url = "http://hub:9457/mcp"`. Re-run `deploy/up.sh` to load the settings. Keep `site/` and `deploy/.env` on
private infrastructure. Replace the sample checks in `site/health/checks/` before using health sync.

`db-init` initializes the schema and loads site settings. The hub's `/healthz` endpoint should answer now.
`/readyz` requires a working PostgreSQL connection and a health result from the last ten minutes. The hub
reads the CMDB and stores health results using the bundled PostgreSQL instance. Agent execution and its
watchdog still use the n8n workflow setup below.

## Configure n8n and import the core workflows

1. Open n8n and create the owner account. Install `n8n-nodes-searxng` under **Settings → Community nodes**.
   This walkthrough was checked with n8n 3.4.2 and SearXNG node 0.2.6. Create an API key in n8n and save it in `~/.n8n-api-key` with mode 600. You can point the importer at a
   different file with `N8N_API_KEY_FILE`.
2. Sign in to the hub using the credentials from `deploy/.env`. Create a read-only Syndex token under
   **Settings → API tokens**. Configure your LLM backend in Settings if you use the hub's model gateway.
3. Add the core credentials in n8n and put their IDs and names under `credentials` in `site/n8n/ids.json`.
   [The split guide](../docs/SETUP.md#2-prepare-n8n-credentials) shows the JSON format.

   | Credential | Type and settings inside the Docker network |
   |---|---|
   | `db` | Postgres at `postgres:5432`, database `SYNDEX_DB`, user and password from `deploy/.env` |
   | `n8n-api` | Header Auth with `X-N8N-API-KEY` and your n8n API key |
   | `llm`, `llm-direct` | OpenAI credentials for your chat endpoint. For `llm` you can use `http://hub:9457/v1` with a Syndex API token. |
   | `searxng` | SearXNG at `http://searxng:8080` |
   | `ssh-jumphost` | SSH Private Key for your jumphost |
   | `mcp-syndex` | Bearer Auth with the read-only Syndex token. Workflows need a hub URL reachable from n8n. |

4. From the source directory on the Docker host, dry-run the workflow import, then import:

   ```bash
   python3 tools/push_workflow.py --core --compose --dry
   python3 tools/push_workflow.py --core --compose
   ```

   The second command writes the workflow IDs to `site/n8n/ids.json` and registers them with the Compose Postgres
   service. [Publish the workflows in dependency order](../docs/SETUP.md#4-workflows). Review the
   Scout settings before enabling its schedule. Restart the hub to reload IDs with `deploy/up.sh restart hub`.
   [Optional workflow requirements](../docs/SETUP.md#4-workflows) apply here too. Use
   `python3 tools/push_workflow.py --register --compose` after importing an optional workflow.

### Native Status pilot

The Status agent can run in the hub using the existing Status page model role from **Settings → AI models**.
Set `SYNDEX_NATIVE_AGENTS=1` in the Compose environment and recreate the hub after the schema has been applied.
To switch Status, let any current Status workflow execution finish, deactivate `syndex-status` if installed,
then insert the schedule row into the Syndex database:

```sql
INSERT INTO lab_native_schedule (slug) VALUES ('status') ON CONFLICT DO NOTHING;
```

In **Agents**, Status should show **Runs in Syndex**. **History** and **Replay Theater** show the native run.
To switch back, let the native run finish, remove the `status` row from `lab_native_schedule`, and reactivate
the Status workflow. Other agents continue to use their existing execution paths.

### Native Overseer

Apply the current schema and deploy the hub with `SYNDEX_NATIVE_AGENTS=1` and `SYNDEX_DB_DSN`.
Let the legacy workflow's investigations and approvals finish, then enable the native schedule:

```sql
INSERT INTO lab_native_schedule (slug) VALUES ('overseer') ON CONFLICT DO NOTHING;
```

In **Agents**, verify that Overseer shows **Runs in Syndex**. Check a browser error case through
completion and confirm that **Replay Theater** shows a native run. Remove the legacy workflow from
other workflows' error-handler settings before deactivating it.

### Native Assistant read-only pilot

Apply the current schema, set `SYNDEX_NATIVE_ASSISTANT=1` in the hub environment, and recreate the hub.
The pilot requires `SYNDEX_DB_DSN` and a tool-capable model configured for the Assistant role. In **Assistant**,
open a chat and select **Read-only** to ask about health, incidents, CMDB entries, or the wiki. **With approvals**
uses the existing n8n workflow. Existing API clients can opt in by adding `"mode":"read_only"` to a chat turn.

The chat keeps its conversation and tool details. **History** and **Replay Theater** show native timing, usage,
and run state. **Cancel turn** prevents an in-flight reply from being added to the chat. The model provider may
still finish its request. To turn off the pilot, let active turns finish, then remove the flag and recreate the hub.

### Native Wiki and proposal-only replay

Apply the current schema and deploy the hub with `SYNDEX_NATIVE_AGENTS=1` and `SYNDEX_DB_DSN`.
After the legacy Wiki workflow has drained, deactivate it and enable the native schedule:

```sql
INSERT INTO lab_native_schedule (slug) VALUES ('wiki') ON CONFLICT DO NOTHING;
```

After applying the schema, use the running hub with its Wiki model role configured in **Settings → AI models**.
Pass one to five explicit page revisions. The command records proposals and linked CMDB evidence separately from
the wiki and the existing n8n review history. It also compares the verdict with an eligible historical n8n verdict
recorded against the same revision when one is available.
Each linked CI (up to eight) contributes its facts, operator notes, health checks, observations, current
relations and recent incidents, redacted and capped at about 8 KB per CI. Claims the evidence does not cover count
as unverified rather than wrong, so an "ok" verdict means nothing supplied contradicts the page.
Docker status text such as "Up 23 hours" is left out when it predates the container's current state in its
health check, so a stale snapshot cannot be used to correct a page.
Evidence times are UTC and page times may be local. A patch that moves a clock time by whole hours is dropped
as a time zone difference and listed under `dropped` in the report.

```bash
docker compose exec -T hub python server.py wiki-shadow network-inventory@4 backup-policy@2
docker compose exec -T hub python server.py wiki-shadow --shared network-inventory@4 backup-policy@2
docker compose exec -T hub python server.py wiki-shadow --report 1
```

Replace the example page slugs, revision numbers, and report ID with the desired values. A locked, missing, or
changed revision is reported as such, with a nonzero exit status.
Use `--shared` for a proposal-only batch in History and Replay Theater. It takes the native Wiki lease and
preserves the next scheduled check and live page content.

## Add a check and verify readiness

- The Overview lists the core agents. Allow a few minutes for collector history to appear. Check that the
  `labagent-hub` schedule is active and the n8n credential can read executions.
- Add a test endpoint through the CMDB and give it an HTTP health check. Choose an address reachable from the
  worker and covered by your configured domains or networks. For file-managed checks, write a check in
  `site/health/checks/` using the [health check guide](../health/README.md), then run
  `python3 tools/health.py validate` and `python3 tools/health.py sync` with `LAB_TOKEN` from `deploy/.env`
  available in the shell. Wait for the worker to report the result.
- Check `/readyz`. Once the test check has passed, stop the test endpoint until the failure threshold is reached.
  Confirm the health incident reaches the Inbox, restart the endpoint, and confirm the incident resolves.
- For SSH checks, see [SSH setup](../docs/SETUP.md#7-ssh-access-for-the-agents). Place the worker's read-only key
  in `WORKER_ETC` on the Docker host and allow the worker address on targets using
  `tools/ro_probe.sh --apply <host> ...`. The worker mounts `WORKER_ETC` read-only. Put header secrets in
  that directory's `health.env`, mode 600. Set the Docker worker's address as seen by the target when installing
  the forced command.

## Operating the stack

The public GitHub repository distributes generic source. Pull that source onto a trusted checkout on your
internal network, then run Compose there with your private `site/` and `deploy/.env`. Keep your resolved
configuration and operational data on that network.

Use `deploy/up.sh logs -f hub worker` to inspect logs and `deploy/up.sh restart hub worker` after updating
their source files. `deploy/up.sh` reapplies the schema after a code update. Postgres, Qdrant and SearXNG stay
on the Compose network. Optional Ollama runs with `deploy/up.sh --profile llm up -d`; pull a model before
using `http://ollama:11434/v1`. Patching requires `WORKER_PATCH=1` and a separate policy change before it
applies changes. Automatic repairs start disabled on a fresh install.

For the private metrics receiver and Prometheus, see the [resource probe runbook](../docs/OPERATIONS.md#host-resource-probe).

Back up `site/`, `deploy/.env`, and the `postgres`, `n8n`, and `hub-data` volumes. Include `qdrant` if you
use the knowledge base and `metrics-inbox` and `metrics-tsdb` if you use resource metrics.
`deploy/up.sh down -v` deletes the named volumes.
