# Install Syndex

Use the [Compose guide](../deploy/README.md) for a one-host installation. For a split installation, use an existing
PostgreSQL 13+ server, a Docker host for the hub, a worker host with Python 3.11+, and a jumphost. Configure an
OpenAI-compatible model backend for AI tasks and SearXNG for web research. Wazuh and Matrix are optional.

## 1. Prepare private configuration

Run `cp -r site.example site` and configure `site/syndex.toml` for the hub, database, worker, jumphost and allowed
networks. Keep `site/` out of the public repository. Verify that `python3 tools/siteconf.py path` points to your private
config, run `python3 tools/preflight.py --mode split`, and install the repository hooks with `tools/install-hooks.sh`.

## 2. Database and hub

Create the database named by `db.name` on the PostgreSQL host. Give the hub a dedicated runtime database role.
It must be able to call Syndex's SQL entry points. For a restricted setup, give it schema usage and execute on
security-definer wrappers, and grant the wrapper owner only the privileges used by the underlying functions.
Keep the PostgreSQL connection private and use verified TLS for connections across hosts.

Run `tools/deploy.sh init` from the workstation. It installs the hub files, applies SQL, and seeds native ownership and
schedules where absent. On the hub host, set the printed lab and Wazuh tokens, dashboard credentials, and the private
`SYNDEX_DB_DSN` in the Compose environment file. Set `SYNDEX_HEALTH_WORKER_IP` to the worker's direct source address.
Set `SYNDEX_LAB_WORKER_IPS` if the direct worker or jumphost addresses differ from their configured defaults.
Run `docker compose up -d --build` from the hub Compose directory and check `/healthz`.

## 3. Configure the hub

Sign in and set the model backends and roles under Settings → AI models. Configure ntfy if desired. Set the
Scout ranges in Settings and configure `network.scout_overlay` in the site file, even if it is an empty list.
Select the Assistant's read-only chat mode until its repair proposal path is configured.

**Overview** shows what needs operator attention. **Waiting for approval** shows requests to run enrolled repairs.
The **Inbox** shows incidents, evidence and actions such as **Send agent**. Replay records the checks and tools used
in a run. See the [illustrated product overview](../README.md#see-it-in-use) for an example.

Service, backup and resource checks can report incidents without an external uptime monitor. Configure the
[Reporting Client](OPERATIONS.md#install-from-your-syndex-hub) when you need resource metrics and process or
container evidence from a host.

## 4. Connect optional event sources

Configure the Wazuh manager to post to `/hooks/wazuh-alert` with `X-Wazuh-Token`. For Matrix, configure the bot,
private room and outbound Hookshot URL. See [Inbound webhooks](OPERATIONS.md#inbound-webhooks) for requirements
and preflight checks.

## 5. SSH access for the agents

On the jumphost, create the key the agents use, then give every host an `agent` login with NOPASSWD sudo:

```bash
ssh <jumphost> 'ssh-keygen -t ed25519 -N "" -f ~/.ssh/agent_key -C agent@syndex'
```

```bash
tools/agent_account.sh --check
```

```bash
tools/agent_account.sh --apply
```

The host list is `[ssh] agent_hosts`. Hosts listed in `[ssh] root_hosts` (appliances, routers) stay root.
Install the forced-command gate with `tools/deploy.sh gate`. Configure the hub connection in
**Settings → Agent SSH** or set `SYNDEX_SSH_GATE` in the hub environment. Installations that do not need agent SSH
can leave the gate unconfigured.

Dispatcher uses the gate for targeted diagnostics and bounded read-only SSH commands. Repair approval is a
separate path. Keep automatic repair settings off while commissioning the installation. To enable executable
proposals, enroll the exact host and template in private configuration and verify the host key and the
native repair gate. Unenrolled targets can still have an investigation and a review draft.
Enable the Assistant repair proposal path only after enrolling targets and verifying the gate. See the
[native SSH executor runbook](OPERATIONS.md#native-ssh-executor-read-only).

## 6. The CMDB worker

On the worker host, create `/etc/agents-cmdb/worker.env` (root, mode 600):

```
LAB_TOKEN=<the same token as the hub>
SYNDEX_LAB_HUB=http://192.0.2.20:9457
SYNDEX_HEALTH_HUB=http://192.0.2.20:9457
# optional: TRAEFIK_API=http://192.0.2.60:8080
```

Then, from your checkout:

```bash
tools/deploy.sh worker
```

This installs the worker, its config (`/etc/agents-cmdb/syndex.toml`) and the systemd timers: health every 2 min,
discovery, sweep and patch. It also enables them. For container and service checks, the worker needs a read-only
key on each host:

```bash
ssh <worker host> 'ssh-keygen -t ed25519 -N "" -f /etc/agents-cmdb/ro_key -C syndex-health'
```

```bash
tools/ro_probe.sh --apply <host> [<host> ...]
```

The topology timer (`tools/systemd/agents-cmdb-topology.*`) runs on the jumphost. See
[OPERATIONS.md](OPERATIONS.md), "CMDB worker".

## 7. Health checks

Write typed checks per host in `site/health/checks/<host-ip>.toml`. The format is in
[health/README.md](../health/README.md), and examples are in `health/examples/`. Validate, try one, deploy:

```bash
python3 tools/health.py validate
```

```bash
python3 tools/health.py test server:192.0.2.7 --remote
```

```bash
tools/deploy.sh health
```

## 8. Phone apps (optional)

Fork the repo. In GitHub → Settings → Secrets and variables → Actions, set:

- optional variables `SYNDEX_DEFAULT_URL` and `STATUS_DEFAULT_URL` for private builds. A build embeds its default URL, so use a generic URL for any public build
- the signing secrets listed in [android/README.md](../android/README.md)

The workflows in `.github/workflows/` build and publish the APKs.

## Check that it works

- `http://<hub>:9457/healthz` returns ok; `/readyz` through your proxy returns ok.
- Overview shows your agents. Verify a native scheduled or requested run under **History**.
- On the worker host, `journalctl -u agents-cmdb-health` shows check runs, and the CMDB's **Service health** list fills.
- On a disposable check target, stop a test container or send a Wazuh test alert. Confirm it appears in the Inbox and verify recovery.

## Day to day

Publish generic changes to the public `syndex-app` repository. Keep real configuration, check definitions,
database seeds, workflow exports, backups and logs on your internal infrastructure.

Deploy from a trusted checkout connected to your internal network:

1. Run `python3 tools/siteconf.py path` and confirm it resolves to your private site configuration. Check the
   target roles in that file before running a deployment.
2. Run only the commands for the components you changed. Use `tools/deploy.sh static` or `tools/deploy.sh server`
   for hub changes, `tools/deploy.sh sql` for schema or site SQL, and `tools/deploy.sh worker` or
   `tools/deploy.sh health` for worker code or health checks. Use [the Compose guide](../deploy/README.md)
   for a one-host installation.
3. Verify the affected component on the internal host. See [OPERATIONS.md](OPERATIONS.md) for runbooks.
