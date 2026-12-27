# Syndex operations

How Syndex works once it is installed, and how to run it. Installing from scratch is [SETUP.md](SETUP.md); the
front page is the [README](../README.md).

Hosts are named by role. Each role's address comes from your site config (`site/syndex.toml`, read by
`tools/siteconf.py`); the key is given in backticks. Examples use the documentation addresses from
`site.example/syndex.toml`.

## Hosts

| role | config keys | what runs there |
|---|---|---|
| the hub host | `hub.ssh`, `hub.compose_dir`, `hub.container`, `hub.port` | the hub's Compose project (`hub/docker-compose.yml`): `.env` (root-only) and `data/` hold its configuration and state |
| the worker host | `worker.ssh`, `worker.name` | `agents-cmdb-*.timer`: health checks, discovery, sweep, patch agent; optionally the restore test |
| the database host | `db.ssh`, `db.name` | PostgreSQL with the Syndex schema; tools run `psql` there as the `postgres` user |
| the jumphost | `jumphost.ssh` | every agent SSH session (`agent@<host>`), the topology timer |
| Traefik (optional) | `traefik.api`, `traefik.instances` | routes the hub's hostnames; its routers get health checks |

Only the hub's own container (`hub.container`) is restarted by tools. n8n, hookshot, Traefik and Postgres are yours
to restart.

## Site settings in the database

SQL functions read a fixed set of syndex.toml keys from `lab_settings` rows `site.<key>` (JSON; helpers `lab_site()`,
`lab_site_text()`, `lab_site_list()`, `lab_site_addr_ok()` in `sql/patching.sql`). `tools/deploy.sh settings` loads them
(`tools/siteconf.py sql`, list `SQL_KEYS`); `deploy.sh sql` and `init` load them first. Run it after editing syndex.toml.
- `site.networks`: every host-taking action and repair template must target an address inside them; Scout ranges too
- `site.domains`, `status.apex_labels`, `status.names`: status page component names; `traefik.instances` role `internal`: its routes
- `ssh.protected_hosts`: nothing changes on them without approval. Automatic repair, judged changes and the patch agent
  (`lab_patch_protected()`) skip them; an enrolled standard repair becomes a plan that waits for the operator
  An admin changes it per host under **Agent settings > Protected hosts** (`lab_host_protection`). That choice wins over
  the file and enrolls the host for `ssh.native_repair_default`. It applies at once, also to a repair the gate is about to claim
- `ssh.native_repair_targets`, `ssh.native_repair_default`, `ssh.unprotected_names`: see [Automatic repair](#automatic-repair)
- `db.ssh` host + `db.name`: the overseer's CMDB change set; `network.router`: Scout watch; `network.router_aliases`,
  `network.other_routers`: topology blast radius / router merge flag
- `wazuh.manager`, `wazuh.oom_repair_hosts`, `wazuh.dashboard_url`: Wazuh labels, OOM repair, notification links
- `site.hub_url`, `jumphost.ssh`, `worker.ssh`: links and host names in messages

## Deploying and recovering the hub

Run `tools/deploy.sh preview static`, `preview server`, or `preview metrics`
to compare local files with the live hub by SHA-256 and see restart and backup
details. After deploying, use the same component with `tools/deploy.sh verify`
to print deployed hashes and check liveness and readiness. Save that output
with the deployment record. Verification exits nonzero when file hashes differ.

From a checkout, `tools/deploy.sh static` copies `hub/static/` and the site config to the hub host (no restart);
`tools/deploy.sh server` copies `hub/server.py` and the site config and restarts the hub container. Both keep a dated
backup of what they replace under `hub.compose_dir`. The site config lands in `data/site.toml`. `tools/deploy.sh init` prepares the hub host on a first install.

On the hub host, `cd <hub.compose_dir> && docker compose ps` inspects the project and `docker compose up -d` starts
it. Back up the root-only `.env` and the writable `data/` directory with the project (accounts, API tokens, LLM and
ntfy settings, how-to notes and the API audit log live there).

A reverse proxy routes your public hostnames for the hub (dashboard and status page) to
`http://<hub host>:<hub.port>`; with Traefik, one dynamic file per hostname. After a deployment check `/healthz` at
the backend, `/readyz` through the dashboard hostnames and `/api/status` through the status hostname.

To recover the hub, restore the hub host (or just `hub.compose_dir`) from a backup that contains the Compose project,
`.env` and `data/`. Confirm the host owns its address, start Compose and check the endpoints above.

## CMDB worker

The worker host runs health checks, discovery and the patch agent as systemd timers. Install or update it with:

```bash
tools/deploy.sh worker
```

It copies `cmdb_worker.py`, `health_engine.py`, `collect_inventory.py`, `topology_refresh.py`, `patch_agent.py`
and `siteconf.py` to `/usr/local/lib/agents-cmdb/` (backing up the old ones), the site config to
`/etc/agents-cmdb/syndex.toml` (mode 600), the `tools/systemd/agents-cmdb-*` units except the topology pair to
`/etc/systemd/system/`, creates an empty `/etc/agents-cmdb/health.env` if there is none, and enables the timers:

| timer | when | does |
|---|---|---|
| `agents-cmdb-health.timer` | every minute | `cmdb_worker.py health`: typed checks from `site/health/checks` + legacy TCP |
| `agents-cmdb-discover.timer` | every 5 min | `cmdb_worker.py discover --drain 5`: works the discovery queue |
| `agents-cmdb-sweep.timer` | daily 04:20 | `cmdb_worker.py discover --sweep`: containers, units, ports, then patches and certs |
| `agents-cmdb-patch.timer` | nightly 02:00 | `patch_agent.py --apply`: the full run weekly, approved patch batches the other nights (see [Patching](#patching)) |

Before the first deploy, create on the worker host (`deploy.sh worker` refuses to run without the first one):

- `/etc/agents-cmdb/worker.env` (root, mode 600), `KEY=value` lines:
  - `LAB_TOKEN` (required): the hub's lab webhook token (`lab_settings.webhook_token`; `tools/deploy.sh init` prints it).
  - `SYNDEX_LAB_HUB` (required): the hub's private URL (e.g. `http://192.0.2.20:9457`). Discovery, the sweep and the
    patch agent then read views and record results through the hub's `/internal/labagent-view` and
    `/internal/labagent-action` (see [Worker transport](#worker-transport)).
  - `SYNDEX_HEALTH_HUB` (required for the health timer): the same URL for the health timer (`/internal/health`).
  - `TRAEFIK_API` (optional): Traefik API, default `traefik.api`.
- `/etc/agents-cmdb/ro_key` (+ `.pub`): the read-only probe key, e.g.
  `ssh-keygen -t ed25519 -N '' -f /etc/agents-cmdb/ro_key`. `tools/ro_probe.sh --apply <hosts>` installs
  `syndex-ro` and this key (forced command, only from the worker host) on each host; container and systemd checks
  need it.
- `/etc/agents-cmdb/health.env` (optional, mode 600): secrets for `${NAME}` header placeholders in health checks.

The health service runs as a dynamic user and gets the key and `health.env` through `LoadCredential`; the others run
as root. Logs: `journalctl -u agents-cmdb-health` on the worker host.

### Worker transport

`cmdb_worker.py` (discover, sweep), `patch_agent.py` and `topology_refresh.py` reach Syndex through
`siteconf.lab_base()` and `SYNDEX_LAB_HUB`. The hub answers `/internal/labagent-view` and
`/internal/labagent-action` only with `SYNDEX_DB_DSN`, the lab token, a source address in
`SYNDEX_LAB_WORKER_IPS` (default: the health worker's IP and the jumphost address), and the
fixed views and actions the workers use (`LAB_WORKER_VIEWS`, `LAB_WORKER_ACTIONS` in `server.py`). Anything else gets
400/403/404 without a database call. `tools/lab_worker_endpoint_test.py` covers the routes.

Put `SYNDEX_LAB_HUB` in the worker's `/etc/agents-cmdb/worker.env` and the jumphost's
`/etc/agents-cmdb.env`. To verify, start `agents-cmdb-discover.service` on the worker and check its journal.
`tools/health.py` uses the same transport for sync and autosave. With no local `SYNDEX_LAB_HUB`, it makes
the request over SSH from the configured worker using that host's `worker.env`. The hub accepts check-file
sync actions only from `SYNDEX_HEALTH_WORKER_IP` with the lab token.

### Inbound webhooks

External senders use these authenticated hub routes.

| sender | hub address | check |
|---|---|---|
| Wazuh manager (`custom-n8n` integration, `hook_url`) | `POST /hooks/wazuh-alert` | `X-Wazuh-Token` = the hub's `WAZUH_AGENT_TOKEN` |
| Matrix hookshot outbound webhook | `PUT /hooks/matrix/<secret>` | `<secret>` = `SYNDEX_MATRIX_HOOK_SECRET` (24+ characters) |

PostgreSQL accepts each event before the hub answers 202. Invalid credentials or bodies return 404 or 400.
If the native intake is unavailable, the hub returns 503 so the sender sees a delivery failure.

Admins see both addresses, the Matrix one with its secret, under Settings → Operations → **Inbound webhooks**
(`GET /api/hooks`, admin accounts only, never API tokens). The address uses `site.hub_url`.

The optional native Matrix worker uses the same Hookshot ingress. Apply `sql/matrix_native.sql`
before the updated `sql/lab_agent.sql` and `sql/native_agents.sql`. Mount `hub/matrix_native.py` and
set the homeserver URL, room ID, bot user ID and ignored senders in `site/syndex.toml`. Keep the bot
access token in the hub's private environment as `SYNDEX_MATRIX_ACCESS_TOKEN`. Set
`SYNDEX_NATIVE_MATRIX=1` with `SYNDEX_NATIVE_AGENTS=1`, then recreate the hub.
`python server.py matrix-preflight` inside the hub verifies the bot identity and membership of an
unencrypted room without posting. Set `matrix.runtime=native` in `lab_settings` under the `lab-native-matrix` advisory lock on an existing installation.
Verify one authorized room message.

The worker stores a reply before sending it with a stable Matrix transaction ID. Retries reuse the
same transaction ID and bot token. Drain in-flight deliveries before rotating the token or rolling
back ownership. The worker keeps up to five recent turns in model context and clears stored message
and reply text after 24 hours. Event IDs remain for deduplication. Room-scoped notes are stored in
`lab_matrix_memory` and recalled on subsequent turns. The bot can save and delete room notes and edit
unlocked wiki pages or runbook notes during an active turn. Each turn allows up to three writes.

### Native SSH executor (read-only)

`ssh_check(host, command, agent, exec_id)` in the hub runs one read-only command for an agent without n8n:

1. **Hub guard** (`hub/ssh_guard.py`, the Python port of `archive/n8n/wazuh_guard.js`): the same per-execution budget as
   `wazuh-ssh-guard` (`lab_ssh_begin`: `wazuh.max_tool_calls`, `max_run_minutes`, `max_blocked_calls`, read-only rules,
   judge mode) and the same parser. A refused command is counted and listed under Rejected commands (`lab_ssh_block`).
2. **Jumphost gate** (`tools/ssh_gate.py`): the hub's own key (`data/ssh/gate_key`, host key pinned in
   `data/ssh/known_hosts`) is accepted by the jumphost's `agent` account only with
   `restrict,from="<hub>",command="... ssh_gate.py"`. The gate reads `{host, command, allow}` on stdin, checks the
   command again with the same guard (no limits; those are the hub's), runs it like `lab-ssh-guard` (agent@host with
   `sudo -n -H sh`, root@host for `ssh.root_hosts`, base64 wrapper, 170 s timeout) and logs each request to syslog
   (`journalctl -t syndex-ssh-gate`). A gate refusal of a command the hub allowed is reported to Overseer.

Install or refresh the gate with `tools/deploy.sh gate`. The tool enrolls the hub key with the forced command and
builds `/etc/syndex-ssh-gate.json` from `site.networks`, the first `site.domains` entry and `ssh.root_hosts`.
The hub image needs `openssh-client` (`hub/Dockerfile`).

- In **Settings → Agent SSH**, choose **Configure a jumphost here** and enter its hostname or IP, SSH username
  and port. Paste the dedicated, passphrase-free private key whose public key is enrolled for the forced command.
  Copy the server's public host key from a trusted source, such as the jumphost's
  `/etc/ssh/ssh_host_ed25519_key.pub`. The hub validates the key files on save and verifies the jumphost's identity
  when it connects. The hub stores the private key in its persistent `data/ssh-settings.json` (mode 600).
- **Use deployment configuration** reads `SYNDEX_SSH_GATE=agent@<jumphost>` from the hub environment and uses
  `data/ssh/gate_key` and `data/ssh/known_hosts` from the gate installer. Recreate the hub container if you edit
  its environment. This is the default for existing deployments.
- **Disable agent SSH** turns off this connection. Saving either this mode or deployment configuration removes
  the key saved through Settings. Settings changes apply without restarting the hub.

**Commands that print keys.** Some commands only read, but show encryption keys to root: `ip xfrm state`, `wg show <if> dump`,
`nmcli -s`, `gpg --export-secret-keys`, or any read of a VPN or OPNsense configuration file. `prints_keys` (`KEY_OUTPUT` in
`hub/ssh_guard.py`) refuses them in the hub, in the gate and in agent-written scripts, and `kuma_prints_keys` does the same in SQL.
Neither a read-only rule nor the safety judge can allow one. Add a case to `tools/key_commands.json` when you change either
pattern: both self-tests read it. Agents can still use `ip xfrm state count` and `wg show <if> allowed-ips`.

**Safety judge.** When Settings > Repair approvals > Safety judge is on, a command the parser refused goes to
`safety_judge` (the native `syndex-judge`): `lab_judge_eligible` (setting, hard rules, protected hosts, never-rules),
one call to the hub's model gateway as role `judge` (same rules text and JSON verdict, temperature 0, 45 s) and
`lab_judge_record`, which logs every decision in `kuma_judge_log` and lets only `allow` + `low` through (a model
error is a deny). An allowed command goes to the gate with `"mode": "judged"`: there, as in n8n, the second check is
lab-ssh-guard's safety filter (`ssh_guard.dangerous`, catastrophic patterns) and the hard rules. A command that
filter flags is answered BLOCKED. If SSH times out while connecting to the target, the hub retries the same
judged check once within the existing SSH deadline. It records the result in the Inbox separately from the
judge's decision. `tools/judge_shadow.py` asks the native judge again about logged n8n decisions without
recording anything.

**Repair dry runs.** Apply `sql/kuma_agent.sql` and `sql/lab_agent.sql` to the test database, mount
`repair_templates.py` next to `server.py` in the test hub, and install the matching jumphost gate. On that
hub with `SYNDEX_REPAIR_SHADOW=1`, submit a standard workload template from an admin session with
`POST /api/lab/action` and an `application/json` body. Use action
`native_repair_shadow_request` with `host`, `template` and, for restart templates, `restart_id`.
The hub and jumphost independently rebuild the template and compare a checksum. The Approvals page shows
the command and **Confirm dry run**. Confirmation records the review without connecting to the target.
To cancel a pending request, send `native_repair_shadow_cancel` with its returned `id`.

Standard native repair execution has a separate, disabled-by-default path. Apply `sql/kuma_agent.sql`,
`sql/repair_native.sql` and `sql/lab_agent.sql` before enabling `SYNDEX_REPAIR_EXEC=1` on a test hub.
Set `ssh.native_repair_targets` to an explicit host-to-template map. An entry `container_start:*`, `container_restart:*`,
`unit_start:*`, `unit_restart:*`, `apt_cache_clean:*`, `journal_vacuum:*` or `compose_up_service:*` enrolls every template of that kind on the host. The hub and the jumphost gate read
the same table (`repair_target_allowed` in `hub/repair_templates.py`), so refresh the gate with `tools/deploy.sh gate`
after adding such an entry. `ssh.native_repair_default = { hosts, kinds, exclude }` enrolls whole kinds on many hosts;
`exclude` lists workload names to leave alone (`*` is a wildcard), such as one-shot jobs. The jumphost also needs
`ssh.native_repair_claim_url` at the hub's direct private `/internal/repair-claim` address, and
`ssh.native_repair_known_hosts` with independently verified host keys. The hub accepts a claim only from
the configured jumphost IP. Enroll workloads reachable through the agent account.

An admin submits `native_repair_submit` through `/api/lab/action` with a `host`, a `template` and a
`restart_id` for restart templates. A manual approval issues a one-time claim that expires after 90 seconds.
The gate compares the rebuilt template and claims it before opening pinned SSH. Use `native_repair_status`
or `native_repair_cancel` with the request ID. Cancellation is available before claim. A claimed repair that
loses its result ends as `indeterminate`; see [repairs that ended without an answer](#repairs-that-ended-without-an-answer).

Legacy saved repair plans require a fresh investigation. Both guards run the archived shared cases
(`archive/n8n/guard_vectors.json`: `tools/ssh_guard_test.py`, `node archive/n8n/wazuh_guard_test.js`);
`tools/guard_shadow.py [--site corpus.json]` compares them on logged commands.

### Recovery after a shared network outage

Set `network.recovery_check` in the private site config to the ID of an enabled typed router or gateway probe.
After settings are loaded, the worker probes that gateway on each scheduled pass. When it goes from down to up,
the worker brings forward open network checks linked to the gateway or opened during the same failure window.
It confirms passing checks in a second round after five seconds and verifies the gateway again before that round.
Automatic investigations for those checks wait for up to two minutes. A confirmed recovery skips that queued work,
and a failed recheck releases it for investigation. The normal Status tick publishes any resulting incident changes.

For a workflow node with a known network dependency, `network.recovery_agent_checks` can map the workflow slug
and exact node name to the typed check ID for that dependency. A fresh, confirmed recovery of that check can clear
the node's connection error from active views. A later successful execution of the same node also clears it.
History retains the failed execution.

A passing HTTP GET or HEAD check also brings forward a down or degraded container check on the same service if its last result
is at least a minute old. Container health is verified through the usual read-only probe.

### Topology timer on the jumphost

`agents-cmdb-topology.timer` (every 6 h at :20; edges go stale after 26 h) runs `topology_refresh.py --apply` on the
jumphost, because it reads Proxmox nodes, the router and Traefik directly. Install or update it with
`tools/deploy.sh topology` (scripts, `siteconf.py`, the site config as `/etc/agents-cmdb/syndex.toml`, the unit pair,
`enable --now`). Once, by hand, on the jumphost as root:

1. Write `/etc/agents-cmdb.env` (mode 600) with `LAB_TOKEN=...` and `SYNDEX_LAB_HUB=...` (`deploy.sh topology` refuses without it).
2. Make sure `/root/.ssh/id_rsa` reaches the Proxmox nodes (`proxmox.nodes`), the router (`network.router`) and
   Traefik directly, and `/root/.ssh/agent_key` reaches hosts as `agent`.

The service keeps a NIC MAC cache in `/root/.cache/agents`. Route `Host(...)` rules appear in the CMDB once this
version runs there.

### Host resource probe

The Syndex Reporting Client samples Linux hosts and Proxmox VE nodes. It needs Python 3.9+
and systemd, with no Python packages to install. It reads CPU, load, memory, swap,
filesystem capacity, network and block I/O counters, hardware temperatures and
systemd service states. It also reads SMART when `smartctl` is installed, Docker
statistics when a local Docker socket is available, and datastore and guest data
when `pvesh` is installed. Local filesystem checks skip remote mounts. Proxmox
storage reports include the stores Proxmox knows about, including offline entries.

The probe reports GPU utilization, VRAM, temperature and power when
available. NVIDIA data comes from `nvidia-smi`. AMD data comes from the
`amdgpu` sysfs and hwmon files. Missing readings leave gaps in the graphs.
Collect on the host that owns the GPU to avoid counting the same device
again in containers that can see the host's sysfs.

On Proxmox VE, the probe also reads node capacity and load, guest runtime
and snapshot counts, quorum and HA state, replication, network interface
state, backup jobs and results, backup counts and verification state by
guest and datastore, disk wear, cached update counts, and ZFS and Ceph
health where available. Backup catalogs refresh every ten minutes. Update
counts refresh hourly. The metrics include the observation time for each
group, so a failed collection can be distinguished from an empty group.
Use a probe installed inside a QEMU guest for its mounted-filesystem metrics.

For a wider rollout, start with hosts already listed in the CMDB and install
in batches over the management LAN or WireGuard. Use one enrollment per
host. Keep OPNsense and TrueNAS on their supported remote syslog path to
Wazuh. Syslog delivers logs. Interface, storage and other appliance
statistics require supported metrics exporters or polling protocols.

```bash
# Inspect a live sample without installing anything
ssh root@192.0.2.7 python3 - < tools/resource_probe.py
# Install from a checkout on the host
sudo tools/install_resource_probe.sh
# Or install from the workstation
tools/install_resource_probe.sh --ssh root@192.0.2.7
# Check the schedule and view the latest snapshot on the installed host
systemctl status syndex-resource-probe.timer
sudo /usr/local/sbin/syndex-resource-probe --read
```

The timer runs roughly once a minute and keeps the latest sample in a root-only
file. The probe opens no listening socket. The optional `syndex-ro` protocol v4
can read it using `resource-snapshot`. Install that SSH wrapper through
`tools/ro_probe.sh` if you also need SSH reads.

`sampled_at` is UTC and identifies the age of the entire sample. Every section
reports `ok`, `unsupported` or `error` independently. CPU utilization is
available from the second successful sample after boot. Use differences between
successive counters to calculate I/O rates. Treat missing sections, older
timestamps and counter resets as gaps. Running
`sudo systemctl disable --now syndex-resource-probe.timer` stops scheduled
sampling and leaves the last snapshot for inspection.

#### Send resource metrics to Syndex

`tools/deploy.sh metrics` adds a receiver and dedicated Prometheus instance to
the split hub Compose project. The one-host Compose stack already includes both.
Neither publishes a host port. Use the existing HTTPS hub URL for ingestion and
the signed-in **Metrics** page for history. The TSDB uses a named volume with
30-day retention and a 5 GB block limit. Allow additional disk space for the
WAL and head data. Wazuh continues to handle logs.

Enroll one stable ID per server. Keep each credential file private and transfer
it only to its intended host.

```bash
umask 077
tools/deploy.sh metrics-enroll pve-1 https://syndex.example.net > pve-1.metrics.json
tools/install_resource_probe.sh --config pve-1.metrics.json --ssh root@192.0.2.7
```

For the one-host stack, replace the enrollment command with
`deploy/up.sh exec -T metrics-receiver python /app/receiver.py enroll pve-1 https://syndex.example.net`.
To install from a checkout on the destination instead, use
`sudo tools/install_resource_probe.sh --config /path/to/agent.json`.
The installer stores the credential as root-only
`/etc/syndex-resource-probe/metrics.json`. Remove the workstation copy after
successful installation. Use an HTTPS certificate trusted by the probe host and
keep its clock synchronized. The receiver stores token hashes. Run
`python /app/receiver.py revoke AGENT` inside the receiver container to revoke a
credential before re-enrolling. Revoking stops new samples and preserves existing
Prometheus history.

Verify the timer on the host and use the Metrics page to check fresh points.
Delivery failures appear in `journalctl -u syndex-resource-probe.service`.
The next scheduled run retries with a fresh sample. Existing local snapshots
remain available during a hub failure. Prometheus marks a probe stale after
three minutes, and raw values stop appearing until delivery resumes.

#### Install from your Syndex hub

Set `[site].hub_url` in the private `site/syndex.toml` to the canonical HTTPS origin. It is the default origin
for `tools/deploy.sh metrics-enroll` and is embedded in the bootstrap. Build an installer release from a tested
checkout with `python3 tools/publish_reporting_client.py /path/to/staging/reporting-client`. After deploying the
matching hub server code, copy the generated `.tar.gz` and `syndexagent.sh` into `data/reporting-client/` under
the hub Compose directory. Publish `manifest.json` last by atomic rename. Keep previously published archives
available for downloads that started before the manifest switch. The hub exposes only the bootstrap, manifest,
and SHA-256-named archives from that directory.

In **Settings → Reporting Client**, an administrator can generate a private one-device command that expires in
15 minutes. Run it as root on Linux or Proxmox VE with systemd and Python 3.9+. The client generates and
stores its credential locally and registers its hash with the hub. No enrollment file or interactive input is needed.

```bash
curl -fsS https://syndex.example.net/syndexagent.sh | sh -s -- --enrollment-code GENERATED_CODE
```

Provision the same 32-byte random `reporting-enrollment.key` into the hub `data/` directory and the receiver
`/data` volume with mode 0600. The private key signs the short-lived grants. The receiver can also enroll
devices through `tools/deploy.sh metrics-enroll` for installations using `--config`.

The installer reuses an existing enrollment for the same hub and starts the resource probe timer. Proxmox VE
and optional collectors are detected by the client on the host. The bootstrap enables
`syndex-agent-update.timer`, which checks daily using the origin and
last installed release checksum in the root-owned `/etc/syndex-resource-probe/updates.json`. Updates use HTTPS
and check the archive SHA-256 before applying it. They preserve the enrollment and any configuration reporting
policy. Check `systemctl list-timers syndex-agent-update.timer` and
`journalctl -u syndex-agent-update.service` on the device. Remove a host from Scout's rollout enrollment before
switching it to the daily updater.

#### Let Scout manage enrolled clients

**Settings → Scout** has separate **Install Reporting Client automatically** and **Update Reporting Client
automatically** switches. Both default to off. Manual installation is documented under **Settings → Reporting Client**.

Run the Scout rollout worker on a management host with Python 3.11 and SSH access to the intended Linux systems.
Install `tools/scout_reporting_worker.py` and `tools/siteconf.py` under `/usr/local/lib/agents-cmdb/`, copy
`tools/systemd/syndex-scout-reporting.{service,timer}` into `/etc/systemd/system/`, and put the site's TOML at
`/etc/agents-cmdb/syndex.toml`. Create root-only `/etc/syndex-scout-reporting/` and provision these files there.

- `api-token` contains a read-only Syndex API token for the configured HTTPS hub origin.
- `ssh-key` is the worker's dedicated OpenSSH key. Authorize it for root on each selected management address.
- `<agent>.metrics.json` is the normal per-host enrollment JSON created by `tools/deploy.sh metrics-enroll`. Use a
  unique client ID and mode 0600. This file is optional for update-only hosts with an existing enrollment.

Use the private `[metrics.scout_reporting]` table to approve each management IPv4 address, its unique client ID
and its independently verified Ed25519 host public key. Configure `[metrics.agents]` as usual so the hub can
display those clients. Scout can begin after the first observation of an enrolled address. Protected hosts,
appliance root exceptions, and Scout's ignored devices are excluded.

Stage a trusted Syndex release under `/etc/syndex-scout-reporting/releases/<release>` on the management host,
including `tools/install_resource_probe.sh`, `tools/resource_probe.py`, `hub/syndex_reporting.py`, and
`tools/systemd/syndex-resource-probe.{service,timer}`. Keep all release directories and files root-owned with no
group or other write access. Point the worker's `/etc/syndex-scout-reporting/release` symlink at that complete release.
Enable its timer with `systemctl enable --now syndex-scout-reporting.timer` and turn on the desired switches.
To publish an update, stage the next complete release and switch the symlink atomically. The worker checks every
two minutes, processes up to four recently observed targets per run, and records the last applied release per host.
Check `journalctl -u syndex-scout-reporting.service` and confirm fresh Metrics samples. It preserves current enrollment
credentials and the host's config reporting policy. Failed managed updates restore the previous client files.

#### Configuration diagnostics

The Reporting Client can send a redacted diagnostic view of selected configuration files. Upgrade the hub, the
metrics receiver, and each participating client with the existing metrics deployment and probe installer. The
systemd unit and enrollment credentials retain their existing names. Configuration reporting is opt-in per host.

On the host, create root-owned `/etc/syndex-resource-probe/reporting.json` with mode 0600. Approve only files or
directories used by the services you want to diagnose. For example:

```json
{
  "files": ["/etc/example-web/app.json", "/etc/systemd/system/example-web.service"],
  "directories": ["/srv/example-web/config"]
}
```

The client lists candidates in those directories without recursing or following symlinks. In the Index, admins
can open **Config files** in the item’s **Overview** or **Health** tab to see selected files and expand their
latest redacted snapshots. Use **Configuration items → Has synced config files** to find items with readable
snapshots, or choose **Browse synced configs on this host** from a reporting host's inspector.
Choose **Manage reporting** to edit the selection for a check, or find the check
from **Settings → Reporting Client**. The discovery agent suggests files and extra fields to mask using the check
and candidate paths.
Review or edit the suggestion, then save. A check must map to a client enrolled in `metrics.agents`.

For automatic reporting, add `service_roots` and/or `traefik_directories` to the same root-owned policy:

```json
{
  "service_roots": ["/srv/example-services"],
  "traefik_directories": ["/opt/example-proxy/dynamic"]
}
```

The client uses running Docker containers' bind mounts under the approved service roots to find files
for matching service CIs. It uses router names declared in Traefik file-provider YAML or TOML to link a
file to each matching route CI on that proxy. These files appear under **Config files** without a
health check or manual selection. Discovery scans one directory level, skips symlinks and sensitive
paths such as Matrix registrations and ACME state, and admits up to 256 files per client and 12 per
service or route. TOML router discovery requires Python 3.11 or later on the client. Docker-label routes
and unsupported YAML forms have no automatic file association.
Remove a root or directory from the policy to stop automatic reporting from it on the next client run.

The client publishes typed fields such as ports, timeouts, retry limits and boolean flags. For block-style Traefik
YAML it also shows router names, hostname rules, entry points, service references, TLS flags and backend HTTP(S)
origins. It drops comments, masks
unknown or sensitive values as `***`, and excludes credential paths. JSON is parsed structurally. YAML, TOML, INI,
systemd units and other supported configuration formats use a conservative scalar projection. The view is intended
for diagnostics and cannot restore a file. Extra masks apply on the client and combine when several checks use the
same file. The hub stores only the latest accepted redacted view in `data/reporting-configs.json`. Changes to masked
values do not trigger uploads. Disable or remove a selection to stop receiving it. Remove the local policy to clear
the host’s catalogue on its next successful contact.

Dispatcher includes the selected config views and recent telemetry for the relevant mapped hosts before its first
model call. A view includes the timestamp of its last change. Compare it with the client’s latest sample when
investigating an offline host.

#### Show metrics on a CMDB asset

Map the CMDB key to the enrolled probe ID under `[metrics.agents]` in the
private site TOML and deploy the hub config. For example,
`"server:192.0.2.7" = "pve-1"` links the host to that probe. Open the host's **Graphs**
tab in the web Index or the Android app to browse up to 30 days of recorded metrics. The overview
shows several charts on a shared range and remembers pinned series in that browser or app. Longer
ranges show bucket averages with minimum and maximum readings. Choose a custom range or zoom into an
event. Probe timestamps and gaps in the plots help distinguish a stale probe from zero usage.

Proxmox guests use readings for their VM ID and type from mapped hypervisors in the current CMDB
cluster. The history identifies each source node and marks observed changes in placement. A guest
outside a known cluster uses its mapped parent. Map the guest key directly as well if it runs its own
probe and you want to see readings collected inside the guest. The timeline shows recorded CMDB
incidents, health changes, and available operational events such as reboots and backups.

To flag interrupted delivery, add a typed HTTP check to that asset named
`resource-metrics`. Target the hub's private HTTP address and
`/api/metrics/health/pve-1`, with expected status `[200]` and a 120-second
interval. Allow the worker's direct IP in `metrics.health_sources`. The hub
accepts only configured worker peers and ignores forwarded IP headers.
The check passes when Prometheus can query a usable host sample taken in
the last three minutes. Test from the worker before a scoped sync.

The `resource-thresholds` check reads firing Prometheus rules through
the worker-only endpoint `/api/metrics/alerts/pve-1`. The native health check
opens a private Inbox incident after the configured failure count and closes
it after two passing observations. The configured ntfy topic receives resource
recoveries. These warnings do not contribute to public availability.

Metrics deployment builds sustained rules for host and guest CPU and memory,
host filesystems, guest filesystems, Proxmox datastores, and hardware and drive
temperatures. Rules use a five-minute trigger and a lower clear threshold.
QEMU filesystem measurements come from guest agents on running VMs. Missing
agent data leaves a gap in history. LXC filesystem capacity uses the Proxmox
guest resource sample. QEMU memory warnings and the guest memory chart require
a guest-aware Proxmox reading. A separately enrolled guest can report memory
directly through its own probe. The `nct6799` AUXTIN5 reading remains in charts and is
excluded from alerts. SMART failures and NVMe critical warnings fire after
two minutes.

Set overrides in the private `site/health/resource-policy.toml` file. A single firing series can also be muted from the Health tab (Mute next to the alert in the resource-thresholds row): `POST /api/metrics/mute {op, agent, alert, labels}` stores it in the hub's `data/resource_mutes.json`, and `/api/metrics/alerts/<agent>` drops matching alerts. Prometheus still evaluates them; `GET /api/metrics?metric=alerts&agent=` lists firing alerts and mutes.
Set the optional top-level `hardware_agents` list to the probe IDs that own the
hardware they measure. Host, GPU and drive temperature alerts and SMART alerts
are limited to these probes. Leave LXC probes out because they can see their
node's hardware sensors. Their ordinary resource checks and raw charts still work.

Each `[[override]]` chooses an alert and matches its probe `agent` plus optional
metric labels such as the guest `vmid`, drive `device`, or datastore `storage`.
Set `trigger` and `clear` together, or use `mute = true`. More specific label
matches take precedence. Deploy changes with `tools/deploy.sh metrics`.

### Health check autosave

Health checks edited in the app (CMDB > Health > Edit) are live at once but live only in the DB (`lab_health_edited`).
`agents-cmdb-autosave.timer` (every 5 minutes, worker host) copies them into the private site repo:
`tools/health_autosave.sh` runs `tools/health.py edits --write`, validates, commits ("health: app edits copied in"),
pushes and syncs only the check IDs it wrote. With no app edits it does nothing (no git traffic). An edit that does not validate as a file stays in
the app; a rejected push resets and retries next run. Pull the site repo before editing check files by hand.

One-time setup on the worker host (`tools/deploy.sh worker` installs the script and timer; without this it only logs
"autosave not set up"):

```bash
ssh-keygen -t ed25519 -N "" -f /etc/agents-cmdb/site_deploy_key      # add as a WRITE deploy key on the site repo
ssh-keygen -t ed25519 -N "" -f /etc/agents-cmdb/syndex_deploy_key    # add as a read-only deploy key on this repo (if private)
mkdir -p /var/lib/syndex-autosave && cd /var/lib/syndex-autosave
S="ssh -i /etc/agents-cmdb/syndex_deploy_key -o IdentitiesOnly=yes -o BatchMode=yes"
W="ssh -i /etc/agents-cmdb/site_deploy_key -o IdentitiesOnly=yes -o BatchMode=yes"
GIT_SSH_COMMAND="$S" git clone -c core.sshCommand="$S" git@github.com:<owner>/syndex.git syndex
GIT_SSH_COMMAND="$W" git clone -c core.sshCommand="$W" git@github.com:<owner>/<site repo>.git syndex/site
```

Logs: `journalctl -u agents-cmdb-autosave`.

## SSH account

Agents reach hosts from the hub through the jumphost (`jumphost.ssh`) → `agent@<host>`, and the script runs under `sudo -n -H sh`
(NOPASSWD sudo, so still root, HOME=/root, logged by sudo). The jumphost uses `~/.ssh/agent_key`.
`tools/agent_account.sh --check|--apply [host ...]` checks or creates the account, key and sudoers drop-in on the
hosts in `ssh.agent_hosts`.

Both the hub and the jumphost gate read `ssh.root_hosts`. When it changes, update the hub configuration and
redeploy the gate. Appliances and routers listed there use the guarded root-login path.

## Native workers and historical workflows

The hub starts native workers when their feature flags and database ownership are enabled. PostgreSQL stores
the queues, schedules, claims and Replay. Archived n8n source in `archive/n8n/` remains available for
comparison tests. See [the exit plan](N8N_EXIT_PLAN.md) for the cutover history.

### Replay story

Native workers write each step to `lab_activity.path` twice: once as `running` with its input (the command, query or
page) before it starts, and again when it finishes. `lab_native_trace()` replaces the running entry with the finished
one (`lab_path_put`) and stores the model's reasoning (`models[].text`) and the tools it chose (`models[].calls`).
`hub/run_story.py` turns a run (native or archived n8n) into a story: plain-language steps (start, think, command,
search, read, write, propose, store, deliver, answer), the actors they talk to (model, hosts by CMDB name, web, Syndex),
the workflow phases and typical step durations. `/api/lab/live` and the `run` action return it as `story`. The web
Replay theater (`hub/static/replay.js`) shows it as a stage, a step feed and a per-actor timeline; the Android Run
screen draws the same story natively. Test with `tools/run_story_test.py` and `tools/replay_trace_selftest.sql`.

## Working

Use `tools/preview.py` with `SYNDEX_DB_DSN` and matching token files from an isolated test database. For read-only
deployment comparison use `tools/deploy.sh preview static` or `tools/deploy.sh preview server`. Applying SQL
changes the target database immediately.

## Maintenance window

An admin can enable the daily window in **Settings → Operations → Maintenance window**. The **Time zone** selector
controls how the scheduler interprets **Starts at** and **Ends at**, and the clock shows the current time in that
zone. Regional zones follow daylight saving time. Existing schedules use UTC until an admin selects another zone.
New installs start with the window disabled and suggested hours of 23:00–05:00 UTC. The window includes the start
time and ends at the selected end time.

Health checks and Wazuh event collection continue. Automatic health dispatches wait in the fix queue, which drops
jobs for incidents that recover while waiting. Deferred Wazuh investigations resume within the existing analysis
limits. Overseer and scheduled Scout runs pause, along with automatic Scout device scans. The public status page uses
template updates during the window. Manual dispatches, manual investigations and runs already in progress continue.

To roll this out to an existing deployment, load the settings and agent gates before publishing the Settings page:

```sh
tools/deploy.sh sql sql/scout.sql sql/wazuh_agent.sql sql/lab_agent.sql sql/overseer.sql sql/scout_inventory.sql sql/status.sql
tools/deploy.sh static
```

## Patching

Native Wazuh triage records patch availability, local exposure, and evidence freshness separately.
It reads package versions through the guarded read-only SSH path and compares supported Debian and
Ubuntu package versions against the corresponding distro OSV advisory. An offline host gets a partial
report and a scheduled retry. Fresh events from that agent can bring the retry forward. A new
package version or a forwarded file-integrity event for matching package configuration can also
trigger a fresh assessment.
Automatic Debian and Ubuntu package CVEs from the same enrolled Wazuh agent, package and reported version
can share an investigation. The worker waits 15 seconds to collect incoming alerts and also groups
matching alerts released after maintenance. A run covers up to 40 findings and reads shared package
evidence once. Each CVE keeps its own ticket, advisory and verdict. Missing evidence is retried in one
hour, then daily if it remains unavailable. Findings awaiting a vendor patch without confirmed local
exposure are checked weekly. Due follow-ups can share a batch and stay out of Needs me while scheduled.
For archive-signed Ubuntu generic kernel images, the worker uses the exact build source and version
recorded in the installed package to look up Canonical's advisory.
Actionable findings, manual investigations and repair requests use the individual finding.
History shows partial reports and Wazuh completion rate and duration percentiles. Replay shows queue,
model, tool and finalization timing when recorded. An interrupted worker claim expires after three
minutes without a heartbeat and gets one retry under a new execution ID.

Collectors (end of the daily sweep on the worker host, also `cmdb_worker.py patches [HOST..]` / `certs`) store per
host the pending apt updates split into security (from a `-security` pocket) and other, `/var/run/reboot-required`,
running vs newest installed kernel (not for containers) and the age of the package lists; and per Traefik hostname
the certificate's expiry, issuer and whether it verifies. `infra_health` shows both (`kind=patches`, `kind=certs`).
Health checks: `server:<ip>#patches` per apt host (degraded after 30 days of pending security updates or a pending
reboot), and a `certs` check on the Traefik service. It opens an Inbox incident below 14 days and becomes
critical below 3 days. The configured automatic notification channel picks up the new Inbox item.
Run `tools/cmdb_worker.py certs --dry-run` to check the live HTTPS routes and see TLS failures without storing
results. Routers that lack concrete hostnames are listed as coverage gaps.
The patch collector relies on the hosts' own `apt-daily` refresh.

`tools/patch_agent.py` (worker host, `agents-cmdb-patch.timer`, nightly 02:00, inside the maintenance window) first runs
any approved patch batch. The full run below happens when the last one is six days old or more; on the other nights the
agent stops after the approved batches. The full run works per host, LXC guests first, then VMs:

- protected hosts never change: `ssh.protected_hosts` (hypervisors, database, proxies, appliances, router, jumphost,
  n8n, Wazuh ...) via `lab_patch_protected()`, extended with `lab_settings` `patch_protected` (comma separated).
- security updates (not kernel) on a guest whose disks can be snapshotted (LVM-thin, ZFS, RBD, btrfs, qcow2):
  `apt-get update`, simulate (removals or a broken dpkg → skip), run the host's health checks,
  `pct|qm snapshot syndex_patch_<date>`, `apt-get install --only-upgrade <those packages>`, re-run the checks (up to
  ~4 min). A check that was up and is now down → roll the snapshot back and start the guest. The newest snapshot is
  kept until the next successful run. Two failures stop automatic changes for the rest of the run.
- a container (LXC) whose only open item is a pending restart: `pct reboot`, then re-run its health checks. A check that
  was up and stays down marks the host failed (counts towards the two failures). Hosts in `lab_settings`
  `patch_restart_ask` (comma separated, e.g. a backup server busy at night) go to the approval batch instead. The
  Syndex hub and database hosts (`hub.ssh`, `db.ssh`) are protected.
- Proxmox node updates and reboots use a separate approval batch when `patch_node_reboots = ask`. The worker
  processes one node at a time and waits for the node, its previously running guests and its checks before moving on.
  A failed verification stops the batch. The worker's own node goes last.
- kernel security updates, a pending reboot on a VM or bare metal, security updates where no snapshot is possible, and
  non-security updates waiting over `patch_other_after_days` (30) go into one approval for the whole run: a
  `patch_batch` in Approvals (agent `patch`, one line per host, two addresses of one guest once). It has no deadline;
  a newer batch replaces an unanswered one. Once approved, the next night's run re-reads each host, skips a host with
  nothing left or one that became protected, and runs `apt-get dist-upgrade` and, if needed, a reboot one minute after
  `PLAN_OK`, as root through the jump host.
- every host gets a `lab_patch_run` row (`lab_view('patch_runs')`, `patch_agent.py --report [RUN_ID]`). Applied
  packages queue a re-check of the host's open Wazuh CVE findings for those packages, so the Wazuh agent closes the
  ones now fixed.

`lab_settings` `patch_mode`: `dry_run` (default: read-only, records what it would do), `apply`, `off`. The timer
always passes `--apply`; it only applies with `patch_mode = 'apply'` and an open maintenance window.

```bash
python3 tools/patch_agent.py                      # dry run now (read-only), prints the report
python3 tools/patch_agent.py --report             # latest recorded run
python3 tools/patch_agent_selftest.py             # offline decision tests
# on the database host, in the Syndex database (db.name):
#   UPDATE lab_settings SET value = 'apply' WHERE key = 'patch_mode';
```

Patch-agent writes (`patch_*` actions) are refused through the hub; only the lab token on the worker host writes
them.

## Repair approvals

Native Dispatcher and Wazuh investigations can request an executable repair when an enrolled template fits the
evidence. The approval includes the target, exact command, preconditions and verification. The hub, database and
jumphost revalidate the template and target. An approved command can be claimed once. If conditions change before
execution, the command can stop with `PLAN_STALE`. Re-investigate before requesting a fresh plan.

The native templates in `hub/repair_templates.py` cover specific container and systemd recovery operations and
supported Wazuh mitigations. The exact `ssh.native_repair_targets` enrollment and pinned repair SSH host keys
are covered under [native SSH and repairs](#native-ssh-executor-read-only). When enabling approval-only recovery
for a failed Wazuh agent, enroll `unit_recover:wazuh-agent.service` on the intended host. The narrower
`unit_clear_stale_wazuh_lock:wazuh-agent.service` also requires a timed-out unit with no main or control process.
It starts the unit only after the empty startup-lock directory is removed. Verify manager check-in separately.

If no eligible template fits, Dispatcher can attach a draft with the target, preconditions, expected result and
rollback. A draft with all its scripts is offered under Approvals on an enrolled host ([repair drafts](#repair-drafts));
any other draft is written steps on the incident. A diagnostic draft never runs from Syndex. Legacy saved plans retained from
the n8n runtime have their own rules. See the [migration record](N8N_EXIT_PLAN.md).

Native approvals use the configured review window. An expired request that still qualifies can be revalidated
in Approvals. In the web Inbox and Approvals, decisions clear the affected card immediately. Cached snapshots
cannot immediately bring it back, and a failed request restores it. Undo is available for supported decisions.
**Approve All** runs the listed native repairs in order, **Reject All** rejects them, and when repairs wait on
more than one host the same two buttons appear per host. A CVE sweep queues one block per module, so this is how
several proposals for one host are decided at once.

### Native Dispatcher investigations

**Send agent** queues an investigation. **Verify health** on a healthy monitored CI asks for verification without
a repair proposal. The request returns directly from fresh, consistent typed checks when they establish recovery.
A route that accepts an HTTP error or only checks proxy reachability needs application evidence before Dispatcher
can report recovery. Recent repeated outages remain visible as intermittent.

The native worker accepts one investigation at a time. Manual instructions and escalated incidents get a bounded
priority boost. Time spent waiting naturally brings earlier jobs forward. Pending approvals do not occupy the
investigation slot. Native repair approval and execution keep their existing host lock and manual approval.

Dispatcher chooses its own evidence based on the incident. It can inspect exact systemd units and Docker
containers, compare configured Docker networks with actual attachments, and resolve a dependency hostname
from both the host and a running workload. Host diagnostics include memory, storage, Linux pressure data,
interfaces and routes. When those checks miss relevant evidence, Dispatcher can select a bounded command
with `ssh_check`. The usual read-only parser, host scope, command budget, operator rules and configured
read-only safety judge still apply. The trace records whether the read ran or was refused. A refused read
can become a diagnostic draft for review. Review eligible refused reads in **Rejected commands** before
allowing a read-only rule for a future investigation.

Each investigation has four minutes, including time reserved for the partial report, at most 14 model turns and
16 reads. Tools are offered while at least 70 seconds remain for the last read and the report; then the model is
asked to answer from what it has. Host diagnostics include a compact container listing (name and status, unhealthy,
restarting and stopped containers first). An independent watchdog fences expired runs and preserves their Replay
evidence. The first transient failure can requeue the investigation once.
The new attempt refreshes exact checks and can reuse recent recorded reads. Repeated SSH authentication failures
are cached for five minutes. Typed checks and Reporting Client snapshots can still provide evidence.

**A handback carries something to press**: a standard repair, a runnable [repair draft](#repair-drafts), a monitoring
proposal, or a question with two or three answers (`dispatch_has_solution`). A complete written draft is enough on a host
Syndex cannot change (root login). Without any of these the Dispatcher asks the model once more, on the **Second
try** model role (`retry` in Settings → AI models; the default chain when none is assigned), and uses the second report
only when it brings the operator further. An answer in the Inbox (`dispatch_answer`, signed-in admins only) sends the
Dispatcher back with that decision; a question can be answered once. Lines such as "human" and the
repair gate's own refusals never appear as **Needs you**. When the gate refuses a repair because the target is not
enrolled, the handback names the `ssh.native_repair_targets` entry to add and what to do by hand until then.

**When the phone hears about an outage.** Most outages recover on their own. The hub marks a new health incident `hold` in
its notice (`lab_health_notice_hold`) for `health_notify_minutes` (`lab_settings`, 10 by default, `0` = notify at once), and for
up to 30 minutes from the start while the Dispatcher expects a recovery. The app and ntfy say nothing until the hold ends; then one
notification has the Dispatcher's result, or says that an agent is looking into it. An outage that recovers first is never
announced. Critical and escalated incidents are never held, and a question to the operator ends the hold. The Inbox shows every
incident from the start. App versions without `hold` post silently at once and sound after ten minutes.

**Handbacks under another incident.** The Inbox shows an unresolved incident whose newest investigation handed it back,
also when its parent was acknowledged, until someone acknowledges it after that report (`lab_health_handback_at`). Snoozing
or ignoring the parent hides it.

**Waiting for a recovery.** A report can set `expect_recovery` when the failure should clear on its own (a service
that is still starting, a restart in progress). For an automatic health investigation of a non-critical, not yet
escalated incident whose check is still down, the Inbox then shows "Dispatcher expects this to recover on its own"
instead of a handback. The Dispatcher looks again after `dispatcher_recheck_minutes` (a `lab_settings` row, 20 by
default; `0` turns the wait off). A check that recovered ends the run as not needed. One still down at the re-check,
or after 90 minutes without a fresh sample, publishes the handback and marks the incident escalated, so an
acknowledgement no longer covers it.
Critical checks, escalated incidents, manual requests and reports with a repair draft are never held.

**Monitoring proposals.** A report can propose a correction to the monitoring instead of, or next to, its handback:
move a check to a new container or HTTP path, replace a keyword after the page changed its wording, drop a keyword that
the page no longer contains, park a workload that was switched off on purpose, or put an expected failure on the inventory check's `except` list. For a grouped incident it can name the check of any
incident the group carries. Each proposal carries its evidence and appears as a button on the Inbox item. The database derives the proposal again when it is
applied (`dispatch_monitoring_apply`) and refuses it when the check changed or a newer investigation of the same
incident finished. A container or path move edits the check like an edit in the app. Parking parks the CI. An
exception adds `{host, name, reason}` to the inventory check.

**Automatic check corrections.** With **Correct outdated checks** on (`kuma.auto_check_fix`, off by default), Syndex
applies a `replace_keyword`, `path` or `container` proposal itself. The health worker runs the old and the corrected
check in the same pass, twice, at least 45 seconds apart. Both times the old check must fail in the way the correction
answers (text missing from a 2xx page, 404 or 410, no such container) and the new one must pass; a web check needs a
direct 2xx answer. For a web check, another live check of the same item must be up, and none may be down. It stays with
the operator, with the reason on the Inbox item, when the investigation offers alternatives or parking, the new text is
generic or reads like an error or sign-in page, the new path is the start page, the container already belongs to another
service, the item is parked, muted or on hold, the check is a generated route check, the check was corrected in the last
7 days or undone in the last 90, or six checks were corrected in 24 hours. Dropping a keyword, parking and exceptions
always ask. `lab_check_fix` (`sql/health.sql`) keeps the old and new check. The correction is listed under **Handled
automatically** with **Undo** and sent to the phone like a repair; the autosave job copies it, or its undo, into the
check's file. Protected hosts are included: a correction changes Syndex, not the host.

History and Replay distinguish partial reports from completed decisions. The timing panel shows queueing,
evidence collection, approval, model queue and inference, tool time, and the previous attempt when present.
Gateway timing logs link to native executions through a `dispatch:<execution-id>` trace ID.

The archived workflow's `dispatcher_health_fast_path` setting and `tools/dispatcher_shadow_report.sql` refer
to the earlier repair-candidate trial. Native verification uses read-only evidence and produces a report.

### Automatic repair

**Native repairs.** A standard start or restart that the Dispatcher or the Wazuh agent proposes for an enrolled,
unprotected host runs at once when its switch is on: **Automatic service restarts** covers `container_restart` and
`unit_restart`, **Start exited Docker containers** covers `container_start` and **Start failed systemd services**
covers `unit_start` (an inactive unit, stopped cleanly, always waits). Enrollment is exact (`ssh.native_repair_targets`),
by kind (`container_restart:*`) or for many hosts at once (`ssh.native_repair_default`). Workload names of the host's
own system (ssh, network, docker, containerd, systemd, dbus, Proxmox, Ceph, Corosync) are never touched. Application
names such as postgres or traefik are blocked by default; `ssh.unprotected_names` takes them off the block for starts,
restarts and Compose recovery, not for CVE mitigations. Parked hosts, protected hosts and proposals from the Assistant or Matrix always
wait. The repair goes through the same gate: the gate claims it with a one-time capability and re-reads the switch,
the enrollment and the park status right before it opens SSH; if any of them changed, the repair returns to the
operator. One automatic attempt per host and template every 6 hours (24 for a
container start), one per agent run, six per hour overall (the
limits `kuma_native_auto_policy` and `kuma_repair_native_action` share with every other automatic path). A limit that
stops a repair changes nothing: it then waits like any other proposal. The switches are off by default. A failed
automatic repair hands the next plan to the operator. When the model names no usable template, the Dispatcher derives
one from its own reads: start a container that exited with an error or a failed unit, restart an unhealthy container.
A container that exited cleanly waits for the operator, and so does a derived start after exit code 137 or 143. A
**Clean the apt cache** (`kuma.auto_apt_clean`) covers `apt_cache_clean:archives`, which deletes downloaded packages when
they take at least 50 MB. `journal_vacuum:200M|500M|1G` and `compose_up_service:<project>:<service>` always wait.
Recurring fixes below are the other automatic native path.

#### Repair drafts

A draft is a script the Dispatcher wrote for one case. `ssh.repair_draft_hosts` lists the hosts that take them (empty by
default; root-login hosts never do). After a change, run `tools/deploy.sh settings` and `tools/deploy.sh gate`.

- **Shape.** Four sh scripts in a fixed frame: check, change, verify, undo. A failed check changes nothing (`PLAN_STALE`). The
  verification repeats for up to 60 seconds. If the change or the verification fails, the undo runs by itself. Syndex
  records whether it worked (`kuma_repair_native.undo`); a failed undo is listed under **Handled automatically** and sent to
  the phone as an alert, also when the operator approved the repair. The whole
  run is cut off after 170 seconds; a run cut off there is not rolled back and ends as `indeterminate`.
- **Approval.** Always a signed-in admin, one draft at a time: the card shows the whole script and its SHA-256, and the client
  sends that hash back (`reviewed`). **Approve All**, API tokens, agents and the automatic switches cannot approve one.
- **One run.** The gate takes the script apart, checks and rebuilds it, compares the hash and claims the run with a one-time
  capability. The database accepts the claim only for the approved hash and host.
- **Refused by the hub and the gate** (`DRAFT_REFUSED` in `hub/repair_templates.py`, next to the shared guard rules): deleting
  data recursively, volumes, images, databases, storage or guests; power and disks; accounts, SSH and secrets; firewall rules;
  other hosts; downloaded, encoded or detached commands; other languages; commands held in variables; invisible characters.

The refusals catch mistakes and obvious tricks. They are not a sandbox: an approved script runs as root, so the person who
reads it is the control. With drafts enabled, someone who controls the hub or its database could run any script that passes
the refusals on the enrolled hosts; with templates only, they could run just the templates.

**Gate paths of the retired agents.** The standard plan and exact-command switches below apply to their compatible
gate paths. Native read-only SSH can separately use the [safety judge](#safety-judge).

The **Repair approvals** settings control whether `kuma_gate` approves a repair plan by itself when the script is exactly a standard template (`kuma_auto_policy()` in
`sql/kuma_agent.sql` rebuilds the text and compares; the names date from the retired Kuma agent, the gate serves
every agent):

- `container_start:<name>` / `unit_start:<unit>.service` from `templatePlan` (`archive/n8n/agent_fix_plan.js`): start one
  exited container / failed unit, `PLAN_STALE` if the state changed, verify running/healthy. The Dispatcher picks
  these when starting the target is the whole fix.
- the Overseer's CMDB change set (`cmdbPlan`, database metadata, applied and verified in one transaction) uses the separate `auto_repair` database setting.

Protected hosts and names never qualify (same list as `permittedRepairTarget`). One automatic attempt per
host+script every 6 h, at most 6 per hour overall. Auto-approved rows carry `note = 'auto: <policy> ...'`. New
installs start with both start policies off. Upgrades initialize the two start switches from the previous `auto_repair` value.
After changing templates or policy, run `tools/repair_templates_test.py` and `tools/sql_selftest.sh` against a disposable database.

In **Settings → Repair approvals**, **Automatic service restarts** is off by default and independent of
`auto_repair`. It applies to health incidents handled by the Dispatcher and to operational Wazuh findings.
The agents can propose a single running Docker container whose healthcheck reports unhealthy, or one active
systemd service that read-only investigation found unresponsive. The Docker template checks the container name,
ID and health before restarting it, then waits for Docker to report healthy. The systemd template checks the
canonical unit and invocation, refuses units with dependents tied to their stop, and verifies that a new
invocation is active. The Dispatcher checks the monitored endpoint or workload again through its scheduled
health check before reporting recovery.

The approval gate compares the entire script against the standard template. Protected hosts, shared infrastructure,
bulk commands and custom scripts are excluded from automatic restarts. The same target has a six-hour cooldown
across both agents, and restarts count toward the shared six-per-hour automatic repair limit. When the setting
is off or the limit is reached, plans go through the ordinary approval gate. Switching it off also returns
unclaimed automatic restart approvals to the queue. **Dangerous commands → Block** blocks these plans too.

Admins can review denied, blocked, and expired commands in **Rejected commands** and filter by agent. The
history includes older approval records and captures individual read-only guard rejections from the native SSH guard. A supported standard repair plan can be allowlisted for future
requests from the same agent on the same host and workload, even with its general switch off. A restart permission also
covers a standard start of that stopped workload, including an inactive systemd service. The gate
revalidates each future plan and applies the same target protections and rate limits. Remove permissions
under **Command rules**. A prior rejected request stays rejected.

Every other rejected row can become a rule too (`kuma_command_rule`, `kuma_command_review` action `command_allow`):

- **Read-only rule** (a read-only guard rejection): the guard records the sub-command it refused (`kuma_command.piece`),
  prefilled in an editable field. The rule is a prefix: the native SSH guard accepts any sub-command that starts with it
  (`ALLOW`, from `kuma_readonly_rules(host)` ), anywhere in a command line, inside `docker exec` too.
  The rest of the line is still checked; hard-denied commands, secrets, redirects and words that change things
  (`kuma_changing_word` / `CHANGING`: rm, restart, set, exec, -i, …) are never covered. `kuma_readonly_prefix_error`
  refuses interpreters, database clients, shells, file and permission changers, and bare multiplexers (`docker`).
- **Exact-command rule** (a flagged command or custom repair plan): `kuma_gate` approves the same whitespace-normalized
  command without asking (note `auto: allowlist`), counted against the six automatic repairs per hour.
- **Never rule**: the safety judge leaves that exact command to you.

Rules apply to any host unless "only on <host>" is ticked. Rows stopped by a limit (command budget, time, hard rule)
offer nothing to allow.

### Recurring fixes for health incidents

After the native Dispatcher runs a repair and a fresh independent health check passes, an admin can choose
**Auto-run this fix next time** in the run or Replay Theater. This option covers enrolled container starts,
unhealthy Docker container restarts and failed systemd unit starts. The rule binds the same health check
definition to the approved host and template. A Docker restart obtains the current container ID and the gate
revalidates that the same container is still unhealthy.

On a matching automatic dispatch, the hub attempts the repair before starting the Dispatcher. The Dispatcher
receives the attempt outcome and fresh health evidence. An incident gets one automatic attempt, with a six-hour
cooldown per host and template and the shared limit of six automatic commands per hour. Pauses, mutes,
maintenance, park status, the SSH target policy and **Dangerous commands → Block** still apply. A changed
health check pauses the old rule. Turn off saved rules in **Agent settings → Repair approvals → Recurring fixes**.

Site operators can also set `ssh.recurring_repairs` in the private configuration. Each entry supplies an exact
health check ID, its `lab_health_check.hash`, the target host and an enrolled template. For an interchangeable
model stack, `compose_recover:<project>:<engine-service>:<proxy-service>` finds the existing containers by their
Compose labels, starts crashed containers in dependency order and leaves clean stops, missing containers and
multiple matches for investigation. Use an application-level check that exercises the proxy and its upstream.
Before loading the site rule, pin the target's independently verified SSH host key as described under the native
repair executor. Install the updated gate and apply `sql/repair_native.sql` and `sql/lab_agent.sql` before updating
the hub. As for other repairs, the hub and gate must use the same enrolled templates.

### Repairs that ended without an answer

A repair whose run gives no result ends as `indeterminate`: the SSH session dropped (an sshd change does that),
the gate timed out, or the hub restarted or lost the database while the repair ran. The hub's `repair-settle` worker
closes such rows and blocks nothing afterwards:

- A run still marked `running` five minutes after the gate claimed SSH has no one left to report on it (no gate
  process outlives its hub thread). It is closed as `indeterminate`; an approval the hub never started is closed as
  `failed`. Until then the row would keep every later native repair of that host waiting.
- A CVE mitigation that ended `indeterminate` gets up to three read-only checks, two minutes after the run ended and
  then every ten minutes: the template's own `verify` command, the same one the repair runs after the change,
  through the read-only guard. When the host reports the change in place (`CVE_MITIGATED`), the repair counts as
  verified and the Wazuh finding closes as mitigated like any verified mitigation, with its weekly patch recheck.
  When three checks do not find it, the repair stays with the operator and its note says so.

Nothing in this path changes a host. A workload repair that ended `indeterminate` gets no read-only check: its
outcome is the health check's to show. `native_repair_close` still records an operator's observation.

### Safety judge

Settings → Repair approvals → **Safety judge** lets `safety_judge` use the hub's judge model role on
eligible read-only commands stopped by the parser. The jumphost independently applies its safety filter and hard rules.

Only `{"verdict": "allow", "risk": "low"}` passes; errors and timeouts deny. `kuma_judge_eligible` and
`kuma_judge_record` enforce the hard limits whatever the model says: hard-denied commands (`kuma_hard_deny`),
protected hosts for changes, never rules, the six-per-hour repair limit, and that the row is still pending. Every
decision is in `kuma_judge_log`. Open **Handled automatically** next to **Full history** in the Syndicate page's
Recent activity section to see the last seven days of allowed commands, rule approvals and standard plans.
**Seen** and **Mark all seen** set `seen_at` on those records (`kuma_auto_actions`). Judged
read-only checks show the SSH outcome when it was recorded. **Add rule for future checks** allows the blocked
subcommand prefix across hosts without another judge decision. **Prevent future judge approvals** applies to
the exact command. The Android app announces automatic repairs and commands that changed something (`kuma_auto_notice()`),
silently when they worked; read-only checks are never announced and ntfy does not carry these.

## Wazuh vulnerability alerts without an LLM run

`wazuh_ingest` calls `wazuh_vuln_shortcut` (`sql/wazuh_agent.sql`) before queueing a vulnerability-detector group
(rules 23503-23507). It writes the verdict itself, with `analysis.policy` saying why:

- `kernel_in_container`: linux-image/headers/modules CVE on a host whose running kernel (CMDB) is `-pve` →
  false_positive.
- `covered_by`: same package version on the same host already has an open needs_action finding whose CVE Wazuh rates
  at least as severe → `known`, re-decided on every event (a new version goes to the analyst).
- `same_cve_version`: same CVE + package version judged false_positive (LLM, confidence ≥ 0.8) on another host in 30
  days → false_positive. Kernel packages only when this host runs that kernel ABI.

Groups that still reach the analyst get `wazuh_cve_context`: earlier verdicts for the same CVE and the same package
version, and the CVE research bundle cached per CVE for 7 days (`wazuh_cve_research`).

## CVEs in Proxmox packages

Wazuh matches Debian packages against Debian's tracker, which does not cover packages built by Proxmox. The daily
package sweep therefore stores every installed Proxmox package (`lab_host_patch.vendor_packages`), and the hub compares
them every 6 h with the affected ranges of CVE records published in the last 119 days (NVD search "proxmox",
`run_vendor_cve_sweep` in `hub/cve_intel.py`). No LLM and no SSH:

- an affected version opens an ordinary Wazuh finding (`analysis.policy` = `vendor_cve`, event location
  `syndex-vendor-cve`); the hourly digest announces it;
- a fixed or removed package resolves it, on an inventory newer than the finding;
- the sweep never patches. Updates come from the host's own schedule or the patch agent.

Only records that name the package and a version range match; a CVE for "Proxmox VE" as a whole does not. A fix
backported to an older release with a lower version number still shows as affected. `vendor_sweep_at` in
`wazuh_agent_settings` is the last successful sweep; delete it to run within 30 minutes.
Tests: `tools/vendor_cve_test.py`, `tools/vendor_cve_selftest.sql`.

## Inbox bundles

Wazuh findings that share a CVE package (any host) or a non-CVE rule show as one bundle card
(`kind='wazuh_bundle'` in `lab_attention()`, key `wazuh_bundle_key`) with bulk buttons (`wazuh_bulk`: watch / snooze
/ reanalyze / known / fp, with undo). A CVE the analyst reports with `patch_available:false`, no plan and severity
below high is put on the weekly patch check without an Inbox item (`analysis.awaiting_patch`). A failed analysis is
retried once automatically after 30 min (`wazuh_retry_pending`); only a second failure reaches the Inbox. The Android
app sends one summary notification when a poll finds more than two new items.

Phone notification texts come from `lab_attention_notice()` (health: `lab_health_notice()`): a title of what and where,
one line of what to do or why, and `level` = `routine` for items that must not sound. The Dispatcher report has a
`headline` and a `next_step` for this. Test: `tools/notice_selftest.sql`.

High, critical and unclassified CVEs get an automatic CVE record and SearXNG search before triage. The analyst checks
vendor workarounds and evaluates reversible containment against the affected host. An approval-ready mitigation
records the source, host evidence, service impact, verification and rollback. Findings with incomplete research or
only a manual option stay open. A verified mitigation triggers weekly patch checks until the fixed build is installed
and the mitigation is removed.

## ntfy notifications

Open **Settings → Operations → ntfy notifications** as an admin. Enter your ntfy server's base URL and the topic you
subscribe to in your ntfy client. Save the settings, then select **Send test notification**. For a protected topic,
enter an ntfy access token with publish permission. The hub stores the token in its private data volume.

Enable automatic notifications to receive a summary of new approvals and Inbox items with a link to the hub. The hub
checks once a minute and uses the first successful check as its starting point. Test notifications work while
automatic delivery is off.

With native Wazuh, enable **Wazuh hourly digest** to send alert counts and an Inbox link to the same topic
when the hourly sweep finds activity. This setting is off by default and independent of Inbox notifications.
Save the ntfy destination, then select **Send test digest** to send sample counts.

## API and MCP for shell agents

Make a token on Settings → API tokens (admins), or on the hub host:
`docker exec <hub.container> python server.py token create <name> read|write` (`list`, `revoke <name>`). Tokens live
hashed in `data/api_tokens.json`; the value is shown once.

- **read**: every view and read-only action (`history`, `run`, `kuma_detail`, `kuma_monitor`, `kuma_stats`, Wazuh
  `detail`, `events`).
- **write**: also dispatch, ack, notes, Wazuh close-outs. No token can approve/deny repair plans, change settings,
  decide Scout findings or manage accounts/tokens (`TOKEN_DENY` in `hub/server.py`).

MCP (streamable HTTP, JSON replies) at `/mcp`:

```bash
claude mcp add --transport http syndex https://agents.example.net/mcp --header "Authorization: Bearer sdx_..."
```

Read tools: `lab_brief` (start here: every open item sorted into act_now / needs_<owner> / agent_problems /
likely_resolved / in_progress / patchable / waiting_on_vendor / scheduled, checked against live health check state, the Wazuh
group's last alert and snooze/patch/plan state; under 8k chars), `brief_section`, `inbox`, `incidents_search`,
`incident_get`, `agents_status`, `agent_health` (recurring failures, LLM/tool errors, budgets, rate limits),
`agent_history`, `agent_run`, `changes` (reboots, outages, plans, CMDB health flips), `howto` (SSH route,
guest/node, containers, restart/log commands, code location), `cmdb_summary`, `cmdb_search`, `cmdb_ci`,
`cmdb_depends`, `topology`, `cmdb_gaps`, `devices`, `kuma_stats`, `kuma_monitor`, `wazuh_stats`, `wazuh_events`,
`overseer`, `audit_log`, `infra_health` (feed summary with freshness; `kind=units|guests|storage|checks`),
`containers` (derived health across hosts, default only restarting/unhealthy/exited with an error), `routes` (Traefik
router → backend → CMDB CI → health check). Write tools: `incident_note` (tagged `[coding agent token:<name>]`),
`incident_resolve` (only items in likely_resolved, evidence required), `incident_close` (settle an `INC-O`/`INC-D`
case the agent handed back as `needs_human`; those sources have no follow-up field, so this is the only way to clear
one, and the verdict is stored beside the agent report), `reanalyze`, `ack_run`, `dispatch`,
`wazuh_close`, `howto_note`. Brief, sections, health and changes are SQL (`sql/agent_api.sql`: `lab_mcp_items()`,
`lab_mcp_brief()`, `lab_mcp_health()`, `lab_mcp_changes()`, `lab_mcp_infra()`, `lab_mcp_containers()`,
`lab_mcp_routes()`, reached as `lab_view('mcp_*')`; `lab_view` itself lives there too).

Infrastructure feeds and their sources (every reply carries `observed_at` / `refreshed_at`):

| Feed | Source | Fresh |
|---|---|---|
| containers, running/failed systemd units (+ their TCP listen ports) | `lab_cmdb_observed_service` (`cmdb_worker.py discover --sweep`, `agents-cmdb-sweep.timer` on the worker host: every primary server answering SSH, vanished services dropped) | daily 04:20 |
| Proxmox guests | `lab_cmdb_guest` (inventory import) | snapshot |
| datastore placement, Traefik routes | `lab_cmdb_relation` (`tools/topology_refresh.py`, `agents-cmdb-topology.timer` on the jumphost) | 6 h |
| CMDB health checks | `lab_cmdb_health` (`agents-cmdb-health.timer` on the worker host) | ~2 min |
| selected backup and capacity checks | PBS snapshot freshness and verification, app database dumps, selected filesystem thresholds | per check |
| pending updates (security vs other), reboot flag, running vs installed kernel | `lab_host_patch` (`cmdb_worker.py patches`, end of the sweep: `apt-get -s dist-upgrade`, read-only) | daily 04:20 |
| TLS certificate expiry | `lab_tls_cert` (`cmdb_worker.py certs`, end of the sweep: literal hostnames from enabled TLS HTTP routers at `traefik.api`, SNI probe on port 443) | daily 04:20 |

`lab_brief` act_now also gets restarting/unhealthy containers (snapshot under 48 h old) and CMDB health checks that
are down; agent_problems gets a stale (> 8 h) or failed topology refresh. Token writes (MCP and REST) are logged to
`data/api_audit.jsonl`; `howto` code/deploy notes live in `data/howto.json` (seeded from `HOWTO_SEED`). Make one
token per client so the audit log says who did what. Results over 40k chars are cut. REST works with the same header:
`GET /api/lab/view?view=<overview|incidents|incident_timeline|cmdb_*|topology|gaps|scout_devices|kuma|overseer|watchdog>&slug=<arg>`,
`POST /api/lab/action`, `POST /wazuh/api/action`, `GET /wazuh/api/stats`.

## Incident register

Open `/incidents.html` for health check incidents (`INC-H-<n>`), Wazuh alert-group tickets (`INC-W-<group ID>`)
and, from before Uptime Kuma was retired, Kuma outage tickets (`INC-K-<execution ID>`). Tickets link to the original
record. The correlate view combines service, server, server type, severity, source, status, date range and text
filters. Wazuh tickets represent groups, which may contain multiple alerts.

Health incidents group under a parent (`suppressed_by`): an open incident on what the CI runs on, routes to the same
backend, a backup's PBS server. Failures with no such parent but on the same host (`lab_health_host`, routes through
their `exposed_by` backend) are correlated: once `health_storm_min` (default 3) visible incidents open on one host
within `health_storm_window_min` (default 30) minutes, `lab_health_correlate` opens one incident on the host
(kind `storm`, check `correlated`, `check_id` `<host>#storm`) that carries them all. Later failures on that host join it
while it is open. Its summary lists what the failures share (`lab_health_storm_signature`: failure classes, kinds, time
spread). It takes the single automatic investigation, with an instruction to find the common cause on the host. It
closes when its last child recovers; resolving it by hand resolves the children too.

Resource probes also let Syndex group a reboot or stopped guests under a node event. The default reboot
correlation window is 30 minutes (`health_node_window_min`). By default, visible failures across five or more
hosts within 15 minutes can be grouped as a lab-wide incident (`health_labwide_hosts` and
`health_labwide_window_min`). Member checks remain available for diagnosis.

Use **Send one agent for group** on the Inbox card to investigate the parent and its current carried checks in one
Dispatcher run. The report groups failing checks by shared cause and can propose one scoped repair plan. Existing
workload repair history remains available, including proposed monitoring corrections under **Review check update**.
Approved monitoring edits can be copied into the private check files with `tools/health.py edits --write`.

The incident timeline (`/cmdb.html#/timeline`) charts incidents opened per 15 minutes (1m to 1d) over a window
(1h to 30d, or a custom UTC range), stacked by severity, with the matching tickets listed below newest first. Click a
bar or drag across bars to zoom in; Back zooms out. It takes the register's filters and comes from
`lab_incident_timeline(filters)` (`view=incident_timeline`), which widens the bar width so a window has at most 2000 bars.

Everything an agent investigates has a ticket. Every Overseer case (a Syndex browser, server or n8n error, or a CMDB
patrol item) is `INC-O-<case ID>`, including errors it skipped (status "not investigated", with the reason). A
Dispatcher run sent at something without an incident of its own (CMDB "Send agent" on a configuration item) is
`INC-D-<dispatch ID>`. Their status follows the run: analyzing, resolved (fixed or no change needed), needs action
(the agent needs a person), agent report or agent error. They are views over `lab_overseer` and `lab_dispatch`
(`lab_incidents` in `sql/incidents.sql`), so they need no separate bookkeeping.

The Inbox shows one card for a group of related health failures. Traefik routes
with the same backend URL can share a card, and a matching service or host
incident can carry both routes. Acknowledge the card to clear it from the
Inbox. Individual check results and incident history remain in the register;
if the parent recovers while routes still fail, the remaining routes regroup.

Apply `sql/incidents.sql` after the three base schemas. The incident view reads PostgreSQL through the authenticated hub API. Its source records remain authoritative for history and
retention. `lab_incident_monitor` maps the old Kuma monitor names to services and addresses (history only).
`lab_incident_host` maps hostnames and alternate addresses to a canonical server. Seed it in `site/sql/` and update
it when targets move. For Wazuh alerts, service attribution comes from structured alert
fields or a known service rule. Host-wide and package alerts may have no service.

### Watchdog

The hub exposes `/readyz` for uptime monitors. It returns 200 only when PostgreSQL answers and native health checks have reported recently. The container uses process liveness at `/healthz`.

Monitor readiness every 60 seconds from outside the network Syndex watches. `tools/offsite_watchdog.py` with
`tools/systemd/syndex-offsite-watchdog.*` does that on a host that runs its own Uptime Kuma: it sends through that
Kuma's Pushover notification (`watchdog.kuma_db`, `watchdog.notification`), alerts after two failures and sends one
recovery notification. It needs `siteconf.py` and the site config next to it (`/usr/local/lib/syndex/`). Use only one
notification-producing watchdog if you move this check into Kuma later. The Android app has its own watchdog too.

### Priority service recovery

Health check specs can set `critical = true`. A priority outage that stays down for 45 minutes escalates once,
including after acknowledgement. Any other outage escalates once after `health_escalate_hours` (`lab_settings`,
default 6), so acknowledging an incident never silences it for good. The Dispatcher revisits a still-failing priority
check once if the investigation failed, the plan expired, or the plan outcome disagrees with the probe. Recovery is
recorded after the health check passes. The Overview shows priority incident recoveries and their elapsed time.

`tools/jellyfin_recovery.py` (`tools/systemd/syndex-jellyfin-recovery.*`, optional) is an example of a narrow,
fixed recovery outside the agents: on the Docker host it starts the `jellyfin` container only after a recent OOM kill,
checks the pause window with a read-only Syndex credential (`LoadCredential=syndex-read`), allows one attempt per six
hours and waits for the public health endpoint (`jellyfin_recovery.health_url`). Its journal records the attempt.
Pause it with `systemctl disable --now syndex-jellyfin-recovery.timer`.

## Backups and restore tests

Syndex watches Proxmox Backup Server stores with `backup` health checks (allowlisted in `health.pbs_stores`): snapshot
age and last verification per guest and store. VMIDs can repeat across nodes in one namespace, so set `guest_name`
to match the backup note (`{{guestname}}`; a note that starts with the name counts). Checks marked `enabled = false`
document copies no job makes yet. See [health/README.md](../health/README.md).

- **Network-mount guard.** A snapshot backup of a container freezes it and `syncfs`es every mount, NFS included. An
  NFS server that stops answering stalls that freeze forever, and vzdump has no per-guest timeout, so one dead NFS
  share can hang a whole job and leave the remaining guests without a copy. `tools/vzdump_netmount_guard.sh`
  (installed as `/usr/local/bin/vzdump-netmount-guard`, vzdump job option `script`) probes each NFS/CIFS mount in the
  container at `backup-start` with a 15 s limit and fails only that guest when one does not answer, so the job moves
  on.
- **Restore test.** `syndex-restore-test.timer` (first Wednesday of the month, 10:00) on a Proxmox node that sees the
  PBS storage (`restore_test.node`) runs `tools/restore_test.py`: restores the newest snapshot (store
  `restore_test.store`) of the next guest in `restore_test.rotation` to VMID 9990 on `restore_test.target` (tag
  `syndex-restore-test`), removes NICs, USB/PCI passthrough and raw `lxc.*` lines, boots it, waits for systemd
  `running`/`degraded` (CT) or the guest agent (VM), then destroys it. Leave guests with PCI passthrough out of the
  rotation. The result goes to `/var/lib/syndex-restore-test/result.json` (history in `history.jsonl`); an
  `artifact` check with `dataset = "restore-test"` (allowlisted in `health.artifact_datasets`, read through
  `syndex-ro`) is down when the last run failed or no run passed in 38 days. Run one now:
  `systemctl start syndex-restore-test` or `python3 /usr/local/lib/syndex/restore_test.py --guest <name>`
  (`--dry-run` plans only).

For critical guests, set `restore_test.application_checks` in the site configuration. Each guest name maps to a
list of command arguments. The command runs inside the isolated restored guest after boot and must exit zero.
VMs need the QEMU guest agent. The result records whether the application check passed, and a failure fails
the restore test. Use a read-only check of local application data, such as a database integrity check.

Install on that node: copy `tools/vzdump_netmount_guard.sh` to `/usr/local/bin/vzdump-netmount-guard` and
`tools/restore_test.py` to `/usr/local/lib/syndex/`, the two `tools/systemd/syndex-restore-test.*` units to
`/etc/systemd/system/`, `systemctl enable --now syndex-restore-test.timer`, then `tools/ro_probe.sh --apply` on that
node and the PBS hosts, `tools/deploy.sh worker` and `tools/deploy.sh health`.

## Infrastructure inventory

The Inventory view at `/inventory.html` lists servers, service instances and Proxmox guests. A service instance is a
name on a specific server. Inventory rows link to correlated incidents, and the same host aliases are used by ticket
search. Kuma mappings take precedence over conflicting names in the declared inventory.

The inventory combines:

- current Kuma service mappings and service names from retained Wazuh alerts
- declared Ansible hosts and groups
- Proxmox nodes and guests reported by the cluster API
- Docker containers and running or failed systemd units reported by known SSH targets

The page shows observed timestamps and unreachable probes. A failed service probe preserves the last successful
observations. Guest-to-server identity stays separate where the guest's address has not been verified.

Refresh with explicit, known discovery targets:

```bash
python3 tools/collect_inventory.py proxmox 192.0.2.7 192.0.2.10 > proxmox.json      # your Proxmox nodes
python3 tools/collect_inventory.py services 192.0.2.23 > services.json              # hosts to refresh
python3 tools/import_inventory.py --ansible path/to/inventory.yml --proxmox proxmox.json --services services.json \
  | psql -X -v ON_ERROR_STOP=1 -f -                                                  # against the Syndex database
```

Include each host you want refreshed in the services command. The Ansible importer requires PyYAML and reads name,
address and group membership. Each import is one transaction. Run it after applying `sql/incidents.sql`.

### Failed units and errored containers

The daily sweep (04:20, `agents-cmdb-sweep.timer` on the worker host) records every failed systemd unit and every
restarting / unhealthy / exited-with-error container (`docker ps` status text, so an `Exited (0)` one-shot is not an
error). One `kind = "inventory"` check, typically `server:<worker address>#failed-units`, turns all of them into
**one** `INC-H` incident ("Failed units / containers: N failed"), evaluated hourly by the hub
(`lab_inventory_eval` in `sql/health.sql`), not by the worker; the anchoring server's own health is unaffected. A new
failure updates that incident's detail instead of opening another; it resolves after two clean evaluations. Hosts the
latest sweep no longer reaches (rows 36 h older than it) are left out.

Intended failures go in that check's `except = [{ host, name, reason }]` (`*` wildcard; unit names without
`.service`), then `tools/deploy.sh health`. `infra_health kind=units` and the containers feed hide them too
(`excepted` counts, container health `excepted`). Fix real ones on the host; for a unit an LXC cannot run (apparmor,
zfs, kernel modules), `systemctl mask` it rather than listing it. To re-check now, run
`systemctl start agents-cmdb-sweep.service` on the worker host; the next hourly evaluation picks it up.

## Syndex Overseer

Overseer investigates Syndex errors and patrols the CMDB in the native hub worker. Every two hours the patrol
selects one CI with open gaps or unverified relationships, at most once per CI per week. It uses health checks,
CMDB observations and related records as evidence. It can propose approving or rejecting an existing
unverified relationship, resolving or dismissing a gap, or asking discovery to recheck a gap.

Approve a CMDB change set in the Inbox to apply it directly in PostgreSQL. Approval locks and rechecks the
recorded rows before applying the changes in one transaction as `overseer`. A stale review is recorded on the
case for follow-up. Host repairs and software changes are recommendations for the operator.

The hub records browser errors (`POST /api/error`) and server errors (`report_error`) through PostgreSQL.
It rate-limits the same title to once per 10 minutes and caps reports at 30/h. PostgreSQL
groups matching errors for six hours and records reports during maintenance without starting investigations.

The native worker claims the oldest eligible case every 15 seconds, shares the single-investigation limit with
CMDB patrol, and starts at most 12 error investigations per 24 hours. An error investigation uses the hub’s live
health and readiness endpoints and the stored execution state. Queued cases expire after six hours without another report.
The Overseer log lists cases and links to native replay. `tools/preview.py` sets `OVERSEER_OFF`.
Log: Agents page → Overseer log.

## Syndex Scout

The native nightly Scout uses `lab_scout_start` (`sql/scout.sql`) to determine whether it is time
(Settings: `scout.enabled`, `scout.run_at`, default 01:00 local time, once per night, 3 h catch-up window). The local
time zone is UTC. "Run now" (Settings page,
Agents page → hub action `scout_run`) skips that check.

1. Sweep: `nmap -sn -T4 <net> -oX - | grep -oE …` per network (`scout.networks`, set on the Settings page; the
   seed in `sql/scout.sql` holds the example ranges) on the jumphost through the native SSH guard (read-only; nmap allowed only with
   -sn/-sT/-F/-p/--top-ports/-Pn/-n/-T2-4/-oX -/-oG - on /24 or smaller).
2. `lab_scout_ingest`: sightings (MAC, vendor, DNS). Health-check reaches count as seen. Unknown answering addresses
   → `new` finding (auto-added as `server:<ip>` when `scout.auto_add`). A known device that the Scout once saw alive
   and that stays silent → `missing` after `scout.missing_after` nights, `removal` after `scout.remove_after`
   (`scout.removal`: ask / never / auto). Devices never seen alive (dark DHCP reservations etc.) are never flagged. A
   sweep with < 5 answers skips all of this.
3. AI polish (`scout.polish`): read-only tools (`cmdb_lookup`, `ssh_check`, knowledge). Returns JSON;
   `lab_scout_apply` writes names/descriptions as actor `scout`, never over text a person wrote.
4. Wiki handoff: the nightly run queues a page for observed CMDB hosts that have no linked documentation.
   LAN aliases use their canonical CMDB host. The next eligible Wiki review prioritizes new stubs and waits up to
   30 minutes for a queued Scout follow-up scan. Wiki can use the latest Scout identity and service observations
   alongside existing CMDB discovery. **Settings → Scout → Suggest Reporting Client setup** adds setup recommendations
   for review, including enrollment and which service-specific configs to consider for redacted sync. The toggle is off by default.
   Use the host enrollment and **Settings → Reporting Client** to apply approved selections.
5. Inbox: open `new`/`missing`/`removal`/`changed` findings are attention items (slug `scout`) → phone notification. Buttons →
   `scout_decide` (approve/dismiss). Removal is soft: `lab_cmdb_retired` hides the CI from `lab_cmdb_keys()` and
   retires its relations; the CI inspector has Restore; an answering device is restored.
   Scout reports a MAC pair only once per address, in either direction. **Expected** closes the current finding.

### Native Scout Watch

The optional native Scout Watch timer runs every five minutes on the configured jumphost. It reads router ARP,
Kea leases, and WireGuard activity through the topology worker's SSH path. It posts observations directly to the
hub's private `/internal/scout-watch` endpoint. The hub checks the jumphost source IP and worker token, then calls
PostgreSQL directly. Scout's existing inventory rules and one-scan-per-tick policy apply. First scans use full
identification unless the device is on the Gentle list. Nightly rescan slots go to eligible devices without an
open scan. A failed scan part
does not age out known ports. The nightly Scout and its Run now action share the hub's native acquisition path.

1. Apply `sql/scout_inventory.sql`, deploy the hub, and stage the units with `tools/deploy.sh scout-watch`.
   A restricted hub database role needs its definer entry point for `lab_scout_watch_worker(text, jsonb)`.
   Run `syndex-scout-watch.service` once and check for `standby` in the jumphost journal.
2. Set `lab_settings['scout.watch_runtime']` to `native` in a transaction holding
   `pg_advisory_xact_lock(hashtext('lab-scout-watch'))`. Let any scan already claimed by the old watch finish
   before starting the timer. Verify a native tick in `journalctl -u syndex-scout-watch.service`, then unpublish
   the legacy workflow. Settings → Scout → **Watch the router** controls polling in either runtime.
3. To roll back, disable the timer and let its current service finish. Republish the legacy workflow if necessary
   and remove the runtime row under the same advisory lock. Check the next scheduled legacy execution.

## Wiki and the wiki agent

`cmdb.html#/wiki` (top bar: Wiki) is laid out like a Confluence space: a page tree (parent pages; top-level pages sit in category
folders from their tags: infra, network, storage, media, home, ai, ...), breadcrumbs, an "On this page" outline, child pages,
related CMDB items with their health, history with compare/restore, and panels (`> [!NOTE]`, `[!TIP]`, `[!WARNING]`, `[!DANGER]`).
It holds markdown pages in Postgres (`sql/wiki.sql`: `lab_wiki_page`, every save a row in
`lab_wiki_revision`). `[[Page]]` / `[[Page|label]]` link pages (missing ones show red and offer "Create"), `[[ci:<cmdb key>]]`
links a CI; the CI inspector lists the pages that link it and Ctrl K searches the wiki too. Search is Postgres full text
(`simple` config) plus a title/body substring match. Saves carry `base_rev`, so a stale editor gets a conflict instead of
overwriting a newer edit; delete is soft (filter "Deleted", Revert restores). MCP: `wiki_search`, `wiki_get` (read),
`wiki_save` (write token).

The native Wiki worker shares PostgreSQL run leases, cancellation, and replay with Overseer. `lab_wiki_next()` checks
every 15 minutes whether Settings > Wiki agent permits work, including quiet time, review hours, batch size, and
the daily cap. Skipped polls show their reason in Agents. The worker checks pinned revisions against linked CMDB
evidence. The writer records `ok`, `updated` (a revertible revision by `wiki-agent`) or `flagged`. Cancellation releases
unfinished page claims, and a newer revision or CMDB change leaves the page queued for another review. The Wiki model is the `wiki` role under
Settings > AI models; the hub gateway (`llm_acquire` in server.py) runs that role one call at a time and, being low
priority, makes it wait while any normal-priority role has a call in flight (`max_concurrent`, `low_priority`,
`queue_seconds` per role, editable there for every role).

CMDB changes feed the wiki (`lab_wiki_cmdb_changed`, a trigger on `lab_cmdb_history`): a relationship change, edit,
retire/restore or alias on a CI queues every page that links it (`due_at`, checked first, at most once a day per page;
daily discovery sweeps and health flips do not count), and a server or guest seen for the first time gets a page tagged
`stub` that the agent fills from the CMDB (the tag goes once it does). Coding agents keep Syndex current through MCP:
`wiki_save`, `cmdb_note` (name, description, troubleshooting) and `cmdb_relate` (add links as probable / source
coding-agent, or retire them), as the MCP instructions tell them. `tools/wiki_ingest.py <docs dir>` is the one-time
importer for a `<service>/notes/*.md` docs tree (one page per service, generated files skipped, matching CIs linked).

## Assistant

Admins can open Assistant from the top bar of any dashboard page. The window opens below the bar by default.
Dock it to the side on desktop or expand it below the bar on smaller screens. The browser tab remembers the
window layout, selected conversation, and draft as you navigate.

## Native agent settings

Open Settings → Agent settings to inspect the built-in prompts, model tools and model assignments for each
native agent. Admins can add custom instructions and disable individual model tools. The hub applies those
settings to new runs and stores them in `data/agent-settings.json` (mode 600). Restore defaults clears the custom
instructions and re-enables the built-in tool set when saved. Model assignments use the same roles as
Settings → AI models. Automated evidence collection and repair approval policies are controlled by the linked
operational settings.

Native model requests start with the built-in instructions and any configured operator instructions.
Keep per-run inputs such as hosts, evidence, and questions in the following messages. Append per-turn
budget notices after the tool transcript so earlier messages can be reused by provider prefix caches.
Gateway timing logs report `tokens_cached` when the provider returns a cached-token count.

## Accounts

- Owner: `DASHBOARD_USER`/`DASHBOARD_PASSWORD` in the hub's `.env`. Always admin, and cannot be changed from the page.
  Changing that password signs everyone out.
- Other accounts are managed at Settings → Accounts. They are stored in `data/users.json` on the hub host
  (`<hub.compose_dir>/data`, mounted at `/app/data`, mode 600, scrypt hashes).
- Roles:
  - `admin`: everything, including managing accounts.
  - `viewer`: every page and view, but `/api/lab/action` and `/wazuh/api/action` return 403 "View-only account". A
    viewer can still change their own password (Settings → My account).
- Sessions: the cookie names the account. A password change, role change or removal ends that account's sessions,
  except that your own password change keeps the session you made it from.
- Basic auth works for every account; the Android app uses it, and the result is cached for 5 minutes.
- Actions carry `by` = the signed-in account. The server overwrites whatever the page sends.
- Endpoints: `GET /api/me`, `GET /api/users` (admin), `POST /api/users {op: create|role|password|delete, name, role,
  password, current}`.


## Read-only probe policy

Container, unit and root filesystem checks work with the installed `syndex-ro` probe. To enable named mounts,
backup stores or artifact datasets, put the policy on the host being probed. Create `/etc/syndex-ro.conf` owned by
root with mode 0600. It is sourced by Bash as root.

```bash
DISK_MOUNTS[example-shared]=/srv/example-share
DISK_TYPES[example-shared]=nfs,nfs4
BACKUP_STORES[example-backups]=". example-cluster"
ARTIFACT_PATHS[example-web-db]=/srv/example-backups
ARTIFACT_PATTERNS[example-web-db]='web-*.sql.gz'
```

Use the same names in your private health check definitions. List the backup stores, namespaces and artifact
datasets in `site/syndex.toml` as well. A probe without policy declines site-specific disk, backup and artifact
requests. The built-in `restore-test` dataset uses the installed restore-test service.

### Verify alert delivery from another host

Run `python3 tools/alert_canary.py serve` on an independent machine and expose
`/canary` privately to the Syndex health worker. On a dedicated canary CMDB asset,
configure a `resource-thresholds` HTTP check with a 120-second interval, two
failures to alert and the JSON expectation `{path = "alerts", equals = []}`.
The endpoint emits a synthetic alert from 00:00 through 00:09 UTC each day.
Use a dedicated asset so its recovery can be routed separately.

With ntfy enabled on the hub, set `SYNDEX_CANARY_ENTITY` to that asset key in the
hub environment and configure `SYNDEX_CANARY_NTFY_TOPIC` and
`SYNDEX_CANARY_NTFY_TOKEN` for a dedicated private topic on the same ntfy server.
The topic needs message caching for at least 48 hours.

Schedule `python3 tools/alert_canary.py verify HUB_URL ENTITY TOPIC_URL` on the
independent host after 00:25 UTC. Give it a read-only Syndex token via
`SYNDEX_CANARY_TOKEN` and, if required, a subscriber token via
`SYNDEX_CANARY_NTFY_TOKEN`. Configure the independent scheduler to notify on a
nonzero exit using its own notification route. The verifier requires a recovered
incident in the expected window and its ticket in the private ntfy feed.
