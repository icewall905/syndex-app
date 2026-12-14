# Operator desk and installation preflight

Open **Operator desk** from the Index overview or General settings. It uses the inventory, health and incident records the account can already read. The desk does not change monitoring settings or incidents. Links open the corresponding Index view where the usual permissions and approval rules apply.

![Operator desk Incident review tab with filters, triage queues and links to nearby incidents and blast radius](images/operator-desk.png)

*Incident review in a fictional lab. Filter by severity or status, then open a ticket, nearby incidents, or the affected host's blast radius.*

The incident tab reviews the latest 50 incidents, ordered by update time when loaded. Use the full register link for older tickets or server-side searches. Counts and exports on the desk apply to the loaded scope. CSV and JSON include all matching rows in that scope, including rows beyond the display limit. Exports omit probe targets, response details and incident summaries.

The browser stores named view definitions. A copied view link includes its filters and requires access to the hub. Row selections stay in the open desk while switching tabs. Build and edit the handoff draft there, then copy it or download it as Markdown.

## 50 operator improvements

The numbers identify individual capabilities and checks. The queues are focused views over existing Syndex data.

| # | Improvement |
|---|---|
| 1 | Verify that the private configuration parses and is in an ignored path. |
| 2 | Check that the operator name is set. |
| 3 | Verify the dashboard and status origins. |
| 4 | Validate explicit CIDR scope and catch default routes. |
| 5 | Verify the internal hub port for the selected installation mode. |
| 6 | Check the database name before initialization. |
| 7 | Detect a missing Docker Compose plugin. |
| 8 | Detect an unavailable Docker daemon or missing access. |
| 9 | Validate the Compose worker IP reservation and dynamic pool. |
| 10 | Verify required Compose credentials are populated after initialization without emitting their values. |
| 11 | Find servers, services and guests without monitoring. |
| 12 | Find items still covered by legacy TCP alone. |
| 13 | Find items with open relationship gaps. |
| 14 | Review items with unverified relationships. |
| 15 | Find items with no upstream or downstream relationships. |
| 16 | Review aging and stale topology evidence. |
| 17 | Find servers, services and guests without operator notes. |
| 18 | Review parked items. |
| 19 | Review items with monitoring suspended. |
| 20 | Find monitored items without a recorded result. |
| 21 | Review probes overdue for their next result. |
| 22 | Find probes awaiting their first result. |
| 23 | Review errors in the probe itself. |
| 24 | Find muted probes and see when the mute ends. |
| 25 | Review disabled probes. |
| 26 | Surface failing probes hidden by mutes or suspensions. |
| 27 | Find probes one consecutive failure away from their alert threshold. |
| 28 | Review active outages and degradations with a fresh result. |
| 29 | Identify checks that have run but have never reported success. |
| 30 | Review probes with measured latency and sort slowest first. |
| 31 | Review high and critical incidents together. |
| 32 | Review incidents opened in the last day. |
| 33 | Review incidents that require action. |
| 34 | Find incidents still awaiting investigation. |
| 35 | Find incidents with agent errors. |
| 36 | Review currently snoozed incidents. |
| 37 | Review incidents queued for a recheck. |
| 38 | Review active temporary mitigations. |
| 39 | Find unresolved incidents open for more than seven days. |
| 40 | Search each loaded dataset by human-readable name and identifiers. |
| 41 | Group inventory by CI type or host, probes by CI or state, and incidents by host or source. |
| 42 | Sort by operational age, recency or failure count as available. |
| 43 | Save, restore and delete named views in the browser. |
| 44 | Copy a direct URL to the filtered view. |
| 45 | Fetch fresh data on demand and see its fetch time. |
| 46 | Opt in to a refresh every minute while the desk is visible. |
| 47 | Retain the last successful snapshot when a refresh fails and show its age. |
| 48 | Export a filtered CSV with spreadsheet formula escaping. |
| 49 | Export filtered JSON with the fetch time and active filters. |
| 50 | Select records across tabs and turn them into an editable, linked Markdown handoff. |
