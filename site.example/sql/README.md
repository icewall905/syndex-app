SQL here is applied after the public `sql/*.sql` by `tools/deploy.sh sql` (and `init`, and the all-in-one stack's `db-init`), in filename order.
Put data about your installation here: host aliases, status-page core systems,
one-off migrations. Keep it idempotent (`ON CONFLICT DO NOTHING`, `IF NOT EXISTS`).
