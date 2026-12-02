# Runbook: portal incident response

Scope: portal.serverperch.com / api.serverperch.com availability and
correctness — the stack appliances depend on for licence check-ins,
release metadata and support-bundle uploads. A prolonged outage degrades
customer fleets (check-ins fail → restricted mode risk), so treat this as
customer-facing.

## Detect

- Synthetic checks on `GET /healthz` (200 + `db: ok`) per role
  (portal, api, admin).
- Watch: HTTP 5xx rate, response latency, MariaDB health
  (`docker compose ps` on the Virtualmin host), worker `jobs` backlog
  (`SELECT kind, COUNT(*) FROM jobs WHERE state='pending' GROUP BY 1`)
  and `state='dead'` rows.
- Stripe webhook failures surface as `stripe_events` rows with no
  matching processed `jobs` outcome — see `stripe-outage.md`.

## Triage (first 15 minutes)

1. `curl -sS -o /dev/null -w '%{http_code}' https://portal.serverperch.com/healthz`
   from outside the host — distinguish "down" from "host unreachable".
2. On the host (Virtualmin → podman): `podman ps` — are `app`/`worker`/
   `mariadb` up? `podman logs --tail 200 sp-portal` for panic/migration
   errors.
3. Common causes, in order:
   - **Migration pending/failed** after a deploy — `sp-portal migrate`
     exit code and `schema_migrations` table; a partial migration leaves
     a `dirty` marker: fix forward, do not hand-edit rows.
   - **MariaDB down or full disk** — `df -h`, `podman logs mariadb`;
     connection errors show as 500s on every route.
   - **Bad deploy** — roll back to the previous image tag (see the
     PortalDeploy build's image tag parameter) and re-run `migrate` if
     the schema moved.
   - **Secrets unreadable** — file-mounted secrets are mode-checked at
     boot (0400/0600); a permission reset on the host kills startup.
   - **Worker dead** — `app` serves 200s but jobs pile up: restart the
     worker replica; jobs retry with backoff, dead ones need requeue.

## Immediate actions

- Degraded but up: restart the failing container first (`podman restart`),
  then read logs — do not debug a wedged process live.
- Down hard: announce on the status page, then restore service before
  diagnosing; capture `podman logs` to a file *before* restarting if the
  cause is unclear.
- DB corruption/restore: follow `backup-restore` procedures for the
  portal DB; schema is forward-only so a restored backup must be older
  than or equal to the deployed migration version.

## Recovery verification

- `/healthz` green for 15+ minutes.
- Licence check-in endpoint returning normally (watch appliance
  check-in rate recover — appliances retry on their own cadence).
- `jobs` backlog drains; zero unexpected `dead` rows (dead rows are a
  terminal state — investigate each before requeueing).
- Audit-log has a record of every admin action taken during the
  incident (`/v1/admin/audit-log`).

## Escalation

- >30 min customer-visible downtime → post to the status page and the
  engineering channel; a second responder takes comms while the first
  fixes.
- Suspected data exposure or auth bypass → stop, follow the security
  incident process instead of this runbook (`security-release.md` for the
  release side).

## After the incident

- Write a timeline + root cause in the incident ticket.
- Add or adjust the monitor that would have caught it earlier.
- If an appliance-side effect lingered (mass check-in failures), verify
  no org was incorrectly pushed toward restricted mode.
