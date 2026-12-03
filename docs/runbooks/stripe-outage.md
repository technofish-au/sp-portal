# Runbook: Stripe outage

Scope: `internal/billing` — checkout, webhook-driven subscription state,
and the `billing.suspend_sweep` job that suspends orgs on overdue
subscriptions. Stripe is a hard dependency for *billing* only; licence
check-ins and downloads keep working during a Stripe outage — the blast
radius is purchase/suspension correctness.

## Detect

- `POST /stripe/webhook` returning non-2xx to Stripe → Stripe retries
  with backoff and shows delivery failures in their dashboard.
- `stripe_events` rows arriving but no matching processed `jobs` — the
  verify → store → enqueue → worker chain (`webhook.go` comment) broke
  somewhere after signature verification.
- Subscriptions stuck `past_due`/`incomplete` — or the opposite: the
  suspend sweep acting on stale state.

## During an outage (Stripe side down)

- **Do nothing destructive.** Stripe outages are usually transient; the
  webhook pipeline is store-and-forward by design: events Stripe retries
  land in `stripe_events` and drain when both ends recover.
- Pause or accept the risk of `billing.suspend_sweep` — during an
  outage, payment-success webhooks may arrive late, so a suspension may
  fire just before a success event lands. If an outage is prolonged,
  prefer suspending nothing and catching up manually.
- Customer comms: purchases/checkout may fail — that is Stripe-side;
  point customers at retry later rather than re-entering cards.

## During our-side failure (we're returning 5xx to Stripe)

- Check `stripe_webhook_secret_file` is present and readable — a secret
  rotation on the Stripe dashboard without the file update breaks
  signature verification on every event.
- Check the webhook handler's own errors in `podman logs sp-portal`
  (`webhook_not_configured` / body-too-large / DB write failures).
- Stripe replays failed deliveries automatically; if the gap is long
  enough that events expired, resend specific events from the Stripe
  dashboard ("Resend" per event) — the store-and-forward table makes
  replays idempotent.

## Recovery

1. Webhook deliveries green again in the Stripe dashboard.
2. `stripe_events` backlog processed: pending `jobs` of the billing
   kinds drain to `done`.
3. Spot-check one org end-to-end: subscription state in DB == Stripe
   state; invoices/payments match.
4. Re-run `billing.suspend_sweep` reasoning manually: list orgs the
   sweep suspended during the window and un-suspend any whose Stripe
   records show payment success (staff admin → organisation → audit
   trail first).

## Customer-facing aftermath

- Any org wrongly suspended needs a manual unsuspend + apology note in
  the org record; wrongly-suspended instances recover on next licence
  check-in — they do not need licence reissue.
- Confirm no licences were *revoked* during the window — revocation is
  irreversible through billing paths and is a different runbook
  (mass-revocation guard may have staged it for approval anyway).
