# Runbook: security release process

For shipping a fix for a confirmed vulnerability — in our code or a
dependency — to the appliance fleet and the portal. Goals: fix fast,
tell customers honestly, don't leak the vulnerability before the fix is
available.

## Roles

- **Coordinator**: one person owns the timeline and the embargo.
- **Fix owner**: writes/reviews the patch in private.
- **Release owner**: runs the normal release machinery.

## Flow

1. **Assess privately.** Severity, affected versions/components
   (appliance image, sp-server, agent, portal), exploitability from the
   threat model (`docs/security/threat-model.md`). Keep detail in the
   private channel — no public branch names or PR titles describing the
   hole.
2. **Patch.** Minimal fix on a private branch; regression test that
   proves the hole is closed. Dependency CVE → bump to a fixed version
   and re-run the vuln gate (`make audit`).
3. **Build + verify** through the normal release pipeline — security
   releases use the same signed artifacts, not hand-built exceptions.
4. **Publish with the `security` flag.** The release catalogue entry in
   the portal (`staff admin → Release catalogue`, `security: true`) is
   what marks the release as security-relevant for appliances'
   update-request flow — check the flag at catalogue time, not as an
   afterthought.
5. **Advisory.** Publish the advisory when the fix is downloadable:
   affected versions, impact, fixed version, credit. Severity-appropriate
   disclosure timing — a working exploit in the wild shortens it.
6. **Notify customers.** Security releases warrant proactive
   notification (support mailbox / notice in the portal), because
   appliances update on their own schedule — tell customers to update
   now rather than wait.
7. **Track uptake.** Watch the estate's appliance-version distribution
   until the vulnerable versions drop to zero or a documented residual.

## Special cases

- **Licence-signing key in the fix path?** — `licence-key-compromise.md`
  overrides this runbook.
- **Emergency revocation needed?** — licence revoke/reissue are the
  tools; revocations over the fleet-% cap stage in the Approvals queue,
  so pre-arrange a second staff approver before starting a security
  incident that may need it.
- **Portal-side vuln (not appliance)**: no customer update needed;
  deploy the fix, rotate affected secrets, notify only if customer data
  was exposed.

## After the release

- Post-mortem: how the hole got in, which gate should have caught it
  (vuln gate, fuzz, review), add the missing check.
- Close the loop on the advisory: link it from the release notes and the
  launch-review checklist evidence.
