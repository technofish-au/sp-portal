# Operations runbooks

Staff-facing incident and process runbooks for the portal + licensing
estate (09 task 6, R9-1). These are ours — customer/operator docs live in
sp-platform/docs/operator and user.

- [portal-incident-response.md](portal-incident-response.md) — portal/API
  availability triage and recovery
- [licence-key-compromise.md](licence-key-compromise.md) — issuer key
  compromise and the two-release `kid` rotation
- [stripe-outage.md](stripe-outage.md) — billing pipeline during a
  Stripe outage or webhook breakage
- [security-release.md](security-release.md) — vulnerability fix through
  the normal release machinery, `security` flag, advisory + notification

Mass-revocation safety is enforced in code rather than a procedure:
revocations that would push over 20% of the active fleet into restricted
mode stage in the staff Approvals queue (`/admin/approvals`) and need a
second staff member to execute.
