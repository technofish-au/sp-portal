# Runbook: licence-signing key compromise and `kid` rotation

The licence issuer key is the Ed25519 private key the portal signs
licence documents with (`internal/licensing/issuer.go`). Every document
carries a signature slot `{kid, alg: "Ed25519", sig}`; appliances verify
against the **compiled-in trusted set** in
`sp-platform/internal/licensing/trust.go` — a `kid → public key` map.
Adding a trusted kid is a code change; retiring one removes the entry,
and documents signed only by the retired kid stop verifying.

Consequence: **you cannot rotate a key out-of-band.** The fleet must
trust the next kid *before* the portal starts minting with it, and must
stop trusting the old kid only after rotation completes. Plan for two
appliance releases minimum.

The `dev-issuer-1` keypair is committed (`internal/licensing/devkey.go`,
DEV ONLY) — if it is ever referenced here it is an example, never the
production key.

## Phase 0 — confirm scope

- What leaked: the issuer private key? a signing host? credentials that
  could mint documents through the portal's normal path?
- A leaked *dev* key needs no rotation — it is untrusted by production
  builds by definition.
- Record: when the key may have been usable, which `kid` it signs under.

## Phase 1 — generate the next key (two-person, offline)

- Follow the key-ceremony doc: generate the next Ed25519 keypair
  offline, two people present, kid named `prod-issuer-N+1`.
- Back up the private half to the two offline locations before it is
  used anywhere.

## Phase 2 — ship trust for the next kid

1. Add `{prod-issuer-N+1, <pubkey-b64>}` to `trustedKids` in
   `sp-platform/internal/licensing/trust.go` — keep the old kid listed.
2. Release the platform image; appliances pick it up through the normal
   update channel. Wait until the fleet is on a trusting build (check
   the appliance-version distribution in the portal estate view —
   realistically one full update-window cycle plus stragglers).
3. This step is mandatory before any minting under the new kid: an
   appliance that hasn't updated will reject the new signature.

## Phase 3 — rotate the signer

1. Deploy the portal configured to sign under `prod-issuer-N+1`.
2. Verify: mint a test licence on staging first; confirm an updated
   appliance accepts it (`kid` in the document = the new kid).
3. Re-issue licences for every org so outstanding documents carry the
   new signature — documents in flight (downloaded but unapplied) die
   with the old kid; reissue is the fix.

## Phase 4 — revoke the old kid

1. Remove `{prod-issuer-N, …}` from `trustedKids`; release the platform
   image.
2. Fleet updates again; from then on old-kid documents fail
   verification — including legitimately issued-but-unapplied ones,
   which is why Phase 3 reissued first.
3. If compromise is ACTIVE (attacker minting now), this phase may need
   to move before Phase 3 completes for stragglers — that is a
   deliberate trade-off: those appliances fall back to restricted mode
   until updated. Do not skip the fleet-trust step entirely; a
   same-release trust+revoke still gives updated appliances a working
   path.

## Verification

- Portal issues documents with `kid = prod-issuer-N+1` only
  (check a minted document's signature slot).
- An updated appliance accepts a new document and rejects a forged
  old-kid document (`sp-sim` can run the accept/reject pair locally).
- No org left on documents signed only by the retired kid (reissue
  audit in `/v1/admin/audit-log`).

## Aftermath

- Write down the new key's storage locations and the ceremony log.
- Review how the leak happened; if the key lived on a host, rebuild the
  host — do not just delete the file.
