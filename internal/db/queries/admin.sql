-- Staff-admin queries (R9-1): fleet blast-radius counts and the
-- second-approval pending_actions table.

-- name: CountActiveInstances :one
-- Fleet size for the revocation-share check: every instance that is not
-- decommissioned.
SELECT COUNT(*) FROM instances WHERE status <> 'decommissioned';

-- name: CountRestrictedInstances :one
-- Instances already bound for restricted mode: active rows on revoked
-- licences.
SELECT COUNT(*) FROM instances i
  JOIN licences l ON l.id = i.licence_id
 WHERE i.status <> 'decommissioned' AND l.revoked_at IS NOT NULL;

-- name: InsertPendingAction :exec
INSERT INTO pending_actions (id, kind, target_id, org_id, detail,
                             requested_by, requested_email)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: GetPendingAction :one
SELECT id, kind, target_id, org_id, detail, requested_by, requested_email,
       approved_by, approved_email, status, created_at, resolved_at
  FROM pending_actions WHERE id = ?;

-- name: ListPendingActions :many
-- '' status returns everything, newest first (staff approval queue).
SELECT id, kind, target_id, org_id, detail, requested_by, requested_email,
       approved_by, approved_email, status, created_at, resolved_at
  FROM pending_actions
 WHERE (? = '' OR status = ?)
 ORDER BY created_at DESC, id DESC LIMIT ?;

-- name: ResolvePendingAction :exec
-- Single-statement status guard: only a still-pending action resolves.
UPDATE pending_actions
   SET status = ?, approved_by = ?, approved_email = ?,
       resolved_at = CURRENT_TIMESTAMP(6)
 WHERE id = ? AND status = 'pending';
