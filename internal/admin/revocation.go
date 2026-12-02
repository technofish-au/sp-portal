// Mass-revocation safety (09 R9 task 6, R9-1): an action that would put
// more than maxRevokeSharePct of the registered fleet into restricted
// mode in one step never executes directly — it is staged as a
// pending_actions row and needs a *different* staff member to approve
// (or anyone to reject) before it runs.
package admin

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/technofish-au/sp-portal/internal/accounts"
	"github.com/technofish-au/sp-portal/internal/audit"
	"github.com/technofish-au/sp-portal/internal/db/dbq"
)

// maxRevokeSharePct caps the share of the registered fleet a single
// revocation may push into restricted mode without a second approval.
// Package-level var so tests can shrink it — the value is a policy
// constant, not site config.
var maxRevokeSharePct int64 = 20

// ActionLicenceRevokeStaged / Approved / Rejected audit actions.
const (
	ActionLicenceRevokeStaged   = "licence.revoke_staged"
	ActionLicenceRevokeApproved = "licence.revoke_approved"
	ActionLicenceRevokeRejected = "licence.revoke_rejected"
	KindLicenceRevoke           = "licence.revoke"
)

// revocationRisk describes one revocation's blast radius.
type revocationRisk struct {
	Affected   int64 `json:"affected_instances"`
	Restricted int64 `json:"restricted_after"`
	Fleet      int64 `json:"fleet_active"`
	SharePct   int64 `json:"share_pct"`
}

// assessRevocation measures how many active instances revoking lic would
// push into restricted mode, relative to the whole fleet.
func (s *service) assessRevocation(r *http.Request, licID string) (revocationRisk, error) {
	affected, err := s.q.CountLicenceInstances(r.Context(),
		sql.NullString{String: licID, Valid: true})
	if err != nil {
		return revocationRisk{}, err
	}
	fleet, err := s.q.CountActiveInstances(r.Context())
	if err != nil {
		return revocationRisk{}, err
	}
	restricted, err := s.q.CountRestrictedInstances(r.Context())
	if err != nil {
		return revocationRisk{}, err
	}
	risk := revocationRisk{
		Affected: affected, Fleet: fleet,
		Restricted: restricted + affected,
	}
	if fleet > 0 {
		risk.SharePct = risk.Restricted * 100 / fleet
	}
	return risk, nil
}

// exceedsRevocationCap reports whether the risk crosses the second-
// approval threshold. An empty fleet never triggers the cap — nothing is
// put into restricted mode by revoking a licence with zero instances.
func exceedsRevocationCap(risk revocationRisk) bool {
	if risk.Affected == 0 {
		return false
	}
	return risk.Restricted*100 > maxRevokeSharePct*risk.Fleet
}

// stageRevocation writes a pending_actions row and returns its id.
func (s *service) stageRevocation(w http.ResponseWriter, r *http.Request,
	lic dbq.Licence, risk revocationRisk) {
	sess, _ := accounts.SessionFrom(r.Context())
	detail, _ := json.Marshal(risk)
	id := uuid.Must(uuid.NewV7()).String()
	if err := s.q.InsertPendingAction(r.Context(), dbq.InsertPendingActionParams{
		ID: id, Kind: KindLicenceRevoke, TargetID: lic.ID, OrgID: lic.OrgID,
		Detail:         string(detail),
		RequestedBy:    sess.User.ID,
		RequestedEmail: sess.User.Email,
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "approval staging failed")
		return
	}
	s.logAudit(r, ActionLicenceRevokeStaged, "licence", lic.ID, map[string]any{
		"org_id": lic.OrgID, "licence_key": lic.LicenceKey,
		"affected_instances": risk.Affected, "share_pct": risk.SharePct,
		"pending_action": id,
	})
	writeJSON(w, http.StatusAccepted, map[string]any{
		"requires_approval": true,
		"pending_action":    pendingActionView(s.mustGetAction(r, id)),
	})
}

func (s *service) mustGetAction(r *http.Request, id string) dbq.PendingAction {
	a, _ := s.q.GetPendingAction(r.Context(), id)
	return a
}

func pendingActionView(a dbq.PendingAction) map[string]any {
	var detail map[string]any
	_ = json.Unmarshal([]byte(a.Detail), &detail)
	v := map[string]any{
		"id":           a.ID,
		"kind":         a.Kind,
		"target_id":    a.TargetID,
		"org_id":       a.OrgID,
		"detail":       detail,
		"requested_by": a.RequestedEmail,
		"status":       a.Status,
		"created_at":   a.CreatedAt,
	}
	if a.ApprovedEmail.Valid {
		v["resolved_by"] = a.ApprovedEmail.String
	}
	if a.ResolvedAt != nil {
		v["resolved_at"] = a.ResolvedAt
	}
	return v
}

// listPendingActions handles GET /v1/admin/pending-actions?status=
// (default "pending") — the staff approval queue.
func (s *service) listPendingActions(w http.ResponseWriter, r *http.Request) {
	status := r.URL.Query().Get("status")
	if status == "" {
		status = "pending"
	}
	limit := queryInt(r, "limit", 100)
	if limit < 1 || limit > 500 {
		limit = 100
	}
	actions, err := s.q.ListPendingActions(r.Context(), dbq.ListPendingActionsParams{
		Column1: status, Status: status, Limit: int32(limit),
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "action list failed")
		return
	}
	out := make([]map[string]any, 0, len(actions))
	for _, a := range actions {
		out = append(out, pendingActionView(a))
	}
	writeJSON(w, http.StatusOK, map[string]any{"actions": out})
}

// getActionParam resolves a pending_actions row by URL param.
func (s *service) getActionParam(w http.ResponseWriter, r *http.Request) (dbq.PendingAction, bool) {
	a, err := s.q.GetPendingAction(r.Context(), chi.URLParam(r, "actionID"))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, "not_found", "no such pending action")
		} else {
			writeErr(w, http.StatusInternalServerError, "internal", "action lookup failed")
		}
		return a, false
	}
	return a, true
}

// approvePendingAction handles POST /v1/admin/pending-actions/{id}/
// approve: a *different* staff member executes the staged action.
func (s *service) approvePendingAction(w http.ResponseWriter, r *http.Request) {
	a, ok := s.getActionParam(w, r)
	if !ok {
		return
	}
	if a.Status != "pending" {
		writeErr(w, http.StatusConflict, "already_resolved",
			"action is already "+a.Status)
		return
	}
	sess, _ := accounts.SessionFrom(r.Context())
	if sess.User.ID == a.RequestedBy {
		writeErr(w, http.StatusForbidden, "second_approval_required",
			"a different staff member must approve this action")
		return
	}
	switch a.Kind {
	case KindLicenceRevoke:
		if !s.execLicenceRevoke(w, r, a) {
			return
		}
	default:
		writeErr(w, http.StatusInternalServerError, "internal",
			"unknown pending action kind "+a.Kind)
		return
	}
	if err := s.q.ResolvePendingAction(r.Context(), dbq.ResolvePendingActionParams{
		Status: "approved", ApprovedBy: sql.NullString{String: sess.User.ID, Valid: true},
		ApprovedEmail: sql.NullString{String: sess.User.Email, Valid: true}, ID: a.ID,
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "action resolve failed")
		return
	}
	s.logAudit(r, ActionLicenceRevokeApproved, a.Kind, a.TargetID, map[string]any{
		"org_id": a.OrgID, "pending_action": a.ID, "requested_by": a.RequestedEmail,
	})
	writeJSON(w, http.StatusOK, map[string]any{"approved": true, "pending_action": pendingActionView(s.mustGetAction(r, a.ID))})
}

// execLicenceRevoke runs the staged licence.revoke (the same row update
// the direct path uses — idempotent through its NULL guard).
func (s *service) execLicenceRevoke(w http.ResponseWriter, r *http.Request, a dbq.PendingAction) bool {
	if err := s.q.RevokeLicence(r.Context(), a.TargetID); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "revoke failed")
		return false
	}
	s.logAudit(r, audit.ActionLicenceRevoked, "licence", a.TargetID, map[string]any{
		"org_id": a.OrgID, "via": "approval", "pending_action": a.ID,
	})
	return true
}

// rejectPendingAction handles POST /v1/admin/pending-actions/{id}/reject.
func (s *service) rejectPendingAction(w http.ResponseWriter, r *http.Request) {
	a, ok := s.getActionParam(w, r)
	if !ok {
		return
	}
	if a.Status != "pending" {
		writeErr(w, http.StatusConflict, "already_resolved",
			"action is already "+a.Status)
		return
	}
	sess, _ := accounts.SessionFrom(r.Context())
	if err := s.q.ResolvePendingAction(r.Context(), dbq.ResolvePendingActionParams{
		Status: "rejected", ApprovedBy: sql.NullString{String: sess.User.ID, Valid: true},
		ApprovedEmail: sql.NullString{String: sess.User.Email, Valid: true}, ID: a.ID,
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "action resolve failed")
		return
	}
	s.logAudit(r, ActionLicenceRevokeRejected, a.Kind, a.TargetID, map[string]any{
		"org_id": a.OrgID, "pending_action": a.ID, "requested_by": a.RequestedEmail,
	})
	writeJSON(w, http.StatusOK, map[string]any{"rejected": true})
}
