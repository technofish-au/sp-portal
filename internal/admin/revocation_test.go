package admin_test

// R9-1 mass-revocation safety: revocations that would put more than
// maxRevokeSharePct of the fleet into restricted mode are staged for a
// second staff member's approval instead of executing inline.

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
)

func insertInstance(t *testing.T, db *sql.DB, orgID, licenceID string) {
	t.Helper()
	id := uuid.Must(uuid.NewV7()).String()
	var lic any
	if licenceID != "" {
		lic = licenceID
	}
	if _, err := db.Exec(
		`INSERT INTO instances (id, org_id, licence_id, name, fingerprint)
		 VALUES (?, ?, ?, 'inst', ?)`,
		id, orgID, lic, "fp-"+id[len(id)-8:]); err != nil {
		t.Fatalf("insert instance: %v", err)
	}
}

func licenceRevoked(t *testing.T, db *sql.DB, licID string) bool {
	t.Helper()
	var revoked bool
	if err := db.QueryRow(`SELECT revoked_at IS NOT NULL FROM licences WHERE id=?`, licID).
		Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	return revoked
}

// TestRevocationCapStagesApproval: a revocation covering 3 of a
// 10-instance fleet (30% > the 20% cap) returns 202 + a pending action;
// the licence is untouched until a *different* staff member approves.
func TestRevocationCapStagesApproval(t *testing.T) {
	h, db, acct := testHandler(t)
	requester := staffCookie(t, db, acct, true)
	approver := staffCookie(t, db, acct, true)

	orgID := insertOrg(t, db, "Blast Radius Org")
	target := insertLicence(t, db, orgID)
	for range 3 {
		insertInstance(t, db, orgID, target)
	}
	// Seven more instances on live licences elsewhere → fleet of 10.
	for range 7 {
		o := insertOrg(t, db, "Filler")
		l := insertLicence(t, db, o)
		insertInstance(t, db, o, l)
	}

	rec := doReq(t, h, "POST", "/admin/licences/"+target+"/revoke", map[string]any{}, requester)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("revoke = %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		RequiresApproval bool `json:"requires_approval"`
		PendingAction    struct {
			ID     string `json:"id"`
			Status string `json:"status"`
			Detail struct {
				Affected int64 `json:"affected_instances"`
				Fleet    int64 `json:"fleet_active"`
				SharePct int64 `json:"share_pct"`
			} `json:"detail"`
		} `json:"pending_action"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.RequiresApproval || resp.PendingAction.Status != "pending" {
		t.Fatalf("staging response: %+v", resp)
	}
	if resp.PendingAction.Detail.Affected != 3 || resp.PendingAction.Detail.Fleet != 10 {
		t.Fatalf("risk detail: %+v", resp.PendingAction.Detail)
	}
	if licenceRevoked(t, db, target) {
		t.Fatal("licence revoked without approval")
	}

	// The requester cannot approve their own action.
	rec = doReq(t, h, "POST", "/admin/pending-actions/"+resp.PendingAction.ID+"/approve",
		map[string]any{}, requester)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("self-approve = %d, want 403", rec.Code)
	}
	if licenceRevoked(t, db, target) {
		t.Fatal("licence revoked on self-approval")
	}

	// A second staff member approves → the revoke executes.
	rec = doReq(t, h, "POST", "/admin/pending-actions/"+resp.PendingAction.ID+"/approve",
		map[string]any{}, approver)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve = %d: %s", rec.Code, rec.Body.String())
	}
	if !licenceRevoked(t, db, target) {
		t.Fatal("licence not revoked after approval")
	}
	var status string
	if err := db.QueryRow(`SELECT status FROM pending_actions WHERE id=?`, resp.PendingAction.ID).
		Scan(&status); err != nil || status != "approved" {
		t.Fatalf("action status = %q err=%v", status, err)
	}
	// Double-approve is a conflict, not a re-run.
	if rec := doReq(t, h, "POST", "/admin/pending-actions/"+resp.PendingAction.ID+"/approve",
		map[string]any{}, approver); rec.Code != http.StatusConflict {
		t.Fatalf("re-approve = %d, want 409", rec.Code)
	}
}

// TestRevocationCapRejectAndUnderCap: a rejected staging never executes;
// a revocation under the cap still runs inline.
func TestRevocationCapRejectAndUnderCap(t *testing.T) {
	h, db, acct := testHandler(t)
	staff := staffCookie(t, db, acct, true)
	other := staffCookie(t, db, acct, true)

	orgID := insertOrg(t, db, "Reject Org")
	target := insertLicence(t, db, orgID)
	for range 3 {
		insertInstance(t, db, orgID, target)
	}
	for range 7 {
		o := insertOrg(t, db, "Filler")
		l := insertLicence(t, db, o)
		insertInstance(t, db, o, l)
	}

	rec := doReq(t, h, "POST", "/admin/licences/"+target+"/revoke", map[string]any{}, staff)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("revoke = %d", rec.Code)
	}
	var resp struct {
		PendingAction struct {
			ID string `json:"id"`
		} `json:"pending_action"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	rec = doReq(t, h, "POST", "/admin/pending-actions/"+resp.PendingAction.ID+"/reject",
		map[string]any{}, other)
	if rec.Code != http.StatusOK {
		t.Fatalf("reject = %d", rec.Code)
	}
	if licenceRevoked(t, db, target) {
		t.Fatal("licence revoked after rejection")
	}
	// Approving a rejected action is a conflict.
	if rec := doReq(t, h, "POST", "/admin/pending-actions/"+resp.PendingAction.ID+"/approve",
		map[string]any{}, other); rec.Code != http.StatusConflict {
		t.Fatalf("approve rejected = %d, want 409", rec.Code)
	}

	// Under the cap: 1 instance on a licence, 10-fleet → 10% < 20%.
	org2 := insertOrg(t, db, "Small Org")
	small := insertLicence(t, db, org2)
	insertInstance(t, db, org2, small)
	rec = doReq(t, h, "POST", "/admin/licences/"+small+"/revoke", map[string]any{}, staff)
	if rec.Code != http.StatusOK {
		t.Fatalf("under-cap revoke = %d: %s", rec.Code, rec.Body.String())
	}
	if !licenceRevoked(t, db, small) {
		t.Fatal("under-cap licence not revoked")
	}

	// The approval queue lists resolved + pending rows.
	rec = doReq(t, h, "GET", "/admin/pending-actions?status=", nil, staff)
	if rec.Code != http.StatusOK || !json.Valid(rec.Body.Bytes()) {
		t.Fatalf("list = %d", rec.Code)
	}
}
