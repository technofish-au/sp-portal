// Support-bundle upload + browse legs (docs/fakeportal.md, 09 §R8
// Delivery 2–4). POST /v1/support-bundles (SP-Ed25519) mints a one-time
// PUT slot; PUT /v1/bundle-uploads/{id} streams the archive through it —
// the slot URL is the credential, so the PUT carries no signature.
// Customers get a session-authed upload for the air-gapped path and a
// list endpoint that surfaces staff downloads back to them.
package releases

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/technofish-au/sp-portal/internal/accounts"
	"github.com/technofish-au/sp-portal/internal/audit"
	"github.com/technofish-au/sp-portal/internal/db/dbq"
	"github.com/technofish-au/sp-portal/internal/instauth"
	"github.com/technofish-au/sp-portal/internal/storage"
)

// bundleExts maps accepted upload content types to a file suffix.
var bundleExts = map[string]string{
	"application/gzip":         ".tar.gz",
	"application/x-gtar":       ".tar.gz",
	"application/x-tar":        ".tar",
	"application/octet-stream": ".bin",
}

// ActionSupportBundleExpired is the audit action a retention-sweep
// deletion records.
const ActionSupportBundleExpired = "support_bundle.expired"

// requestBundleUpload handles POST /v1/support-bundles (SP-Ed25519):
// body {name, size, case_ref?} → a pending support_bundles row plus its
// one-time PUT target. The slot expires with the bundle's TTL; an
// unused slot is swept like an expired upload.
func (s *service) requestBundleUpload(w http.ResponseWriter, r *http.Request) {
	inst, _ := instauth.InstanceFrom(r.Context())
	var in struct {
		Name    string `json:"name"`
		Size    int64  `json:"size"`
		CaseRef string `json:"case_ref,omitempty"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "request body is not valid JSON")
		return
	}
	if in.Size <= 0 {
		writeErr(w, http.StatusBadRequest, "bad_request", "size is required")
		return
	}
	if in.Size > s.opts.SupportBundleMaxBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "body_too_large",
			"bundle exceeds the upload limit")
		return
	}
	id := newID()
	expires := s.now().Add(s.opts.SupportBundleTTL)
	if err := s.q.InsertSupportBundle(r.Context(), dbq.InsertSupportBundleParams{
		ID:         id,
		OrgID:      inst.OrgID,
		InstanceID: sql.NullString{String: inst.ID, Valid: true},
		CaseRef:    sql.NullString{String: in.CaseRef, Valid: in.CaseRef != ""},
		Name:       filepath.Base(in.Name),
		ExpiresAt:  &expires,
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "bundle slot failed")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":         id,
		"upload_url": s.opts.PublicBaseURL + "/v1/bundle-uploads/" + id,
		"expires_at": expires,
	})
}

// receiveBundleUpload handles PUT /v1/bundle-uploads/{id}: the one-time
// credential is the URL itself — no instance signature. The slot must
// exist, still be pending (path = ”) and be unexpired; the streamed
// body lands under storage/support-bundles/<org>/<id><ext>.
func (s *service) receiveBundleUpload(w http.ResponseWriter, r *http.Request) {
	b, err := s.q.GetSupportBundle(r.Context(), chi.URLParam(r, "bundleID"))
	if err != nil || b.Path != "" {
		// Missing or already consumed — indistinguishable on purpose.
		writeErr(w, http.StatusNotFound, "not_found", "no such upload slot")
		return
	}
	if b.ExpiresAt != nil && b.ExpiresAt.Before(s.now()) {
		writeErr(w, http.StatusGone, "slot_expired", "upload slot has expired")
		return
	}
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	ext, ok := bundleExts[ct]
	// The appliance PUTs octet-stream (no real type info) — prefer the
	// declared name's suffix so the stored file reads as .tar.zst.
	if !ok || ct == "application/octet-stream" {
		if nameExt := filepath.Ext(b.Name); nameExt != "" {
			ext = nameExt
		}
	}
	if ext == "" {
		ext = ".bin"
	}
	size, ok := s.writeBody(w, r, b.OrgID, b.ID, ext)
	if !ok {
		return
	}
	relPath := filepath.Join(b.OrgID, b.ID+ext)
	if err := s.q.UpdateSupportBundleReceived(r.Context(), dbq.UpdateSupportBundleReceivedParams{
		Path: relPath, SizeBytes: size, UploadedAt: s.now(), ID: b.ID,
	}); err != nil {
		if dest, ok := s.storagePath(storage.SupportBundles, relPath); ok {
			_ = os.Remove(dest)
		}
		writeErr(w, http.StatusInternalServerError, "internal", "bundle record failed")
		return
	}
	if err := audit.Write(r.Context(), s.q, audit.Entry{
		OrgID: b.OrgID, Action: ActionSupportUploaded,
		TargetType: "support_bundle", TargetID: b.ID, IP: clientIP(r),
		Detail: map[string]any{"size_bytes": size, "instance_id": b.InstanceID.String},
	}); err != nil && s.log != nil {
		s.log.Warn("audit write failed",
			slog.String("action", ActionSupportUploaded), slog.String("error", err.Error()))
	}
	w.WriteHeader(http.StatusNoContent)
}

// writeBody streams r.Body to storage/support-bundles/<org>/<id><ext>
// under the upload cap. On failure it writes the error response and
// returns ok=false.
func (s *service) writeBody(w http.ResponseWriter, r *http.Request, orgID, id, ext string) (int64, bool) {
	relPath := filepath.Join(orgID, id+ext)
	dest, ok := s.storagePath(storage.SupportBundles, relPath)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "internal", "bundle path failed")
		return 0, false
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "bundle store failed")
		return 0, false
	}
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o640)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "bundle store failed")
		return 0, false
	}
	size, err := io.Copy(out, io.LimitReader(r.Body, s.opts.SupportBundleMaxBytes+1))
	cerr := out.Close()
	if err != nil || cerr != nil {
		_ = os.Remove(dest)
		writeErr(w, http.StatusInternalServerError, "internal", "bundle store failed")
		return 0, false
	}
	if size == 0 {
		_ = os.Remove(dest)
		writeErr(w, http.StatusBadRequest, "bad_request", "bundle body is empty")
		return 0, false
	}
	if size > s.opts.SupportBundleMaxBytes {
		_ = os.Remove(dest)
		writeErr(w, http.StatusRequestEntityTooLarge, "body_too_large",
			"bundle exceeds the upload limit")
		return 0, false
	}
	return size, true
}

// uploadCustomerBundle handles POST /v1/support-bundles/upload?org_id
// (customer session): the air-gapped path — the operator already holds
// the generated archive and drops it through their session. Streams the
// body directly; uploaded_by records the user.
func (s *service) uploadCustomerBundle(w http.ResponseWriter, r *http.Request) {
	sess, _ := accounts.SessionFrom(r.Context())
	orgID := r.URL.Query().Get("org_id")
	if orgID == "" {
		writeErr(w, http.StatusBadRequest, "bad_request", "org_id is required")
		return
	}
	if _, err := s.acct.RequireOrgRole(r.Context(), sess.User.ID, orgID,
		accounts.RoleOwner, accounts.RoleAdmin, accounts.RoleMember); err != nil {
		writeErr(w, http.StatusForbidden, "forbidden", "organisation membership required")
		return
	}
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	ext, ok := bundleExts[ct]
	if !ok {
		writeErr(w, http.StatusUnsupportedMediaType, "unsupported_media_type",
			"Content-Type must be application/gzip, application/x-tar or application/octet-stream")
		return
	}
	id := newID()
	size, ok := s.writeBody(w, r, orgID, id, ext)
	if !ok {
		return
	}
	expires := s.now().Add(s.opts.SupportBundleTTL)
	relPath := filepath.Join(orgID, id+ext)
	caseRef := r.URL.Query().Get("case_ref")
	if err := s.q.InsertSupportBundle(r.Context(), dbq.InsertSupportBundleParams{
		ID: id, OrgID: orgID,
		CaseRef:    sql.NullString{String: caseRef, Valid: caseRef != ""},
		Name:       filepath.Base(strings.TrimSpace(r.URL.Query().Get("name"))),
		Path:       relPath,
		SizeBytes:  size,
		UploadedBy: sql.NullString{String: sess.User.ID, Valid: true},
		ExpiresAt:  &expires,
	}); err != nil {
		if dest, ok := s.storagePath(storage.SupportBundles, relPath); ok {
			_ = os.Remove(dest)
		}
		writeErr(w, http.StatusInternalServerError, "internal", "bundle record failed")
		return
	}
	if err := audit.Write(r.Context(), s.q, audit.Entry{
		OrgID: orgID, ActorUserID: sess.User.ID,
		ActorEmail: sess.User.Email,
		Action:     ActionSupportUploaded,
		TargetType: "support_bundle", TargetID: id, IP: clientIP(r),
		Detail: map[string]any{"size_bytes": size, "via": "portal"},
	}); err != nil && s.log != nil {
		s.log.Warn("audit write failed",
			slog.String("action", ActionSupportUploaded), slog.String("error", err.Error()))
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": id, "size_bytes": size, "expires_at": expires,
	})
}

// --- staff access hooks (R5-5) -------------------------------------------

// bundleView is the staff/customer view of a support_bundles row. All
// the list queries share the row shape, so callers convert their row
// type to GetSupportBundleRow first.
func bundleView(b dbq.GetSupportBundleRow) map[string]any {
	v := map[string]any{
		"id":          b.ID,
		"org_id":      b.OrgID,
		"instance_id": b.InstanceID,
		"name":        b.Name,
		"pending":     b.Path == "",
		"size_bytes":  b.SizeBytes,
		"uploaded_by": b.UploadedBy,
		"uploaded_at": b.UploadedAt,
		"expires_at":  b.ExpiresAt,
	}
	if b.CaseRef.Valid {
		v["case_ref"] = b.CaseRef.String
	}
	return v
}

// listSupportBundles handles GET /v1/admin/support-bundles?org_id&limit&
// offset — the staff browse endpoint (” org lists all orgs).
func (s *service) listSupportBundles(w http.ResponseWriter, r *http.Request) {
	org := r.URL.Query().Get("org_id")
	limit := queryInt(r, "limit", 100)
	if limit < 1 || limit > 500 {
		limit = 100
	}
	offset := queryInt(r, "offset", 0)
	if offset < 0 {
		offset = 0
	}
	bundles, err := s.q.ListSupportBundles(r.Context(), dbq.ListSupportBundlesParams{
		Column1: org, OrgID: org,
		Limit: int32(limit), Offset: int32(offset),
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "bundle list failed")
		return
	}
	out := make([]map[string]any, 0, len(bundles))
	for _, b := range bundles {
		out = append(out, bundleView(dbq.GetSupportBundleRow(b)))
	}
	writeJSON(w, http.StatusOK, map[string]any{"bundles": out})
}

// listOrgSupportBundles handles GET /v1/support-bundles?org_id (customer
// session): the org's received bundles, each carrying its staff-download
// audit so the customer can see when support opened an archive.
func (s *service) listOrgSupportBundles(w http.ResponseWriter, r *http.Request) {
	sess, _ := accounts.SessionFrom(r.Context())
	orgID := r.URL.Query().Get("org_id")
	if orgID == "" {
		writeErr(w, http.StatusBadRequest, "bad_request", "org_id is required")
		return
	}
	if _, err := s.acct.RequireOrgRole(r.Context(), sess.User.ID, orgID,
		accounts.RoleOwner, accounts.RoleAdmin, accounts.RoleMember, accounts.RoleViewer); err != nil {
		writeErr(w, http.StatusForbidden, "forbidden", "organisation membership required")
		return
	}
	limit := queryInt(r, "limit", 100)
	if limit < 1 || limit > 500 {
		limit = 100
	}
	offset := queryInt(r, "offset", 0)
	if offset < 0 {
		offset = 0
	}
	bundles, err := s.q.ListOrgSupportBundles(r.Context(), dbq.ListOrgSupportBundlesParams{
		OrgID: orgID, Limit: int32(limit), Offset: int32(offset),
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "bundle list failed")
		return
	}
	out := make([]map[string]any, 0, len(bundles))
	for _, b := range bundles {
		v := bundleView(dbq.GetSupportBundleRow(b))
		delete(v, "pending")
		dls, err := s.q.ListSupportBundleDownloads(r.Context(), dbq.ListSupportBundleDownloadsParams{
			OrgID: sql.NullString{String: orgID, Valid: true}, TargetID: b.ID,
		})
		if err == nil {
			seen := make([]map[string]any, 0, len(dls))
			for _, d := range dls {
				seen = append(seen, map[string]any{
					"actor": d.ActorEmail, "at": d.CreatedAt,
				})
			}
			v["staff_downloads"] = seen
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"bundles": out})
}

// downloadSupportBundle handles GET /v1/admin/support-bundles/{id}/
// download: streams the stored archive to staff and audit-logs the
// access (support_bundle.downloaded) — bundle reads are always
// attributable, and the customer sees them via their bundle list.
func (s *service) downloadSupportBundle(w http.ResponseWriter, r *http.Request) {
	b, err := s.q.GetSupportBundle(r.Context(), chi.URLParam(r, "bundleID"))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, "not_found", "no such support bundle")
		} else {
			writeErr(w, http.StatusInternalServerError, "internal", "bundle lookup failed")
		}
		return
	}
	path, ok := s.storagePath(storage.SupportBundles, b.Path)
	if !ok || b.Path == "" {
		writeErr(w, http.StatusNotFound, "no_artifact", "bundle has no file on record")
		return
	}
	f, err := os.Open(path)
	if err != nil {
		writeErr(w, http.StatusNotFound, "no_artifact", "bundle file missing")
		return
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "bundle stat failed")
		return
	}
	// The audit carries the bundle's org_id so the customer's bundle list
	// can surface the access back to them (R8-3).
	entry := audit.Entry{
		OrgID: b.OrgID, Action: ActionSupportDownloaded,
		TargetType: "support_bundle", TargetID: b.ID, IP: clientIP(r),
		Detail: map[string]any{"size_bytes": b.SizeBytes},
	}
	if sess, ok := accounts.SessionFrom(r.Context()); ok {
		entry.ActorUserID = sess.User.ID
		entry.ActorEmail = sess.User.Email
	}
	if err := audit.Write(r.Context(), s.q, entry); err != nil && s.log != nil {
		s.log.Warn("audit write failed",
			slog.String("action", ActionSupportDownloaded), slog.String("error", err.Error()))
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition",
		fmt.Sprintf("attachment; filename=%q", filepath.Base(b.Path)))
	http.ServeContent(w, r, filepath.Base(b.Path), info.ModTime(), f)
}
