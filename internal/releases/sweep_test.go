package releases

// Sweep coverage: the retention job deletes expired bundles (files +
// rows, plus audit) and unclaimed slots, keeps live ones, and the
// shortened-window shape the spec verifies against.
//
// This file is package-internal because Deps.now is unexported — the
// HTTP-level bundle tests live in releases_test.

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/technofish-au/sp-portal/internal/storage"
	"github.com/technofish-au/sp-portal/internal/testutil"
)

func insertBundle(t *testing.T, db *sql.DB, orgID, path string, uploadedAt, expiresAt *time.Time) string {
	t.Helper()
	id := uuid.Must(uuid.NewV7()).String()
	_, err := db.Exec(
		`INSERT INTO support_bundles (id, org_id, name, path, size_bytes, uploaded_at, expires_at)
		 VALUES (?, ?, ?, ?, 10, ?, ?)`,
		id, orgID, id+".bin", path, uploadedAt, expiresAt)
	if err != nil {
		t.Fatalf("insert bundle: %v", err)
	}
	return id
}

func bundleExists(t *testing.T, db *sql.DB, id string) bool {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM support_bundles WHERE id=?`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

// TestBundleSweepDeletesExpired: an expired uploaded bundle loses its
// stored file and its row, with a support_bundle.expired audit entry.
func TestBundleSweepDeletesExpired(t *testing.T) {
	db := testutil.MariaDB(t)
	root, err := storage.Ensure(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	orgID := "org-sweep-1"
	if _, err := db.Exec(`INSERT INTO organisations (id, name, slug) VALUES (?, 'Sweep Org', ?)`,
		orgID, orgID); err != nil {
		t.Fatalf("insert org: %v", err)
	}

	now := time.Now().UTC()
	past := now.Add(-time.Hour)
	future := now.Add(24 * time.Hour)

	expiredFile := filepath.Join(root, storage.SupportBundles, orgID, "expired.bin")
	if err := os.MkdirAll(filepath.Dir(expiredFile), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(expiredFile, []byte("old bundle"), 0o640); err != nil {
		t.Fatal(err)
	}
	expiredID := insertBundle(t, db, orgID, filepath.Join(orgID, "expired.bin"), &past, &past)
	// A never-claimed slot (path='') also expires.
	staleID := insertBundle(t, db, orgID, "", &past, &past)
	// Live bundle + a live slot: kept.
	liveFile := filepath.Join(root, storage.SupportBundles, orgID, "live.bin")
	if err := os.WriteFile(liveFile, []byte("live"), 0o640); err != nil {
		t.Fatal(err)
	}
	liveID := insertBundle(t, db, orgID, filepath.Join(orgID, "live.bin"), &now, &future)
	liveSlot := insertBundle(t, db, orgID, "", &now, &future)

	d := Deps{DB: db, StorageRoot: root, now: func() time.Time { return now }}
	if err := d.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}

	if bundleExists(t, db, expiredID) {
		t.Error("expired bundle row survived")
	}
	if _, err := os.Stat(expiredFile); !os.IsNotExist(err) {
		t.Errorf("expired bundle file survived: %v", err)
	}
	if bundleExists(t, db, staleID) {
		t.Error("stale slot row survived")
	}
	if !bundleExists(t, db, liveID) {
		t.Error("live bundle row deleted")
	}
	if _, err := os.Stat(liveFile); err != nil {
		t.Errorf("live bundle file deleted: %v", err)
	}
	if !bundleExists(t, db, liveSlot) {
		t.Error("live slot row deleted")
	}

	var auditN int
	if err := db.QueryRow(
		`SELECT count(*) FROM audit_log WHERE action='support_bundle.expired' AND org_id=?`,
		orgID).Scan(&auditN); err != nil {
		t.Fatal(err)
	}
	if auditN != 2 {
		t.Errorf("expired audits = %d, want 2", auditN)
	}
}
