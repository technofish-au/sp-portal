// Retention sweep (09 §R8): support bundles are support-visit data, not
// archives — uploaded archives and unclaimed upload slots are deleted at
// expires_at. The sweep is a self-rescheduling job (same shape as
// billing.suspend_sweep): each run deletes what is due and enqueues its
// successor on a truncated-interval dedupe key.
package releases

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/technofish-au/sp-portal/internal/audit"
	"github.com/technofish-au/sp-portal/internal/db/dbq"
	"github.com/technofish-au/sp-portal/internal/jobs"
	"github.com/technofish-au/sp-portal/internal/storage"
)

// KindBundleSweep is the self-rescheduling job kind that deletes expired
// support bundles and unclaimed upload slots.
const KindBundleSweep = "releases.bundle_sweep"

// bundleSweepBatch caps a single sweep run; the next run picks up any
// remainder.
const bundleSweepBatch = 200

// Deps is the worker-side dependency bundle for the releases domain —
// separate from service because the sweep runs without HTTP request
// state (storage + clock are all it needs).
type Deps struct {
	DB            *sql.DB
	Queue         *jobs.Queue
	Log           *slog.Logger
	StorageRoot   string
	SweepInterval time.Duration

	now func() time.Time
}

func (d Deps) clock() time.Time {
	if d.now != nil {
		return d.now()
	}
	return time.Now().UTC()
}

func (d Deps) queries() *dbq.Queries { return dbq.New(d.DB) }

// BundleSweepHandler returns the sweep job handler. Each run deletes
// every expired bundle (file + row, plus an audit row per deletion) then
// reschedules itself one interval out; a chain that dies is re-seeded at
// worker start by SeedBundleSweep.
func (d Deps) BundleSweepHandler() jobs.Handler {
	return func(ctx context.Context, _ jobs.Job) error {
		if err := d.sweep(ctx); err != nil {
			return err
		}
		return d.scheduleNextSweep(ctx)
	}
}

// scheduleNextSweep enqueues the following run. The dedupe key is the
// truncated run time so duplicate chains converge onto one job per
// interval bucket.
func (d Deps) scheduleNextSweep(ctx context.Context) error {
	if d.Queue == nil || d.SweepInterval <= 0 {
		return nil
	}
	runAt := d.clock().Add(d.SweepInterval).Truncate(d.SweepInterval)
	_, err := d.Queue.Enqueue(ctx, KindBundleSweep, map[string]any{},
		jobs.WithRunAt(runAt),
		jobs.WithDedupeKey(fmt.Sprintf("%s:%d", KindBundleSweep, runAt.Unix())))
	return err
}

// SeedBundleSweep enqueues the first sweep job when none is pending or
// running; called once at worker startup.
func (d Deps) SeedBundleSweep(ctx context.Context) error {
	if d.Queue == nil {
		return nil
	}
	n, err := d.queries().CountRunnableJobsByKind(ctx, KindBundleSweep)
	if err != nil {
		return fmt.Errorf("releases: sweep seed: %w", err)
	}
	if n > 0 {
		return nil
	}
	return d.scheduleNextSweep(ctx)
}

// sweep deletes every support bundle past expires_at — uploaded
// archives lose their stored file and unclaimed slots lose their row.
// Each deletion records an audit entry so the expiry is attributable.
func (d Deps) sweep(ctx context.Context) error {
	q := d.queries()
	now := d.clock()
	expired, err := q.ListExpiredSupportBundles(ctx, dbq.ListExpiredSupportBundlesParams{
		ExpiresAt: &now, Limit: bundleSweepBatch,
	})
	if err != nil {
		return fmt.Errorf("releases: sweep list: %w", err)
	}
	var deleted int
	for _, b := range expired {
		if err := ctx.Err(); err != nil {
			return err
		}
		if b.Path != "" {
			if path, ok := storageJoin(d.StorageRoot, storage.SupportBundles, b.Path); ok {
				if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
					if d.Log != nil {
						d.Log.Warn("bundle sweep: file remove failed",
							slog.String("bundle_id", b.ID), slog.String("error", err.Error()))
					}
					continue // leave the row — retry next run
				}
				// Drop the empty org dir too (ignore non-empty/error).
				_ = os.Remove(filepath.Dir(path))
			}
		}
		if err := q.DeleteSupportBundle(ctx, b.ID); err != nil {
			if d.Log != nil {
				d.Log.Warn("bundle sweep: row delete failed",
					slog.String("bundle_id", b.ID), slog.String("error", err.Error()))
			}
			continue
		}
		if err := audit.Write(ctx, q, audit.Entry{
			OrgID: b.OrgID, Action: ActionSupportBundleExpired,
			TargetType: "support_bundle", TargetID: b.ID,
			Detail: map[string]any{
				"size_bytes": b.SizeBytes, "pending": b.Path == "",
				"expired_at": b.ExpiresAt, "sweep": true,
			},
		}); err != nil && d.Log != nil {
			d.Log.Warn("bundle sweep: audit write failed",
				slog.String("bundle_id", b.ID), slog.String("error", err.Error()))
		}
		deleted++
	}
	if deleted > 0 && d.Log != nil {
		d.Log.Info("bundle sweep deleted expired support bundles",
			slog.Int("count", deleted))
	}
	return nil
}
