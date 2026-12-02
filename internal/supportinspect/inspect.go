// Package supportinspect opens sp-support-*.tar.zst.age diagnostics
// bundles: age-decrypt, manifest validation and a triage summary that
// flags the failure shapes support actually hunts for (09 §R8 —
// sp-support-inspect). The binary is cmd/sp-support-inspect.
package supportinspect

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/klauspost/compress/zstd"
)

// DevIdentity is the sp-platform development support recipient's private
// key (DevSupportKID "support-dev-1"), duplicated from
// internal/supportbundle/supportkey.go — it is intentionally not a
// secret so dev/test bundles can be opened here. Production bundles need
// the real key passed via --identity.
const DevIdentity = "AGE-SECRET-KEY-17LR273YNF5QQLJCRXXCJY25ZVTJ4YQSL83M9UU6AAMJUA78VP0JQCYG435"

// Flag is a single triage finding.
type Flag struct {
	Severity string `json:"severity"` // "error" | "warn" | "info"
	Code     string `json:"code"`
	Message  string `json:"message"`
}

// FileEntry is one manifest.json entry (mirrors the producer schema —
// redeclared here because the producer package is repo-internal).
type FileEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest mirrors the producer's manifest.json shape.
type Manifest struct {
	Schema       int            `json:"schema"`
	GeneratedAt  time.Time      `json:"generated_at"`
	Instance     string         `json:"instance"`
	LicenceID    string         `json:"licence_id,omitempty"`
	Versions     map[string]any `json:"versions"`
	RecipientKID string         `json:"recipient_kid"`
	Files        []FileEntry    `json:"files"`
	Warnings     []string       `json:"warnings,omitempty"`
}

// Report is the inspect result: manifest metadata, validation failures
// and triage flags.
type Report struct {
	Manifest *Manifest `json:"manifest,omitempty"`
	Flags    []Flag    `json:"flags"`
	Files    int       `json:"files"`
	Bytes    int64     `json:"bytes"`
}

func (r *Report) flag(sev, code, msg string) {
	r.Flags = append(r.Flags, Flag{Severity: sev, Code: code, Message: msg})
}

// Errors reports whether any flag is severity "error" (CLI exit 1).
func (r *Report) Errors() bool {
	for _, f := range r.Flags {
		if f.Severity == "error" {
			return true
		}
	}
	return false
}

// Inspect decrypts, decompresses and triages a support bundle read from
// enc. identities are the private keys to try (age "AGE-SECRET-KEY-*"
// lines).
func Inspect(enc io.Reader, identities []age.Identity) (*Report, error) {
	if len(identities) == 0 {
		return nil, fmt.Errorf("no identity — pass --identity or --dev")
	}
	ar, err := age.Decrypt(enc, identities...)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}
	zr, err := zstd.NewReader(ar)
	if err != nil {
		return nil, fmt.Errorf("zstd: %w", err)
	}
	defer zr.Close()

	files := map[string][]byte{}
	tr := tar.NewReader(zr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return nil, fmt.Errorf("tar %s: %w", hdr.Name, err)
		}
		files[hdr.Name] = data
	}

	rep := &Report{Files: len(files)}
	for _, d := range files {
		rep.Bytes += int64(len(d))
	}
	if len(files) == 0 {
		rep.flag("error", "empty", "bundle contains no files")
		return rep, nil
	}

	var m Manifest
	raw, ok := files["manifest.json"]
	if !ok {
		rep.flag("error", "no_manifest", "manifest.json is missing")
		return rep, nil
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		rep.flag("error", "bad_manifest", fmt.Sprintf("manifest.json is not valid: %v", err))
		return rep, nil
	}
	rep.Manifest = &m
	if m.Schema != 1 {
		rep.flag("warn", "schema", fmt.Sprintf("manifest schema %d (expected 1)", m.Schema))
	}

	// Manifest ↔ archive consistency: every listed file is present with a
	// matching digest; extra files not listed are flagged too.
	listed := map[string]bool{}
	for _, fe := range m.Files {
		listed[fe.Path] = true
		data, ok := files[fe.Path]
		if !ok {
			rep.flag("error", "missing_file", fmt.Sprintf("%s: listed in manifest, absent from archive", fe.Path))
			continue
		}
		sum := sha256.Sum256(data)
		if fe.SHA256 != "" && hex.EncodeToString(sum[:]) != fe.SHA256 {
			rep.flag("error", "digest_mismatch", fmt.Sprintf("%s: sha256 does not match manifest", fe.Path))
		}
		if fe.Size != 0 && fe.Size != int64(len(data)) {
			rep.flag("warn", "size_mismatch",
				fmt.Sprintf("%s: %d bytes, manifest says %d", fe.Path, len(data), fe.Size))
		}
	}
	for p := range files {
		if !listed[p] {
			rep.flag("warn", "unlisted_file", fmt.Sprintf("%s: in archive but not in manifest", p))
		}
	}
	for _, w := range m.Warnings {
		rep.flag("warn", "collection_warning", w)
	}

	triage(rep, files)
	return rep, nil
}

// triage scans the decoded files for the failure shapes support hunts
// for first: dead timescaledb jobs, clock skew, job-failure pileups and
// machines that never checked in.
func triage(rep *Report, files map[string][]byte) {
	triageJobs(rep, files)
	triageClock(rep, files)
	triageEstate(rep, files)
}

// jobRow is a row of db/timescale_jobs.json or db/timescale_job_stats.json
// (timescaledb_information.jobs / job_stats — the union of both shapes).
type jobRow struct {
	JobID               int    `json:"job_id"`
	ApplicationName     string `json:"application_name"`
	JobType             string `json:"job_type"`
	ProcName            string `json:"proc_name"`
	ScheduleInterval    string `json:"schedule_interval"`
	LastRunStatus       string `json:"last_run_status"`
	LastRunSuccessful   bool   `json:"last_run_successful"`
	ConsecutiveFailures int    `json:"consecutive_failures"`
	TotalFailures       int    `json:"total_failures"`
	RuntimeErrors       string `json:"last_runtime_errors"`
	HypertableName      string `json:"hypertable_name"`
	JobStatus           string `json:"job_status"`
}

// triageJobs flags timescaledb jobs that are failing — the classic
// support case is a continuous-aggregate refresh that has stopped.
func triageJobs(rep *Report, files map[string][]byte) {
	for _, path := range []string{"db/timescale_jobs.json", "db/timescale_job_stats.json"} {
		raw, ok := files[path]
		if !ok {
			continue
		}
		var rows []jobRow
		if err := json.Unmarshal(raw, &rows); err != nil {
			rep.flag("warn", "jobs_unparseable", fmt.Sprintf("%s is not valid JSON", path))
			continue
		}
		for _, j := range rows {
			isCagg := strings.Contains(strings.ToLower(j.ApplicationName), "continuous aggregate") ||
				strings.Contains(strings.ToLower(j.ProcName), "cagg") ||
				strings.Contains(strings.ToLower(j.ApplicationName), "refresh")
			failing := strings.EqualFold(j.LastRunStatus, "Failed") ||
				strings.EqualFold(j.JobStatus, "Failed") ||
				j.ConsecutiveFailures > 0 ||
				(!j.LastRunSuccessful && strings.EqualFold(j.JobStatus, ""))
			if !failing {
				continue
			}
			kind := "timescaledb job"
			if isCagg {
				kind = "continuous-aggregate refresh"
			}
			msg := fmt.Sprintf("%s #%d (%s) is failing — status %q, %d consecutive failures",
				kind, j.JobID, firstNonEmpty(j.ApplicationName, j.ProcName),
				firstNonEmpty(j.LastRunStatus, j.JobStatus), j.ConsecutiveFailures)
			if j.RuntimeErrors != "" {
				msg += "; last error: " + truncate(j.RuntimeErrors, 120)
			}
			rep.flag("error", "job_failing", msg)
		}
	}
}

// triageClock flags skew between the appliance clock and true time —
// licence checks and TLS both break past a few minutes of drift. Parses
// chronyc "System offset : X seconds" / timedatectl "Offset=X" lines out
// of system/ntp.txt.
func triageClock(rep *Report, files map[string][]byte) {
	raw, ok := files["system/ntp.txt"]
	if !ok {
		return
	}
	var offsetSecs float64
	var found bool
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		for _, m := range [][2]string{
			{"System offset", ":"}, // chronyc tracking
			{"Offset", "="},        // timedatectl show-timesync
		} {
			if !strings.Contains(line, m[0]) || !strings.Contains(line, m[1]) {
				continue
			}
			val := strings.TrimSpace(strings.SplitN(line, m[1], 2)[1])
			val = strings.TrimSuffix(val, " seconds")
			var v float64
			if _, err := fmt.Sscanf(val, "%f", &v); err == nil {
				offsetSecs, found = v, true
			}
		}
	}
	if !found {
		return
	}
	abs := offsetSecs
	if abs < 0 {
		abs = -abs
	}
	switch {
	case abs >= 300:
		rep.flag("error", "clock_skew",
			fmt.Sprintf("system clock is off by %.0fs (%.1f min) — licence checks and TLS will fail", offsetSecs, offsetSecs/60))
	case abs >= 60:
		rep.flag("warn", "clock_skew",
			fmt.Sprintf("system clock is off by %.0fs", offsetSecs))
	}
}

// triageEstate flags job-failure pileups and silent machines from the
// estate aggregates.
func triageEstate(rep *Report, files map[string][]byte) {
	if raw, ok := files["estate/job_failures.json"]; ok {
		var rows []struct {
			Kind  string `json:"kind"`
			State string `json:"state"`
			Jobs  int    `json:"jobs"`
		}
		if err := json.Unmarshal(raw, &rows); err == nil {
			for _, row := range rows {
				if row.State == "failed" || row.State == "dead" {
					rep.flag("warn", "estate_job_failures",
						fmt.Sprintf("%d %s jobs in state %q", row.Jobs, row.Kind, row.State))
				}
			}
		}
	}
	if raw, ok := files["estate/checkin_lateness.json"]; ok {
		var rows []struct {
			Bucket string `json:"bucket"`
			Count  int    `json:"count"`
		}
		if err := json.Unmarshal(raw, &rows); err == nil {
			for _, row := range rows {
				if strings.Contains(row.Bucket, "offline") || strings.Contains(row.Bucket, "late") {
					rep.flag("info", "machines_late",
						fmt.Sprintf("%d machines in check-in bucket %q", row.Count, row.Bucket))
				}
			}
		}
	}
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// LoadIdentities parses an age identity file (lines of AGE-SECRET-KEY-*,
// # comments and blanks ignored). useDev adds the compiled-in dev
// identity so dev/test bundles open without a key file.
func LoadIdentities(path string, useDev bool) ([]age.Identity, error) {
	var out []age.Identity
	if useDev {
		id, err := age.ParseX25519Identity(DevIdentity)
		if err != nil {
			return nil, fmt.Errorf("dev identity: %w", err)
		}
		out = append(out, id)
	}
	if path != "" {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("identity file: %w", err)
		}
		defer func() { _ = f.Close() }()
		ids, err := age.ParseIdentities(f)
		if err != nil {
			return nil, fmt.Errorf("identity file: %w", err)
		}
		out = append(out, ids...)
	}
	return out, nil
}
