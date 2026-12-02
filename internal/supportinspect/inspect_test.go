package supportinspect_test

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/klauspost/compress/zstd"

	"github.com/technofish-au/sp-portal/internal/supportinspect"
)

// devRecipient is the public half of the sp-platform dev support key
// (DevSupportKID) — the identity under test is DevIdentity's private half.
const devRecipient = "age1tfplqyjedrxdq9wa4053zxqc3gpcsdmn8g7jclvq3utcf837pycqgfau8n"

// buildBundle assembles tar → zstd → age(dev recipient), digesting every
// file into a manifest.json front entry — the producer's shape.
func buildBundle(t *testing.T, extra map[string][]byte, manifest *supportinspect.Manifest) []byte {
	t.Helper()
	if manifest == nil {
		manifest = &supportinspect.Manifest{
			Schema:       1,
			GeneratedAt:  time.Now().UTC(),
			Instance:     "inst-fixture",
			RecipientKID: "support-dev-1",
			Versions:     map[string]any{"sp-server": "0.9.0"},
		}
	}
	for p, data := range extra {
		sum := sha256.Sum256(data)
		manifest.Files = append(manifest.Files, supportinspect.FileEntry{
			Path: p, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:]),
		})
	}
	rawManifest, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"manifest.json": rawManifest}
	for p, d := range extra {
		files[p] = d
	}

	var buf bytes.Buffer
	rcpt, err := age.ParseX25519Recipient(devRecipient)
	if err != nil {
		t.Fatal(err)
	}
	aw, err := age.Encrypt(&buf, rcpt)
	if err != nil {
		t.Fatal(err)
	}
	zw, err := zstd.NewWriter(aw)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	for p, data := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name: p, Mode: 0o640, Size: int64(len(data)), Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	zw.Close()
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func devIDs(t *testing.T) []age.Identity {
	t.Helper()
	ids, err := supportinspect.LoadIdentities("", true)
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

func flagsOf(rep *supportinspect.Report, code string) []supportinspect.Flag {
	var out []supportinspect.Flag
	for _, f := range rep.Flags {
		if f.Code == code {
			out = append(out, f)
		}
	}
	return out
}

// TestInspectCleanBundle: a well-formed bundle validates with no error
// flags.
func TestInspectCleanBundle(t *testing.T) {
	bundle := buildBundle(t, map[string][]byte{
		"server/config.json":       []byte(`{"ok":true}`),
		"system/ntp.txt":           []byte("System offset     : 0.00421 seconds\nLeap status: Normal\n"),
		"db/timescale_jobs.json":   []byte(`[{"job_id":1,"application_name":"Telemetry Job [User-Defined]","job_status":"Scheduled","last_run_status":"Success","consecutive_failures":0}]`),
		"estate/job_failures.json": []byte(`[]`),
	}, nil)
	rep, err := supportinspect.Inspect(bytes.NewReader(bundle), devIDs(t))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Manifest == nil || rep.Manifest.Instance != "inst-fixture" {
		t.Fatalf("manifest: %+v", rep.Manifest)
	}
	if rep.Errors() {
		t.Fatalf("clean bundle has error flags: %+v", rep.Flags)
	}
	if len(flagsOf(rep, "clock_skew")) != 0 {
		t.Fatalf("small offset flagged: %+v", rep.Flags)
	}
}

// TestInspectFlagsBrokenCagg — the spec's acceptance case: a failed
// continuous-aggregate refresh job is flagged as an error.
func TestInspectFlagsBrokenCagg(t *testing.T) {
	bundle := buildBundle(t, map[string][]byte{
		"db/timescale_jobs.json": []byte(`[
		  {"job_id":1002,"application_name":"Refresh Continuous Aggregate Policy [1002]",
		   "proc_name":"policy_refresh_continuous_aggregate","job_status":"Scheduled",
		   "last_run_status":"Failed","consecutive_failures":7,"total_failures":7,
		   "last_runtime_errors":"job failed: permission denied for relation"}
		]`),
	}, nil)
	rep, err := supportinspect.Inspect(bytes.NewReader(bundle), devIDs(t))
	if err != nil {
		t.Fatal(err)
	}
	flags := flagsOf(rep, "job_failing")
	if len(flags) == 0 || flags[0].Severity != "error" {
		t.Fatalf("expected job_failing error, got %+v", rep.Flags)
	}
	if !bytes.Contains([]byte(flags[0].Message), []byte("continuous-aggregate")) {
		t.Fatalf("not labelled cagg: %s", flags[0].Message)
	}
	if !rep.Errors() {
		t.Fatal("Errors() false with an error flag")
	}
}

// TestInspectFlagsClockSkew — the spec's acceptance case: a 10-minute
// clock offset is flagged as an error.
func TestInspectFlagsClockSkew(t *testing.T) {
	bundle := buildBundle(t, map[string][]byte{
		"system/ntp.txt": []byte(`Reference ID    : 0A141B3C (ntp.technofish.int)
Stratum         : 3
System time     : 0.00123 seconds slow of NTP time
System offset   : 601.723 seconds
Leap status     : Normal
`),
	}, nil)
	rep, err := supportinspect.Inspect(bytes.NewReader(bundle), devIDs(t))
	if err != nil {
		t.Fatal(err)
	}
	flags := flagsOf(rep, "clock_skew")
	if len(flags) == 0 || flags[0].Severity != "error" {
		t.Fatalf("expected clock_skew error, got %+v", rep.Flags)
	}
}

// TestInspectManifestMismatch: a file whose digest doesn't match the
// manifest is an error; an unlisted extra file is a warning.
func TestInspectManifestMismatch(t *testing.T) {
	// Digest lies on purpose.
	bundle := buildBundle(t, map[string][]byte{
		"server/config.json": []byte(`{"tampered":true}`),
	}, &supportinspect.Manifest{
		Schema: 1, GeneratedAt: time.Now().UTC(), Instance: "inst-x",
		RecipientKID: "support-dev-1",
		Files: []supportinspect.FileEntry{
			{Path: "server/config.json", Size: 17, SHA256: "deadbeef"},
		},
	})
	rep, err := supportinspect.Inspect(bytes.NewReader(bundle), devIDs(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(flagsOf(rep, "digest_mismatch")) == 0 {
		t.Fatalf("expected digest_mismatch, got %+v", rep.Flags)
	}
}

// TestInspectNoManifest: a bundle without manifest.json is an error.
func TestInspectNoManifest(t *testing.T) {
	var buf bytes.Buffer
	rcpt, _ := age.ParseX25519Recipient(devRecipient)
	aw, _ := age.Encrypt(&buf, rcpt)
	zw, _ := zstd.NewWriter(aw)
	tw := tar.NewWriter(zw)
	data := []byte("hello")
	_ = tw.WriteHeader(&tar.Header{Name: "x.txt", Mode: 0o640, Size: int64(len(data)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(data)
	_ = tw.Close()
	zw.Close()
	_ = aw.Close()

	rep, err := supportinspect.Inspect(&buf, devIDs(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(flagsOf(rep, "no_manifest")) == 0 {
		t.Fatalf("expected no_manifest, got %+v", rep.Flags)
	}
}

// TestInspectWrongKey: decryption with the wrong identity fails cleanly.
func TestInspectWrongKey(t *testing.T) {
	bundle := buildBundle(t, map[string][]byte{}, nil)
	wrong, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := supportinspect.Inspect(bytes.NewReader(bundle), []age.Identity{wrong}); err == nil {
		t.Fatal("expected decrypt failure with wrong key")
	}
}
