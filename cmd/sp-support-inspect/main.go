// Command sp-support-inspect opens an encrypted support bundle and
// prints a triage summary: manifest validation, then the failure shapes
// support hunts for first (dead timescaledb jobs, clock skew, estate
// job failures). Exit 1 when any finding is an error.
//
//	sp-support-inspect [--identity KEYFILE] [--dev] [--json] BUNDLE.age
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/technofish-au/sp-portal/internal/supportinspect"
)

func main() {
	fs := flag.NewFlagSet("sp-support-inspect", flag.ContinueOnError)
	identityFile := fs.String("identity", "", "age identity file holding the support private key")
	dev := fs.Bool("dev", false, "use the compiled-in dev support identity (dev/test bundles only)")
	asJSON := fs.Bool("json", false, "emit the full report as JSON")
	if err := fs.Parse(os.Args[1:]); err != nil || fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: sp-support-inspect [--identity KEYFILE] [--dev] [--json] BUNDLE.tar.zst.age")
		os.Exit(2)
	}

	ids, err := supportinspect.LoadIdentities(*identityFile, *dev)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sp-support-inspect: %v\n", err)
		os.Exit(2)
	}
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "sp-support-inspect: %v\n", err)
		os.Exit(2)
	}
	defer func() { _ = f.Close() }()

	rep, err := supportinspect.Inspect(f, ids)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sp-support-inspect: %v\n", err)
		os.Exit(2)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		printReport(rep)
	}
	if rep.Errors() {
		os.Exit(1)
	}
}

func printReport(rep *supportinspect.Report) {
	if rep.Manifest != nil {
		m := rep.Manifest
		fmt.Printf("instance:  %s\n", m.Instance)
		if m.LicenceID != "" {
			fmt.Printf("licence:   %s\n", m.LicenceID)
		}
		fmt.Printf("generated: %s\n", m.GeneratedAt.Format("2006-01-02 15:04:05Z07:00"))
		fmt.Printf("recipient: %s\n", m.RecipientKID)
		if v, ok := m.Versions["sp-server"]; ok {
			fmt.Printf("sp-server: %v\n", v)
		}
	}
	fmt.Printf("files:     %d (%d bytes)\n", rep.Files, rep.Bytes)
	if len(rep.Flags) == 0 {
		fmt.Println("\nno findings — bundle looks clean")
		return
	}
	fmt.Println("\nfindings:")
	for _, fl := range rep.Flags {
		fmt.Printf("  [%-5s] %s: %s\n", fl.Severity, fl.Code, fl.Message)
	}
}
