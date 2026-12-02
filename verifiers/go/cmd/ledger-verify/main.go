// Command ledger-verify checks a ledger bundle against docs/spec/ledger-v1.md.
//
//	ledger-verify [flags] BUNDLE
//
// It prints the report and exits with 0 for VALID and VALID_WITH_NOTES, 1
// for FAILED (or not anchored with -require-anchor), and 2 for a malformed
// bundle or input.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/WiktorB2004/sqlalchemy-audit-trail/verifiers/go/ledger"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ledger-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var keys, keyFiles, checkpoints multi
	fs.Var(&keys, "key", "a trusted verifier key, `name+hash+base64`; repeatable")
	fs.Var(&keyFiles, "keys", "a `file` of trusted verifier keys, one per line; repeatable")
	fs.Var(&checkpoints, "checkpoint", "a `file` holding a trusted ledger checkpoint note; repeatable")
	history := fs.String("key-history", "", "a JSON `file` with the key history")
	manifest := fs.String("manifest-sha256", "", "the SHA-256 of manifest.note, as 64 hex digits")
	require := fs.Bool("require-signatures", false, "every checkpoint used must be signed")
	requireAnchor := fs.Bool("require-anchor", false, "exit with 1 when no trusted checkpoint matched")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: ledger-verify [flags] BUNDLE")
		fs.PrintDefaults()
	}
	// Flags may come before or after the bundle.
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(positional) != 1 {
		fs.Usage()
		return 2
	}
	opt, err := options(keys, keyFiles, checkpoints, *history)
	if err != nil {
		fmt.Fprintln(stderr, "ledger-verify:", err)
		return 2
	}
	opt.RequireSignatures = *require
	opt.ManifestSHA256 = *manifest
	data, err := os.ReadFile(positional[0])
	if err != nil {
		fmt.Fprintln(stderr, "ledger-verify:", err)
		return 2
	}
	rep, err := ledger.Verify(data, opt)
	if err != nil {
		fmt.Fprintln(stderr, "ledger-verify:", err)
		return 2
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		printReport(stdout, rep)
	}
	if rep.Status == "FAILED" || (*requireAnchor && rep.Anchor != "ANCHORED") {
		return 1
	}
	return 0
}

func options(keys, keyFiles, checkpoints multi, history string) (ledger.Options, error) {
	opt := ledger.Options{Keys: ledger.Keys{}}
	texts := append([]string{}, keys...)
	for _, path := range keyFiles {
		data, err := os.ReadFile(path)
		if err != nil {
			return opt, err
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				texts = append(texts, line)
			}
		}
	}
	for _, text := range texts {
		k, err := ledger.ParseVerifierKey(text)
		if err != nil {
			return opt, fmt.Errorf("verifier key %q: %w", text, err)
		}
		opt.Keys[k.ID] = k
	}
	// As the Python CLI: the trusted keys are always given, so a restore's
	// unsigned checkpoint fails rather than being noted.
	if len(opt.Keys) == 0 {
		return opt, fmt.Errorf("no trusted verifier key: pass -key or -keys")
	}
	for _, path := range checkpoints {
		data, err := os.ReadFile(path)
		if err != nil {
			return opt, err
		}
		opt.Checkpoints = append(opt.Checkpoints, string(data))
	}
	if history != "" {
		data, err := os.ReadFile(history)
		if err != nil {
			return opt, err
		}
		v, err := ledger.ParseJSON(data)
		if err != nil {
			return opt, fmt.Errorf("key history: %w", err)
		}
		if opt.History, err = ledger.ParseHistory(v); err != nil {
			return opt, fmt.Errorf("key history: %w", err)
		}
	}
	return opt, nil
}

func printReport(w io.Writer, rep *ledger.Report) {
	fmt.Fprintf(w, "%s, %s, verified to %d\n", rep.Status, rep.Anchor, rep.VerifiedTo)
	show := func(label string, fs []ledger.Finding) {
		for _, f := range fs {
			fmt.Fprintf(w, "%s %s", label, f.Kind)
			if f.Seq != nil {
				fmt.Fprintf(w, " seq=%d", *f.Seq)
			}
			if f.EntryID != "" {
				fmt.Fprintf(w, " entry_id=%s", f.EntryID)
			}
			if f.Group != nil {
				fmt.Fprintf(w, " group=%s", *f.Group)
			}
			if f.Count != nil {
				fmt.Fprintf(w, " count=%d", *f.Count)
			}
			fmt.Fprintf(w, ": %s\n", f.Detail)
		}
	}
	show("failure", rep.Failures)
	show("note", rep.Notes)
}
