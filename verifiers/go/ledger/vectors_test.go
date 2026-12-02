package ledger

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const vectorDir = "../../../docs/spec/vectors"

type ledgerVector struct {
	Description string `json:"description"`
	Bundle      string `json:"bundle"`
	Options     struct {
		Keys              []string        `json:"keys"`
		Checkpoints       []string        `json:"checkpoints"`
		KeyHistory        json.RawMessage `json:"key_history"`
		RequireSignatures bool            `json:"require_signatures"`
		ManifestSHA256    *string         `json:"manifest_sha256"`
	} `json:"options"`
	Expected struct {
		Malformed  bool                     `json:"malformed"`
		Status     string                   `json:"status"`
		Anchor     string                   `json:"anchor"`
		VerifiedTo int64                    `json:"verified_to"`
		Failures   []map[string]interface{} `json:"failures"`
		Notes      []map[string]interface{} `json:"notes"`
	} `json:"expected"`
}

// findingText writes a finding as its kind and its fields that are not null.
func findingText(m map[string]interface{}) string {
	var keys []string
	for k := range m {
		if k != "detail" && m[k] != nil {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%v", k, m[k]))
	}
	return strings.Join(parts, " ")
}

func findingsText(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		raw, _ := json.Marshal(f)
		var m map[string]interface{}
		_ = json.Unmarshal(raw, &m)
		out = append(out, findingText(m))
	}
	sort.Strings(out)
	return out
}

func expectedText(ms []map[string]interface{}) []string {
	var out []string
	for _, m := range ms {
		out = append(out, findingText(m))
	}
	sort.Strings(out)
	return out
}

func optionsOf(t *testing.T, vec *ledgerVector) Options {
	opt := Options{Keys: Keys{}, Checkpoints: vec.Options.Checkpoints, RequireSignatures: vec.Options.RequireSignatures}
	for _, k := range vec.Options.Keys {
		key, err := ParseVerifierKey(k)
		if err != nil {
			t.Fatalf("key %q: %v", k, err)
		}
		opt.Keys[key.ID] = key
	}
	if len(vec.Options.KeyHistory) > 0 {
		hv, err := ParseJSON(vec.Options.KeyHistory)
		if err != nil {
			t.Fatal(err)
		}
		h, err := ParseHistory(hv)
		if err != nil {
			t.Fatal(err)
		}
		opt.History = h
	}
	if vec.Options.ManifestSHA256 != nil {
		opt.ManifestSHA256 = *vec.Options.ManifestSHA256
	}
	return opt
}

func TestLedgerVectors(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join(vectorDir, "ledger", "*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no ledger vectors: %v", err)
	}
	kinds := map[string]bool{}
	for _, path := range paths {
		path := path
		t.Run(strings.TrimSuffix(filepath.Base(path), ".json"), func(t *testing.T) {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var vec ledgerVector
			if err := json.Unmarshal(raw, &vec); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join(filepath.Dir(path), vec.Bundle))
			if err != nil {
				t.Fatal(err)
			}
			rep, err := Verify(data, optionsOf(t, &vec))
			if vec.Expected.Malformed {
				var me *MalformedError
				if !errors.As(err, &me) {
					t.Fatalf("want the bundle refused as malformed, got %v, %+v", err, rep)
				}
				return
			}
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
			for _, f := range append(append([]Finding{}, rep.Failures...), rep.Notes...) {
				kinds[f.Kind] = true
			}
			if rep.Status != vec.Expected.Status || rep.Anchor != vec.Expected.Anchor || rep.VerifiedTo != vec.Expected.VerifiedTo {
				t.Errorf("got %s %s %d, want %s %s %d", rep.Status, rep.Anchor, rep.VerifiedTo,
					vec.Expected.Status, vec.Expected.Anchor, vec.Expected.VerifiedTo)
			}
			if got, want := findingsText(rep.Failures), expectedText(vec.Expected.Failures); strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("failures:\n got  %q\n want %q\n%s", got, want, details(rep.Failures))
			}
			if got, want := findingsText(rep.Notes), expectedText(vec.Expected.Notes); strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("notes:\n got  %q\n want %q\n%s", got, want, details(rep.Notes))
			}
		})
	}
	// Every kind a ledger bundle verifier reports has a vector.
	for _, k := range []string{SeqGap, LeafMismatch, MalformedEntry, NonCanonical, CommitmentMismatch, PayloadMissing,
		ReceiptMismatch, ChainStartMissing, IncarnationMismatch, Truncated, ChainMismatch, CheckpointMismatch,
		BadSignature, KeyNotValid, KeyCompromised, RestoreMismatch, ManifestMismatch, UnknownKey, ClockBack,
		Erased, UnexplainedIncarnation, ClusterChanged, UnconfirmedUpgrade, UnknownType, UncheckedSignatures,
		OutOfScope, Unanchored, UnanchoredTail} {
		if !kinds[k] && !t.Failed() {
			t.Errorf("no vector gives %s", k)
		}
	}
}

func details(fs []Finding) string {
	var b strings.Builder
	for _, f := range fs {
		fmt.Fprintf(&b, "   %s: %s\n", f.Kind, f.Detail)
	}
	return b.String()
}
