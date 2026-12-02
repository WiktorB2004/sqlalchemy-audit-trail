package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const vectors = "../../../../docs/spec/vectors/ledger"

func vectorArgs(t *testing.T, name string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(vectors, name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Options struct {
			Keys        []string `json:"keys"`
			Checkpoints []string `json:"checkpoints"`
		} `json:"options"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	var args []string
	for _, k := range v.Options.Keys {
		args = append(args, "-key", k)
	}
	dir := t.TempDir()
	for i, c := range v.Options.Checkpoints {
		path := filepath.Join(dir, fmt.Sprintf("checkpoint%d", i))
		if err := os.WriteFile(path, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "-checkpoint", path)
	}
	return append(args, filepath.Join(vectors, name+".zip"))
}

func TestExitCodes(t *testing.T) {
	for name, want := range map[string]int{"valid": 0, "erased": 0, "leaf-mismatch": 1, "context-whitespace": 2} {
		var out, errOut bytes.Buffer
		if got := run(vectorArgs(t, name), &out, &errOut); got != want {
			t.Errorf("%s: exit %d, want %d\n%s%s", name, got, want, out.String(), errOut.String())
		}
	}
}

func TestNoKeys(t *testing.T) {
	args := vectorArgs(t, "valid")
	var out, errOut bytes.Buffer
	if got := run(args[len(args)-1:], &out, &errOut); got != 2 {
		t.Fatalf("exit %d without keys, want 2", got)
	}
	if !strings.Contains(errOut.String(), "no trusted verifier key") {
		t.Fatalf("no error: %s", errOut.String())
	}
}

func TestFlagsAfterBundle(t *testing.T) {
	args := vectorArgs(t, "unanchored-tail")
	bundle := args[len(args)-1]
	args = append([]string{bundle, "-json", "-require-anchor"}, args[:len(args)-1]...)
	var out, errOut bytes.Buffer
	if got := run(args, &out, &errOut); got != 0 {
		t.Fatalf("exit %d: %s", got, errOut.String())
	}
	if !strings.Contains(out.String(), `"status": "VALID_WITH_NOTES"`) {
		t.Fatalf("no JSON report: %s", out.String())
	}
}
