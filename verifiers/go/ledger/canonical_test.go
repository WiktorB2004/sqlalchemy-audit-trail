package ledger

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type encodeCase struct {
	Name      string `json:"name"`
	Input     string `json:"input"`
	Canonical string `json:"canonical"`
}

type encodeFile struct {
	Encode []encodeCase `json:"encode"`
	Refuse []encodeCase `json:"refuse"`
}

func readVector(t *testing.T, name string, into interface{}) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(vectorDir, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatal(err)
	}
}

// The inputs of canonical.json read a number with a fraction or an exponent
// as a binary64 double; this reader reads every number exactly, which the
// spec says differs only for "large float".
var exactReading = map[string]string{"large float": "12345678901234567890"}

func TestCanonicalVectors(t *testing.T) {
	for _, file := range []string{"canonical.json", "numbers.json", "limits.json"} {
		var f encodeFile
		readVector(t, file, &f)
		if len(f.Encode) == 0 {
			t.Fatalf("%s: no cases", file)
		}
		for _, c := range f.Encode {
			want := c.Canonical
			if file == "canonical.json" && exactReading[c.Name] != "" {
				want = exactReading[c.Name]
			}
			v, err := ParseJSON([]byte(c.Input))
			if err != nil {
				t.Errorf("%s %q: parse: %v", file, c.Name, err)
				continue
			}
			got, err := Canonical(v)
			if err != nil || string(got) != want {
				t.Errorf("%s %q: got %.80q (%v), want %.80q", file, c.Name, got, err, want)
			}
		}
		for _, c := range f.Refuse {
			v, err := ParseJSON([]byte(c.Input))
			if err != nil {
				continue // a reader may refuse what has no encoding
			}
			if got, err := Canonical(v); err == nil {
				t.Errorf("%s %q: encoded as %.80q, want refused", file, c.Name, got)
			}
		}
	}
}

func TestCommitmentVectors(t *testing.T) {
	var cases []struct {
		Group      string `json:"group"`
		Salt       string `json:"salt"`
		Value      string `json:"value"`
		Canonical  string `json:"canonical"`
		Commitment string `json:"commitment"`
	}
	readVector(t, "commitments.json", &cases)
	for _, c := range cases {
		v, err := ParseJSON([]byte(c.Value))
		if err != nil {
			t.Fatal(err)
		}
		enc, err := Canonical(v)
		if err != nil || string(enc) != c.Canonical {
			t.Errorf("%s: canonical %q, want %q", c.Group, enc, c.Canonical)
		}
		salt, _ := hex.DecodeString(c.Salt)
		got, ok := commitment(c.Group, salt, []byte(c.Canonical))
		if !ok || hex.EncodeToString(got) != c.Commitment {
			t.Errorf("%s: commitment %x, want %s", c.Group, got, c.Commitment)
		}
	}
}

func TestReaderEdges(t *testing.T) {
	cases := []struct {
		in        string
		canonical string // "" when it has no encoding
		notJSON   bool
	}{
		{`{"a":1,"a":2}`, `{"a":2}`, false},
		{`[NaN]`, "", false},
		{`[-Infinity]`, "", false},
		{`"😀"`, "\"\U0001F600\"", false},
		{`"\ud83d"`, "", false},
		{`"a/b "`, "\"a/b \"", false},
		{`{"":1,"😀":2}`, "{\"\U0001F600\":2,\"\":1}", false},
		{"\"\x01\"", "", true},
		{`[1,]`, "", true},
		{`01`, "", true},
		{"\xff", "", true},
	}
	for _, c := range cases {
		v, err := ParseJSON([]byte(c.in))
		if c.notJSON {
			if err == nil {
				t.Errorf("%q: read, want refused", c.in)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", c.in, err)
			continue
		}
		got, err := Canonical(v)
		if c.canonical == "" {
			if err == nil {
				t.Errorf("%q: encoded as %q, want refused", c.in, got)
			}
		} else if err != nil || string(got) != c.canonical {
			t.Errorf("%q: got %q (%v), want %q", c.in, got, err, c.canonical)
		}
	}
}

func TestTimestamps(t *testing.T) {
	good := map[string]int64{
		"1970-01-01T00:00:00.000000Z": 0,
		"2026-12-01T12:01:00.000000Z": 1796126460000000,
		"2024-02-29T23:59:59.999999Z": 1709251199999999,
		"0001-01-01T00:00:00.000000Z": -62135596800000000,
	}
	for s, want := range good {
		if got, ok := ParseTimestamp(s); !ok || got != want {
			t.Errorf("%s: got %d %v, want %d", s, got, ok, want)
		}
	}
	for _, s := range []string{
		"2026-12-01T12:01:00.000Z", "2026-12-01T12:01:00Z", "2026-12-01T12:01:00.000000+00:00",
		" 2026-12-01T12:01:00.000000Z", "2025-02-29T00:00:00.000000Z", "2026-12-01T24:00:00.000000Z",
		"2026-12-01T12:60:00.000000Z", "2026-12-01T12:00:60.000000Z", "0000-01-01T00:00:00.000000Z",
		"2026-12-01 12:01:00.000000Z", "2026-12-01t12:01:00.000000Z",
	} {
		if _, ok := ParseTimestamp(s); ok {
			t.Errorf("%q read as a timestamp", s)
		}
	}
}
