package ledger

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// The Merkle vectors' leaf i is SHA-256(0x00 || uint64be(i)).
func vectorLeaf(i int64) []byte {
	var b [9]byte
	binary.BigEndian.PutUint64(b[1:], uint64(i))
	s := sha256.Sum256(b[:])
	return s[:]
}

func vectorTree(n int64) *Tree {
	t := NewTree()
	for i := int64(0); i < n; i++ {
		t.Append(vectorLeaf(i))
	}
	return t
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func unhexAll(t *testing.T, ss []string) [][]byte {
	var out [][]byte
	for _, s := range ss {
		out = append(out, unhex(t, s))
	}
	return out
}

func hexAll(bs [][]byte) []string {
	out := []string{}
	for _, b := range bs {
		out = append(out, hex.EncodeToString(b))
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestMerkleTrees(t *testing.T) {
	var f struct {
		Trees []struct {
			Size     int64           `json:"size"`
			Root     string          `json:"root"`
			Frontier string          `json:"frontier"`
			Closed   [][]interface{} `json:"closed"`
		} `json:"trees"`
	}
	readVector(t, "merkle/trees.json", &f)
	big := vectorTree(65537)
	for _, c := range f.Trees {
		root, err := big.Root(c.Size)
		if err != nil || hex.EncodeToString(root) != c.Root {
			t.Errorf("size %d: root %x, want %s", c.Size, root, c.Root)
		}
		// The frontier: the size as 8 bytes, then one node per set bit, largest first.
		fr := make([]byte, 8)
		binary.BigEndian.PutUint64(fr, uint64(c.Size))
		for _, k := range frontier(c.Size) {
			h, err := big.Node(k.level, k.index)
			if err != nil {
				t.Fatal(err)
			}
			fr = append(fr, h...)
		}
		if hex.EncodeToString(fr) != c.Frontier {
			t.Errorf("size %d: frontier differs", c.Size)
		}
		for _, n := range c.Closed {
			h, err := big.Node(uint(n[0].(float64)), int64(n[1].(float64)))
			if err != nil || hex.EncodeToString(h) != n[2].(string) {
				t.Errorf("size %d: node %v differs", c.Size, n[:2])
			}
		}
	}
}

type proofCase struct {
	Name     string   `json:"name"`
	Index    int64    `json:"index"`
	Size     int64    `json:"size"`
	LeafHash string   `json:"leaf_hash"`
	Root     string   `json:"root"`
	OldSize  int64    `json:"old_size"`
	NewSize  int64    `json:"new_size"`
	OldRoot  string   `json:"old_root"`
	NewRoot  string   `json:"new_root"`
	Proof    []string `json:"proof"`
}

func TestMerkleInclusion(t *testing.T) {
	var f struct {
		Proofs []proofCase `json:"proofs"`
	}
	readVector(t, "merkle/inclusion.json", &f)
	big := vectorTree(65537)
	for _, c := range f.Proofs {
		if !VerifyInclusion(c.Index, c.Size, unhex(t, c.LeafHash), unhex(t, c.Root), unhexAll(t, c.Proof)) {
			t.Errorf("index %d size %d: proof rejected", c.Index, c.Size)
		}
		got, err := InclusionProof(big, c.Index, c.Size)
		if err != nil || !equalStrings(hexAll(got), c.Proof) {
			t.Errorf("index %d size %d: built another proof", c.Index, c.Size)
		}
	}
}

func TestMerkleConsistency(t *testing.T) {
	var f struct {
		Proofs []proofCase `json:"proofs"`
	}
	readVector(t, "merkle/consistency.json", &f)
	big := vectorTree(65537)
	for _, c := range f.Proofs {
		if !VerifyConsistency(c.OldSize, c.NewSize, unhex(t, c.OldRoot), unhex(t, c.NewRoot), unhexAll(t, c.Proof)) {
			t.Errorf("%d to %d: proof rejected", c.OldSize, c.NewSize)
		}
		if c.OldSize == 0 {
			continue
		}
		got, err := ConsistencyProof(big, c.OldSize, c.NewSize)
		if err != nil || !equalStrings(hexAll(got), c.Proof) {
			t.Errorf("%d to %d: built another proof", c.OldSize, c.NewSize)
		}
	}
}

func TestMerkleBad(t *testing.T) {
	var f struct {
		Inclusion   []proofCase `json:"inclusion"`
		Consistency []proofCase `json:"consistency"`
	}
	readVector(t, "merkle/bad.json", &f)
	if len(f.Inclusion) == 0 || len(f.Consistency) == 0 {
		t.Fatal("no bad proofs")
	}
	for _, c := range f.Inclusion {
		if VerifyInclusion(c.Index, c.Size, unhex(t, c.LeafHash), unhex(t, c.Root), unhexAll(t, c.Proof)) {
			t.Errorf("inclusion %q: accepted", c.Name)
		}
	}
	for _, c := range f.Consistency {
		if VerifyConsistency(c.OldSize, c.NewSize, unhex(t, c.OldRoot), unhex(t, c.NewRoot), unhexAll(t, c.Proof)) {
			t.Errorf("consistency %q: accepted", c.Name)
		}
	}
}
