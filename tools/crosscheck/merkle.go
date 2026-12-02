// Cross-checks docs/spec/vectors/merkle/ against github.com/transparency-dev/merkle,
// the RFC 6962 / RFC 9162 implementation of the transparency-dev tooling.
//
// It rebuilds every tree with compact.Range and checks the roots, the
// frontier hashes and the nodes each append closes; it generates every
// inclusion and consistency proof with the proof package from those nodes and
// compares them with the vectors; it verifies them with proof.Verify*; and it
// checks that every proof of bad.json is rejected.
//
// Run it from a scratch directory, with Go 1.22 or later:
//
//	cp merkle.go main.go && go mod init crosscheck
//	go get github.com/transparency-dev/merkle
//	go run . path/to/docs/spec/vectors/merkle
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math/bits"
	"os"
	"path/filepath"

	"github.com/transparency-dev/merkle/compact"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
)

var hasher = rfc6962.DefaultHasher

type hexes []string

func (h hexes) bytes() [][]byte {
	out := make([][]byte, len(h))
	for i, s := range h {
		out[i] = unhex(s)
	}
	return out
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	must(err)
	return b
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func check(ok bool, format string, args ...any) {
	if !ok {
		log.Fatalf("FAILED: "+format, args...)
	}
}

func load(dir, name string, v any) {
	data, err := os.ReadFile(filepath.Join(dir, name))
	must(err)
	must(json.Unmarshal(data, v))
}

func leaf(i uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], i)
	return hasher.HashLeaf(b[:])
}

// tree holds every node closed while appending size leaves.
type tree struct {
	nodes map[compact.NodeID][]byte
	rng   *compact.Range
}

func build(size uint64) *tree {
	f := compact.RangeFactory{Hash: hasher.HashChildren}
	t := &tree{nodes: map[compact.NodeID][]byte{}, rng: f.NewEmptyRange(0)}
	for i := uint64(0); i < size; i++ {
		must(t.rng.Append(leaf(i), func(id compact.NodeID, h []byte) { t.nodes[id] = h }))
	}
	return t
}

func (t *tree) root(size uint64) []byte {
	if size == 0 {
		return hasher.EmptyRoot()
	}
	f := compact.RangeFactory{Hash: hasher.HashChildren}
	r := f.NewEmptyRange(0)
	for i := uint64(0); i < size; i++ {
		must(r.Append(t.nodes[compact.NewNodeID(0, i)], nil))
	}
	h, err := r.GetRootHash(nil)
	must(err)
	return h
}

func (t *tree) rehash(n proof.Nodes) [][]byte {
	hs := make([][]byte, len(n.IDs))
	for i, id := range n.IDs {
		h, ok := t.nodes[id]
		check(ok, "node %+v not stored", id)
		hs[i] = h
	}
	out, err := n.Rehash(hs, hasher.HashChildren)
	must(err)
	return out
}

func equal(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: go run . path/to/docs/spec/vectors/merkle")
	}
	dir := os.Args[1]
	big := build(65537)
	count := 0

	// The leaves, from SHA-256 directly.
	var b [9]byte
	binary.BigEndian.PutUint64(b[1:], 7)
	sum := sha256.Sum256(b[:])
	check(bytes.Equal(sum[:], leaf(7)), "leaf hash")

	var trees struct {
		Trees []struct {
			Size     uint64  `json:"size"`
			Root     string  `json:"root"`
			Frontier string  `json:"frontier"`
			Closed   [][]any `json:"closed"`
		} `json:"trees"`
	}
	load(dir, "trees.json", &trees)
	for _, c := range trees.Trees {
		check(bytes.Equal(big.root(c.Size), unhex(c.Root)), "root of %d", c.Size)
		t := build(c.Size)
		if c.Size > 0 {
			h, err := t.rng.GetRootHash(nil)
			must(err)
			check(bytes.Equal(h, unhex(c.Root)), "compact root of %d", c.Size)
		}
		// Frontier: the size as 8 bytes big-endian, then compact.Range's
		// hashes, which are the same subtrees, largest first.
		want := binary.BigEndian.AppendUint64(nil, c.Size)
		for _, h := range t.rng.Hashes() {
			want = append(want, h...)
		}
		check(bytes.Equal(want, unhex(c.Frontier)), "frontier of %d", c.Size)
		check(len(t.rng.Hashes()) == bits.OnesCount64(c.Size), "frontier length of %d", c.Size)
		if c.Size > 0 && c.Size <= 64 {
			// The nodes the last leaf closed, lowest level first.
			var closed []compact.NodeID
			f := compact.RangeFactory{Hash: hasher.HashChildren}
			r := f.NewEmptyRange(0)
			for i := uint64(0); i < c.Size; i++ {
				closed = closed[:0]
				must(r.Append(leaf(i), func(id compact.NodeID, h []byte) { closed = append(closed, id) }))
			}
			check(len(closed) == len(c.Closed), "closed count of %d", c.Size)
			for i, id := range closed {
				lv, ix := uint(c.Closed[i][0].(float64)), uint64(c.Closed[i][1].(float64))
				check(id.Level == lv && id.Index == ix, "closed node %d of %d", i, c.Size)
				check(bytes.Equal(t.nodes[id], unhex(c.Closed[i][2].(string))), "closed hash %d of %d", i, c.Size)
			}
		}
		count++
	}
	fmt.Fprintf(os.Stderr, "ok: %d trees\n", len(trees.Trees))

	var inclusion struct {
		Proofs []struct {
			Index    uint64 `json:"index"`
			Size     uint64 `json:"size"`
			LeafHash string `json:"leaf_hash"`
			Root     string `json:"root"`
			Proof    hexes  `json:"proof"`
		} `json:"proofs"`
	}
	load(dir, "inclusion.json", &inclusion)
	for _, c := range inclusion.Proofs {
		n, err := proof.Inclusion(c.Index, c.Size)
		must(err)
		got := big.rehash(n)
		check(equal(got, c.Proof.bytes()), "inclusion proof %d in %d", c.Index, c.Size)
		check(bytes.Equal(unhex(c.LeafHash), leaf(c.Index)), "leaf %d", c.Index)
		must(proof.VerifyInclusion(hasher, c.Index, c.Size, unhex(c.LeafHash), c.Proof.bytes(), unhex(c.Root)))
		count++
	}
	fmt.Fprintf(os.Stderr, "ok: %d inclusion proofs\n", len(inclusion.Proofs))

	var consistency struct {
		Proofs []struct {
			OldSize uint64 `json:"old_size"`
			NewSize uint64 `json:"new_size"`
			OldRoot string `json:"old_root"`
			NewRoot string `json:"new_root"`
			Proof   hexes  `json:"proof"`
		} `json:"proofs"`
	}
	load(dir, "consistency.json", &consistency)
	for _, c := range consistency.Proofs {
		n, err := proof.Consistency(c.OldSize, c.NewSize)
		must(err)
		got := big.rehash(n)
		check(equal(got, c.Proof.bytes()), "consistency proof %d to %d", c.OldSize, c.NewSize)
		check(bytes.Equal(big.root(c.OldSize), unhex(c.OldRoot)), "old root %d", c.OldSize)
		must(proof.VerifyConsistency(hasher, c.OldSize, c.NewSize, c.Proof.bytes(), unhex(c.OldRoot), unhex(c.NewRoot)))
		count++
	}
	fmt.Fprintf(os.Stderr, "ok: %d consistency proofs\n", len(consistency.Proofs))

	var bad struct {
		Inclusion []struct {
			Name     string `json:"name"`
			Index    uint64 `json:"index"`
			Size     uint64 `json:"size"`
			LeafHash string `json:"leaf_hash"`
			Root     string `json:"root"`
			Proof    hexes  `json:"proof"`
		} `json:"inclusion"`
		Consistency []struct {
			Name    string `json:"name"`
			OldSize uint64 `json:"old_size"`
			NewSize uint64 `json:"new_size"`
			OldRoot string `json:"old_root"`
			NewRoot string `json:"new_root"`
			Proof   hexes  `json:"proof"`
		} `json:"consistency"`
	}
	load(dir, "bad.json", &bad)
	for _, c := range bad.Inclusion {
		err := proof.VerifyInclusion(hasher, c.Index, c.Size, unhex(c.LeafHash), c.Proof.bytes(), unhex(c.Root))
		check(err != nil, "bad inclusion %q accepted", c.Name)
		count++
	}
	for _, c := range bad.Consistency {
		err := proof.VerifyConsistency(hasher, c.OldSize, c.NewSize, c.Proof.bytes(), unhex(c.OldRoot), unhex(c.NewRoot))
		check(err != nil, "bad consistency %q accepted", c.Name)
		count++
	}
	fmt.Fprintf(os.Stderr, "ok: %d bad proofs rejected\n", len(bad.Inclusion)+len(bad.Consistency))
	fmt.Printf("all %d checks passed\n", count)
}
