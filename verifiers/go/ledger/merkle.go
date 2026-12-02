package ledger

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"math/bits"
)

// RFC 6962 / RFC 9162 Merkle trees over leaf hashes.

// HashChildren is the interior node hash, SHA-256(0x01 || left || right).
func HashChildren(left, right []byte) []byte {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(left)
	h.Write(right)
	return h.Sum(nil)
}

// EmptyRoot is the root of the tree of no leaves.
func EmptyRoot() []byte {
	s := sha256.Sum256(nil)
	return s[:]
}

// ErrMissingNode is returned when a node a proof needs is not known.
var ErrMissingNode = errors.New("a node is missing")

// NodeSource gives the node at (level, index): the tree hash of the leaves
// [index * 2^level, (index + 1) * 2^level).
type NodeSource interface {
	Node(level uint, index int64) ([]byte, error)
}

// largestPow2Below returns the largest power of two less than n, for n > 1.
func largestPow2Below(n int64) int64 {
	return int64(1) << (63 - bits.LeadingZeros64(uint64(n-1)))
}

func isPow2(n int64) bool { return n > 0 && n&(n-1) == 0 }

// MTH is the tree hash of the n leaves from a, a being a multiple of the
// power of two at or above n, as every range of the RFC 6962 recursion is.
func MTH(src NodeSource, a, n int64) ([]byte, error) {
	if n == 0 {
		return EmptyRoot(), nil
	}
	if isPow2(n) {
		level := uint(bits.TrailingZeros64(uint64(n)))
		return src.Node(level, a>>level)
	}
	k := largestPow2Below(n)
	l, err := MTH(src, a, k)
	if err != nil {
		return nil, err
	}
	r, err := MTH(src, a+k, n-k)
	if err != nil {
		return nil, err
	}
	return HashChildren(l, r), nil
}

// InclusionProof is the RFC 6962 audit path of leaf m in the tree of size n.
func InclusionProof(src NodeSource, m, n int64) ([][]byte, error) {
	return path(src, m, 0, n)
}

func path(src NodeSource, m, a, n int64) ([][]byte, error) {
	if n <= 1 {
		return nil, nil
	}
	k := largestPow2Below(n)
	if m < k {
		p, err := path(src, m, a, k)
		if err != nil {
			return nil, err
		}
		h, err := MTH(src, a+k, n-k)
		if err != nil {
			return nil, err
		}
		return append(p, h), nil
	}
	p, err := path(src, m-k, a+k, n-k)
	if err != nil {
		return nil, err
	}
	h, err := MTH(src, a, k)
	if err != nil {
		return nil, err
	}
	return append(p, h), nil
}

// ConsistencyProof is the RFC 6962 consistency proof from size m to size n,
// 0 < m <= n.
func ConsistencyProof(src NodeSource, m, n int64) ([][]byte, error) {
	if m <= 0 || m > n {
		return nil, errors.New("no consistency proof between these sizes")
	}
	return subproof(src, m, 0, n, true)
}

func subproof(src NodeSource, m, a, n int64, whole bool) ([][]byte, error) {
	if m == n {
		if whole {
			return nil, nil
		}
		h, err := MTH(src, a, n)
		if err != nil {
			return nil, err
		}
		return [][]byte{h}, nil
	}
	k := largestPow2Below(n)
	if m <= k {
		p, err := subproof(src, m, a, k, whole)
		if err != nil {
			return nil, err
		}
		h, err := MTH(src, a+k, n-k)
		if err != nil {
			return nil, err
		}
		return append(p, h), nil
	}
	p, err := subproof(src, m-k, a+k, n-k, false)
	if err != nil {
		return nil, err
	}
	h, err := MTH(src, a, k)
	if err != nil {
		return nil, err
	}
	return append(p, h), nil
}

// VerifyInclusion checks an inclusion proof as RFC 9162, section 2.1.3.2.
func VerifyInclusion(index, size int64, leaf, root []byte, proof [][]byte) bool {
	if index < 0 || index >= size || len(leaf) != 32 || len(root) != 32 {
		return false
	}
	fn, sn := uint64(index), uint64(size-1)
	r := leaf
	for _, p := range proof {
		if len(p) != 32 || sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			r = HashChildren(p, r)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			r = HashChildren(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && bytes.Equal(r, root)
}

// VerifyConsistency checks a consistency proof as RFC 9162, section
// 2.1.4.2. A proof between equal sizes, or from size 0, is empty.
func VerifyConsistency(first, second int64, firstRoot, secondRoot []byte, proof [][]byte) bool {
	if first < 0 || first > second || len(firstRoot) != 32 || len(secondRoot) != 32 {
		return false
	}
	for _, p := range proof {
		if len(p) != 32 {
			return false
		}
	}
	if first == second {
		return len(proof) == 0 && bytes.Equal(firstRoot, secondRoot)
	}
	if first == 0 {
		return len(proof) == 0 && bytes.Equal(firstRoot, EmptyRoot())
	}
	if len(proof) == 0 {
		return false
	}
	if isPow2(first) {
		proof = append([][]byte{firstRoot}, proof...)
	}
	fn, sn := uint64(first-1), uint64(second-1)
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	fr, sr := proof[0], proof[0]
	for _, c := range proof[1:] {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			fr = HashChildren(c, fr)
			sr = HashChildren(c, sr)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			sr = HashChildren(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	return bytes.Equal(fr, firstRoot) && bytes.Equal(sr, secondRoot) && sn == 0
}

// Tree is a node source over known nodes: those stored (from nodes.jsonl,
// all before the start), and leaf hashes from the start on. Nodes it does
// not hold are folded from their halves.
type Tree struct {
	stored map[nodeKey][]byte
	leaves map[int64][]byte
	cache  map[nodeKey][]byte
	size   int64
}

type nodeKey struct {
	level uint
	index int64
}

// NewTree returns an empty tree.
func NewTree() *Tree {
	return &Tree{stored: map[nodeKey][]byte{}, leaves: map[int64][]byte{}, cache: map[nodeKey][]byte{}}
}

// Store keeps a node as given.
func (t *Tree) Store(level uint, index int64, hash []byte) {
	t.stored[nodeKey{level, index}] = hash
}

// Stored reports whether a node is held as given.
func (t *Tree) Stored(level uint, index int64) bool {
	_, ok := t.stored[nodeKey{level, index}]
	return ok
}

// SetSize sets the number of leaves the tree has.
func (t *Tree) SetSize(n int64) { t.size = n }

// Size is the number of leaves.
func (t *Tree) Size() int64 { return t.size }

// Append adds the leaf hash at position index, which must be the size.
func (t *Tree) Append(leaf []byte) {
	t.leaves[t.size] = leaf
	t.size++
}

// Node implements NodeSource.
func (t *Tree) Node(level uint, index int64) ([]byte, error) {
	k := nodeKey{level, index}
	if h, ok := t.stored[k]; ok {
		return h, nil
	}
	if level == 0 {
		if h, ok := t.leaves[index]; ok {
			return h, nil
		}
		return nil, ErrMissingNode
	}
	if level > 62 || (index+1)<<level > t.size || index < 0 {
		return nil, ErrMissingNode
	}
	if h, ok := t.cache[k]; ok {
		return h, nil
	}
	l, err := t.Node(level-1, 2*index)
	if err != nil {
		return nil, err
	}
	r, err := t.Node(level-1, 2*index+1)
	if err != nil {
		return nil, err
	}
	h := HashChildren(l, r)
	t.cache[k] = h
	return h, nil
}

// Root returns the root of the tree of size n, n at most the size.
func (t *Tree) Root(n int64) ([]byte, error) {
	if n > t.size {
		return nil, ErrMissingNode
	}
	return MTH(t, 0, n)
}

// RootIsAt checks that root is the root of the tree at size m, by a
// consistency proof from m to size n, at most the tree's size, built from
// the known nodes. It returns ErrMissingNode when a node of the proof is
// not known.
func (t *Tree) RootIsAt(m, n int64, root []byte) (bool, error) {
	if m < 1 || m > n || n > t.size {
		return false, nil
	}
	newRoot, err := t.Root(n)
	if err != nil {
		return false, err
	}
	proof, err := ConsistencyProof(t, m, n)
	if err != nil {
		return false, err
	}
	return VerifyConsistency(m, n, root, newRoot, proof), nil
}
