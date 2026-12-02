package ledger

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Signed notes, verifier keys and key histories (bundle-v1.md, Signed notes
// and signatures; Key history windows).

const (
	algEd25519 = 0x01
	algECDSA   = 0x02
)

// Key is a verifier key the caller trusts.
type Key struct {
	Name string
	Hash [4]byte
	ID   string
	alg  byte
	ed   ed25519.PublicKey
	ec   *ecdsa.PublicKey
}

func keyID(name string, hash []byte) string {
	return name + "+" + hex.EncodeToString(hash)
}

func validKeyName(name string) bool {
	if name == "" || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if r == '+' || unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// ParseVerifierKey reads `<key name>+<key hash>+<base64(type || public key)>`.
func ParseVerifierKey(text string) (*Key, error) {
	parts := strings.SplitN(text, "+", 3)
	if len(parts) != 3 || !validKeyName(parts[0]) {
		return nil, errors.New("a verifier key is <name>+<hash>+<key>")
	}
	name := parts[0]
	if len(parts[1]) != 8 || strings.ToLower(parts[1]) != parts[1] {
		return nil, errors.New("a key hash is 8 lowercase hex digits")
	}
	want, err := hex.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("a key hash is 8 lowercase hex digits")
	}
	raw, ok := decodeBase64(parts[2])
	if !ok || len(raw) < 2 {
		return nil, errors.New("a verifier key's key is base64")
	}
	k := &Key{Name: name, alg: raw[0]}
	var got [32]byte
	switch raw[0] {
	case algEd25519:
		if len(raw) != 1+ed25519.PublicKeySize {
			return nil, errors.New("an Ed25519 key is 32 bytes")
		}
		k.ed = ed25519.PublicKey(raw[1:])
		got = sha256.Sum256(append(append([]byte(name), 0x0A), raw...))
	case algECDSA:
		der := raw[1:]
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return nil, errors.New("an ECDSA key is a DER SubjectPublicKeyInfo")
		}
		ec, ok := pub.(*ecdsa.PublicKey)
		if !ok || ec.Curve != elliptic.P256() {
			return nil, errors.New("an ECDSA key is on P-256")
		}
		again, err := x509.MarshalPKIXPublicKey(ec)
		if err != nil || !bytes.Equal(again, der) || len(der) != 91 {
			return nil, errors.New("an ECDSA key is not in the one encoding allowed")
		}
		k.ec = ec
		got = sha256.Sum256(der)
	default:
		return nil, fmt.Errorf("unknown key type %#x", raw[0])
	}
	if !bytes.Equal(got[:4], want) {
		return nil, errors.New("the key hash is not the key's")
	}
	copy(k.Hash[:], want)
	k.ID = keyID(name, want)
	return k, nil
}

func (k *Key) verify(msg, sig []byte) bool {
	switch k.alg {
	case algEd25519:
		return len(sig) == ed25519.SignatureSize && ed25519.Verify(k.ed, msg, sig)
	case algECDSA:
		digest := sha256.Sum256(msg)
		return ecdsa.VerifyASN1(k.ec, digest[:], sig)
	}
	return false
}

// Keys is the set of trusted keys, by key id.
type Keys map[string]*Key

// SigLine is one signature line of a note.
type SigLine struct {
	Name string
	Hash []byte
	Sig  []byte
}

// ID is the key id the line names.
func (s SigLine) ID() string { return keyID(s.Name, s.Hash) }

// Note is a C2SP signed note.
type Note struct {
	Text string
	Sigs []SigLine
}

// ParseNote reads a signed note: text ending in a newline, then, when
// signed, a blank line and the signature lines.
func ParseNote(s string) (*Note, error) {
	if !utf8.ValidString(s) || !strings.HasSuffix(s, "\n") {
		return nil, errors.New("a note is UTF-8 text ending in a newline")
	}
	for _, r := range s {
		if r != '\n' && unicode.IsControl(r) {
			return nil, errors.New("a note holds a control character")
		}
	}
	i := strings.LastIndex(s, "\n\n")
	if i < 0 {
		return &Note{Text: s}, nil
	}
	n := &Note{Text: s[:i+1]}
	block := s[i+2:]
	if block == "" {
		return nil, errors.New("a note's signature block is empty")
	}
	lines := strings.SplitAfter(block, "\n")
	lines = lines[:len(lines)-1] // the block ends in a newline
	if len(lines) > 100 {
		return nil, errors.New("a note has more than 100 signatures")
	}
	for _, line := range lines {
		line = strings.TrimSuffix(line, "\n")
		rest := strings.TrimPrefix(line, "— ")
		if rest == line {
			return nil, errors.New("a signature line starts with an em dash")
		}
		sp := strings.LastIndexByte(rest, ' ')
		if sp < 0 {
			return nil, errors.New("a signature line has a key name and a signature")
		}
		name, b64 := rest[:sp], rest[sp+1:]
		if !validKeyName(name) {
			return nil, errors.New("a signature line's key name is not valid")
		}
		raw, ok := decodeBase64(b64)
		if !ok || !canonicalBase64(b64) || len(raw) <= 4 {
			return nil, errors.New("a signature line's base64 is not valid")
		}
		n.Sigs = append(n.Sigs, SigLine{Name: name, Hash: raw[:4], Sig: raw[4:]})
	}
	return n, nil
}

// SigCheck is what checking a note's signatures with the trusted keys gives.
type SigCheck struct {
	// Malformed: two lines of one known key.
	Malformed bool
	// Bad: a line of a known key that does not verify.
	Bad bool
	// Known: the number of lines of known keys.
	Known int
	// Verified: the known keys whose signature verified.
	Verified []*Key
}

// CheckSignatures checks a note's signature lines against the trusted keys;
// lines of keys the caller does not know are ignored.
func (n *Note) CheckSignatures(keys Keys) SigCheck {
	var c SigCheck
	seen := map[string]bool{}
	for _, s := range n.Sigs {
		k, ok := keys[s.ID()]
		if !ok {
			continue
		}
		c.Known++
		if seen[k.ID] {
			c.Malformed = true
			continue
		}
		seen[k.ID] = true
		if k.verify([]byte(n.Text), s.Sig) {
			c.Verified = append(c.Verified, k)
		} else {
			c.Bad = true
		}
	}
	return c
}

// Window is a key's window in a key history.
type Window struct {
	ValidFrom       int64
	RetiredAt       *int64
	CompromisedFrom *int64
}

// History is a key history; nil when none is given.
type History map[string]Window

// ParseHistory reads `{key_id: {"valid_from": n, "retired_at": n or null,
// "compromised_from": n or null}}`; a missing valid_from is 1.
func ParseHistory(v *Value) (History, error) {
	if v == nil || v.Kind == Null {
		return nil, nil
	}
	if v.Kind != Object {
		return nil, errors.New("a key history is an object")
	}
	h := History{}
	for _, m := range v.Members {
		w := Window{ValidFrom: 1}
		if m.Val.Kind != Object {
			return nil, errors.New("a key window is an object")
		}
		for _, f := range m.Val.Members {
			if f.Val.Kind == Null {
				continue
			}
			n, ok := f.Val.Int64()
			if !ok {
				return nil, errors.New("a key window holds integers")
			}
			switch f.Key {
			case "valid_from":
				w.ValidFrom = n
			case "retired_at":
				w.RetiredAt = &n
			case "compromised_from":
				w.CompromisedFrom = &n
			default:
				return nil, fmt.Errorf("unknown key window field %q", f.Key)
			}
		}
		h[m.Key] = w
	}
	return h, nil
}

// Check gives the failure kind of a signature at position p, or "" when it
// is inside its window or there is no history.
func (h History) Check(id string, p int64) string {
	if h == nil {
		return ""
	}
	w, ok := h[id]
	if !ok {
		return KeyNotValid
	}
	if w.CompromisedFrom != nil && p >= *w.CompromisedFrom {
		return KeyCompromised
	}
	if p < w.ValidFrom || (w.RetiredAt != nil && p >= *w.RetiredAt) {
		return KeyNotValid
	}
	return ""
}

// decodeBase64 reads base64 strictly: only the alphabet and `=` padding, a
// length that is a multiple of 4. The unused bits need not be zero.
func decodeBase64(s string) ([]byte, bool) {
	if len(s)%4 != 0 {
		return nil, false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=') {
			return nil, false
		}
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, false
	}
	return b, true
}

// canonicalBase64 reports whether s is what encoding its bytes gives.
func canonicalBase64(s string) bool {
	b, ok := decodeBase64(s)
	return ok && base64.StdEncoding.EncodeToString(b) == s
}

// decodeHash reads base64 of exactly 32 bytes.
func decodeHash(s string) ([]byte, bool) {
	b, ok := decodeBase64(s)
	if !ok || len(b) != 32 {
		return nil, false
	}
	return b, true
}
