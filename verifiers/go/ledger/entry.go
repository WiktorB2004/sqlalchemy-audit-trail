package ledger

import (
	"bytes"
	"crypto/sha256"
	"regexp"
	"strconv"
	"strings"
)

// Entries: the body, its form, the leaf and the payload (ledger-v1.md,
// Chains and entries).

const zeroUUID = "00000000-0000-0000-0000-000000000000"

var (
	uuidPattern   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	typePattern   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,127}$`)
	reasonPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,63}$`)
	groupPattern  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

func isUUID(v *Value) bool { return v.IsString() && uuidPattern.MatchString(v.Str) }

// isLowerUUID reports whether v is a UUID in lowercase.
func isLowerUUID(v *Value) bool { return isUUID(v) && strings.ToLower(v.Str) == v.Str }

// isPackageType reports whether a type is the package's: it starts with
// "ledger." in any case.
func isPackageType(t string) bool { return strings.HasPrefix(strings.ToLower(t), "ledger.") }

// Entry is a record with its body read.
type Entry struct {
	Rec *Record
	// Body is the parsed body, or nil when it is not JSON.
	Body *Value
	// Malformed: the body is not of the entry's form; its type counts as none.
	Malformed    bool
	NonCanonical bool
	// ID is the entry id findings name it by.
	ID          string
	Type        string
	Attrs       *Value
	Commitments map[string][]byte
	Leaf        []byte
}

func (e *Entry) Seq() int64 { return e.Rec.Seq }

// readEntry reads a record's body as the ledger spec says.
func readEntry(chain string, r *Record) *Entry {
	e := &Entry{Rec: r, ID: zeroUUID}
	e.Leaf = leafHash(chain, r)
	body, err := ParseJSON(r.Body)
	if err != nil {
		e.Malformed = true
		return e
	}
	e.Body = body
	if body.Kind != Object {
		e.Malformed = true
		return e
	}
	if id := body.Get("id"); isUUID(id) {
		e.ID = strings.ToLower(id.Str)
	}
	if !body.HasExactly("actor", "attributes", "commitments", "declared_at", "id", "type", "type_version") {
		e.Malformed = true
		return e
	}
	actor, attrs, comms := body.Get("actor"), body.Get("attributes"), body.Get("commitments")
	declared, id, typ, version := body.Get("declared_at"), body.Get("id"), body.Get("type"), body.Get("type_version")
	ok := (actor.Kind == Null || actor.IsString()) &&
		attrs.Kind == Object && comms.Kind == Object &&
		declared.IsString() && isUUID(id) &&
		typ.IsString() && typePattern.MatchString(typ.Str)
	if ok {
		_, ok = ParseTimestamp(declared.Str)
	}
	if n, isInt := version.Int64(); !isInt || n < 1 || n > 999999999 {
		ok = false
	}
	e.Commitments = map[string][]byte{}
	canonicalCommitments := true
	if ok {
		for _, m := range comms.Members {
			c, good := decodeBase64(m.Val.Str)
			if !m.Val.IsString() || !good || len(c) != 32 || m.KeyBad || !groupPattern.MatchString(m.Key) {
				ok = false
				break
			}
			if !canonicalBase64(m.Val.Str) {
				canonicalCommitments = false
			}
			e.Commitments[m.Key] = c
		}
	}
	if !ok {
		e.Malformed = true
		return e
	}
	e.Type = typ.Str
	e.Attrs = attrs
	enc, err := Canonical(body)
	e.NonCanonical = err != nil || !bytes.Equal(enc, r.Body) || strings.ToLower(id.Str) != id.Str || !canonicalCommitments
	return e
}

// leafHash is SHA-256(0x00 || leaf input).
func leafHash(chain string, r *Record) []byte {
	h := sha256.New()
	h.Write([]byte{0})
	h.Write([]byte("sqlalchemy-audit-trail/ledger-entry/v1\n"))
	h.Write([]byte(chain + "\n"))
	h.Write([]byte(strconv.FormatInt(r.Incarnation, 10) + "\n"))
	h.Write([]byte(strconv.FormatInt(r.Seq, 10) + "\n"))
	h.Write([]byte(strconv.FormatInt(r.Micros, 10) + "\n"))
	h.Write(r.Body)
	return h.Sum(nil)
}

// commitment is the payload group's integrity commitment over the stored bytes.
func commitment(group string, salt, value []byte) ([]byte, bool) {
	if len(group) > 255 {
		return nil, false
	}
	h := sha256.New()
	h.Write([]byte("sqlalchemy-audit-trail/commit/v1"))
	h.Write([]byte{0, byte(len(group))})
	h.Write([]byte(group))
	h.Write(salt)
	h.Write(value)
	return h.Sum(nil), true
}

// isCanonicalJSON reports whether data is the canonical encoding of what it parses to.
func isCanonicalJSON(data []byte) bool {
	v, err := ParseJSON(data)
	if err != nil {
		return false
	}
	enc, err := Canonical(v)
	return err == nil && bytes.Equal(enc, data)
}

// Helpers to build JSON values.

func jstr(s string) *Value { return &Value{Kind: String, Str: s} }
func jnum(n int64) *Value  { return &Value{Kind: Number, Num: strconv.FormatInt(n, 10)} }
func jobj(kv ...interface{}) *Value {
	v := &Value{Kind: Object}
	for i := 0; i < len(kv); i += 2 {
		v.Members = append(v.Members, Member{Key: kv[i].(string), Val: kv[i+1].(*Value)})
	}
	return v
}

// sameJSON reports whether two values have the same canonical encoding.
func sameJSON(a, b *Value) bool {
	if a == nil || b == nil {
		return false
	}
	ea, err1 := Canonical(a)
	eb, err2 := Canonical(b)
	return err1 == nil && err2 == nil && bytes.Equal(ea, eb)
}
