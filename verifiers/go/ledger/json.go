package ledger

import (
	"bytes"
	"errors"
	"math/big"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Kind is the kind of a JSON value.
type Kind int

// The kinds of JSON values.
const (
	Null Kind = iota
	Bool
	Number
	String
	Array
	Object
)

// Value is a JSON value read exactly: a number keeps its text, a string
// remembers whether it held a lone surrogate (which has no canonical
// encoding), and an object keeps the last value of a key given twice.
type Value struct {
	Kind Kind
	Bool bool
	// Num is the number as written, or NaN, Infinity or -Infinity.
	Num string
	// Str is the decoded string. A lone surrogate is kept as its
	// three-byte WTF-8 form, and Bad is set.
	Str string
	Bad bool
	Arr []*Value
	// Members in order of first appearance; a repeated key keeps its last value.
	Members []Member
}

// Member is one member of an object.
type Member struct {
	Key    string
	KeyBad bool
	Val    *Value
}

// Get returns the value of key, or nil.
func (v *Value) Get(key string) *Value {
	if v == nil || v.Kind != Object {
		return nil
	}
	for _, m := range v.Members {
		if m.Key == key && !m.KeyBad {
			return m.Val
		}
	}
	return nil
}

// Has reports whether an object has key.
func (v *Value) Has(key string) bool { return v.Get(key) != nil }

// Keys returns the keys of an object.
func (v *Value) Keys() []string {
	keys := make([]string, 0, len(v.Members))
	for _, m := range v.Members {
		keys = append(keys, m.Key)
	}
	return keys
}

// HasExactly reports whether v is an object with exactly the given keys.
func (v *Value) HasExactly(keys ...string) bool {
	if v == nil || v.Kind != Object || len(v.Members) != len(keys) {
		return false
	}
	for _, k := range keys {
		if !v.Has(k) {
			return false
		}
	}
	return true
}

// IsString reports whether v is a string without a lone surrogate.
func (v *Value) IsString() bool { return v != nil && v.Kind == String && !v.Bad }

// IsInteger reports whether v is a number without a fraction or exponent.
func (v *Value) IsInteger() bool {
	if v == nil || v.Kind != Number {
		return false
	}
	return !strings.ContainsAny(v.Num, ".eEIN")
}

// IsInt64 reports whether v is an integer that fits a signed 64-bit integer.
func (v *Value) IsInt64() bool {
	_, ok := v.Int64()
	return ok
}

// BigInt returns an integer's value.
func (v *Value) BigInt() (*big.Int, bool) {
	if !v.IsInteger() {
		return nil, false
	}
	n, ok := new(big.Int).SetString(v.Num, 10)
	return n, ok
}

// Int64 returns an integer's value when it fits in an int64.
func (v *Value) Int64() (int64, bool) {
	n, ok := v.BigInt()
	if !ok || !n.IsInt64() {
		return 0, false
	}
	return n.Int64(), true
}

// maxReadDepth bounds the nesting the reader accepts; the canonical
// encoder's own limit, 256, is far below it.
const maxReadDepth = 2048

var errJSON = errors.New("not JSON")

// ParseJSON reads UTF-8 JSON text as Python's json module does with
// exact numbers: NaN, Infinity and -Infinity are numbers, a key given twice
// keeps its last value, and anything but whitespace after the value is an error.
func ParseJSON(data []byte) (*Value, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("not UTF-8")
	}
	p := &parser{s: data}
	p.ws()
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.ws()
	if p.i != len(p.s) {
		return nil, errJSON
	}
	return v, nil
}

type parser struct {
	s []byte
	i int
}

func (p *parser) ws() {
	for p.i < len(p.s) {
		switch p.s[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *parser) lit(word string) bool {
	if bytes.HasPrefix(p.s[p.i:], []byte(word)) {
		p.i += len(word)
		return true
	}
	return false
}

func (p *parser) value(depth int) (*Value, error) {
	if depth > maxReadDepth {
		return nil, errors.New("nested too deeply")
	}
	if p.i >= len(p.s) {
		return nil, errJSON
	}
	switch c := p.s[p.i]; {
	case c == '{':
		return p.object(depth)
	case c == '[':
		return p.array(depth)
	case c == '"':
		s, bad, err := p.str()
		if err != nil {
			return nil, err
		}
		return &Value{Kind: String, Str: s, Bad: bad}, nil
	case p.lit("null"):
		return &Value{Kind: Null}, nil
	case p.lit("true"):
		return &Value{Kind: Bool, Bool: true}, nil
	case p.lit("false"):
		return &Value{Kind: Bool}, nil
	case p.lit("NaN"):
		return &Value{Kind: Number, Num: "NaN"}, nil
	case p.lit("Infinity"):
		return &Value{Kind: Number, Num: "Infinity"}, nil
	case p.lit("-Infinity"):
		return &Value{Kind: Number, Num: "-Infinity"}, nil
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	}
	return nil, errJSON
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func (p *parser) number() (*Value, error) {
	start := p.i
	if p.s[p.i] == '-' {
		p.i++
	}
	if p.i >= len(p.s) || !isDigit(p.s[p.i]) {
		return nil, errJSON
	}
	if p.s[p.i] == '0' {
		p.i++
	} else {
		for p.i < len(p.s) && isDigit(p.s[p.i]) {
			p.i++
		}
	}
	if p.i < len(p.s) && p.s[p.i] == '.' {
		p.i++
		if p.i >= len(p.s) || !isDigit(p.s[p.i]) {
			return nil, errJSON
		}
		for p.i < len(p.s) && isDigit(p.s[p.i]) {
			p.i++
		}
	}
	if p.i < len(p.s) && (p.s[p.i] == 'e' || p.s[p.i] == 'E') {
		p.i++
		if p.i < len(p.s) && (p.s[p.i] == '+' || p.s[p.i] == '-') {
			p.i++
		}
		if p.i >= len(p.s) || !isDigit(p.s[p.i]) {
			return nil, errJSON
		}
		for p.i < len(p.s) && isDigit(p.s[p.i]) {
			p.i++
		}
	}
	return &Value{Kind: Number, Num: string(p.s[start:p.i])}, nil
}

func hexVal(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func (p *parser) hex4() (rune, bool) {
	if p.i+4 > len(p.s) {
		return 0, false
	}
	var r rune
	for k := 0; k < 4; k++ {
		h := hexVal(p.s[p.i+k])
		if h < 0 {
			return 0, false
		}
		r = r<<4 | rune(h)
	}
	p.i += 4
	return r, true
}

// appendWTF8 writes a code point, a lone surrogate included, as UTF-8 bytes.
func appendWTF8(b []byte, r rune) []byte {
	if r >= 0xD800 && r <= 0xDFFF {
		return append(b, byte(0xE0|r>>12), byte(0x80|(r>>6)&0x3F), byte(0x80|r&0x3F))
	}
	return utf8.AppendRune(b, r)
}

func (p *parser) str() (string, bool, error) {
	p.i++ // opening quote
	var out []byte
	bad := false
	for {
		if p.i >= len(p.s) {
			return "", false, errJSON
		}
		c := p.s[p.i]
		switch {
		case c == '"':
			p.i++
			return string(out), bad, nil
		case c < 0x20:
			return "", false, errJSON
		case c == '\\':
			p.i++
			if p.i >= len(p.s) {
				return "", false, errJSON
			}
			e := p.s[p.i]
			p.i++
			switch e {
			case '"', '\\', '/':
				out = append(out, e)
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'u':
				r, ok := p.hex4()
				if !ok {
					return "", false, errJSON
				}
				if r >= 0xD800 && r <= 0xDBFF && p.i+6 <= len(p.s) && p.s[p.i] == '\\' && p.s[p.i+1] == 'u' {
					save := p.i
					p.i += 2
					lo, ok := p.hex4()
					if ok && lo >= 0xDC00 && lo <= 0xDFFF {
						out = utf8.AppendRune(out, utf16.DecodeRune(r, lo))
						continue
					}
					p.i = save
				}
				if r >= 0xD800 && r <= 0xDFFF {
					bad = true
				}
				out = appendWTF8(out, r)
			default:
				return "", false, errJSON
			}
		default:
			out = append(out, c)
			p.i++
		}
	}
}

func (p *parser) array(depth int) (*Value, error) {
	p.i++
	v := &Value{Kind: Array, Arr: []*Value{}}
	p.ws()
	if p.i < len(p.s) && p.s[p.i] == ']' {
		p.i++
		return v, nil
	}
	for {
		p.ws()
		e, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		v.Arr = append(v.Arr, e)
		p.ws()
		if p.i >= len(p.s) {
			return nil, errJSON
		}
		if p.s[p.i] == ',' {
			p.i++
			continue
		}
		if p.s[p.i] == ']' {
			p.i++
			return v, nil
		}
		return nil, errJSON
	}
}

func (p *parser) object(depth int) (*Value, error) {
	p.i++
	v := &Value{Kind: Object, Members: []Member{}}
	index := map[string]int{}
	p.ws()
	if p.i < len(p.s) && p.s[p.i] == '}' {
		p.i++
		return v, nil
	}
	for {
		p.ws()
		if p.i >= len(p.s) || p.s[p.i] != '"' {
			return nil, errJSON
		}
		k, kbad, err := p.str()
		if err != nil {
			return nil, err
		}
		p.ws()
		if p.i >= len(p.s) || p.s[p.i] != ':' {
			return nil, errJSON
		}
		p.i++
		p.ws()
		e, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		if at, ok := index[k]; ok {
			v.Members[at].Val = e
		} else {
			index[k] = len(v.Members)
			v.Members = append(v.Members, Member{Key: k, KeyBad: kbad, Val: e})
		}
		p.ws()
		if p.i >= len(p.s) {
			return nil, errJSON
		}
		if p.s[p.i] == ',' {
			p.i++
			continue
		}
		if p.s[p.i] == '}' {
			p.i++
			return v, nil
		}
		return nil, errJSON
	}
}
