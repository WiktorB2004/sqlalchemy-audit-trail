package ledger

import (
	"errors"
	"math/big"
	"sort"
	"strings"
	"unicode/utf16"
)

// The limits of the canonical encoding (canonical.md, Limits).
const (
	maxDigits = 4300
	maxDepth  = 256
)

// ErrNoEncoding is returned for a value the canonical encoding refuses.
var ErrNoEncoding = errors.New("no canonical encoding")

// Canonical returns the canonical encoding of v (docs/spec/canonical.md).
func Canonical(v *Value) ([]byte, error) {
	var b strings.Builder
	if err := encode(&b, v, 1); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

func encode(b *strings.Builder, v *Value, depth int) error {
	switch v.Kind {
	case Null:
		b.WriteString("null")
	case Bool:
		if v.Bool {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case Number:
		text, err := CanonicalNumber(v.Num)
		if err != nil {
			return err
		}
		b.WriteString(text)
	case String:
		if v.Bad {
			return ErrNoEncoding
		}
		return encodeString(b, v.Str)
	case Array:
		if depth > maxDepth {
			return ErrNoEncoding
		}
		b.WriteByte('[')
		for i, e := range v.Arr {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := encode(b, e, depth+1); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case Object:
		if depth > maxDepth {
			return ErrNoEncoding
		}
		members := make([]Member, len(v.Members))
		copy(members, v.Members)
		for _, m := range members {
			if m.KeyBad {
				return ErrNoEncoding
			}
		}
		sort.Slice(members, func(i, j int) bool { return utf16Less(members[i].Key, members[j].Key) })
		b.WriteByte('{')
		for i, m := range members {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := encodeString(b, m.Key); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := encode(b, m.Val, depth+1); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return ErrNoEncoding
	}
	return nil
}

// utf16Less compares two strings as sequences of UTF-16 code units.
func utf16Less(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func encodeString(b *strings.Builder, s string) error {
	const hex = "0123456789abcdef"
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == 0:
			return ErrNoEncoding
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20:
			b.WriteString(`\u00`)
			b.WriteByte(hex[r>>4])
			b.WriteByte(hex[r&0xF])
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return nil
}

// CanonicalNumber writes a JSON number's text in the canonical form: plain
// decimal, no exponent, no trailing fraction zeros, at most 4300 digits.
func CanonicalNumber(text string) (string, error) {
	if text == "NaN" || text == "Infinity" || text == "-Infinity" {
		return "", ErrNoEncoding
	}
	neg := strings.HasPrefix(text, "-")
	t := strings.TrimPrefix(text, "-")
	mant, expText := t, ""
	if i := strings.IndexAny(t, "eE"); i >= 0 {
		mant, expText = t[:i], t[i+1:]
	}
	intPart, frac := mant, ""
	if i := strings.IndexByte(mant, '.'); i >= 0 {
		intPart, frac = mant[:i], mant[i+1:]
	}
	digits := strings.TrimLeft(intPart+frac, "0")
	if digits == "" {
		return "0", nil
	}
	// value = digits * 10^q
	q := big.NewInt(int64(-len(frac)))
	trimmed := strings.TrimRight(digits, "0")
	q.Add(q, big.NewInt(int64(len(digits)-len(trimmed))))
	digits = trimmed
	if expText != "" {
		e, ok := new(big.Int).SetString(strings.TrimPrefix(expText, "+"), 10)
		if !ok {
			return "", ErrNoEncoding
		}
		q.Add(q, e)
	}
	n := int64(len(digits))
	if q.Cmp(big.NewInt(maxDigits)) > 0 || q.Cmp(big.NewInt(-maxDigits-1)) < 0 {
		return "", ErrNoEncoding
	}
	qi := q.Int64()
	var out string
	var count int64
	switch {
	case qi >= 0:
		count = n + qi
		if count > maxDigits {
			return "", ErrNoEncoding
		}
		out = digits + strings.Repeat("0", int(qi))
	case -qi < n:
		count = n
		if count > maxDigits {
			return "", ErrNoEncoding
		}
		out = digits[:n+qi] + "." + digits[n+qi:]
	default:
		count = 1 - qi
		if count > maxDigits {
			return "", ErrNoEncoding
		}
		out = "0." + strings.Repeat("0", int(-qi-n)) + digits
	}
	if neg {
		out = "-" + out
	}
	return out, nil
}
