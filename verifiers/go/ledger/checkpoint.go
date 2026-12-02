package ledger

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Ledger checkpoints (ledger-v1.md, Checkpoints).

const journalLinePrefix = "sqlalchemy-audit-trail/ledger-journal/v1 "

var chainPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Checkpoint is a ledger checkpoint note.
type Checkpoint struct {
	Note        *Note
	Raw         string
	HostOrigin  string
	Chain       string
	Incarnation int64
	Size        int64
	Root        []byte
	// Journal is the journal commitment the journal line states, or nil.
	Journal []byte
}

// decimal reads a decimal integer without sign or leading zeros.
func decimal(s string) (int64, bool) {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

// ParseCheckpoint reads a signed note as a ledger checkpoint.
func ParseCheckpoint(s string) (*Checkpoint, error) {
	note, err := ParseNote(s)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSuffix(note.Text, "\n"), "\n")
	if len(lines) < 3 {
		return nil, errors.New("a checkpoint has an origin, a size and a root")
	}
	c := &Checkpoint{Note: note, Raw: s}
	origin := lines[0]
	last := strings.LastIndexByte(origin, '/')
	if last < 0 {
		return nil, errors.New("a checkpoint's origin names a chain and an incarnation")
	}
	inc := origin[last+1:]
	rest := origin[:last]
	mid := strings.LastIndexByte(rest, '/')
	if mid < 0 {
		return nil, errors.New("a checkpoint's origin names a chain and an incarnation")
	}
	c.HostOrigin, c.Chain = rest[:mid], rest[mid+1:]
	if len(c.HostOrigin) < 1 || len(c.HostOrigin) > 200 || strings.HasSuffix(c.HostOrigin, "/") {
		return nil, errors.New("a checkpoint's host origin is 1 to 200 characters, not ending in /")
	}
	for i := 0; i < len(c.HostOrigin); i++ {
		if ch := c.HostOrigin[i]; ch <= 0x20 || ch >= 0x7F || ch == '+' {
			return nil, errors.New("a checkpoint's host origin is printable ASCII without space or +")
		}
	}
	if !chainPattern.MatchString(c.Chain) {
		return nil, errors.New("a checkpoint's origin names no chain")
	}
	if !strings.HasPrefix(inc, "i") {
		return nil, errors.New("a checkpoint's origin names no incarnation")
	}
	n, ok := decimal(inc[1:])
	if !ok || n < 1 || n > 1<<31-1 {
		return nil, errors.New("a checkpoint's incarnation is from 1 to 2^31 - 1")
	}
	c.Incarnation = n
	size, ok := decimal(lines[1])
	if !ok || size < 1 {
		return nil, errors.New("a checkpoint's size is a decimal integer of at least 1")
	}
	c.Size = size
	root, ok := decodeHash(lines[2])
	if !ok || !canonicalBase64(lines[2]) {
		return nil, errors.New("a checkpoint's root is canonical base64 of 32 bytes")
	}
	c.Root = root
	ext := lines[3:]
	if len(ext) > 0 && strings.HasPrefix(ext[0], journalLinePrefix) {
		b64 := strings.TrimPrefix(ext[0], journalLinePrefix)
		j, ok := decodeHash(b64)
		if !ok || !canonicalBase64(b64) {
			return nil, errors.New("a checkpoint's journal line is canonical base64 of 32 bytes")
		}
		c.Journal = j
		ext = ext[1:]
	}
	for _, line := range ext {
		if !validExtensionLine(line) {
			return nil, errors.New("a checkpoint's extension line is not valid")
		}
	}
	return c, nil
}

const reservedPrefix = "sqlalchemy-audit-trail/"

// validExtensionLine applies the writer's rule for extension lines
// (bundle-v1.md, Checkpoints), as a ledger reader does: at most 1024 bytes
// of UTF-8, not empty or only whitespace, without a control, format,
// surrogate, line or paragraph separator, private-use or unassigned code
// point or an invisible letter, and not starting with the reserved prefix
// in any case.
func validExtensionLine(line string) bool {
	if line == "" || len(line) > 1024 || !utf8.ValidString(line) {
		return false
	}
	blank := true
	for _, r := range line {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Cs, unicode.Zl, unicode.Zp, unicode.Co) ||
			!assigned(r) || invisibleLetters[r] {
			return false
		}
		if !unicode.IsSpace(r) {
			blank = false
		}
	}
	return !blank && !hasPrefixFold(line, reservedPrefix)
}

// invisibleLetters render as blank space: the Hangul fillers and the
// braille blank.
var invisibleLetters = map[rune]bool{0x115F: true, 0x1160: true, 0x3164: true, 0xFFA0: true, 0x2800: true}

// assigned reports whether a code point is assigned (not Cn) in the Unicode
// version of the Go release.
func assigned(r rune) bool {
	return unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z, unicode.C)
}

// hasPrefixFold reports whether s starts with prefix under Unicode simple
// case folding, rune by rune.
func hasPrefixFold(s, prefix string) bool {
	pr := []rune(prefix)
	sr := []rune(s)
	if len(sr) < len(pr) {
		return false
	}
	return strings.EqualFold(string(sr[:len(pr)]), prefix)
}
