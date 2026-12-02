package ledger

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

// Reading a ledger bundle (ledger-v1.md, Bundles of stream type ledger;
// bundle-v1.md, Layout and Malformed bundles).

// MalformedError is a bundle that is not a ledger bundle: an error, not a report.
type MalformedError struct{ Msg string }

func (e *MalformedError) Error() string { return "malformed bundle: " + e.Msg }

func malformed(format string, args ...interface{}) error {
	return &MalformedError{Msg: fmt.Sprintf(format, args...)}
}

const maxLine = 64 << 20

// Record is an entry record of entries.jsonl or context.jsonl.
type Record struct {
	Seq         int64
	Incarnation int64
	AppendedAt  string
	Micros      int64
	Body        []byte
	LeafHash    []byte
	Payload     []PayloadRow
	Line        []byte
}

// PayloadRow is one stored payload row.
type PayloadRow struct {
	Group string
	Salt  []byte
	Value []byte
}

// CheckpointRecord is a line of checkpoints.jsonl.
type CheckpointRecord struct {
	Checkpoint *Checkpoint
	ProofFrom  int // -1 for none
	ProofPath  [][]byte
}

// File is a zip entry.
type File struct {
	Name string
	Data []byte
}

// ManifestFile is a file the manifest lists.
type ManifestFile struct {
	Name   string
	SHA256 []byte
	Size   int64
	sizeOK bool
}

// Bundle is a ledger bundle read and checked for form.
type Bundle struct {
	Chain       string
	First, Last int64
	Entries     []*Record
	Context     []*Record
	Nodes       map[nodeKey][]byte
	Checkpoints []*CheckpointRecord
	// Files are the entries other than manifest.note, in zip order.
	Files         []File
	HostFiles     []File
	ManifestBytes []byte
	ManifestNote  *Note
	ManifestFiles []ManifestFile
}

// Start is the seq before the scope.
func (b *Bundle) Start() int64 { return b.First - 1 }

var fixedEntries = []string{"header.json", "entries.jsonl", "context.jsonl", "nodes.jsonl", "checkpoints.jsonl", "keys.json"}

// ReadBundle reads a ledger bundle and checks its form.
func ReadBundle(data []byte) (*Bundle, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, malformed("not a readable zip file")
	}
	seen := map[string]bool{}
	var files []File
	for _, f := range zr.File {
		if seen[f.Name] {
			return nil, malformed("%s appears twice", f.Name)
		}
		seen[f.Name] = true
		rc, err := f.Open()
		if err != nil {
			return nil, malformed("%s cannot be read", f.Name)
		}
		body, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return nil, malformed("%s cannot be read", f.Name)
		}
		files = append(files, File{Name: f.Name, Data: body})
	}
	if len(files) < len(fixedEntries)+1 {
		return nil, malformed("the bundle lacks entries of the layout")
	}
	for i, name := range fixedEntries {
		if files[i].Name != name {
			return nil, malformed("entry %d is %q, not %q", i+1, files[i].Name, name)
		}
	}
	last := files[len(files)-1]
	if last.Name != "manifest.note" {
		return nil, malformed("the last entry is not manifest.note")
	}
	b := &Bundle{Files: files[:len(files)-1], ManifestBytes: last.Data}
	for _, f := range files[len(fixedEntries) : len(files)-1] {
		if !strings.HasPrefix(f.Name, "host/") || strings.HasSuffix(f.Name, "/") {
			return nil, malformed("%q between keys.json and manifest.note is not a host file", f.Name)
		}
		b.HostFiles = append(b.HostFiles, f)
	}
	byName := map[string][]byte{}
	for _, f := range files {
		byName[f.Name] = f.Data
	}
	if err := b.readHeader(byName["header.json"]); err != nil {
		return nil, err
	}
	if err := b.readManifest(last.Data); err != nil {
		return nil, err
	}
	if err := b.readKeys(byName["keys.json"]); err != nil {
		return nil, err
	}
	if err := b.readEntries(byName["entries.jsonl"], byName["context.jsonl"]); err != nil {
		return nil, err
	}
	if err := b.readNodes(byName["nodes.jsonl"]); err != nil {
		return nil, err
	}
	if err := b.readCheckpoints(byName["checkpoints.jsonl"]); err != nil {
		return nil, err
	}
	return b, nil
}

func readObject(data []byte, what string) (*Value, error) {
	if len(data) > maxLine {
		return nil, malformed("%s is longer than the limit", what)
	}
	v, err := ParseJSON(data)
	if err != nil || v.Kind != Object {
		return nil, malformed("%s is not a JSON object", what)
	}
	return v, nil
}

type line struct {
	v   *Value
	raw []byte
	n   int
}

func readLines(data []byte, entry string) ([]line, error) {
	var out []line
	if len(data) == 0 {
		return out, nil
	}
	if data[len(data)-1] != '\n' {
		return nil, malformed("the last line of %s does not end in a newline", entry)
	}
	n := 0
	for len(data) > 0 {
		n++
		i := bytes.IndexByte(data, '\n')
		raw := data[:i+1]
		data = data[i+1:]
		v, err := readObject(raw[:len(raw)-1], fmt.Sprintf("%s line %d", entry, n))
		if err != nil {
			return nil, err
		}
		if len(raw) > maxLine {
			return nil, malformed("%s line %d is longer than the limit", entry, n)
		}
		out = append(out, line{v: v, raw: raw, n: n})
	}
	return out, nil
}

func (b *Bundle) readHeader(data []byte) error {
	h, err := readObject(data, "header.json")
	if err != nil {
		return err
	}
	if v, ok := h.Get("bundle_version").Int64(); !ok || v != 1 {
		return malformed("header.json has another bundle_version")
	}
	if st := h.Get("stream_type"); !st.IsString() || st.Str != "ledger" {
		return malformed("header.json's stream_type is not \"ledger\"")
	}
	chain := h.Get("chain")
	if !chain.IsString() || !chainPattern.MatchString(chain.Str) {
		return malformed("header.json has no chain name")
	}
	b.Chain = chain.Str
	scope := h.Get("scope")
	first, ok1 := scope.Get("first").Int64()
	last, ok2 := scope.Get("last").Int64()
	if scope == nil || scope.Kind != Object || !ok1 || !ok2 || first < 1 || last < first {
		return malformed("header.json's scope is not a range of entries")
	}
	b.First, b.Last = first, last
	return nil
}

func (b *Bundle) readKeys(data []byte) error {
	k, err := readObject(data, "keys.json")
	if err != nil {
		return err
	}
	ids := k.Get("key_ids")
	if ids == nil || ids.Kind != Array {
		return malformed("keys.json's key_ids is not an array of text")
	}
	for _, id := range ids.Arr {
		if !id.IsString() {
			return malformed("keys.json's key_ids is not an array of text")
		}
	}
	if h := k.Get("history"); h == nil || (h.Kind != Null && h.Kind != Object) {
		return malformed("keys.json's history is not an object or null")
	}
	return nil
}

func (b *Bundle) readManifest(data []byte) error {
	if len(data) > maxLine {
		return malformed("manifest.note is longer than the limit")
	}
	note, err := ParseNote(string(data))
	if err != nil {
		return malformed("manifest.note is not a note")
	}
	lines := strings.Split(strings.TrimSuffix(note.Text, "\n"), "\n")
	if len(lines) != 2 || lines[0] != "sqlalchemy-audit-trail/bundle-manifest/v1" {
		return malformed("manifest.note's text is not the manifest's two lines")
	}
	m, err := ParseJSON([]byte(lines[1]))
	if err != nil || m.Kind != Object {
		return malformed("manifest.note's second line is not a JSON object")
	}
	if v, ok := m.Get("bundle_version").Int64(); !ok || v != 1 {
		return malformed("manifest.note has another bundle_version")
	}
	if c := m.Get("chain"); !c.IsString() || c.Str != b.Chain {
		return malformed("manifest.note names another chain")
	}
	files := m.Get("files")
	if files == nil || files.Kind != Array {
		return malformed("manifest.note has no files array")
	}
	for _, f := range files.Arr {
		name, sha, size := f.Get("name"), f.Get("sha256"), f.Get("size")
		if f.Kind != Object || !name.IsString() || !sha.IsString() || !size.IsInteger() {
			return malformed("a file of manifest.note is not a name, a sha256 and a size")
		}
		digest, ok := decodeBase64(sha.Str)
		if !ok {
			return malformed("a file of manifest.note has a sha256 that is not base64")
		}
		n, ok := size.Int64()
		b.ManifestFiles = append(b.ManifestFiles, ManifestFile{Name: name.Str, SHA256: digest, Size: n, sizeOK: ok})
	}
	b.ManifestNote = note
	return nil
}

var timestampPattern = regexp.MustCompile(`^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.(\d{6})Z$`)

// ParseTimestamp reads a timestamp in exactly the form
// YYYY-MM-DDTHH:MM:SS.ffffffZ, a real date from year 0001, and gives it in
// microseconds since 1970-01-01T00:00:00Z.
func ParseTimestamp(s string) (int64, bool) {
	m := timestampPattern.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	num := func(t string) int {
		n := 0
		for i := 0; i < len(t); i++ {
			n = n*10 + int(t[i]-'0')
		}
		return n
	}
	y, mo, d, h, mi, sec, us := num(m[1]), num(m[2]), num(m[3]), num(m[4]), num(m[5]), num(m[6]), num(m[7])
	if y < 1 || mo < 1 || mo > 12 || d < 1 || h > 23 || mi > 59 || sec > 59 {
		return 0, false
	}
	t := time.Date(y, time.Month(mo), d, h, mi, sec, us*1000, time.UTC)
	if t.Year() != y || int(t.Month()) != mo || t.Day() != d {
		return 0, false
	}
	return t.Unix()*1_000_000 + int64(us), true
}

func positiveInt(v *Value) (int64, bool) {
	n, ok := v.Int64()
	return n, ok && n >= 1
}

func readRecord(l line, entry string) (*Record, error) {
	v := l.v
	bad := func(field string) error {
		return malformed("%s line %d: %s has the wrong type", entry, l.n, field)
	}
	r := &Record{Line: l.raw}
	var ok bool
	if r.Seq, ok = positiveInt(v.Get("seq")); !ok {
		return nil, bad("seq")
	}
	if r.Incarnation, ok = positiveInt(v.Get("incarnation")); !ok {
		return nil, bad("incarnation")
	}
	at := v.Get("appended_at")
	if !at.IsString() {
		return nil, bad("appended_at")
	}
	if r.Micros, ok = ParseTimestamp(at.Str); !ok {
		return nil, bad("appended_at")
	}
	r.AppendedAt = at.Str
	body := v.Get("body")
	if !body.IsString() {
		return nil, bad("body")
	}
	if r.Body, ok = decodeBase64(body.Str); !ok {
		return nil, bad("body")
	}
	leaf := v.Get("leaf_hash")
	if !leaf.IsString() {
		return nil, bad("leaf_hash")
	}
	if r.LeafHash, ok = decodeBase64(leaf.Str); !ok {
		return nil, bad("leaf_hash")
	}
	payload := v.Get("payload")
	if payload == nil || payload.Kind != Array {
		return nil, bad("payload")
	}
	for i, p := range payload.Arr {
		g, s, val := p.Get("group"), p.Get("salt"), p.Get("value")
		if p.Kind != Object || !g.IsString() || !s.IsString() || !val.IsString() {
			return nil, bad("payload")
		}
		salt, ok1 := decodeBase64(s.Str)
		value, ok2 := decodeBase64(val.Str)
		if !ok1 || !ok2 {
			return nil, bad("payload")
		}
		if i > 0 && r.Payload[i-1].Group >= g.Str {
			return nil, malformed("%s line %d: the payload groups are not distinct and sorted", entry, l.n)
		}
		r.Payload = append(r.Payload, PayloadRow{Group: g.Str, Salt: salt, Value: value})
	}
	return r, nil
}

func (b *Bundle) readEntries(entries, context []byte) error {
	lines, err := readLines(entries, "entries.jsonl")
	if err != nil {
		return err
	}
	inScope := map[int64]*Record{}
	for _, l := range lines {
		r, err := readRecord(l, "entries.jsonl")
		if err != nil {
			return err
		}
		if r.Seq < b.First || r.Seq > b.Last {
			return malformed("entries.jsonl line %d: seq %d is outside the scope", l.n, r.Seq)
		}
		if n := len(b.Entries); n > 0 && r.Seq <= b.Entries[n-1].Seq {
			return malformed("entries.jsonl line %d: seq %d is not above the one before", l.n, r.Seq)
		}
		b.Entries = append(b.Entries, r)
		inScope[r.Seq] = r
	}
	lines, err = readLines(context, "context.jsonl")
	if err != nil {
		return err
	}
	haveStart := false
	for _, l := range lines {
		r, err := readRecord(l, "context.jsonl")
		if err != nil {
			return err
		}
		if n := len(b.Context); n > 0 && r.Seq <= b.Context[n-1].Seq {
			return malformed("context.jsonl line %d: seq %d is not above the one before", l.n, r.Seq)
		}
		// A context entry in scope without its entries.jsonl line (after a
		// gap) is not malformed: the run stops at the gap.
		if r.Seq >= b.First && r.Seq <= b.Last {
			if e, ok := inScope[r.Seq]; ok && !bytes.Equal(e.Line, r.Line) {
				return malformed("context.jsonl line %d: entry %d in scope is not its line in entries.jsonl", l.n, r.Seq)
			}
		}
		if r.Seq == b.Start() {
			haveStart = true
		}
		b.Context = append(b.Context, r)
	}
	if b.Start() > 0 && !haveStart {
		return malformed("context.jsonl lacks the entry at the start, %d", b.Start())
	}
	return nil
}

// frontier lists the nodes of the frontier of size n, largest first.
func frontier(n int64) []nodeKey {
	var out []nodeKey
	var offset int64
	for level := 62; level >= 0; level-- {
		if n&(int64(1)<<uint(level)) != 0 {
			out = append(out, nodeKey{uint(level), offset >> uint(level)})
			offset += int64(1) << uint(level)
		}
	}
	return out
}

func (b *Bundle) readNodes(data []byte) error {
	lines, err := readLines(data, "nodes.jsonl")
	if err != nil {
		return err
	}
	b.Nodes = map[nodeKey][]byte{}
	start := b.Start()
	for _, l := range lines {
		level, ok1 := l.v.Get("level").Int64()
		index, ok2 := l.v.Get("index").Int64()
		h := l.v.Get("hash")
		if !ok1 || !ok2 || !h.IsString() {
			return malformed("nodes.jsonl line %d is not a level, an index and a hash", l.n)
		}
		hash, ok := decodeHash(h.Str)
		if !ok {
			return malformed("nodes.jsonl line %d: the hash is not 32 bytes", l.n)
		}
		if level < 0 || level > 62 || index < 0 || index+1 > start>>uint(level) {
			return malformed("nodes.jsonl line %d: the node is not entirely before the start", l.n)
		}
		k := nodeKey{uint(level), index}
		if _, dup := b.Nodes[k]; dup {
			return malformed("nodes.jsonl line %d: the node comes twice", l.n)
		}
		b.Nodes[k] = hash
	}
	for _, k := range frontier(start) {
		if _, ok := b.Nodes[k]; !ok {
			return malformed("nodes.jsonl lacks node (%d, %d) of the start's frontier", k.level, k.index)
		}
	}
	return nil
}

func (b *Bundle) readCheckpoints(data []byte) error {
	lines, err := readLines(data, "checkpoints.jsonl")
	if err != nil {
		return err
	}
	type pending struct {
		from *Value
		path *Value
	}
	var proofs []pending
	for _, l := range lines {
		src := l.v.Get("source")
		if !src.IsString() || (src.Str != "given" && src.Str != "chain") {
			return malformed("checkpoints.jsonl line %d has another source", l.n)
		}
		if s := l.v.Get("seq"); s == nil || (s.Kind != Null && !s.IsInt64()) {
			return malformed("checkpoints.jsonl line %d: seq is not an integer or null", l.n)
		}
		note := l.v.Get("note")
		if !note.IsString() {
			return malformed("checkpoints.jsonl line %d: the note is not text", l.n)
		}
		cp, err := ParseCheckpoint(note.Str)
		if err != nil {
			return malformed("checkpoints.jsonl line %d: the note is not a ledger checkpoint", l.n)
		}
		proof := l.v.Get("proof")
		if proof == nil {
			return malformed("checkpoints.jsonl line %d has no proof", l.n)
		}
		rec := &CheckpointRecord{Checkpoint: cp, ProofFrom: -1}
		if proof.Kind != Null {
			if !proof.HasExactly("from", "path") {
				return malformed("checkpoints.jsonl line %d: the proof is not a from and a path", l.n)
			}
			proofs = append(proofs, pending{proof.Get("from"), proof.Get("path")})
		} else {
			proofs = append(proofs, pending{})
		}
		b.Checkpoints = append(b.Checkpoints, rec)
	}
	for i, p := range proofs {
		if p.from == nil {
			continue
		}
		from, ok := p.from.Int64()
		if !ok || from < 0 || from >= int64(len(b.Checkpoints)) || int(from) == i ||
			b.Checkpoints[from].Checkpoint.Size >= b.Checkpoints[i].Checkpoint.Size {
			return malformed("checkpoints.jsonl line %d: the proof's from is not a line of a smaller size", i+1)
		}
		if p.path.Kind != Array {
			return malformed("checkpoints.jsonl line %d: the proof's path is not an array", i+1)
		}
		var path [][]byte
		for _, h := range p.path.Arr {
			if !h.IsString() {
				return malformed("checkpoints.jsonl line %d: the proof's path holds a non-hash", i+1)
			}
			hash, ok := decodeHash(h.Str)
			if !ok {
				return malformed("checkpoints.jsonl line %d: the proof's path holds a non-hash", i+1)
			}
			path = append(path, hash)
		}
		b.Checkpoints[i].ProofFrom = int(from)
		b.Checkpoints[i].ProofPath = path
	}
	return nil
}
