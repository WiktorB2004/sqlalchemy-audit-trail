package ledger

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"regexp"
	"sort"
	"strings"
)

// Verifying a ledger bundle (ledger-v1.md, Verification and Verifying a
// ledger bundle).

// Options are the verifier's inputs.
type Options struct {
	// Keys are the trusted verifier keys.
	Keys Keys
	// Checkpoints are trusted ledger checkpoint notes, possibly unsigned.
	Checkpoints []string
	// History is the key history, or nil.
	History History
	// RequireSignatures: every checkpoint used must be signed.
	RequireSignatures bool
	// ManifestSHA256 is the SHA-256 of manifest.note as 64 hex digits, or "".
	ManifestSHA256 string
}

// InputError is an input of the verifier that is not valid.
type InputError struct{ Msg string }

func (e *InputError) Error() string { return "input: " + e.Msg }

type config struct {
	detectRestores bool
	protected      map[string]bool
	reasons        map[string]bool
}

// journal is an erasure journal's erasures, each an item object.
type journal struct {
	items []*Value
}

type restoreState struct {
	entry   *Entry
	pending int64
	proven  int64
	journal *journal
}

type verifier struct {
	b      *Bundle
	opt    Options
	rep    *Report
	tree   *Tree
	start  int64
	ctx    map[int64]*Entry
	ctxAll []*Entry

	config    *config
	receipts  []*Entry // receipts up to the entry being checked, in seq order
	named     map[string]bool
	prev      *Entry
	incStart  int64
	incOpen   bool // restore detection started the incarnation and it holds no ledger.restored yet
	identity  *Value
	restore   *restoreState
	explained map[int64]bool // incarnations a maintenance or restored entry explains
	started   map[int64]int64
	missing   []*Entry
	erasedOK  map[int64]bool // seqs whose missing payload a receipt explains
	changes   []*Entry
	confirmed map[string]bool
	manifests []*Entry
	read      []*Entry
	matched   []int64
	cpEntries []cpEntry
}

type cpEntry struct {
	cp      *Checkpoint
	trusted bool // has a signature line of a trusted key
	ok      bool // passed the entry's checks
}

// Verify verifies a ledger bundle read from data.
func Verify(data []byte, opt Options) (*Report, error) {
	var givenCPs []*Checkpoint
	for _, c := range opt.Checkpoints {
		cp, err := ParseCheckpoint(c)
		if err != nil {
			return nil, &InputError{"a checkpoint given is not a ledger checkpoint note: " + err.Error()}
		}
		givenCPs = append(givenCPs, cp)
	}
	if opt.ManifestSHA256 != "" {
		if _, err := hex.DecodeString(opt.ManifestSHA256); err != nil || len(opt.ManifestSHA256) != 64 {
			return nil, &InputError{"a manifest hash is 64 hex digits"}
		}
	}
	b, err := ReadBundle(data)
	if err != nil {
		return nil, err
	}
	v := &verifier{
		b: b, opt: opt, rep: newReport(), tree: NewTree(), start: b.Start(),
		ctx: map[int64]*Entry{}, named: map[string]bool{}, explained: map[int64]bool{},
		started: map[int64]int64{}, erasedOK: map[int64]bool{}, confirmed: map[string]bool{},
	}
	v.resume()
	v.run()
	v.afterScope()
	v.checkpoints(givenCPs)
	v.manifest()
	v.rep.VerifiedTo = v.lastRead()
	v.rep.finish()
	return v.rep, nil
}

func (v *verifier) fail(kind string, e *Entry, detail string) {
	v.rep.add(Finding{Kind: kind, Seq: i64(e.Seq()), EntryID: e.ID, Detail: detail})
}

func (v *verifier) failGroup(kind string, e *Entry, group, detail string) {
	g := group
	v.rep.add(Finding{Kind: kind, Seq: i64(e.Seq()), EntryID: e.ID, Group: &g, Detail: detail})
}

func (v *verifier) failSeq(kind string, seq int64, detail string) {
	v.rep.add(Finding{Kind: kind, Seq: i64(seq), Detail: detail})
}

func (v *verifier) lastRead() int64 {
	if n := len(v.read); n > 0 {
		return v.read[n-1].Seq()
	}
	return v.start
}

// Step 2: resume from the start.
func (v *verifier) resume() {
	for _, r := range v.b.Context {
		e := readEntry(v.b.Chain, r)
		v.ctx[r.Seq] = e
		v.ctxAll = append(v.ctxAll, e)
	}
	for k, h := range v.b.Nodes {
		v.tree.Store(k.level, k.index, h)
	}
	v.tree.SetSize(v.start)
	if v.start == 0 {
		return
	}
	startRoot, _ := v.tree.Root(v.start)
	var lastStarted, lastRestored *Entry
	for _, e := range v.ctxAll {
		if e.Seq() > v.start {
			break
		}
		proof, err := InclusionProof(v.tree, e.Seq()-1, v.start)
		if err != nil || !VerifyInclusion(e.Seq()-1, v.start, e.Leaf, startRoot, proof) {
			v.fail(ChainMismatch, e, "a context entry up to the start is not in the tree of the start")
		}
		if e.Malformed {
			continue
		}
		switch e.Type {
		case "ledger.chain_started", "ledger.config_changed":
			if c, ok := parseConfig(e.Attrs); ok {
				v.config = c
			}
		case "ledger.incarnation_started":
			lastStarted = e
			v.takeIdentity(e)
		case "ledger.cluster_changed":
			v.takeIdentity(e)
		case "ledger.restored":
			lastRestored = e
		case "ledger.erased":
			v.addReceipt(e)
		}
	}
	v.prev = v.ctx[v.start]
	inc := v.prev.Rec.Incarnation
	v.incStart = 1
	first := int64(0)
	for _, e := range []*Entry{lastStarted, lastRestored} {
		if e != nil && e.Rec.Incarnation == inc && (first == 0 || e.Seq() < first) {
			first = e.Seq()
		}
	}
	if first > 0 {
		v.incStart = first
	}
	v.incOpen = lastStarted != nil && lastStarted.Rec.Incarnation == inc &&
		(lastRestored == nil || lastRestored.Rec.Incarnation != inc)
	// The scope may start inside the re-applied receipts of a restore.
	if lastRestored != nil {
		info, ok := v.readRestored(lastRestored)
		used := int64(0)
		for s := lastRestored.Seq() + 1; s <= v.start; s++ {
			e := v.ctx[s]
			if e == nil || !isReapplied(e) {
				used = -1
				break
			}
			used++
		}
		if ok && used >= 0 && info.reapplied > used {
			v.restore = &restoreState{entry: lastRestored, pending: info.reapplied - used, proven: info.provenSize, journal: v.committedJournal(info)}
		}
	}
}

// takeIdentity takes the to identity of an identity entry before the
// scope; the last identity is the newest entry's, none when its to is not an
// identity.
func (v *verifier) takeIdentity(e *Entry) {
	v.identity = nil
	if to := e.Attrs.Get("to"); isIdentity(to) {
		v.identity = to
	}
}

func (v *verifier) addReceipt(e *Entry) {
	v.receipts = append(v.receipts, e)
	if id := e.Attrs.Get("entry_id"); id.IsString() {
		v.named[id.Str] = true
	}
}

func isReapplied(e *Entry) bool {
	return !e.Malformed && e.Type == "ledger.erased" && e.Attrs.Has("reapplies")
}

// Step 3: the entries in scope.
func (v *verifier) run() {
	expect := v.start + 1
	for _, r := range v.b.Entries {
		if r.Seq != expect {
			break
		}
		e := readEntry(v.b.Chain, r)
		v.check(e)
		v.read = append(v.read, e)
		v.prev = e
		expect++
	}
	if expect <= v.b.Last {
		v.failSeq(SeqGap, expect, "entries are missing from here")
	}
}

func (v *verifier) check(e *Entry) {
	// Leaf.
	if !bytes.Equal(e.Leaf, e.Rec.LeafHash) {
		v.fail(LeafMismatch, e, "the stored leaf hash is not the entry's leaf")
	}
	v.tree.Append(e.Leaf)
	// Body.
	if e.Malformed {
		v.fail(MalformedEntry, e, "the body is not of the entry's form")
	} else if e.NonCanonical {
		v.fail(NonCanonical, e, "the body is not its canonical encoding")
	}
	// Start.
	if e.Seq() == 1 && e.Type != "ledger.chain_started" {
		v.fail(ChainStartMissing, e, "entry 1 is not ledger.chain_started")
	}
	v.checkIncarnation(e)
	if v.prev != nil && e.Rec.Micros < v.prev.Rec.Micros {
		v.fail(ClockBack, e, "appended earlier than the entry before")
	}
	// Re-applied receipts a restore announced.
	if v.restore != nil && v.restore.pending > 0 && !isReapplied(e) {
		v.fail(RestoreMismatch, v.restore.entry, "fewer re-applied receipts follow than it announced")
		v.restore = nil
	}
	if e.Malformed {
		return
	}
	v.checkPayload(e)
	v.checkPackage(e)
}

func (v *verifier) checkIncarnation(e *Entry) {
	inc := e.Rec.Incarnation
	var p int64
	if v.prev != nil {
		p = v.prev.Rec.Incarnation
	}
	ok := true
	switch {
	case e.Seq() == 1:
		ok = inc == 1
	case e.Type == "ledger.incarnation_started":
		ok = inc == p+1
	case e.Type == "ledger.restored":
		ok = inc == p || inc == p+1
	default:
		ok = inc == p
	}
	if !ok {
		v.fail(IncarnationMismatch, e, "the incarnation is not started by its entry")
	}
	if e.Seq() == 1 || inc != p {
		v.incStart = e.Seq()
		v.incOpen = e.Type == "ledger.incarnation_started" && e.Seq() != 1
		if e.Type == "ledger.incarnation_started" && e.Seq() != 1 {
			v.started[inc] = e.Seq()
		}
	}
}

func (v *verifier) checkPayload(e *Entry) {
	have := map[string]bool{}
	for _, row := range e.Rec.Payload {
		have[row.Group] = true
		c, committed := e.Commitments[row.Group]
		got, ok := commitment(row.Group, row.Salt, row.Value)
		if !committed || len(row.Salt) != 16 || !ok || !bytes.Equal(got, c) {
			v.failGroup(CommitmentMismatch, e, row.Group, "a payload row does not match its commitment")
		}
		if !isCanonicalJSON(row.Value) {
			v.failGroup(NonCanonical, e, row.Group, "a payload value is not its canonical encoding")
		}
	}
	for g := range e.Commitments {
		if !have[g] {
			v.missing = append(v.missing, e)
			return
		}
	}
}

var dbWritten = map[string]bool{
	"ledger.incarnation_started": true, "ledger.cluster_changed": true, "ledger.maintenance": true,
	"ledger.bundle_manifest": true, "ledger.restored": true, "ledger.upgrade_confirmed": true,
}

var knownTypes = map[string]bool{
	"ledger.chain_started": true, "ledger.config_changed": true, "ledger.erased": true,
	"ledger.incarnation_started": true, "ledger.cluster_changed": true, "ledger.maintenance": true,
	"ledger.upgrade_confirmed": true, "ledger.checkpoint": true, "ledger.bundle_manifest": true,
	"ledger.restored": true,
}

func (v *verifier) checkPackage(e *Entry) {
	if !isPackageType(e.Type) {
		return
	}
	if !knownTypes[e.Type] {
		v.fail(UnknownType, e, "a package type this verifier does not check")
		return
	}
	malformedEntry := func(detail string) { v.fail(MalformedEntry, e, detail) }
	if len(e.Commitments) != 0 {
		malformedEntry("a package entry has commitments")
	}
	if n, _ := e.Body.Get("type_version").Int64(); n != 1 {
		malformedEntry("a package entry has a type_version other than 1")
	}
	if dbWritten[e.Type] {
		declared, _ := ParseTimestamp(e.Body.Get("declared_at").Str)
		if declared > e.Rec.Micros {
			malformedEntry("declared after its append time")
		}
	}
	if e.Type == "ledger.incarnation_started" || e.Type == "ledger.cluster_changed" {
		if e.Body.Get("actor").Kind != Null {
			malformedEntry("restore detection writes a null actor")
		}
	}
	a := e.Attrs
	switch e.Type {
	case "ledger.chain_started":
		c, ok := parseConfig(a)
		if !ok || e.Seq() != 1 {
			malformedEntry("ledger.chain_started is entry 1 and holds a whole config")
		}
		if ok {
			v.config = c
		}
	case "ledger.config_changed":
		c, ok := parseConfig(a)
		if !ok || (v.config != nil && c.detectRestores != v.config.detectRestores) {
			malformedEntry("ledger.config_changed holds a whole config and keeps detect_restores")
		}
		if ok {
			v.config = c
		}
	case "ledger.erased":
		v.checkReceipt(e)
	case "ledger.incarnation_started", "ledger.cluster_changed":
		v.checkIdentityEntry(e)
	case "ledger.maintenance":
		inc, ok := a.Get("incarnation").Int64()
		r := a.Get("reason")
		if !a.HasExactly("incarnation", "reason") || !ok || inc != e.Rec.Incarnation || !r.IsString() || !reasonPattern.MatchString(r.Str) {
			malformedEntry("ledger.maintenance is not its incarnation and a reason")
		} else {
			v.explained[e.Rec.Incarnation] = true
		}
	case "ledger.upgrade_confirmed":
		v.checkConfirmation(e)
	case "ledger.checkpoint":
		v.checkCheckpointEntry(e)
	case "ledger.bundle_manifest":
		s := a.Get("sha256")
		if _, ok := decodeHash(s.Str); !a.HasExactly("sha256") || !s.IsString() || !ok || !canonicalBase64(s.Str) {
			malformedEntry("ledger.bundle_manifest is not a sha256")
		} else {
			v.manifests = append(v.manifests, e)
		}
	case "ledger.restored":
		v.checkRestored(e)
	}
}

func parseConfig(a *Value) (*config, bool) {
	if !a.HasExactly("detect_restores", "precondition", "protected_types", "reason_codes") {
		return nil, false
	}
	d, pre, pt, rc := a.Get("detect_restores"), a.Get("precondition"), a.Get("protected_types"), a.Get("reason_codes")
	if d.Kind != Bool || (pre.Kind != Null && !pre.IsString()) || pt.Kind != Array || rc.Kind != Array {
		return nil, false
	}
	c := &config{detectRestores: d.Bool, protected: map[string]bool{}, reasons: map[string]bool{}}
	for _, t := range pt.Arr {
		if !t.IsString() || !typePattern.MatchString(t.Str) {
			return nil, false
		}
		c.protected[t.Str] = true
	}
	for _, r := range rc.Arr {
		if !r.IsString() || !reasonPattern.MatchString(r.Str) || isPackageType(r.Str) {
			return nil, false
		}
		c.reasons[r.Str] = true
	}
	return c, true
}

func (v *verifier) checkReceipt(e *Entry) {
	defer v.addReceipt(e)
	if !e.Attrs.Has("reapplies") {
		v.checkReceiptTarget(e, false, nil)
		return
	}
	rs := v.restore
	if rs == nil || rs.pending <= 0 {
		v.fail(ReceiptMismatch, e, "a re-applied receipt no ledger.restored announced")
		v.checkReceiptTarget(e, true, nil)
		return
	}
	rs.pending--
	if rs.pending == 0 {
		v.restore = nil
	}
	v.checkReceiptTarget(e, true, rs)
}

func (v *verifier) checkReceiptTarget(e *Entry, reapplied bool, rs *restoreState) {
	a := e.Attrs
	keysOK := a.HasExactly("entry_id", "incarnation", "reason_code", "seq") ||
		a.HasExactly("entry_id", "incarnation", "reason_code", "seq", "reapplies")
	entryID, inc, seq, reason := a.Get("entry_id"), a.Get("incarnation"), a.Get("seq"), a.Get("reason_code")
	if !keysOK || !isLowerUUID(entryID) || !inc.IsInt64() || !seq.IsInt64() || !reason.IsString() ||
		(reapplied && !isLowerUUID(a.Get("reapplies"))) {
		v.fail(MalformedEntry, e, "a receipt is not its four attributes, or those and reapplies")
		return
	}
	mismatch := func(detail string) { v.fail(ReceiptMismatch, e, detail) }
	ts, ok := seq.Int64()
	var target *Entry
	if ok && ts < e.Seq() {
		target = v.ctx[ts]
	}
	if target == nil {
		mismatch("the receipt names no earlier entry in context.jsonl")
		return
	}
	earlier := v.named[entryID.Str]
	if target.ID == entryID.Str && !earlier {
		v.rep.add(Finding{Kind: Erased, Seq: i64(target.Seq()), EntryID: target.ID, Detail: "a receipt explains the entry's missing payload"})
		v.erasedOK[target.Seq()] = true
	}
	tinc, _ := inc.Int64()
	switch {
	case target.ID != entryID.Str || !inc.IsInteger() || tinc != target.Rec.Incarnation || bigNotEq(inc, target.Rec.Incarnation):
		mismatch("the receipt does not name its target by id and incarnation")
	case target.Malformed:
		mismatch("the receipt's target is malformed")
	case isPackageType(target.Type):
		mismatch("the receipt's target is a package entry")
	case !reapplied && v.config != nil && v.config.protected[target.Type]:
		mismatch("the receipt's target is of a protected type")
	case len(target.Commitments) == 0:
		mismatch("the receipt's target commits to no payload")
	case len(target.Rec.Payload) != 0:
		mismatch("the receipt's target still has payload")
	case earlier:
		mismatch("an earlier receipt named the same entry")
	case !reapplied && (v.config == nil || !v.config.reasons[reason.Str]):
		mismatch("the config does not allow the reason code")
	}
	if !reapplied {
		return
	}
	if rs == nil {
		return
	}
	if ts > rs.proven {
		mismatch("a re-applied receipt's target is above the proven size")
	}
	if rs.journal == nil {
		mismatch("no committed journal to re-apply from")
		return
	}
	found := false
	for _, it := range rs.journal.items {
		if rid := it.Get("receipt_id"); rid.IsString() && rid.Str == a.Get("reapplies").Str &&
			sameJSON(it.Get("entry_id"), entryID) && sameJSON(it.Get("incarnation"), inc) &&
			sameJSON(it.Get("seq"), seq) && sameJSON(it.Get("reason_code"), reason) {
			found = true
			break
		}
	}
	if !found {
		mismatch("the committed journal holds no such erasure")
	}
}

// bigNotEq reports whether an integer value is not n, for values beyond int64.
func bigNotEq(v *Value, n int64) bool {
	b, ok := v.BigInt()
	return !ok || b.Cmp(big.NewInt(n)) != 0
}

func isIdentity(v *Value) bool {
	if !v.HasExactly("server_major", "system_identifier", "table_oid", "timeline") {
		return false
	}
	sid := v.Get("system_identifier")
	if !sid.IsString() || !systemIdentifierPattern.MatchString(sid.Str) {
		return false
	}
	return v.Get("server_major").IsInt64() && v.Get("table_oid").IsInt64() && v.Get("timeline").IsInt64()
}

// systemIdentifierPattern is a decimal integer with an optional - sign and
// no leading zeros.
var systemIdentifierPattern = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// systemIdentifier is an identity's system identifier as the integer it
// names, in its shortest text: "-0" is "0".
func systemIdentifier(id *Value) string {
	if s := id.Get("system_identifier").Str; s != "-0" {
		return s
	}
	return "0"
}

// sameIdentity reports whether two identities name the same integers.
func sameIdentity(a, b *Value) bool {
	if systemIdentifier(a) != systemIdentifier(b) {
		return false
	}
	for _, k := range []string{"server_major", "table_oid", "timeline"} {
		if !sameJSON(a.Get(k), b.Get(k)) {
			return false
		}
	}
	return true
}

// detect applies restore detection's rules to two identities.
func detect(from, to *Value) string {
	changed := func(k string) bool { return !sameJSON(from.Get(k), to.Get(k)) }
	sidChanged := systemIdentifier(from) != systemIdentifier(to)
	switch {
	case changed("table_oid"):
		if sidChanged {
			return "new_cluster"
		}
		return "recreated"
	case sidChanged:
		a, _ := from.Get("server_major").BigInt()
		b, _ := to.Get("server_major").BigInt()
		if b.Cmp(a) > 0 {
			return "cluster_changed"
		}
		return "new_cluster"
	case changed("timeline"):
		return "new_timeline"
	}
	return ""
}

func (v *verifier) checkIdentityEntry(e *Entry) {
	a := e.Attrs
	from, to := a.Get("from"), a.Get("to")
	var ok, read bool
	if e.Type == "ledger.incarnation_started" {
		cause := a.Get("cause")
		read = a.HasExactly("cause", "from", "to") && isIdentity(from) && isIdentity(to)
		ok = read && cause.IsString() &&
			(cause.Str == "new_cluster" || cause.Str == "recreated" || cause.Str == "new_timeline") &&
			detect(from, to) == cause.Str
	} else {
		read = a.HasExactly("from", "to") && isIdentity(from) && isIdentity(to)
		ok = read && detect(from, to) == "cluster_changed"
		v.rep.add(Finding{Kind: ClusterChanged, Seq: i64(e.Seq()), EntryID: e.ID, Detail: "a pg_upgrade"})
		v.changes = append(v.changes, e)
	}
	if ok && v.identity != nil && !sameIdentity(from, v.identity) {
		ok = false
	}
	if !ok {
		v.fail(MalformedEntry, e, "not the identities restore detection writes")
	}
	// The next from is compared with this to only when the entry has
	// exactly its attributes and two identities.
	if read {
		v.identity = to
	}
}

func (v *verifier) checkConfirmation(e *Entry) {
	a := e.Attrs
	entryID, inc, seq := a.Get("entry_id"), a.Get("incarnation"), a.Get("seq")
	if !a.HasExactly("entry_id", "incarnation", "seq") || !isLowerUUID(entryID) || !inc.IsInt64() || !seq.IsInt64() {
		v.fail(MalformedEntry, e, "ledger.upgrade_confirmed is not its three attributes")
		return
	}
	// Only a confirmation that confirmed it blocks a later one.
	earlier := v.confirmed[entryID.Str]
	ts, ok := seq.Int64()
	var target *Entry
	if ok && ts < e.Seq() {
		target = v.ctx[ts]
	}
	if target == nil || target.Malformed || target.Type != "ledger.cluster_changed" || target.ID != entryID.Str ||
		bigNotEq(inc, target.Rec.Incarnation) || earlier {
		v.fail(MalformedEntry, e, "ledger.upgrade_confirmed does not confirm a ledger.cluster_changed")
		return
	}
	v.confirmed[entryID.Str] = true
}

// checkSignatures checks a checkpoint inside an entry. It reports whether a
// trusted key signed it, every known signature verifying in its window.
func (v *verifier) checkSignatures(e *Entry, cp *Checkpoint, restored bool) bool {
	sc := cp.Note.CheckSignatures(v.opt.Keys)
	good := true
	if sc.Malformed || sc.Bad {
		v.fail(BadSignature, e, "a signature of a known key does not verify")
		good = false
	}
	for _, k := range sc.Verified {
		if kind := v.opt.History.Check(k.ID, cp.Size); kind != "" {
			v.fail(kind, e, "a key signed outside its window")
			good = false
		}
	}
	if sc.Known == 0 {
		// A bundle verifier is always given trusted keys, maybe none.
		switch {
		case restored && (v.opt.History != nil || v.opt.RequireSignatures):
			v.fail(RestoreMismatch, e, "the restore's checkpoint has no signature of a trusted key")
		case restored && len(cp.Note.Sigs) == 0:
			v.fail(RestoreMismatch, e, "the restore's checkpoint is unsigned")
		default:
			v.fail(UncheckedSignatures, e, "the checkpoint has no signature of a known key")
		}
		return false
	}
	return good && len(sc.Verified) > 0
}

func (v *verifier) checkCheckpointEntry(e *Entry) {
	a := e.Attrs
	n := a.Get("note")
	var cp *Checkpoint
	if a.HasExactly("note") && n.IsString() {
		cp, _ = ParseCheckpoint(n.Str)
	}
	if cp == nil {
		v.fail(MalformedEntry, e, "ledger.checkpoint is not a note that reads as a checkpoint")
		return
	}
	ok := true
	mismatch := func(detail string) {
		v.fail(CheckpointMismatch, e, detail)
		ok = false
	}
	if cp.Chain != v.b.Chain || cp.Incarnation != e.Rec.Incarnation {
		mismatch("the checkpoint's origin names another chain or incarnation")
	}
	if cp.Size < v.incStart || cp.Size >= e.Seq() {
		mismatch("the checkpoint's size is not in the entry's incarnation, below it")
	} else if match, err := v.tree.RootIsAt(cp.Size, v.tree.Size(), cp.Root); err != nil || !match {
		mismatch("the checkpoint's root is not the tree's at its size")
	}
	if cp.Journal != nil {
		if c, err := v.journalCommitment(v.chainJournal(cp.Size), cp.Size); err != nil || !bytes.Equal(c, cp.Journal) {
			mismatch("the journal line is not the commitment of the chain's journal")
		}
	}
	signed := v.checkSignatures(e, cp, false)
	trusted := false
	for _, s := range cp.Note.Sigs {
		if _, k := v.opt.Keys[s.ID()]; k {
			trusted = true
		}
	}
	v.cpEntries = append(v.cpEntries, cpEntry{cp: cp, trusted: trusted, ok: ok && signed})
}

// chainJournal is the erasures of the journal of size n of the receipts read.
func (v *verifier) chainJournal(n int64) []*Value {
	var items []*Value
	for _, r := range v.receipts {
		if r.Seq() > n {
			continue
		}
		a := r.Attrs
		if !a.HasExactly("entry_id", "incarnation", "reason_code", "seq") &&
			!a.HasExactly("entry_id", "incarnation", "reason_code", "seq", "reapplies") {
			continue
		}
		items = append(items, jobj(
			"entry_id", a.Get("entry_id"), "incarnation", a.Get("incarnation"),
			"reason_code", a.Get("reason_code"), "receipt", jnum(r.Seq()),
			"receipt_id", r.Body.Get("id"), "seq", a.Get("seq")))
	}
	return items
}

func journalForm(chain string, items []*Value, n int64) ([]byte, error) {
	arr := &Value{Kind: Array, Arr: items}
	if items == nil {
		arr.Arr = []*Value{}
	}
	return Canonical(jobj("chain", jstr(chain), "erasures", arr, "size", jnum(n), "v", jnum(1)))
}

func journalCommitmentOf(form []byte) []byte {
	h := sha256.New()
	h.Write([]byte("sqlalchemy-audit-trail/ledger-journal/v1"))
	h.Write([]byte{0})
	h.Write(form)
	return h.Sum(nil)
}

func (v *verifier) journalCommitment(items []*Value, n int64) ([]byte, error) {
	form, err := journalForm(v.b.Chain, items, n)
	if err != nil {
		return nil, err
	}
	return journalCommitmentOf(form), nil
}

type step struct {
	size int64
	root []byte
	path [][]byte
}

type restoredInfo struct {
	cp          *Checkpoint
	incarnation int64
	restored    int64
	reapplied   int64
	journalText *string
	journal     *Value
	lost        *Value
	provenSize  int64
	provenRoot  []byte
	proof       []step
}

// readRestored reads a ledger.restored entry's attributes, each of its type.
func (v *verifier) readRestored(e *Entry) (*restoredInfo, bool) {
	a := e.Attrs
	if !a.HasExactly("checkpoint", "incarnation", "restored_size", "journal", "lost", "proven", "proof", "reapplied") {
		return nil, false
	}
	info := &restoredInfo{}
	c := a.Get("checkpoint")
	if !c.IsString() {
		return nil, false
	}
	cp, err := ParseCheckpoint(c.Str)
	if err != nil {
		return nil, false
	}
	info.cp = cp
	var ok1, ok2, ok3 bool
	info.incarnation, ok1 = a.Get("incarnation").Int64()
	info.restored, ok2 = a.Get("restored_size").Int64()
	info.reapplied, ok3 = a.Get("reapplied").Int64()
	if !ok1 || !ok2 || !ok3 || info.reapplied < 0 {
		return nil, false
	}
	switch j := a.Get("journal"); {
	case j.Kind == Null:
	case j.IsString():
		jv, ok := readJournalText(j.Str)
		if !ok {
			return nil, false
		}
		s := j.Str
		info.journalText, info.journal = &s, jv
	default:
		return nil, false
	}
	lost := a.Get("lost")
	if lost.Kind != Null && (lost.Kind != Array || len(lost.Arr) != 2 || !lost.Arr[0].IsInt64() || !lost.Arr[1].IsInt64()) {
		return nil, false
	}
	info.lost = lost
	if p := a.Get("proven"); p.Kind != Null {
		size, ok := p.Get("size").Int64()
		root, okr := decodeHash(p.Get("root").Str)
		if !p.HasExactly("root", "size") || !ok || size < 1 || !p.Get("root").IsString() || !okr {
			return nil, false
		}
		info.provenSize, info.provenRoot = size, root
	}
	proof := a.Get("proof")
	if proof.Kind != Array {
		return nil, false
	}
	for _, s := range proof.Arr {
		size, ok := s.Get("size").Int64()
		root, okr := decodeHash(s.Get("root").Str)
		path := s.Get("path")
		if !s.HasExactly("path", "root", "size") || !ok || !s.Get("root").IsString() || !okr || path.Kind != Array {
			return nil, false
		}
		st := step{size: size, root: root}
		for _, h := range path.Arr {
			hash, ok := decodeHash(h.Str)
			if !h.IsString() || !ok {
				return nil, false
			}
			st.path = append(st.path, hash)
		}
		info.proof = append(info.proof, st)
	}
	return info, true
}

// readJournalText reads the canonical text of a ledger erasure journal.
func readJournalText(s string) (*Value, bool) {
	j, err := ParseJSON([]byte(s))
	if err != nil || !j.HasExactly("chain", "erasures", "size", "v") || !isCanonicalJSON([]byte(s)) {
		return nil, false
	}
	if n, ok := j.Get("v").Int64(); !ok || n != 1 || !j.Get("chain").IsString() || !j.Get("size").IsInteger() {
		return nil, false
	}
	er := j.Get("erasures")
	if er.Kind != Array {
		return nil, false
	}
	var prev *big.Int
	for _, it := range er.Arr {
		if !it.HasExactly("entry_id", "incarnation", "reason_code", "receipt", "receipt_id", "seq") ||
			!it.Get("entry_id").IsString() || !it.Get("incarnation").IsInteger() || !it.Get("reason_code").IsString() ||
			!it.Get("receipt").IsInteger() || !it.Get("receipt_id").IsString() || !it.Get("seq").IsInteger() {
			return nil, false
		}
		r, _ := it.Get("receipt").BigInt()
		if prev != nil && r.Cmp(prev) <= 0 {
			return nil, false
		}
		prev = r
	}
	return j, true
}

// committedJournal is the journal a restore's re-applied receipts are
// checked against, or nil when there is none.
func (v *verifier) committedJournal(info *restoredInfo) *journal {
	if info.cp.Size <= info.restored {
		return &journal{items: v.chainJournal(info.cp.Size)}
	}
	if info.journal == nil || info.cp.Journal == nil {
		return nil
	}
	if !bytes.Equal(journalCommitmentOf([]byte(*info.journalText)), info.cp.Journal) {
		return nil
	}
	return &journal{items: info.journal.Get("erasures").Arr}
}

func (v *verifier) checkRestored(e *Entry) {
	explainable := v.incOpen
	v.incOpen = false
	info, ok := v.readRestored(e)
	if !ok {
		v.fail(MalformedEntry, e, "ledger.restored is not its attributes, each of its type")
		return
	}
	mismatch := func(detail string) { v.fail(RestoreMismatch, e, detail) }
	cp := info.cp
	C, R := cp.Size, info.restored
	if cp.Chain != v.b.Chain || cp.Incarnation >= e.Rec.Incarnation {
		mismatch("the checkpoint's origin is not the chain at an earlier incarnation")
	}
	if info.incarnation != e.Rec.Incarnation {
		mismatch("incarnation is not the entry's own")
	}
	var p int64
	if v.prev != nil {
		p = v.prev.Rec.Incarnation
	}
	startsIt := e.Rec.Incarnation == p+1
	if startsIt {
		if R < 1 || R >= e.Seq() {
			mismatch("the restored size is not below the entry")
		}
	} else if !explainable {
		mismatch("the incarnation was not started by restore detection, or holds a ledger.restored already")
	} else if e.Rec.Incarnation == 1 || R != v.incStart-1 {
		mismatch("the restored size is not the seq before the incarnation")
	}
	if C > R {
		if info.lost.Kind != Array || bigNotEq(info.lost.Arr[0], R+1) || bigNotEq(info.lost.Arr[1], C) {
			mismatch("lost is not the lost range")
		}
	} else if info.lost.Kind != Null {
		mismatch("lost is not null")
	}
	if C <= R {
		if info.provenRoot == nil || info.provenSize != C || !bytes.Equal(info.provenRoot, cp.Root) || len(info.proof) != 0 {
			mismatch("the proven prefix is not the checkpoint")
		}
	} else if info.provenRoot == nil {
		if len(info.proof) != 0 {
			mismatch("steps without a proven prefix")
		}
	} else {
		if info.provenSize > R {
			mismatch("the proven size is above the restored size")
		}
		size, root := info.provenSize, info.provenRoot
		good := len(info.proof) > 0
		for _, s := range info.proof {
			if s.size <= size || !VerifyConsistency(size, s.size, root, s.root, s.path) {
				good = false
				break
			}
			size, root = s.size, s.root
		}
		if !good || size != C || !bytes.Equal(root, cp.Root) {
			mismatch("the steps do not lead from the proven prefix to the checkpoint")
		}
	}
	if info.provenRoot != nil && info.provenSize < e.Seq() {
		if match, err := v.tree.RootIsAt(info.provenSize, v.tree.Size(), info.provenRoot); err != nil || !match {
			mismatch("the proven root is not the tree's at its size")
		}
	}
	if C <= R {
		if info.journal != nil {
			mismatch("journal is not null")
		}
		c, err := v.journalCommitment(v.chainJournal(C), C)
		if cp.Journal == nil || err != nil || !bytes.Equal(c, cp.Journal) {
			mismatch("the journal line is not the commitment of the chain's journal")
		}
	} else if info.journal != nil {
		j := info.journal
		if cp.Journal == nil || !bytes.Equal(journalCommitmentOf([]byte(*info.journalText)), cp.Journal) {
			mismatch("the journal is not the one the journal line commits to")
		}
		if j.Get("chain").Str != v.b.Chain || bigNotEq(j.Get("size"), C) {
			mismatch("the journal is not of the chain at the checkpoint's size")
		}
		var listed []*Value
		for _, it := range j.Get("erasures").Arr {
			if r, _ := it.Get("receipt").BigInt(); r.Cmp(big.NewInt(info.provenSize)) <= 0 {
				listed = append(listed, it)
			}
		}
		a := &Value{Kind: Array, Arr: append([]*Value{}, listed...)}
		b := &Value{Kind: Array, Arr: append([]*Value{}, v.chainJournal(info.provenSize)...)}
		if !sameJSON(a, b) {
			mismatch("the journal does not list the chain's receipts up to the proven size")
		}
	}
	v.checkSignatures(e, cp, true)
	v.explained[e.Rec.Incarnation] = true
	v.restore = &restoreState{entry: e, pending: info.reapplied, proven: info.provenSize, journal: v.committedJournal(info)}
	if info.reapplied == 0 {
		v.restore = nil
	}
}

// Step 4: what follows the scope.
func (v *verifier) afterScope() {
	last := v.b.Last
	reachedLast := v.lastRead() == last
	// Re-applied receipts a restore still awaits.
	if v.restore != nil && v.restore.pending > 0 {
		count := int64(0)
		if reachedLast {
			for s := last + 1; count < v.restore.pending; s++ {
				e := v.ctx[s]
				if e == nil || !isReapplied(e) {
					break
				}
				count++
			}
			if count > 0 {
				v.rep.add(Finding{Kind: OutOfScope, Seq: i64(last + 1), Count: i64(count), Detail: "re-applied receipts after the scope count for the restore"})
			}
		}
		if count < v.restore.pending {
			v.fail(RestoreMismatch, v.restore.entry, "fewer re-applied receipts follow than it announced")
		}
	}
	// Missing payload.
	for _, e := range v.missing {
		if v.erasedOK[e.Seq()] {
			continue
		}
		outside := false
		for _, c := range v.ctxAll {
			if c.Seq() <= last || c.Malformed || c.Type != "ledger.erased" {
				continue
			}
			// Named by its entry id alone, in any case; the seq is not compared.
			if id := c.Attrs.Get("entry_id"); isUUID(id) && strings.ToLower(id.Str) == e.ID {
				outside = true
				break
			}
		}
		if outside {
			v.rep.add(Finding{Kind: OutOfScope, Seq: i64(e.Seq()), EntryID: e.ID, Detail: "a receipt after the scope erased the payload"})
		} else {
			v.fail(PayloadMissing, e, "a committed group has no row and no receipt")
		}
	}
	// Cluster changes.
	for _, e := range v.changes {
		if v.confirmed[e.ID] {
			continue
		}
		outside := false
		for _, c := range v.ctxAll {
			if c.Seq() <= last || c.Malformed || c.Type != "ledger.upgrade_confirmed" {
				continue
			}
			id, seq := c.Attrs.Get("entry_id"), c.Attrs.Get("seq")
			if id.IsString() && id.Str == e.ID && !bigNotEq(seq, e.Seq()) {
				outside = true
				break
			}
		}
		if outside {
			v.rep.add(Finding{Kind: OutOfScope, Seq: i64(e.Seq()), EntryID: e.ID, Detail: "a confirmation after the scope confirms the cluster change"})
		} else {
			v.rep.add(Finding{Kind: UnconfirmedUpgrade, Seq: i64(e.Seq()), EntryID: e.ID, Detail: "no ledger.upgrade_confirmed confirms the cluster change"})
		}
	}
	// Incarnations.
	var incs []int64
	for inc := range v.started {
		incs = append(incs, inc)
	}
	sort.Slice(incs, func(i, j int) bool { return incs[i] < incs[j] })
	for _, inc := range incs {
		if !v.explained[inc] {
			v.failSeq(UnexplainedIncarnation, v.started[inc], "no ledger.maintenance or ledger.restored explains the incarnation")
		}
	}
}

// entryAt is the entry at seq the bundle holds, read or in context.
func (v *verifier) entryAt(seq int64) *Entry {
	if seq > v.start && seq <= v.lastRead() {
		return v.read[seq-v.start-1]
	}
	return v.ctx[seq]
}

// Step 5: the trusted checkpoints.
func (v *verifier) checkpoints(given []*Checkpoint) {
	trusted := append([]*Checkpoint{}, given...)
	for _, r := range v.b.Checkpoints {
		for _, s := range r.Checkpoint.Note.Sigs {
			if _, ok := v.opt.Keys[s.ID()]; ok {
				trusted = append(trusted, r.Checkpoint)
				break
			}
		}
	}
	seen := map[string]bool{}
	for _, cp := range trusted {
		if seen[cp.Raw] {
			continue
		}
		seen[cp.Raw] = true
		if v.checkTrusted(cp) {
			v.matched = append(v.matched, cp.Size)
		}
	}
	for _, c := range v.cpEntries {
		if c.trusted && c.ok {
			v.matched = append(v.matched, c.cp.Size)
		}
	}
	for i, r := range v.b.Checkpoints {
		if r.ProofFrom < 0 {
			continue
		}
		from := v.b.Checkpoints[r.ProofFrom].Checkpoint
		own := r.Checkpoint
		if !VerifyConsistency(from.Size, own.Size, from.Root, own.Root, r.ProofPath) {
			v.failSeq(ChainMismatch, own.Size, fmt.Sprintf("the proof of checkpoints.jsonl line %d does not hold", i+1))
		}
	}
	if len(v.matched) == 0 {
		v.rep.Anchor = "UNANCHORED"
		return
	}
	v.rep.Anchor = "ANCHORED"
	if top := v.maxMatched(); v.lastRead() > top {
		v.rep.add(Finding{Kind: UnanchoredTail, Seq: i64(top + 1), Count: i64(v.lastRead() - top), Detail: "entries after the newest checkpoint that matched"})
	}
}

func (v *verifier) maxMatched() int64 {
	var top int64
	for _, s := range v.matched {
		if s > top {
			top = s
		}
	}
	return top
}

func (v *verifier) checkTrusted(cp *Checkpoint) bool {
	size := cp.Size
	if size > v.b.Last {
		v.failSeq(OutOfScope, size, "a checkpoint after the scope")
		return false
	}
	if len(cp.Note.Sigs) == 0 {
		if v.opt.RequireSignatures {
			v.failSeq(BadSignature, size, "an unsigned checkpoint, with signatures required")
			return false
		}
	} else {
		sc := cp.Note.CheckSignatures(v.opt.Keys)
		if sc.Malformed || sc.Bad {
			v.failSeq(BadSignature, size, "a signature of a trusted key does not verify")
			return false
		}
		if len(sc.Verified) == 0 {
			v.failSeq(UnknownKey, size, "signed only by unknown keys")
			return false
		}
		inWindow := true
		for _, k := range sc.Verified {
			if kind := v.opt.History.Check(k.ID, size); kind != "" {
				v.failSeq(kind, size, "a key signed outside its window")
				inWindow = false
			}
		}
		if !inWindow {
			return false
		}
	}
	if cp.Chain != v.b.Chain {
		v.failSeq(ChainMismatch, size, "a checkpoint of another chain")
		return false
	}
	switch {
	case size < v.start:
		match, err := v.tree.RootIsAt(size, v.start, cp.Root)
		if err != nil {
			v.failSeq(OutOfScope, size, "the bundle lacks a node of the checkpoint's proof")
			return false
		}
		if !match {
			v.failSeq(ChainMismatch, size, "the checkpoint's root does not lead to the start's")
			return false
		}
	case size > v.lastRead():
		v.failSeq(Truncated, size, "a checkpoint above the entries read")
		return false
	default:
		root, err := v.tree.Root(size)
		if err != nil || !bytes.Equal(root, cp.Root) {
			v.failSeq(ChainMismatch, size, "the checkpoint's root is not the tree's at its size")
			return false
		}
	}
	if e := v.entryAt(size); e != nil && e.Rec.Incarnation != cp.Incarnation {
		v.failSeq(ChainMismatch, size, "the checkpoint's incarnation is not the entry's at its size")
		return false
	}
	return true
}

// Step 6: keys.json and the manifest.
func (v *verifier) manifest() {
	mm := func(detail string) { v.rep.add(Finding{Kind: ManifestMismatch, Detail: detail}) }
	entries := map[string][]byte{}
	for _, f := range v.b.Files {
		entries[f.Name] = f.Data
	}
	listed := map[string]bool{}
	var order []string
	for _, f := range v.b.ManifestFiles {
		data, ok := entries[f.Name]
		if !ok {
			mm(fmt.Sprintf("%s is listed but not in the bundle", f.Name))
			continue
		}
		listed[f.Name] = true
		order = append(order, f.Name)
		sum := sha256.Sum256(data)
		if !bytes.Equal(sum[:], f.SHA256) || !f.sizeOK || f.Size != int64(len(data)) {
			mm(fmt.Sprintf("%s does not match the manifest", f.Name))
		}
	}
	var zipOrder []string
	for _, f := range v.b.Files {
		if !listed[f.Name] {
			mm(fmt.Sprintf("%s is not listed in the manifest", f.Name))
			continue
		}
		zipOrder = append(zipOrder, f.Name)
	}
	if strings.Join(order, "\x00") != strings.Join(zipOrder, "\x00") {
		mm("the manifest lists the entries in another order than the zip")
	}
	anchored := false
	note := v.b.ManifestNote
	if len(note.Sigs) > 0 {
		sc := note.CheckSignatures(v.opt.Keys)
		if sc.Known > 0 {
			if sc.Malformed || sc.Bad {
				v.rep.add(Finding{Kind: BadSignature, Detail: "a signature of the manifest does not verify"})
			}
			for _, k := range sc.Verified {
				if kind := v.opt.History.Check(k.ID, v.b.Last); kind != "" {
					v.failSeq(kind, v.b.Last, "a key signed the manifest outside its window")
				} else if !sc.Malformed && !sc.Bad {
					anchored = true
				}
			}
		}
	}
	if v.opt.ManifestSHA256 != "" {
		sum := sha256.Sum256(v.b.ManifestBytes)
		if hex.EncodeToString(sum[:]) == strings.ToLower(v.opt.ManifestSHA256) {
			anchored = true
		} else {
			mm("manifest.note is not of the hash given")
		}
	}
	if !anchored && len(v.matched) > 0 {
		digest := v.hostFilesDigest()
		top := v.maxMatched()
		for _, e := range v.manifests {
			if e.Seq() <= top && e.Attrs.Get("sha256").Str == base64.StdEncoding.EncodeToString(digest) {
				anchored = true
				break
			}
		}
	}
	if !anchored {
		for _, f := range v.b.HostFiles {
			v.rep.add(Finding{Kind: Unanchored, Detail: f.Name + " is under a manifest that is not anchored"})
		}
	}
}

// hostFilesDigest is the digest a ledger.bundle_manifest entry holds, over
// the host files in zip order.
func (v *verifier) hostFilesDigest() []byte {
	files := &Value{Kind: Array, Arr: []*Value{}}
	for _, f := range v.b.HostFiles {
		sum := sha256.Sum256(f.Data)
		files.Arr = append(files.Arr, jobj("name", jstr(f.Name), "sha256", jstr(base64.StdEncoding.EncodeToString(sum[:])), "size", jnum(int64(len(f.Data)))))
	}
	form, err := Canonical(jobj("chain", jstr(v.b.Chain), "files", files))
	if err != nil {
		return nil
	}
	h := sha256.New()
	h.Write([]byte("sqlalchemy-audit-trail/ledger-host-files/v1"))
	h.Write([]byte{0})
	h.Write(form)
	return h.Sum(nil)
}
