package ledger

import "fmt"

// Finding kinds a ledger bundle verifier reports (ledger-v1.md, Findings).
const (
	SeqGap                 = "SEQ_GAP"
	LeafMismatch           = "LEAF_MISMATCH"
	MalformedEntry         = "MALFORMED_ENTRY"
	NonCanonical           = "NON_CANONICAL"
	CommitmentMismatch     = "COMMITMENT_MISMATCH"
	PayloadMissing         = "PAYLOAD_MISSING"
	ReceiptMismatch        = "RECEIPT_MISMATCH"
	ChainStartMissing      = "CHAIN_START_MISSING"
	IncarnationMismatch    = "INCARNATION_MISMATCH"
	Truncated              = "TRUNCATED"
	ChainMismatch          = "CHAIN_MISMATCH"
	CheckpointMismatch     = "CHECKPOINT_MISMATCH"
	BadSignature           = "BAD_SIGNATURE"
	KeyNotValid            = "KEY_NOT_VALID"
	KeyCompromised         = "KEY_COMPROMISED"
	RestoreMismatch        = "RESTORE_MISMATCH"
	ManifestMismatch       = "MANIFEST_MISMATCH"
	UnknownKey             = "UNKNOWN_KEY"
	ClockBack              = "CLOCK_BACK"
	Erased                 = "ERASED"
	UnexplainedIncarnation = "UNEXPLAINED_INCARNATION"
	ClusterChanged         = "CLUSTER_CHANGED"
	UnconfirmedUpgrade     = "UNCONFIRMED_UPGRADE"
	UnknownType            = "UNKNOWN_TYPE"
	UncheckedSignatures    = "UNCHECKED_SIGNATURES"
	OutOfScope             = "OUT_OF_SCOPE"
	Unanchored             = "UNANCHORED"
	UnanchoredTail         = "UNANCHORED_TAIL"
)

var noteKinds = map[string]bool{
	ClockBack: true, Erased: true, UnexplainedIncarnation: true, ClusterChanged: true,
	UnconfirmedUpgrade: true, UnknownType: true, UncheckedSignatures: true,
	OutOfScope: true, Unanchored: true, UnanchoredTail: true,
}

// IsNote reports whether a kind is a note rather than a failure.
func IsNote(kind string) bool { return noteKinds[kind] }

// Finding is one failure or note.
type Finding struct {
	Kind    string  `json:"kind"`
	Seq     *int64  `json:"seq,omitempty"`
	EntryID string  `json:"entry_id,omitempty"`
	Group   *string `json:"group,omitempty"`
	Count   *int64  `json:"count,omitempty"`
	Detail  string  `json:"detail"`
}

func (f Finding) key() string {
	s := f.Kind
	if f.Seq != nil {
		s += fmt.Sprintf("|seq=%d", *f.Seq)
	}
	s += "|id=" + f.EntryID
	if f.Group != nil {
		s += "|group=" + *f.Group
	}
	if f.Count != nil {
		s += fmt.Sprintf("|count=%d", *f.Count)
	}
	return s
}

// Report is the result of verifying a ledger bundle.
type Report struct {
	Status     string    `json:"status"`
	Anchor     string    `json:"anchor"`
	VerifiedTo int64     `json:"verified_to"`
	Failures   []Finding `json:"failures"`
	Notes      []Finding `json:"notes"`
	seen       map[string]bool
}

func newReport() *Report {
	return &Report{Failures: []Finding{}, Notes: []Finding{}, seen: map[string]bool{}}
}

func i64(n int64) *int64 { return &n }

// add records a finding; one about an entry (with an entry id) is kept once.
func (r *Report) add(f Finding) {
	if f.EntryID != "" {
		k := f.key()
		if r.seen[k] {
			return
		}
		r.seen[k] = true
	}
	if IsNote(f.Kind) {
		r.Notes = append(r.Notes, f)
	} else {
		r.Failures = append(r.Failures, f)
	}
}

func (r *Report) finish() {
	switch {
	case len(r.Failures) > 0:
		r.Status = "FAILED"
	case len(r.Notes) > 0:
		r.Status = "VALID_WITH_NOTES"
	default:
		r.Status = "VALID"
	}
}
