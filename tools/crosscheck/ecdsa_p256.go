// Cross-checks tests/fixtures/integrity/vectors/ecdsa.json against the Go
// implementation of C2SP signed-note type 0x02 that the spec points to
// (transparency-dev/witness, now github.com/transparency-dev/formats/note).
//
// It rebuilds the vkey from the private scalar alone, checks the python_*
// signatures and notes with formats/note and golang.org/x/mod/sumdb/note,
// and prints fresh go_* signatures (ECDSA is randomized) for the fixture.
//
// Run it from a scratch directory, with Go 1.26 or later:
//
//	cp ecdsa_p256.go main.go && go mod init crosscheck
//	go get github.com/transparency-dev/formats/note golang.org/x/mod/sumdb/note
//	go run . < path/to/tests/fixtures/integrity/vectors/ecdsa.json
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"

	fnote "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"
)

type input struct {
	Key struct {
		Name          string `json:"name"`
		PrivateScalar string `json:"private_scalar"`
		Spki          string `json:"spki"`
		KeyID         string `json:"key_id"`
		Vkey          string `json:"vkey"`
	} `json:"key"`
	Ed25519Vkey    string `json:"ed25519_vkey"`
	BlockSignature struct {
		Message         string `json:"message"`
		PythonSignature string `json:"python_signature"`
	} `json:"block_signature"`
	Checkpoint struct {
		Text             string `json:"text"`
		PythonSignedNote string `json:"python_signed_note"`
		PythonMixedNote  string `json:"python_mixed_note"`
	} `json:"checkpoint"`
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func check(ok bool, what string) {
	if !ok {
		log.Fatalf("FAILED: %s", what)
	}
	fmt.Fprintf(os.Stderr, "ok: %s\n", what)
}

func names(sigs []note.Signature) []string {
	var out []string
	for _, s := range sigs {
		out = append(out, fmt.Sprintf("%s+%08x", s.Name, s.Hash))
	}
	return out
}

func main() {
	var in input
	must(json.NewDecoder(os.Stdin).Decode(&in))

	// The key, rebuilt from the scalar alone.
	d, err := hex.DecodeString(in.Key.PrivateScalar)
	must(err)
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
	must(err)
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	must(err)
	sum := sha256.Sum256(spki)
	keyHash := binary.BigEndian.Uint32(sum[:4])
	vkey := fmt.Sprintf("%s+%08x+%s", in.Key.Name, keyHash,
		base64.StdEncoding.EncodeToString(append([]byte{0x02}, spki...)))
	check(hex.EncodeToString(spki) == in.Key.Spki, "SPKI DER matches")
	check(vkey == in.Key.Vkey, "vkey matches")

	ecV, err := fnote.NewECDSAVerifier(in.Key.Vkey)
	must(err)
	check(fmt.Sprintf("%s+%08x", ecV.Name(), ecV.KeyHash()) == in.Key.KeyID,
		"formats/note reads the vkey, same key id")
	edV, err := note.NewVerifier(in.Ed25519Vkey)
	must(err)

	// Python's signatures, checked here.
	msg, err := hex.DecodeString(in.BlockSignature.Message)
	must(err)
	pySig, err := base64.StdEncoding.DecodeString(in.BlockSignature.PythonSignature)
	must(err)
	check(ecV.Verify(msg, pySig), "python block signature verifies")
	check(!ecV.Verify(append(msg, 'x'), pySig), "tampered block message fails")

	n, err := note.Open([]byte(in.Checkpoint.PythonSignedNote), note.VerifierList(ecV))
	must(err)
	check(string(n.Text) == in.Checkpoint.Text && len(n.Sigs) == 1,
		"python P-256 checkpoint note opens")
	n, err = note.Open([]byte(in.Checkpoint.PythonMixedNote), note.VerifierList(edV, ecV))
	must(err)
	check(len(n.Sigs) == 2, "python mixed note opens with both keys: "+fmt.Sprint(names(n.Sigs)))
	tampered := []byte(in.Checkpoint.PythonSignedNote)
	tampered[len("sqlalchemy-audit-trail/checkpoint/v1\n{\"block_hash\":\"")] ^= 1
	_, err = note.Open(tampered, note.VerifierList(ecV))
	check(err != nil, "tampered checkpoint note fails: "+fmt.Sprint(err))

	// Signatures made here, for Python to check.
	digest := sha256.Sum256(msg)
	goBlock, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	must(err)
	textDigest := sha256.Sum256([]byte(in.Checkpoint.Text))
	goText, err := ecdsa.SignASN1(rand.Reader, priv, textDigest[:])
	must(err)
	var kh [4]byte
	binary.BigEndian.PutUint32(kh[:], keyHash)
	goNote := in.Checkpoint.Text + "\n" + "— " + in.Key.Name + " " +
		base64.StdEncoding.EncodeToString(append(kh[:], goText...)) + "\n"
	_, err = note.Open([]byte(goNote), note.VerifierList(ecV))
	must(err)
	check(true, "go-signed note opens with formats/note")

	must(json.NewEncoder(os.Stdout).Encode(map[string]string{
		"go_vkey":            vkey,
		"go_block_signature": base64.StdEncoding.EncodeToString(goBlock),
		"go_signed_note":     goNote,
	}))
}
