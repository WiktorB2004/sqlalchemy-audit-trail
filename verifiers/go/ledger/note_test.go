package ledger

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

const noteText = "audit.example/ledger/box-1/i1\n4\nzFECXOGpjJODGzc30hWz6HWXsYtmMuqjF8svyTt81Do=\n"

func sigLine(name string, hash, sig []byte) string {
	return "— " + name + " " + base64.StdEncoding.EncodeToString(append(append([]byte{}, hash...), sig...)) + "\n"
}

func TestECDSANote(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(der)
	text := "p256+" + hex.EncodeToString(h[:4]) + "+" + base64.StdEncoding.EncodeToString(append([]byte{algECDSA}, der...))
	key, err := ParseVerifierKey(text)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(noteText))
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	cp, err := ParseCheckpoint(noteText + "\n" + sigLine("p256", h[:4], sig))
	if err != nil {
		t.Fatal(err)
	}
	keys := Keys{key.ID: key}
	if c := cp.Note.CheckSignatures(keys); len(c.Verified) != 1 || c.Bad || c.Malformed {
		t.Fatalf("ECDSA signature not verified: %+v", c)
	}
	// A compressed point is another encoding of the same key: refused.
	compressed := elliptic.MarshalCompressed(elliptic.P256(), priv.X, priv.Y)
	other := append(append([]byte{}, der[:len(der)-65]...), compressed...)
	if _, err := ParseVerifierKey("p256+" + hex.EncodeToString(h[:4]) + "+" + base64.StdEncoding.EncodeToString(append([]byte{algECDSA}, other...))); err == nil {
		t.Fatal("a key in another encoding was accepted")
	}
}

func TestEd25519NoteLines(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(append([]byte("k\n\x01"), pub...))
	key, err := ParseVerifierKey("k+" + hex.EncodeToString(h[:4]) + "+" + base64.StdEncoding.EncodeToString(append([]byte{algEd25519}, pub...)))
	if err != nil {
		t.Fatal(err)
	}
	keys := Keys{key.ID: key}
	good := sigLine("k", h[:4], ed25519.Sign(priv, []byte(noteText)))
	n, err := ParseNote(noteText + "\n" + good)
	if err != nil {
		t.Fatal(err)
	}
	if c := n.CheckSignatures(keys); len(c.Verified) != 1 || c.Bad {
		t.Fatalf("not verified: %+v", c)
	}
	n, _ = ParseNote(noteText + "\n" + good + good)
	if c := n.CheckSignatures(keys); !c.Malformed {
		t.Fatal("two lines of one known key are not malformed")
	}
	bad := sigLine("k", h[:4], ed25519.Sign(priv, []byte("other\n")))
	n, _ = ParseNote(noteText + "\n" + bad)
	if c := n.CheckSignatures(keys); !c.Bad {
		t.Fatal("a bad signature verified")
	}
	if _, err := ParseNote(noteText + "\n" + "— k AAAA\n"); err == nil {
		t.Fatal("a signature of 3 bytes was read")
	}
	if _, err := ParseNote(noteText + "\n"); err == nil {
		t.Fatal("an empty signature block was read")
	}
}

func TestCheckpointLines(t *testing.T) {
	root := "zFECXOGpjJODGzc30hWz6HWXsYtmMuqjF8svyTt81Do="
	for _, s := range []string{
		"h/c/i1\n1\n" + root + "\nan extension\n",
		"h/c/i2147483647\n1\n" + root + "\nsqlalchemy-audit-trail/ledger-journal/v1 " + root + "\n",
		"a/b/c/i1\n1\n" + root + "\n",
	} {
		if _, err := ParseCheckpoint(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{
		"h/c/i0\n1\n" + root + "\n",
		"h/c/i01\n1\n" + root + "\n",
		"h/c/i2147483648\n1\n" + root + "\n",
		"h/c/i1\n0\n" + root + "\n",
		"h/c/i1\n01\n" + root + "\n",
		"h+x/c/i1\n1\n" + root + "\n",
		"h /c/i1\n1\n" + root + "\n",
		"/c/i1\n1\n" + root + "\n",
		"h//c/i1\n1\n" + root + "\n",
		"h/c/i1\n1\n" + root + "\nSQLALCHEMY-AUDIT-TRAIL/x\n",
		"h/c/i1\n1\n" + root + "\nsqlalchemy-audit-trail/ledger-journal/v1 x\n",
		"h/c/i1\n1\nzFECXOGpjJODGzc30hWz6HWXsYtmMuqjF8svyTt81Dp=\n",
	} {
		if _, err := ParseCheckpoint(s); err == nil {
			t.Errorf("%q read as a checkpoint", s)
		}
	}
}
