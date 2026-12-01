"""ECDSA P-256 keys and signatures (C2SP signed-note type 0x02), and KeyVerifier.

The vectors in ``ecdsa.json`` were cross-checked with the Go implementation
the spec points to (see ``tools/crosscheck``): the
``python_*`` signatures verify there, the ``go_*`` ones were made there.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_der_public_key,
)

from audit_trail.integrity._checkpoint import Checkpoint
from audit_trail.integrity._ecdsa import EcdsaP256Signer, EcdsaP256Verifier
from audit_trail.integrity._ed25519 import Ed25519Signer, Ed25519Verifier
from audit_trail.integrity._keys import KeyVerifier
from audit_trail.integrity._note import NoteError, parse_note, verify_note
from audit_trail.integrity._sign import (
    NOTE_SIGNATURE_TYPES,
    SignatureVerifier,
    Signer,
    block_signature_message,
    note_key_hash,
    sign_block,
    split_key_id,
)

VECTOR_DIR = Path(__file__).parent.parent / "fixtures" / "integrity" / "vectors"
VECTORS: dict[str, Any] = json.loads((VECTOR_DIR / "ecdsa.json").read_text())
NOTES: dict[str, Any] = json.loads((VECTOR_DIR / "notes.json").read_text())
KEY = VECTORS["key"]
BLOCK = VECTORS["block_signature"]
CHECKPOINT = VECTORS["checkpoint"]
ED_KEY = NOTES["keys"][0]


def private_key() -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(int(KEY["private_scalar"], 16), ec.SECP256R1())


def signer() -> EcdsaP256Signer:
    return EcdsaP256Signer(KEY["name"], private_key())


def ed_signer() -> Ed25519Signer:
    return Ed25519Signer.from_seed(ED_KEY["name"], bytes.fromhex(ED_KEY["seed"]))


def verifier() -> EcdsaP256Verifier:
    return EcdsaP256Verifier([KEY["vkey"]])


# -- keys ----------------------------------------------------------------------


def test_key_vector() -> None:
    made = signer()
    assert made.public_key.hex() == KEY["spki"]
    assert made.key_id == KEY["key_id"]
    assert made.vkey == KEY["vkey"]
    assert made.algorithm == "ecdsa-p256-sha256"
    name, key_hash = split_key_id(made.key_id)
    assert name == KEY["name"]
    assert NOTE_SIGNATURE_TYPES["ecdsa-p256-sha256"] == 0x02
    assert key_hash == note_key_hash(name, 0x02, made.public_key)


def test_the_key_hash_is_of_the_spki_alone() -> None:
    import hashlib

    spki = bytes.fromhex(KEY["spki"])
    assert (
        note_key_hash("any.example/name", 0x02, spki)
        == (hashlib.sha256(spki).digest()[:4])
    )
    # Ed25519 keeps the name-and-type rule.
    assert note_key_hash("a", 0x01, b"k") == hashlib.sha256(b"a\n\x01k").digest()[:4]


def test_the_witness_example_key_is_read() -> None:
    example = VECTORS["witness_example"]
    found = EcdsaP256Verifier([example["vkey"]])
    assert found.key_algorithm(example["key_id"]) == "ecdsa-p256-sha256"


def test_the_reference_meets_the_protocols() -> None:
    assert isinstance(signer(), Signer)
    assert isinstance(verifier(), SignatureVerifier)
    assert isinstance(KeyVerifier([KEY["vkey"]]), SignatureVerifier)


def test_a_pem_key_round_trips() -> None:
    pem = private_key().private_bytes(
        Encoding.PEM, PrivateFormat.PKCS8, BestAvailableEncryption(b"pw")
    )
    assert EcdsaP256Signer.from_pem(KEY["name"], pem, b"pw").vkey == KEY["vkey"]
    sec1 = private_key().private_bytes(
        Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption()
    )
    assert EcdsaP256Signer.from_pem(KEY["name"], sec1).vkey == KEY["vkey"]


def test_other_curves_are_refused() -> None:
    p384 = ec.generate_private_key(ec.SECP384R1())
    with pytest.raises(ValueError, match="P-256"):
        EcdsaP256Signer("a.example/k", p384)
    pem = p384.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    with pytest.raises(ValueError, match="P-256"):
        EcdsaP256Signer.from_pem("a.example/k", pem)
    spki = p384.public_key().public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    )
    key_hash = note_key_hash("a.example/k", 0x02, spki).hex()
    vkey = f"a.example/k+{key_hash}+" + base64.b64encode(b"\x02" + spki).decode()
    with pytest.raises(ValueError, match="P-256"):
        EcdsaP256Verifier([vkey])
    with pytest.raises(ValueError, match="P-256"):
        EcdsaP256Signer.from_pem("a.example/k", ed_signer_pem())


def ed_signer_pem() -> bytes:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    return Ed25519PrivateKey.generate().private_bytes(
        Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
    )


def compressed_vkey() -> str:
    key = private_key().public_key()
    point = key.public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
    # The SPKI of P-256 with a compressed point: same header, shorter BIT STRING.
    spki = bytes.fromhex("3039301306072a8648ce3d020106082a8648ce3d030107032200") + point
    key_hash = note_key_hash(KEY["name"], 0x02, spki).hex()
    return f"{KEY['name']}+{key_hash}+" + base64.b64encode(b"\x02" + spki).decode()


@pytest.mark.parametrize(
    "vkey",
    [
        KEY["vkey"].replace(KEY["key_id"], KEY["name"] + "+00000000"),
        KEY["vkey"].replace("+AjBZ", "+AzBZ"),
        ED_KEY["vkey"],
        KEY["key_id"],
        KEY["vkey"][:-8] + "AAAAAAA=",
        compressed_vkey(),
    ],
    ids=["wrong hash", "wrong type", "ed25519", "no key", "bad DER", "compressed"],
)
def test_a_bad_vkey_is_refused(vkey: str) -> None:
    with pytest.raises(ValueError, match=r"key|hash|ECDSA"):
        EcdsaP256Verifier([vkey])


def test_two_keys_with_one_key_id_are_refused() -> None:
    # Two real P-256 keys whose 4-byte key hashes collide (found by a
    # birthday search over small scalars).
    first, second = (
        EcdsaP256Signer("audit.example/k", ec.derive_private_key(n, ec.SECP256R1()))
        for n in (111185, 112152)
    )
    assert first.key_id == second.key_id
    with pytest.raises(ValueError, match="two different keys"):
        EcdsaP256Verifier([first.vkey, second.vkey])
    # The same key twice is one key.
    assert EcdsaP256Verifier([KEY["vkey"], KEY["vkey"]]).key_algorithm(KEY["key_id"])
    # The key hash does not cover the name: one key under two names is two
    # key ids with one hash.
    renamed = EcdsaP256Signer("audit.example/other", private_key())
    assert renamed.key_id.rpartition("+")[2] == KEY["key_id"].rpartition("+")[2]
    both = EcdsaP256Verifier([KEY["vkey"], renamed.vkey])
    assert both.key_algorithm(renamed.key_id) == "ecdsa-p256-sha256"


# -- block signatures ----------------------------------------------------------


def test_block_signature_vectors() -> None:
    block_hash = bytes.fromhex(BLOCK["block_hash"])
    message = block_signature_message(block_hash)
    assert message.hex() == BLOCK["message"]
    for name in ("python_signature", "go_signature"):
        signature = base64.b64decode(BLOCK[name])
        assert verifier().verify(KEY["key_id"], "ecdsa-p256-sha256", message, signature)
        assert not verifier().verify(
            KEY["key_id"], "ecdsa-p256-sha256", message + b"x", signature
        )
        assert not verifier().verify(KEY["key_id"], "ed25519", message, signature)


def test_a_block_signed_here_verifies_and_a_tampered_one_fails() -> None:
    block_hash = bytes.fromhex(BLOCK["block_hash"])
    signature, key_id, alg = sign_block(signer(), block_hash)
    assert (key_id, alg) == (KEY["key_id"], "ecdsa-p256-sha256")
    message = block_signature_message(block_hash)
    assert verifier().verify(key_id, alg, message, signature)
    other = block_signature_message(bytes(32))
    assert not verifier().verify(key_id, alg, other, signature)
    flipped = bytearray(signature)
    flipped[-1] ^= 1
    assert not verifier().verify(key_id, alg, message, bytes(flipped))


def test_a_signature_not_in_der_is_refused() -> None:
    message = block_signature_message(bytes.fromhex(BLOCK["block_hash"]))
    signature = base64.b64decode(BLOCK["python_signature"])
    r, s = decode_dss_signature(signature)
    assert encode_dss_signature(r, s) == signature
    raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    assert not verifier().verify(KEY["key_id"], "ecdsa-p256-sha256", message, raw)
    # The same (r, s) with a long-form length is BER, not DER.
    body = signature[2:]
    ber = b"\x30\x81" + bytes([len(body)]) + body
    assert not verifier().verify(KEY["key_id"], "ecdsa-p256-sha256", message, ber)


def test_signatures_are_of_the_sha256_digest() -> None:
    message = b"any message"
    signature = signer().sign(message)
    public_key = load_der_public_key(signer().public_key)
    assert isinstance(public_key, ec.EllipticCurvePublicKey)
    public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))


# -- checkpoints ----------------------------------------------------------------


@pytest.mark.parametrize("name", ["python_signed_note", "go_signed_note"])
def test_a_p256_checkpoint_verifies(name: str) -> None:
    checkpoint = Checkpoint.from_note(CHECKPOINT[name])
    assert checkpoint.text == CHECKPOINT["text"] == NOTES["checkpoint"]["text"]
    assert checkpoint.to_note() == CHECKPOINT[name]
    assert checkpoint.verify(verifier()) == [KEY["key_id"]]
    assert checkpoint.verify(KeyVerifier([KEY["vkey"]])) == [KEY["key_id"]]


@pytest.mark.parametrize("name", ["python_signed_note", "go_signed_note"])
def test_a_tampered_p256_checkpoint_fails(name: str) -> None:
    tampered = CHECKPOINT[name].replace('"seq":3', '"seq":4')
    with pytest.raises(NoteError) as info:
        Checkpoint.from_note(tampered).verify(verifier())
    assert info.value.reason == "BAD_SIGNATURE"


def test_a_checkpoint_signed_here_round_trips() -> None:
    checkpoint = Checkpoint.from_note(NOTES["checkpoint"]["unsigned_note"])
    signed = checkpoint.signed([signer()])
    again = Checkpoint.from_note(signed.to_note())
    assert again.verify(verifier()) == [KEY["key_id"]]


# -- the mixed verifier ----------------------------------------------------------


def mixed() -> KeyVerifier:
    return KeyVerifier([ED_KEY["vkey"], KEY["vkey"]])


def test_a_note_signed_by_both_types_verifies_with_the_mixed_verifier() -> None:
    note = CHECKPOINT["python_mixed_note"]
    checkpoint = Checkpoint.from_note(note)
    assert checkpoint.verify(mixed()) == [ED_KEY["key_id"], KEY["key_id"]]
    # Each single-type verifier sees its own key alone.
    assert checkpoint.verify(verifier()) == [KEY["key_id"]]
    assert checkpoint.verify(Ed25519Verifier([ED_KEY["vkey"]])) == [ED_KEY["key_id"]]
    # The Ed25519 line is the 0.4.0 one, byte for byte.
    ed_line = NOTES["checkpoint"]["signed_note"].split("\n\n")[1]
    assert note.split("\n\n")[1].startswith(ed_line)


def test_a_mixed_note_signed_here_verifies() -> None:
    checkpoint = Checkpoint.from_note(NOTES["checkpoint"]["unsigned_note"])
    signed = checkpoint.signed([ed_signer(), signer()])
    assert signed.verify(mixed()) == [ED_KEY["key_id"], KEY["key_id"]]
    assert signed.verify(KeyVerifier([KEY["vkey"], ED_KEY["vkey"]])) == [
        ED_KEY["key_id"],
        KEY["key_id"],
    ]


def test_one_bad_signature_in_a_mixed_note_rejects_it() -> None:
    note = parse_note(CHECKPOINT["python_mixed_note"])
    tampered = note.text.replace('"seq":3', '"seq":4')
    with pytest.raises(NoteError) as info:
        verify_note(type(note)(tampered, note.signatures), mixed())
    assert info.value.reason == "BAD_SIGNATURE"


def test_the_mixed_verifier_checks_blocks_of_both_types() -> None:
    block_hash = bytes.fromhex(BLOCK["block_hash"])
    message = block_signature_message(block_hash)
    for made in (ed_signer(), signer()):
        signature, key_id, alg = sign_block(made, block_hash)
        assert mixed().key_algorithm(key_id) == alg
        assert mixed().verify(key_id, alg, message, signature)
        assert not mixed().verify(key_id, alg, message + b"x", signature)
    # An algorithm that is not the key's fails.
    signature, key_id, _ = sign_block(signer(), block_hash)
    assert not mixed().verify(key_id, "ed25519", message, signature)
    assert not mixed().verify(key_id, "rsa", message, signature)
    assert mixed().key_algorithm("unknown.example/k+00000000") is None


@pytest.mark.parametrize(
    "vkey",
    [
        "example.com/foo+530d903a+BekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k",
        "example.com/foo+530d903a",
        "example.com/foo+530d903a+!!!!",
        KEY["vkey"].replace(KEY["key_id"], KEY["name"] + "+00000000"),
    ],
    ids=["type 0x05", "no key", "not base64", "wrong hash"],
)
def test_the_mixed_verifier_refuses_bad_keys(vkey: str) -> None:
    with pytest.raises(ValueError, match=r"key|hash"):
        KeyVerifier([vkey])


def test_the_mixed_verifier_refuses_one_key_id_for_two_types() -> None:
    # A real Ed25519 key and a real P-256 key, under one name, whose 4-byte
    # key hashes collide (found by a birthday search over small seeds).
    ed = Ed25519Signer.from_seed("audit.example/k", (42077).to_bytes(32, "big"))
    p256 = EcdsaP256Signer(
        "audit.example/k", ec.derive_private_key(43956, ec.SECP256R1())
    )
    assert ed.key_id == p256.key_id
    with pytest.raises(ValueError, match="two different keys"):
        KeyVerifier([ed.vkey, p256.vkey])
    with pytest.raises(ValueError, match="two different keys"):
        KeyVerifier([p256.vkey, ed.vkey])
