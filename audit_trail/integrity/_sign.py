"""The signing hooks: who signs blocks and checkpoints, and who checks them.

The core never imports a crypto library: it calls a
``Signer`` and a ``SignatureVerifier`` given by the caller. The reference
implementations, with ``cryptography``, are Ed25519 in
``audit_trail.integrity.ed25519`` and ECDSA P-256 in
``audit_trail.integrity.ecdsa``, behind the
``sqlalchemy-audit-trail[integrity]`` extra; a KMS, an HSM or a sealer on
another machine implement the same two protocols.

Signing comes in tiers:

- no key: ``verify`` alone, and checkpoints stored off the database host;
- a key on the sealer host: blocks and checkpoints carry signatures, which
  attribute them, but a key on the database host itself adds no more;
- an external signer (KMS, HSM, a sealer on another machine): a rewrite of
  the chain is caught even between two checkpoints.

A key is named the way a C2SP signed note names it (c2sp.org/signed-note):
``key_id`` is ``<key name>+<key hash>``, the key name and the 4-byte key ID
as 8 lowercase hex digits; that is a verifier key without its last part, so
one name serves block signatures and checkpoint notes. Each signature type
has its own key hash rule (``note_key_hash``): for an Ed25519 key it is
``SHA-256(key name || 0x0A || 0x01 || public key)[:4]``, for an ECDSA key
``SHA-256(DER SubjectPublicKeyInfo)[:4]``, as the spec assigns type 0x02.
"""

from __future__ import annotations

import hashlib
import unicodedata
from collections.abc import Callable, Iterable
from typing import NamedTuple, Protocol, TypeVar, runtime_checkable

from audit_trail.integrity._codec import b64, context, decode_strict

_Key = TypeVar("_Key")

ED25519 = "ed25519"
"""``algorithm`` of an Ed25519 key."""

ECDSA_P256 = "ecdsa-p256-sha256"
"""``algorithm`` of an ECDSA key on NIST P-256, signing SHA-256 digests."""

NOTE_SIGNATURE_TYPES: dict[str, int] = {ED25519: 0x01, ECDSA_P256: 0x02}
"""C2SP signature type bytes by algorithm (c2sp.org/signed-note)."""

BLOCK_SIGNATURE_CONTEXT = context("block-signature")
"""Domain separation string of a block signature."""


@runtime_checkable
class Signer(Protocol):
    """Signs blocks and checkpoints.

    Attributes:
        key_id: ``<key name>+<8 hex digits of the key hash>``; see the module
            documentation. Stored with every block it signs.
        algorithm: Name of the signature algorithm, such as ``"ed25519"``.
    """

    @property
    def key_id(self) -> str: ...

    @property
    def algorithm(self) -> str: ...

    def sign(self, message: bytes) -> bytes:
        """The signature of ``message``, without the key hash."""
        ...


@runtime_checkable
class SignatureVerifier(Protocol):
    """Checks signatures made by known keys."""

    def key_algorithm(self, key_id: str) -> str | None:
        """The algorithm of a known key; ``None`` for an unknown one."""
        ...

    def verify(
        self, key_id: str, algorithm: str, message: bytes, signature: bytes
    ) -> bool:
        """Whether ``signature`` is the signature of ``message`` by the key."""
        ...


def note_key_hash(name: str, signature_type: int, public_key: bytes) -> bytes:
    """The C2SP key ID of a key, 4 bytes, by the rule of its signature type.

    - ``0x02``, ECDSA (``public_key`` is the DER SubjectPublicKeyInfo):
      ``SHA-256(public key)[:4]``, as c2sp.org/signed-note assigns it, after
      transparency-dev/witness. The name is not hashed.
    - Any other type, Ed25519 among them: ``SHA-256(key name || 0x0A ||
      signature type || public key)[:4]``, as the spec recommends.

    Raises:
        ValueError: The key name is not one ``check_key_name`` allows.
    """
    check_key_name(name)
    rule = _KEY_HASH_RULES.get(signature_type, _named_key_hash)
    return rule(name, signature_type, public_key)


def _named_key_hash(name: str, signature_type: int, public_key: bytes) -> bytes:
    digest = hashlib.sha256(
        name.encode() + b"\n" + bytes([signature_type]) + public_key
    ).digest()
    return digest[:4]


def _spki_key_hash(name: str, signature_type: int, public_key: bytes) -> bytes:
    return hashlib.sha256(public_key).digest()[:4]


_KEY_HASH_RULES: dict[int, Callable[[str, int, bytes], bytes]] = {
    NOTE_SIGNATURE_TYPES[ED25519]: _named_key_hash,
    NOTE_SIGNATURE_TYPES[ECDSA_P256]: _spki_key_hash,
}


def make_key_id(name: str, key_hash: bytes) -> str:
    """``<key name>+<key hash as 8 hex digits>``.

    Takes any name a note may carry (``check_note_key_name``), so the key of
    every parsed signature line has an id.
    """
    check_note_key_name(name)
    if len(key_hash) != 4:
        raise ValueError("a key hash is 4 bytes")
    return f"{name}+{key_hash.hex()}"


def split_key_id(key_id: str) -> tuple[str, bytes]:
    """The key name and the 4-byte key hash of a ``key_id``.

    Raises:
        ValueError: Not ``<key name>+<8 lowercase hex digits>``.
    """
    name, plus, digits = key_id.rpartition("+")
    if (
        not plus
        or len(digits) != 8
        or digits != digits.lower()
        or not all(c in "0123456789abcdef" for c in digits)
    ):
        raise ValueError(
            f"key id {key_id!r} is not <key name>+<8 lowercase hex digits>"
        )
    check_key_name(name)
    return name, bytes.fromhex(digits)


class VerifierKey(NamedTuple):
    """The parts of a verifier key, ``<name>+<key hash>+base64(type || key)``.

    Attributes:
        name: The key name.
        key_hash: The 4-byte key ID.
        signature_type: The C2SP signature type byte.
        material: The public key, in the encoding of its type.
    """

    name: str
    key_hash: bytes
    signature_type: int
    material: bytes

    @property
    def key_id(self) -> str:
        """``<key name>+<key hash as hex>``."""
        return make_key_id(self.name, self.key_hash)


def parse_vkey(
    text: str,
    refusal: str,
    signature_type: int | None = None,
    accept: Callable[[bytes], bool] = bool,
) -> VerifierKey:
    """Read a verifier key; the one parser of every key type.

    Args:
        text: ``<name>+<key hash>+<base64 of the type byte and the key>``.
        refusal: The error text when the base64 is not canonical, or the
            type or the key material is not the one wanted.
        signature_type: The type byte wanted; ``None`` takes any.
        accept: Whether the key material (after the type byte) has the
            shape of the type, such as its length; non-empty by default.

    Raises:
        ValueError: Not a verifier key, or not one of the wanted type.
    """
    # The name has no "+"; the base64 may.
    parts = text.split("+", 2)
    if len(parts) != 3:
        raise ValueError("a key is <name>+<key hash>+<base64 key>")
    name, key_hash = split_key_id(f"{parts[0]}+{parts[1]}")
    encoded = parts[2]
    raw = decode_strict(encoded)
    if raw is None:
        raise ValueError("the key material is not base64")
    if (
        b64(raw) != encoded
        or not raw
        or (signature_type is not None and raw[0] != signature_type)
        or not accept(raw[1:])
    ):
        raise ValueError(refusal)
    return VerifierKey(name, key_hash, raw[0], raw[1:])


def load_vkeys(
    vkeys: Iterable[str],
    signature_type: int,
    refusal: str,
    load: Callable[[bytes], _Key],
    accept: Callable[[bytes], bool] = bool,
) -> dict[str, _Key]:
    """The keys of verifier keys of one type, by ``key_id``.

    Each key is read with ``parse_vkey``, its key hash checked by the rule
    of its type (``note_key_hash``), and its material given to ``load``.

    Raises:
        ValueError: A key is not of the type, its key hash does not match
            it, or two different keys have one ``key_id`` (a collision of
            the 4-byte key hash): a signature could not tell them apart.
    """
    keys: dict[str, _Key] = {}
    materials: dict[str, bytes] = {}
    for vkey in vkeys:
        key = parse_vkey(vkey, refusal, signature_type, accept)
        if note_key_hash(key.name, signature_type, key.material) != key.key_hash:
            raise ValueError(f"the key hash of {vkey!r} does not match its key")
        key_id = key.key_id
        if materials.setdefault(key_id, key.material) != key.material:
            raise ValueError(f"two different keys have the key id {key_id}")
        keys[key_id] = load(key.material)
    return keys


def check_note_key_name(name: str) -> None:
    """Refuse a key name that c2sp.org/signed-note does not allow.

    The spec forbids only Unicode spaces and ``+``. A note holds no C0
    control character anyway; DEL and C1 controls are allowed, so a note
    signed by such a key still parses (``check_key_name`` is for keys made
    here).

    Raises:
        ValueError: Empty, or with a Unicode space or a ``+``.
    """
    if not name or "+" in name or any(c.isspace() for c in name):
        raise ValueError(f"key name {name!r} must be non-empty, without spaces or '+'")


def check_key_name(name: str) -> None:
    """Refuse a key name for a key made or loaded here.

    Stricter than the spec (``check_note_key_name``): control characters
    (DEL and the C0 and C1 ranges) are refused too, so a name of our own
    cannot hide in a log or a terminal.

    Raises:
        ValueError: Empty, or with a Unicode space, a control character or
            a ``+``.
    """
    if (
        not name
        or "+" in name
        or any(c.isspace() or unicodedata.category(c) == "Cc" for c in name)
    ):
        raise ValueError(
            f"key name {name!r} must be non-empty, without spaces, control "
            "characters or '+'"
        )


def block_signature_message(block_hash: bytes) -> bytes:
    """What a block signature signs: its ``block_hash``, domain-separated.

    ``"sqlalchemy-audit-trail/block-signature/v1" || 0x00 || block_hash``.
    The block hash covers the body and the hash of the block before, so a
    signature attests the chain up to the block.
    """
    if len(block_hash) != 32:
        raise ValueError("block_hash is a 32-byte SHA-256 digest")
    return BLOCK_SIGNATURE_CONTEXT + b"\x00" + block_hash


def sign_block(signer: Signer, block_hash: bytes) -> tuple[bytes, str, str]:
    """``(signature, key_id, alg)`` columns of a block signed by ``signer``.

    Raises:
        ValueError: The signer's ``key_id`` is not a valid key id.
    """
    split_key_id(signer.key_id)
    signature = signer.sign(block_signature_message(block_hash))
    return bytes(signature), signer.key_id, signer.algorithm
