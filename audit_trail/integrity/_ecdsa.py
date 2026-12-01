"""The second reference signer and verifier: ECDSA P-256, with ``cryptography``.

Needs the ``sqlalchemy-audit-trail[integrity]`` extra; the
rest of the library never imports this module or ``cryptography``.

C2SP signed notes (c2sp.org/signed-note) give type 0x02 to ECDSA "as
implemented by github.com/transparency-dev/witness"; that code now lives in
``github.com/transparency-dev/formats/note`` (``NewECDSAVerifier``):

- a verifier key ("vkey") is ``<name>+<key hash>+base64(0x02 || DER
  SubjectPublicKeyInfo)``, the key hash being ``SHA-256(DER
  SubjectPublicKeyInfo)[:4]`` in hex: the name is not hashed;
- a signature is the ASN.1 DER ``ECDSA-Sig-Value`` (``ecdsa.VerifyASN1`` in
  Go) over ``SHA-256(message)``.

The spec allows P-256, P-384 and P-521 and recommends P-256; only P-256 is
read or made here. There is no signer key text for ECDSA in the note
tooling, so a signer is made from a ``cryptography`` key or a PEM file.
"""

from __future__ import annotations

from collections.abc import Iterable

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import (
        decode_dss_signature,
        encode_dss_signature,
    )
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        PublicFormat,
        load_der_public_key,
        load_pem_private_key,
    )
except ImportError as exc:  # pragma: no cover - exercised in a subprocess
    raise ImportError(
        "the ECDSA signer needs the cryptography package; install "
        "sqlalchemy-audit-trail[integrity]"
    ) from exc

from audit_trail.integrity._codec import b64, decode_strict
from audit_trail.integrity._sign import (
    ECDSA_P256,
    NOTE_SIGNATURE_TYPES,
    make_key_id,
    note_key_hash,
    split_key_id,
)

_TYPE = NOTE_SIGNATURE_TYPES[ECDSA_P256]
_ALGORITHM = ec.ECDSA(hashes.SHA256())


class EcdsaP256Signer:
    """Signs with an ECDSA private key on NIST P-256.

    Args:
        name: The key name, such as ``"audit.example.com/sealer-2026"``: no
            spaces and no ``+``.
        private_key: The key, on the ``SECP256R1`` curve.

    Attributes:
        name: The key name.
        public_key: The DER SubjectPublicKeyInfo of the public key.
        key_id: ``<name>+<key hash>``.
        algorithm: ``"ecdsa-p256-sha256"``.

    Raises:
        ValueError: The key is not an ECDSA key on P-256.
    """

    algorithm = ECDSA_P256

    def __init__(self, name: str, private_key: ec.EllipticCurvePrivateKey) -> None:
        if not isinstance(private_key, ec.EllipticCurvePrivateKey) or not isinstance(
            private_key.curve, ec.SECP256R1
        ):
            raise ValueError("not an ECDSA key on P-256")
        self._key = private_key
        self.name = name
        self.public_key = _spki(private_key.public_key())
        self.key_id = make_key_id(name, note_key_hash(name, _TYPE, self.public_key))

    @classmethod
    def generate(cls, name: str) -> EcdsaP256Signer:
        """A signer with a new random key."""
        return cls(name, ec.generate_private_key(ec.SECP256R1()))

    @classmethod
    def from_pem(
        cls, name: str, pem: bytes, password: bytes | None = None
    ) -> EcdsaP256Signer:
        """A signer from a PEM private key (PKCS #8 or SEC 1).

        Raises:
            ValueError: Not a PEM private key, or not an ECDSA key on P-256.
        """
        key = load_pem_private_key(pem, password)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise ValueError("not an ECDSA key on P-256")
        return cls(name, key)

    @property
    def vkey(self) -> str:
        """The verifier key as text, for ``EcdsaP256Verifier``."""
        return self.key_id + "+" + b64(bytes([_TYPE]) + self.public_key)

    def sign(self, message: bytes) -> bytes:
        """The DER ECDSA signature of ``SHA-256(message)``, about 70 bytes.

        Not deterministic: each call draws a new nonce.
        """
        return self._key.sign(message, _ALGORITHM)


class EcdsaP256Verifier:
    """Checks ECDSA P-256 signatures of known keys.

    Args:
        vkeys: The verifier keys, as ``EcdsaP256Signer.vkey`` gives them, or
            as the transparency-dev note tooling writes them.

    Raises:
        ValueError: A key is not an ECDSA P-256 verifier key, its key hash
            does not match it, or two keys have one ``key_id``.
    """

    def __init__(self, vkeys: Iterable[str]) -> None:
        self._keys: dict[str, ec.EllipticCurvePublicKey] = {}
        self._material: dict[str, bytes] = {}
        for vkey in vkeys:
            name, key_hash, material = _parts(vkey)
            if note_key_hash(name, _TYPE, material) != key_hash:
                raise ValueError(f"the key hash of {vkey!r} does not match its key")
            key_id = make_key_id(name, key_hash)
            if self._material.setdefault(key_id, material) != material:
                raise ValueError(f"two different keys have the key id {key_id}")
            self._keys[key_id] = _public_key(material)

    def key_algorithm(self, key_id: str) -> str | None:
        """``"ecdsa-p256-sha256"`` for a known key, else ``None``."""
        return ECDSA_P256 if key_id in self._keys else None

    def verify(
        self, key_id: str, algorithm: str, message: bytes, signature: bytes
    ) -> bool:
        """Whether ``signature`` is the key's ECDSA signature of ``message``.

        The signature must be DER, as the signer writes it: another encoding
        of the same ``(r, s)`` is refused.
        """
        key = self._keys.get(key_id)
        if key is None or algorithm != ECDSA_P256 or not _is_der(signature):
            return False
        try:
            key.verify(signature, message, _ALGORITHM)
        except InvalidSignature:
            return False
        return True


def _spki(key: ec.EllipticCurvePublicKey) -> bytes:
    """The DER SubjectPublicKeyInfo, with the point uncompressed (as Go)."""
    return key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def _public_key(material: bytes) -> ec.EllipticCurvePublicKey:
    """The P-256 key of a DER SubjectPublicKeyInfo in its canonical form."""
    try:
        key = load_der_public_key(material)
    except ValueError:
        raise ValueError("not an ECDSA P-256 key: bad SubjectPublicKeyInfo") from None
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        raise ValueError("not an ECDSA key on P-256")
    if _spki(key) != material:
        raise ValueError("not an ECDSA P-256 key in DER with an uncompressed point")
    return key


def _is_der(signature: bytes) -> bool:
    """Whether ``signature`` is the DER encoding of some ``(r, s)``."""
    try:
        r, s = decode_dss_signature(signature)
    except ValueError:
        return False
    return encode_dss_signature(r, s) == signature


def _parts(text: str) -> tuple[str, bytes, bytes]:
    """``(name, key hash, DER key)`` of ``<name>+<hash>+<base64>``."""
    # The name has no "+"; the base64 may.
    parts = text.split("+", 2)
    if len(parts) != 3:
        raise ValueError("a key is <name>+<key hash>+<base64 key>")
    name, key_hash = split_key_id(f"{parts[0]}+{parts[1]}")
    encoded = parts[2]
    raw = decode_strict(encoded)
    if raw is None:
        raise ValueError("the key material is not base64")
    if b64(raw) != encoded or len(raw) < 2 or raw[0] != _TYPE:
        raise ValueError("not an ECDSA key: base64 of 0x02 and a DER public key")
    return name, key_hash, raw[1:]
