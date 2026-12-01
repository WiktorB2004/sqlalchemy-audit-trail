"""A verifier for keys of more than one signature type.

Needs the ``sqlalchemy-audit-trail[integrity]`` extra, like the reference
signers it reads keys of.
"""

from __future__ import annotations

from collections.abc import Iterable

from audit_trail.integrity._ecdsa import EcdsaP256Verifier
from audit_trail.integrity._ed25519 import Ed25519Verifier
from audit_trail.integrity._sign import (
    ECDSA_P256,
    ED25519,
    NOTE_SIGNATURE_TYPES,
    parse_vkey,
)

_ED25519 = NOTE_SIGNATURE_TYPES[ED25519]
_ECDSA = NOTE_SIGNATURE_TYPES[ECDSA_P256]


class KeyVerifier:
    """Checks signatures of known keys, Ed25519 and ECDSA P-256 alike.

    Each verifier key names its own type in its first byte (0x01 Ed25519,
    0x02 ECDSA), so one list can hold both, such as an Ed25519 sealer key
    and a P-256 key in a KMS. A note signed by keys of both types is checked
    in one ``verify``, each signature by its key's algorithm.

    Args:
        vkeys: The verifier keys, as ``Ed25519Signer.vkey`` and
            ``EcdsaP256Signer.vkey`` give them.

    Raises:
        ValueError: A key is not a verifier key of a supported type, its key
            hash does not match it, or two keys have one ``key_id``.
    """

    def __init__(self, vkeys: Iterable[str]) -> None:
        by_type: dict[int, list[str]] = {_ED25519: [], _ECDSA: []}
        key_ids: dict[int, set[str]] = {_ED25519: set(), _ECDSA: set()}
        for vkey in vkeys:
            refusal = f"{vkey!r} is not an Ed25519 (0x01) or ECDSA (0x02) key"
            key = parse_vkey(vkey, refusal)
            if key.signature_type not in by_type:
                raise ValueError(refusal)
            by_type[key.signature_type].append(vkey)
            key_ids[key.signature_type].add(key.key_id)
        self._ed25519 = Ed25519Verifier(by_type[_ED25519])
        self._ecdsa = EcdsaP256Verifier(by_type[_ECDSA])
        shared = key_ids[_ED25519] & key_ids[_ECDSA]
        if shared:
            raise ValueError(f"two different keys have the key id {min(shared)}")

    def key_algorithm(self, key_id: str) -> str | None:
        """``"ed25519"`` or ``"ecdsa-p256-sha256"`` for a known key, else ``None``."""
        return self._ed25519.key_algorithm(key_id) or self._ecdsa.key_algorithm(key_id)

    def verify(
        self, key_id: str, algorithm: str, message: bytes, signature: bytes
    ) -> bool:
        """Whether ``signature`` is the key's signature of ``message``."""
        if algorithm == ED25519:
            return self._ed25519.verify(key_id, algorithm, message, signature)
        if algorithm == ECDSA_P256:
            return self._ecdsa.verify(key_id, algorithm, message, signature)
        return False
