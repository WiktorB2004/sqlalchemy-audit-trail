"""One verifier for Ed25519 and ECDSA P-256 keys, with ``cryptography``.

Needs the ``sqlalchemy-audit-trail[integrity]`` extra; importing this module
without it raises ``ImportError`` naming the extra.

``KeyVerifier`` reads verifier keys of both types, as
``Ed25519Signer.vkey`` and ``EcdsaP256Signer.vkey`` give them, so blocks and
checkpoints signed by either, or a checkpoint signed by both, are checked
with one verifier.
"""

from __future__ import annotations

from audit_trail.integrity._keys import KeyVerifier

__all__ = ["KeyVerifier"]
