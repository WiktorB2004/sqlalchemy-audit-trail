"""The ECDSA P-256 signer and verifier, with ``cryptography``.

Needs the ``sqlalchemy-audit-trail[integrity]`` extra; importing this module
without it raises ``ImportError`` naming the extra. The rest of the library
never imports it or ``cryptography``.

Keys and signatures follow C2SP signed notes (c2sp.org/signed-note),
signature type 0x02, as the transparency-dev note tooling implements it:

- the verifier key (``vkey``) is ``<name>+<key hash>+base64(0x02 || DER
  SubjectPublicKeyInfo)``, the key hash being the first 4 bytes of
  ``SHA-256`` of the DER SubjectPublicKeyInfo;
- a signature is the DER ECDSA signature of ``SHA-256(message)``, the form
  a KMS or an HSM returns for an ``ECDSA_SHA_256`` key.

``audit_trail.integrity.keys.KeyVerifier`` checks Ed25519 and P-256 keys
together.
"""

from __future__ import annotations

from audit_trail.integrity._ecdsa import EcdsaP256Signer, EcdsaP256Verifier

__all__ = ["EcdsaP256Signer", "EcdsaP256Verifier"]
