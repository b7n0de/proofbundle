"""The backing Ed25519 library alone, with none of the profile of `proofbundle.signature.verify_ed25519`.

A test that builds a forgery (a signature made with no private key, or a holder signature under a mixed-order key) has to
show first that the forgery is LIVE: that the library behind the verifier accepts it. Until the fix of the small-order
class the primitive `verify_ed25519` itself answered what the library answered, so the tests asked it. It now applies the
profile of SPEC.md section 4a (S below L, a canonical key of order L, a canonical R), and such a
precondition would be False for the very inputs it is meant to prove live. Every such test asks this function instead, so
that every refusal it then shows can fall: with the profile removed from the primitive the forgery verifies again.
"""
from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def library_accepts(public_key: bytes, signature: bytes, message: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes(public_key)).verify(bytes(signature), bytes(message))
        return True
    except (InvalidSignature, ValueError):
        return False
