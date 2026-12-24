"""Ed25519 + ECDSA P-256 (ES256) signature verification.

Wraps ``cryptography`` so we never implement signature math ourselves. Only
verification is exposed as public API; key generation and signing live in the
examples and are meant for tests and local demos, not for production issuance.
The one thing computed here is the question whether a public KEY has order L (RFC 8032
Section 5.1 arithmetic on the key, never on a signature): the library does not expose it.

ES256 (Finding 20 / issue #27, PB-2026-07-15): ECDSA P-256 issuer-signature
verification for SD-JWT / SD-JWT VC interop (RFC 7518 §3.4 — the JWS wire
format is a fixed-width 64-byte ``R || S`` concatenation, NOT the DER
encoding ``cryptography`` expects natively; ``verify_ecdsa_p256`` converts
before calling into the library, never re-implementing ECDSA itself).
"""

from __future__ import annotations

import functools
import hashlib
from typing import Any, Literal

from cryptography.exceptions import InternalError, InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from ._membership import is_member
from .canonical import _bytes_von, _ein_stand, _puffer_von

__all__ = ["verify_ed25519", "verify_ed25519_pinned", "ed25519_trust_anchor_weakness",
           "plain_bytes", "plain_text", "verify_ecdsa_p256", "verify_ecdsa_p384", "canonical_es256_signature"]


# --- RFC 7515 §4.1.11 critical-header handling (Nachtrag 50, Z309 / 6.2.0) ------------------------
# A protected JWS header MAY carry `crit`, a list of extension Header Parameter names the producer
# declares MUST be understood; if a verifier does not understand one, RFC 7515 §4.1.11 says the JWS is
# INVALID. proofbundle understands NO JWS extension today, so the set of understood names is EMPTY and
# NOT externally settable — a `crit` present in a protected header always makes the JWS invalid. This
# one helper is the single decision site shared by every local JWS verifier (SD-JWT issuer, KB-JWT,
# Status List token, enclave EAT), so none can branch only on the neighbour fields (`alg`, `typ`) and
# skip the critical-extension mechanism with no fail-closed else-path. A header WITHOUT `crit` returns
# None here and behaves exactly as before (narrowing only).

#: The critical JWS extensions this library understands. Empty and fixed: proofbundle implements no JWS
#: extension, so no `crit` can ever be satisfied. This is intentionally not a parameter.
_UNDERSTOOD_JWS_CRIT: frozenset = frozenset()

#: Header Parameter names defined by RFC 7515 (JWS) and RFC 7518 (JWA). RFC 7515 §4.1.11 forbids `crit`
#: from naming any of these: `crit` is for EXTENSION parameters, never for a parameter the base spec
#: already defines.
_REGISTERED_JOSE_HEADER_PARAMS: frozenset = frozenset({
    "alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit",
    "enc", "zip", "epk", "apu", "apv", "iv", "tag", "p2s", "p2c",
})


def _reject_jws_crit(header: Any) -> "str | None":
    """RFC 7515 §4.1.11 critical-header check for a protected JWS header.

    Return a human-readable reason string when ``header``'s ``crit`` member makes the JWS invalid, else
    ``None``. A header that is not a dict, or carries no ``crit``, returns ``None`` (the pre-Addendum-50
    behaviour — a header without ``crit`` is unchanged). When ``crit`` IS present every defect named by
    the RFC gets its own reason — ``crit`` that is not a non-empty array, that holds a non-string or a
    duplicate name, that names a registered (base-spec) Header Parameter, or that names a parameter
    absent from the header — and a well-formed ``crit`` still returns a reason, because proofbundle
    understands no JWS extension (``_UNDERSTOOD_JWS_CRIT`` is empty). Callers apply this right after
    reading the header and before any other header field, so an un-understood critical extension is a
    fail-closed verdict, never a silently-ignored header.

    Private (``_`` prefix): an internal shared decision site, imported by the four local JWS verifiers
    (SD-JWT issuer, KB-JWT, Status List token, enclave EAT) and by the SD-JWT VC profile check
    (``sdjwt_vc.check_vc_profile``), which judges the issuer header on its own. Its ``header`` is always
    a dict those surfaces have just parsed from already-snapshotted compact bytes, never a caller-supplied
    live object — so it needs no ``canonical._ein_stand`` read-once wrapper, and its never-raise behaviour
    is exercised through those public surfaces (the never-raise denominator), not on its own."""
    if not isinstance(header, dict) or "crit" not in header:
        return None
    crit = header["crit"]
    if not isinstance(crit, list) or len(crit) == 0:
        return "JWS 'crit' must be a non-empty array of header parameter names (RFC 7515 §4.1.11)"
    seen: set = set()
    for name in crit:
        if not isinstance(name, str):
            return "JWS 'crit' entries must be strings (RFC 7515 §4.1.11)"
        if name in seen:
            return f"JWS 'crit' names a duplicate parameter {name!r} (RFC 7515 §4.1.11)"
        seen.add(name)
        if is_member(name, _REGISTERED_JOSE_HEADER_PARAMS):
            return (f"JWS 'crit' must not name the base-spec header parameter {name!r} "
                    "(RFC 7515 §4.1.11)")
        if name not in header:
            return (f"JWS 'crit' names {name!r}, which is absent from the protected header "
                    "(RFC 7515 §4.1.11)")
    unsupported = [n for n in crit if not is_member(n, _UNDERSTOOD_JWS_CRIT)]
    return ("unsupported critical JWS header parameter(s) "
            + ", ".join(repr(n) for n in unsupported)
            + " — proofbundle understands no JWS extension, so the JWS is invalid (RFC 7515 §4.1.11)")


_ED25519_P = (1 << 255) - 19          # the field prime 2**255 - 19
_ED25519_SIGN_MASK = 1 << 255         # bit 255 is the x sign, not part of y
_ED25519_Y_MASK = _ED25519_SIGN_MASK - 1


def _low_order_ed25519_y() -> frozenset:
    """The y-coordinates of the Ed25519 8-torsion subgroup (identity y=1, order-2 y=p-1, order-4 y=0,
    and the two order-8 y-values). Checking the y-VALUE (sign-independent) rejects a low-order key under
    ANY encoding — both sign variants — where a hand-kept byte-string blocklist misses the sign/field
    variants (6-lens fix-review re-break found 3 missing). Computed from the known order-8 encodings."""
    ys = {0, 1, _ED25519_P - 1}
    for h in ("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
              "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"):
        ys.add(int.from_bytes(bytes.fromhex(h), "little") & _ED25519_Y_MASK)
    return frozenset(ys)


_LOW_ORDER_ED25519_Y = _low_order_ed25519_y()

# RFC 8032 section 5.1: the order L of the prime-order subgroup and the curve constant d. Point arithmetic here
# DECIDES NO SIGNATURE: it answers one question about a public KEY (is it a point of order L), which the library
# does not expose, and the equation of the signature is still checked by the library alone.
_ED25519_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED25519_D = -121665 * pow(121666, _ED25519_P - 2, _ED25519_P) % _ED25519_P
_ED25519_SQRT_M1 = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)


def _ed25519_decode_point(enc: bytes) -> "tuple | None":
    """RFC 8032 Section 5.1.3 decoding of a 32-byte point; None when it fails: y not below p, no square
    root, or x = 0 with the sign bit set. Point decoding only. THE ONE DECODER: the signature profile below,
    the Signed Evaluation Receipt profile (``signed_eval_receipt._profile``) and the COSE statement keys
    (``receipt_cose``) read a point here and nowhere else."""
    v = int.from_bytes(enc, "little")
    y, sign = v & _ED25519_Y_MASK, v >> 255
    if y >= _ED25519_P:
        return None
    u = (y * y - 1) * pow(_ED25519_D * y * y + 1, _ED25519_P - 2, _ED25519_P) % _ED25519_P
    if u == 0:
        return None if sign else (0, y)
    x = pow(u, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x - u) % _ED25519_P:
        x = x * _ED25519_SQRT_M1 % _ED25519_P
    if (x * x - u) % _ED25519_P:
        return None
    return (_ED25519_P - x if (x & 1) != sign else x, y)


def _ed25519_add(p: tuple, q: tuple) -> tuple:
    """Addition in extended coordinates (RFC 8032 section 5.1.4)."""
    a = (p[1] - p[0]) * (q[1] - q[0]) % _ED25519_P
    b = (p[1] + p[0]) * (q[1] + q[0]) % _ED25519_P
    c = 2 * p[3] * q[3] * _ED25519_D % _ED25519_P
    d = 2 * p[2] * q[2] % _ED25519_P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _ED25519_P, g * h % _ED25519_P, f * g % _ED25519_P, e * h % _ED25519_P)


def _ed25519_has_order_l(point: tuple) -> bool:
    """A decoded point (x, y) is not the neutral element and L times it is, so it lies in the subgroup of
    prime order L. A point of small order (8 times it is the neutral element) and a point of mixed order (a
    point of order L plus one of small order) are both refused; so is the neutral element."""
    x, y = point
    if x == 0 and y == 1:
        return False
    acc, base, n = (0, 1, 1, 0), (x, y, 1, x * y % _ED25519_P), _ED25519_L
    while n:
        if n & 1:
            acc = _ed25519_add(acc, base)
        base, n = _ed25519_add(base, base), n >> 1
    return acc[0] % _ED25519_P == 0 and (acc[1] - acc[2]) % _ED25519_P == 0


@functools.lru_cache(maxsize=1024)
def _ed25519_key_has_order_l(key: bytes) -> bool:
    """Whether the exact 32 bytes ``key`` spell a canonical point of order L. Pure in its argument, so a caller
    that asks for the same key again does not pay the scalar multiplication here again while the answer is in the
    cache (about 2 ms the first time; a key that 1024 other keys have pushed out pays again). The statement keys of
    ``receipt_cose`` and the profile of ``signed_eval_receipt`` run a multiplication of their own on every call. The
    argument must be an exact ``bytes`` (the callers read it once with ``canonical._bytes_von``)."""
    point = _ed25519_decode_point(key)
    return point is not None and _ed25519_has_order_l(point)


#: Why each answer of :func:`ed25519_trust_anchor_weakness` refuses a key, in one place, so that every
#: refusal says what was measured and nothing more (gate run 2, iteration 2, R2I2A-01). The earlier
#: messages gave the forgery as the reason for every refused key. Measured over the nineteen
#: non-canonical spellings y = p .. p + 18: only y = p and y = p + 1 admit a signature made with no
#: private key (they spell the points of order 4 and 1), ten spell points of large order and seven
#: are no point at all (2 + 10 + 7 = 19; gate run 2, iteration 3, R2I3A-01: an earlier sentence said
#: twelve, the count of all points among them). So the non-canonical reason is the encoding, and the
#: forgery is named only where it holds. ``pb_verify_rs`` carries the same texts (``grund_der_schwaeche``).
#: ``"non-point"`` since 7.0.1 (review of the candidate, round 1, finding 1): a pin of 32 bytes that decode to
#: no point was loaded and then verified nothing.
TRUST_ANCHOR_REFUSAL = {
    "low-order": "a signature made with no private key verifies under a point of small order",
    "non-canonical": ("a trusted key has exactly one encoding (y < p), and y = p and y = p + 1 "
                      "also spell points of small order"),
    "malformed": "a trusted Ed25519 key is exactly 32 bytes",
    "mixed-order": ("a trusted key is a point of order L: a point of order L plus a point of small order lets its "
                    "holder sign under each of eight spellings of one key, so one party fills several seats"),
    "non-point": ("a trusted key is a point of order L, and these 32 bytes decode to no point of the curve "
                  "(RFC 8032 section 5.1.3), so no signature verifies under them"),
}


#: Bounds of the certificate key rule below. OpenSSL verifies under no RSA modulus above 16384 bits, so nothing honest is
#: lost, and a certificate that travels with a token cannot make the arithmetic long.
_RSA_MAX_BITS = 16384
_RSA_MAX_EXPONENT_BITS = 256
_DSA_MAX_BITS = 4096
_DSA_SUBGROUP_BITS = (160, 224, 256)
_ED448_P = 2 ** 448 - 2 ** 224 - 1


def _is_probable_prime(n: int) -> bool:
    """Miller-Rabin with 40 bases taken from a digest of ``n``: the same answer on every run, and no fixed list of
    bases that a composite could be built for."""
    if n < 4 or n % 2 == 0:
        return n in (2, 3)
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    size = (n.bit_length() + 7) // 8
    for i in range(40):
        seed = hashlib.sha512(bytes([i]) + n.to_bytes(size, "big")).digest()
        x = pow(2 + int.from_bytes(seed, "big") % (n - 3), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _x509_lesefehler() -> "tuple[type[BaseException], ...]":
    """Every exception cryptography's X.509 reader raises for bytes it cannot read, at the load or at the first
    access of a field it decodes lazily. ONE SET FOR EVERY READER OF A CERTIFICATE (deep gate 6.6.0 at c3472f6f, L6
    Z8, P1): the leaf reader caught `InvalidVersion` and the reader of the trusted root's CA and TSA chains did not,
    so a CA certificate with version value 3 raised a bare `InvalidVersion` out of `verify_sigstore_bundle`. Each
    reader had its own list; a list per reader is a list that one reader forgets.

    The set is measured, not recalled: a generator that replaces every byte of a CA and of a leaf certificate by four
    values found two more forms already present before 6.6.0, a `KeyError` from the name decoder for a string tag it
    maps to no type, and a `TypeError` from `NameAttribute` for a BitString under another attribute type. `InternalError`
    is what cryptography 42.0.0 and 44.0.3 raise for a certificate whose key says Ed448 or X448 and is as long as an
    Ed25519 key, where 49.0.0 and 51.0.1 raise a `ValueError`; it derives from Exception alone. A handler of
    this set belongs around cryptography's accessors; where it encloses code of this package too, the type alone does
    not say whose error it was.

    It stands here, in the verification core, because the timestamp verifier asks it too, and a core module imports no
    adapter (scripts/core_layer_gate.py)."""
    from cryptography import x509  # noqa: PLC0415
    return (ValueError, TypeError, KeyError, UnsupportedAlgorithm, InternalError, x509.InvalidVersion,
            x509.DuplicateExtension, x509.UnsupportedGeneralNameType)


def _library_gave_up(exc: "BaseException | None") -> bool:
    """True for the two errors by which a library says that it gave up, and nothing about the input. One is the panic of
    an extension written in Rust. pyo3, which `cryptography` and the timestamp library are built with, raises it as
    ``pyo3_runtime.PanicException``. That class derives from BaseException, every extension has its own copy and none
    exports it, so it is known by its name, and no ``except Exception`` holds it. The other is cryptography's
    `InternalError`, whose text asks the reader to report a bug."""
    kind = type(exc)
    return isinstance(exc, InternalError) or (kind.__module__ == "pyo3_runtime" and kind.__name__ == "PanicException")


class _panic_is_an_error:
    """``with _panic_is_an_error():`` around a call that hands bytes of somebody else to such a library. A panic or an
    `InternalError` inside leaves the block as a ValueError, so the handler that holds the library's ordinary errors
    holds these too. Every other exception, KeyboardInterrupt and SystemExit included, leaves the block unchanged.

    WHY. A certificate `cryptography` loads and reads need not be one the timestamp library can read, and then that
    library panicked and `proofbundle verify` ended with a traceback instead of a failed anchor (fifth audit run of
    7.0.1). Reading the certificate first does not close that, the two readers differ in what they take. So the boundary
    stands around EVERY such call, and tests/test_no_certificate_ends_the_program.py names each one."""

    def __enter__(self) -> None:
        return None

    def __exit__(self, kind: Any, exc: "BaseException | None", trace: Any) -> Literal[False]:
        if _library_gave_up(exc):
            raise ValueError("a certificate or token the library cannot read") from None
        return False


def _require_readable_certificate(cert: Any) -> None:
    """ValueError when the installed `cryptography` cannot read the version, the names, the extensions or the period of
    validity of a loaded certificate. It decodes them only when they are first asked for, so one that loads may still hold
    a name it cannot read. For a certificate a relying party PINS: it is refused where it is pinned, with this reason. What
    another library makes of the certificate is not asked here; `_panic_is_an_error` holds that."""
    for part, read in (("version", lambda: cert.version), ("subject", lambda: list(cert.subject)),
                       ("issuer", lambda: list(cert.issuer)), ("extensions", lambda: list(cert.extensions)),
                       ("period of validity", lambda: (cert.not_valid_before_utc, cert.not_valid_after_utc))):
        try:
            with _panic_is_an_error():
                read()
        except _x509_lesefehler() as exc:
            raise ValueError(f"its {part} cannot be read ({type(exc).__name__})") from None


def _certificate_key_refusal(cert: Any) -> "str | None":
    """Why the key of an X.509 certificate cannot carry trust, or None when this rule knows no reason.

    A pinned certificate is a pinned key, so its key is held to the rule below (SPEC section 4b). THE LIST IS CLOSED and
    names forms, not strength. Refused are an Ed25519 key
    :func:`ed25519_trust_anchor_weakness` names; an Ed448 key of small order or with a non-canonical encoding (under
    y = 0 one constant signature verified every message, cryptography 42.0.8 and 49.0.0); an RSA key whose exponent is
    even, below 3 or above 256 bits, or returns the message 2 unchanged, or whose modulus is below 3 or above 16384
    bits; a DSA key whose p is above 4096 bits, whose q is no probable prime of 160, 224 or 256 bits or whose g or y is
    trivial or outside the subgroup of order q; an EC key on a binary curve, where points of small order exist
    (cryptography 42 loads one); a key of any other kind; and a key the installed cryptography cannot read. A key whose
    secret is known or can be computed, a modulus somebody can factor for example, is NOT recognised here: which
    certificate is pinned stays the decision of the relying party.

    The kind is decided by the class of the key, not by ``public_key_algorithm_oid``, which cryptography has only since
    43, and the package allows 42. ``cert`` is a loaded ``cryptography`` certificate. THE RULE ANSWERS FOR EVERY ONE and
    raises nothing: a caller that had to catch its exception could take a key nobody judged for a key without a reason."""
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa  # noqa: PLC0415
    try:
        with _panic_is_an_error():
            key = cert.public_key()
    except Exception as exc:  # noqa: BLE001 - whatever the library raises: a key it cannot read is a key nobody judged
        return f"key the installed cryptography cannot read ({type(exc).__name__}: {exc})"
    if isinstance(key, ed25519.Ed25519PublicKey):
        weakness = ed25519_trust_anchor_weakness(key.public_bytes_raw())
        return None if weakness is None else f"{weakness} Ed25519 key, {TRUST_ANCHOR_REFUSAL[weakness]}"
    if isinstance(key, ed448.Ed448PublicKey):
        raw = key.public_bytes_raw()
        y = int.from_bytes(raw[:56], "little")
        if y >= _ED448_P or raw[56] & 0x7F:
            return "non-canonical Ed448 key, a trusted key has exactly one encoding"
        if y in (0, 1, _ED448_P - 1):
            return "low-order Ed448 key, a signature made with no private key verifies under a point of small order"
        return None
    if isinstance(key, rsa.RSAPublicKey):
        n, e = key.public_numbers().n, key.public_numbers().e
        if n.bit_length() > _RSA_MAX_BITS or e.bit_length() > _RSA_MAX_EXPONENT_BITS:
            return f"RSA key with a modulus above {_RSA_MAX_BITS} bits or an exponent above {_RSA_MAX_EXPONENT_BITS} bits"
        if n < 3:
            return f"RSA key with the modulus {n}"
        if e < 3 or e % 2 == 0 or pow(2, e, n) == 2:
            return f"RSA key with public exponent {e}, which is even or leaves a message unchanged as exponent 1 does"
        return None
    if isinstance(key, dsa.DSAPublicKey):
        y, params = key.public_numbers().y, key.public_numbers().parameter_numbers
        p, q, g = params.p, params.q, params.g
        if p.bit_length() > _DSA_MAX_BITS or q.bit_length() not in _DSA_SUBGROUP_BITS or not _is_probable_prime(q):
            return "DSA key whose p is above 4096 bits or whose q is no prime of 160, 224 or 256 bits"
        if not (1 < g < p and 1 < y < p and pow(g, q, p) == 1 and pow(y, q, p) == 1):
            return "DSA key with g or y trivial or outside the subgroup of order q"
        return None
    if isinstance(key, ec.EllipticCurvePublicKey):
        binary = key.curve.name.startswith("sect")
        return f"EC key on the binary curve {key.curve.name}, which has points of small order" if binary else None
    return f"key of a kind this rule does not know ({type(key).__name__})"


@_ein_stand
def plain_bytes(value: Any) -> "bytes | None":
    """The bytes a ``bytes`` or ``bytearray`` value holds, as an exact ``bytes``, read ONCE from the
    value's own storage, or None for a value of any other type.

    THE ONE READ OF A CALLER'S KEY BY A PRODUCER (lens run 7 at 75c3aa48, F1). A producer that writes
    a caller's Ed25519 key for someone to trust judged it with :func:`ed25519_trust_anchor_weakness`,
    which reads ``len(key)`` and ``bytes(key)``, and then wrote it through base64 or a concatenation,
    which read the key's buffer. A ``bytes`` subclass whose ``__bytes__`` returns a real key while its
    own bytes are the identity point passed the rule and was written, by ``sdjwt_issue.issue_sd_jwt``,
    ``checkpoint.vkey`` and ``checkpoint.cosign_vkey``. Each such producer reads the key here, once,
    and the rule, the key ID and the written output all use the value this returns.

    NO METHOD OF THE CALLER'S RUNS, on any interpreter. ``bytes.__getitem__`` and
    ``bytearray.__getitem__`` with a full slice copy the stored bytes into a new object of the exact
    type. Measured on 3.10.12, 3.11.15, 3.12.14, 3.13.15 and 3.14.7 with subclasses that override
    ``__bytes__``, ``__getitem__``, ``__len__``, ``__iter__``, ``__add__``, ``__radd__``, ``__eq__``
    and ``__buffer__``: this read returned the stored bytes on all five. The other reads do not hold.
    ``bytes(x)`` runs ``__bytes__``, ``x[:]`` runs ``__getitem__`` and ``b"" + x`` runs ``__radd__``
    on all five. From 3.12 on a Python class can define ``__buffer__`` (PEP 688), and a ``bytes``
    subclass that defines only that steers ``memoryview(x)``, ``b"" + x``, base64 and ``hashlib``
    there, while ``bytes(x)`` of it still reads the storage through the inherited ``bytes.__bytes__``;
    on 3.10 and 3.11 a ``__buffer__`` of a Python class is never called.

    ONLY ``bytes`` AND ``bytearray``, the two types the rule judges. A ``memoryview``, an ``array``, a
    ctypes array or a numpy array has no storage apart from its buffer, and from 3.12 on a subclass of
    ``array``, of a ctypes array or of a numpy array can define ``__buffer__``, so no read of it is safe
    from the caller's code; such a value is None here and the producer refuses it by its type.
    """
    typ = type(value)
    if typ is bytes:
        return value
    if issubclass(typ, bytes):
        return bytes.__getitem__(value, slice(None))
    if issubclass(typ, bytearray):
        return bytes(bytearray.__getitem__(value, slice(None)))
    return None


def _signaturbytes_von(value: Any) -> "bytes | None":
    """A signer's output read once as the exact bytes it holds, or None: the reading of `_ed25519_signatur_von`
    without its length, for a producer whose signature has another length.

    Codex pre-review 13 of the class fix after 6.5.0: `trust_pack.sign_trust_pack` checked an ML-DSA-65 signer's
    output through ``len()`` of the value `pqsig.sign_mldsa` returned. ``bytes(...)`` there keeps a ``bytes``
    subclass whose ``__bytes__`` returns itself, so an output that reported 3309 and stored 750,001 bytes was written.
    The length a producer checks is the length of these exact bytes, and they are what it writes.
    """
    roh = _puffer_von(value)
    if roh is None:
        try:
            with memoryview(value) as sicht:
                roh = sicht.tobytes()
        except (BufferError, TypeError, ValueError):
            return None
    return roh


def _ed25519_signatur_von(value: Any) -> "bytes | None":
    """A signer's output as the 64 bytes of an Ed25519 signature, read once as the bytes it holds, or None.

    THE ONE READ OF A SIGNER'S OUTPUT BY A PRODUCER (Codex pre-reviews 5 and 6 of the class fix after 6.5.0). A
    producer of an Ed25519 signature asked its signer and wrote what came back, unchecked, into something its own
    verifier reads under a budget or as one segment. A signer of another kind that returned 750,001 bytes gave a
    bundle, a DSSE envelope or a Trust Pack that the verifier refuses at string_len, and 6,500,000 bytes gave a status
    list token past the segment bound. Each producer reads the output here and refuses None with its own error.

    Read by `canonical._puffer_von`, the reader of the surfaces that took any bytes-like value: ``bytes``, a subclass
    and ``bytearray`` by their storage, and a ``memoryview`` by the buffer it already holds, so a signer that returns
    its signature as a view keeps working (pre-review 6: `plain_bytes`, the reader of a caller's key, refuses a view,
    and the SD-JWT producers refused a valid signature with it).

    Any other object that exports a buffer is read as the bytes of that buffer, once, by ``memoryview.tobytes``
    (pre-review 7). The producers read a signer's output with ``bytes(...)`` or wrote it where a buffer was taken, so
    a view that is not C-contiguous (renewal's ``bytes(ed.sign(content))`` took one) and an ``array.array`` carried a
    real signature before; `_puffer_von` refuses both because its concatenation needs contiguous storage. ``tobytes``
    reads the exported buffer once and runs no ``__bytes__`` of the value. It is not free of the caller's code: on
    Python 3.12 and later a class written in Python can export a buffer (pre-review 8). Its ``__buffer__`` runs once
    when the view is taken; a ``BufferError``, ``TypeError`` or ``ValueError`` raised there makes the result None, any
    other error reaches the producer. Its ``__release_buffer__`` runs once when the view is released; CPython hands an
    error raised there to ``sys.unraisablehook`` and does not raise it here, so the bytes already read are returned
    (pre-review 9, measured on 3.12, 3.13 and 3.14). The bytes read are copied, checked for their length and written as
    they are, so what the export returns cannot change after the check. A value that exports no buffer (a ``str``, an
    ``int``, a list, an object with only ``__bytes__``), a released view, and any length but 64 is None.
    """
    roh = _signaturbytes_von(value)
    return roh if roh is not None and len(roh) == 64 else None


@_ein_stand
def plain_text(value: Any) -> "str | None":
    """The text a ``str`` value holds, as an exact ``str``, read ONCE from the value's own storage, or
    None for a value of any other type.

    THE ONE READ OF A CALLER'S KEY TEXT (lens run 7 at 75c3aa48, F2). ``_wire_b64`` decoded a key given
    as base64 text through ``s.encode("ascii")``, the caller's own ``encode``, while the producer wrote
    the text itself: a ``str`` subclass whose ``encode`` returns the base64 of a real key and whose
    text is the base64 of the identity point passed the rule and was written by
    ``policy_profiles.instantiate_template``, ``trust_pack.sign_trust_pack``,
    ``trust_pack.build_trust_pack_statement`` and the three ``assemble`` steps under ``scripts/``.
    ``str.__str__`` copies the stored text of a subclass into an exact ``str`` and runs no method of the
    caller's: measured on the same five interpreters with a subclass that overrides ``encode``,
    ``__str__``, ``__getitem__``, ``__iter__``, ``__len__``, ``__format__``, ``__add__`` and
    ``__radd__``, it returned the stored text, as ``json.dumps`` writes it, while ``x.encode()``,
    ``str(x)``, ``f"{x}"`` and ``"" + x`` ran the caller's methods on all five.
    """
    return str.__str__(value) if issubclass(type(value), str) else None


@_ein_stand
def ed25519_trust_anchor_weakness(public_key) -> "str | None":
    """Why ``public_key`` cannot stand as a TRUSTED Ed25519 identity, or None when it can.

    The library behind :func:`verify_ed25519` accepts small-order components and one of the non-canonical key
    encodings (the SPEC §4a envelope of the BACKING library, still pinned by ``tests/test_ed25519_semantics.py``).
    That envelope is wrong for a key a caller trusts: under a low-order key a signature made with no private key
    verifies. Under the identity point the fixed signature (R = identity, S = 0) verifies for EVERY message; under
    the other points of small order it verifies for about one message in the key's order, and a forger who varies
    the message or R finds one after a few tries. Nobody holds a private key for such a key. The rule was first
    written for the trust policy (``policy._validate_pinned_ed25519_pubkey``) and stayed there while every other
    place that takes a trusted key went without it (deep gate Z195, findings L1-Z195-01..03). It lives here now
    so that each of those places asks the same question in the same words. Since the fix of the small-order class
    the primitive :func:`verify_ed25519` applies this rule itself, together with the order-L rule below, so a
    caller that never asks this function gets the same refusals.

    Returns ``"malformed"`` (not 32 bytes), ``"non-canonical"`` (y >= p), ``"low-order"`` (y of the
    8-torsion subgroup, either sign), ``"mixed-order"`` (a point that is not of order L and not of small
    order: a point of order L plus a torsion component), ``"non-point"`` (y < p, and the 32 bytes decode
    to no point of the curve) or None. The forgery above is the reason for
    ``"low-order"``; a non-canonical spelling is refused for its encoding, and only two of the nineteen
    (y = p and y = p + 1) also spell points of small order; ``"mixed-order"`` is refused for the quorum
    reason below (``TRUST_ANCHOR_REFUSAL``).

    WHAT THE CHECK BUYS BEYOND THE FORGERY. With y < p and the torsion y-values excluded, a key has
    exactly one encoding: the only points whose x-sign bit can be set without meaning anything are
    those with x = 0, and both of them (y = 1 and y = p - 1) are in the low-order set. So two different
    byte strings that pass here are two different points, and a quorum or threshold that counts
    distinct key BYTES counts distinct points.

    THE MIXED-ORDER ANSWER (the choice of 2026-12-18, SPEC 4b). A mixed-order key (a prime-order point A plus a
    torsion component T) gives no forgery without a secret: signing under it still needs the discrete log of
    A. But its owner can sign under all eight variants A + T of one key (T of the 8-torsion subgroup, A itself
    included) by grinding each signature's nonce until [k]T is the identity, each try succeeding with
    probability 1/ord(T), so one party fills up to eight seats of a quorum that counts distinct key bytes.
    :func:`verify_ed25519` refuses every key that is not of order L
    (draft-gruszka-audit-decision-receipts-14, Section 3.2 step 3: "multiplying it by L MUST give the identity
    point"), so such a key verifies nothing; this rule refuses it already where a caller PINS it (a policy, a
    trust pack, a producer that would write it), with the reason the table carries, instead of one step later
    as a signature that never verifies. It costs one scalar multiplication (about 2 ms) the first time a key
    is seen and nothing while its answer stays in the cache (least recently used, 1024 keys, shared with the
    signature check): a key that was evicted pays again, and a key of mixed order or one that does not decode is
    decoded again on every call (about 0.2 ms), because its answer is "not of order L" and carries no point.

    THE NON-POINT ANSWER (since 7.0.1, review of the candidate, round 1, finding 1). A key that is no point of
    the curve at all (y below p with no square root) verifies nothing, because the profile requires a key that
    decodes to a point of order L (rule 4 of :func:`_ed25519_profile_refusal`, asked by
    :func:`_ed25519_profile_verdict`). That does not rest on the library: measured, ``Ed25519PublicKey.from_public_bytes``
    builds a key object from the bytes of y = 2, which is no point, so the refusal is the profile's own and
    ``tests/test_ed25519_small_order_profile.py`` holds it with a library that answers yes to everything. Until
    the candidate review this rule did not name such a key, so a policy or a vkey that pinned one was loaded and
    then verified nothing. It is named ``"non-point"`` now, so every place that takes a trusted key refuses it
    where it is pinned, as it refuses a mixed-order key; the signature check refuses it as before.

    A count of distinct keys is never a count of distinct parties: one party can generate a second prime-order
    key, and no signature reveals it."""
    # Read by what the key stores (round 12, `canonical._bytes_von`): `len()` and `bytes()` of a
    # `bytes` subclass run its own `__len__` and `__bytes__`, and the verify below would then read
    # another key than the one this rule judged.
    public_key = _bytes_von(public_key)
    if public_key is None or len(public_key) != 32:
        return "malformed"
    refusal = _ed25519_y_class(public_key)
    if refusal is not None:
        return refusal
    # y < p and not a torsion y-value: the key is a point of order L, a point of mixed order or no point of
    # the curve. The cached answer of the signature check decides order L; only a key that is not of order L
    # is decoded again, to tell the two refusals apart.
    if not _ed25519_key_has_order_l(public_key):
        return "non-point" if _ed25519_decode_point(public_key) is None else "mixed-order"
    return None


def _ed25519_y_class(enc: bytes) -> "str | None":
    """The cheap part of the rule, on exact 32 bytes: ``"non-canonical"`` (y >= p), ``"low-order"`` (y of the
    8-torsion subgroup, either x sign) or None. It judges the key of :func:`ed25519_trust_anchor_weakness` and,
    for the ``"non-canonical"`` answer, the R of a signature (:func:`_ed25519_profile_refusal`) by the same
    y-values, so the two cannot drift."""
    y = int.from_bytes(enc, "little") & _ED25519_Y_MASK   # strip the x sign bit
    if y >= _ED25519_P:
        return "non-canonical"
    if y in _LOW_ORDER_ED25519_Y:
        return "low-order"
    return None


def _ed25519_profile_refusal(public_key: bytes, signature: bytes) -> "str | None":
    """Why ``signature`` cannot verify under ``public_key`` by the profile of
    draft-gruszka-audit-decision-receipts-14, Section 3.2 step 3, or None, on exact bytes of 32 and 64 bytes.
    THE ONE KEY-AND-R CHECK, in two steps that only :func:`verify_ed25519` takes: this function (rules 1 to 3, a few
    integer operations) and :func:`_ed25519_key_has_order_l` (rule 4, cached per key while it stays among the last 1024). :func:`verify_ed25519_pinned`
    reaches both through that call, and no path of this package checks an Ed25519 signature by another route.

    The rules, cheap ones first:

    1. S, read as a little-endian integer, is below L (RFC 8032 Section 5.1.7); a signature with S >= L
       MUST NOT verify. The library enforces it too; it is stated here so the profile does not rest on it.
    2. The key is a canonical encoding (y < p) that is not of small order, the identity point included
       (:func:`_ed25519_y_class`), so the forgery R = identity, S = 0 under the key 01 00 .. 00 fails.
    3. R is a canonical encoding (y < p): RFC 8032 Section 5.1.7 decodes R by Section 5.1.3 and calls a signature whose
       decoding fails invalid. R of small order is NOT refused as such. Under a key of order L the equation below can
       hold only for R = [S]B - [k]A, a point of order L or the neutral element; an R of small order other than the
       neutral element never satisfies it, and R = neutral element needs the nonce 0, a signature that Section 3.2
       step 3 of the draft accepts (it excludes the neutral element for the KEY only). Refusing it would split
       verifiers on a hostile but valid input. The Signed Evaluation Receipts draft refuses it in its own profile
       (Section 4.4, rule 2: ``signed_eval_receipt._profile``), and that profile keeps doing so.
    4. The key has order L (:func:`_ed25519_key_has_order_l`, not part of this function): it decodes (RFC 8032
       Section 5.1.3), is not the neutral element, and L times it is the neutral element. A point of small order
       and a point of mixed order (order L plus a torsion component) both fail. :func:`verify_ed25519` asks it
       AFTER the library has accepted the signature, so a signature that does not verify costs what it did
       before; the answer is cached (the last 1024 keys). It is part of the same profile, and its result is the result of
       the call.

    THE EQUATION IS COFACTORLESS, as Section 3.2 step 3 says ("in its form without the cofactor 8"): the
    library recomputes R' = [S]B - [k]A and compares the encoding of R' with the received bytes of R. With A
    and R of order L the cofactorless and the cofactored equation of RFC 8032 Section 5.1.7 accept exactly the
    same signatures, so a verifier of either kind reaches the same verdict; the library's byte comparison also
    refuses an R that is not the canonical encoding of the point it names."""
    if int.from_bytes(signature[32:], "little") >= _ED25519_L:
        return "S is not below L"
    weakness = _ed25519_y_class(public_key)
    if weakness is not None:
        return f"the key is {weakness}"
    if _ed25519_y_class(signature[:32]) == "non-canonical":
        return "R is non-canonical"
    return None


def _ed25519_profile_verdict(public_key: bytes, signature: bytes, equation_holds) -> bool:
    """THE ONE DECISION of the Ed25519 profile, on exact bytes of 32 and 64 bytes: True iff the profile of
    draft-gruszka-audit-decision-receipts-14, Section 3.2 step 3 accepts ``signature`` under ``public_key``.
    ``equation_holds`` is a function without arguments that returns True iff a library checks the COFACTORLESS
    equation of RFC 8032 Section 5.1.7 for this key, signature and message (the closure in
    :func:`verify_ed25519`, the only place of this package that names the library's key class); this function
    never reads the message.

    The order is the whole decision, and it lives here once: (1) the cheap refusals
    (:func:`_ed25519_profile_refusal`, no signature arithmetic); (2) the library's equation; (3) the order-L
    rule of the key (:func:`_ed25519_key_has_order_l`, cached), asked last so that a signature that does not
    verify costs what it did before. :func:`verify_ed25519` calls it, and so does every standalone verifier of
    this repository that must not import this package: each carries a vendored copy of this function and of
    what it calls, byte-pinned to this file by ``tests/test_vendored_ed25519_profile.py``."""
    if _ed25519_profile_refusal(public_key, signature) is not None:
        return False   # no signature arithmetic for a signature the profile refuses
    if not equation_holds():
        return False
    return _ed25519_key_has_order_l(public_key)


@_ein_stand
def verify_ed25519_pinned(public_key: bytes, signature: bytes, message: bytes) -> bool:
    """:func:`verify_ed25519` for a key the CALLER trusts: False when the key is malformed, non-canonical
    or low-order (the cheap part of :func:`ed25519_trust_anchor_weakness`), before any signature arithmetic.
    Same never-raise contract. Every verify path whose key is a trust anchor supplied from outside the
    signed object goes through here, and since 6.6.1 the in-band key of a bundle does too (SPEC §4b):
    without a pin, a forgery under a key of small order read as signed by the stated key. The primitive
    applies the same refusals and the order-L rule itself, so the two functions answer alike; a key of MIXED
    order is refused by that rule after the equation (the call here asks the cheap part only, so a signature
    that does not verify costs what it did before), and :func:`ed25519_trust_anchor_weakness` names it where a
    caller pins a key. This name stays because the callers, the gate tests and the Rust mirror name it."""
    # ONE READING (round 12): the key this rule judges is the key the signature is checked under. At
    # cd5d39f4 both read the caller's object, and a `bytes` subclass whose own `__bytes__` answered a
    # sound key to the rule and the identity point to the check passed the rule with a low-order key.
    public_key = _bytes_von(public_key)
    if public_key is None or len(public_key) != 32 or _ed25519_y_class(public_key) is not None:
        return False
    return verify_ed25519(public_key, signature, message)


@_ein_stand
def verify_ed25519(public_key: bytes, signature: bytes, message: bytes) -> bool:
    """Return True iff ``signature`` is a valid Ed25519 signature over ``message`` under the profile of
    draft-gruszka-audit-decision-receipts-14, Section 3.2 step 3 (SPEC section 4a).

    ``public_key`` must be the 32 byte raw Ed25519 public key and ``signature``
    the 64 byte raw signature. Any malformed input returns False rather than
    raising, so callers get a boolean per check.

    The profile, stated once in :func:`_ed25519_profile_refusal`: S below L; a canonical key that is not of
    small order and is a point of order L (so the identity point, every point of small order and every
    mixed-order key verify nothing); a canonical R; and the COFACTORLESS group equation of RFC 8032
    Section 5.1.7, checked by the library. Until the fix of the small-order class this
    function accepted what the library accepts (SPEC section 4a: small- and mixed-order components and one
    non-canonical key encoding), and under the identity point the signature R = identity, S = 0 verified for
    every message. The envelope of the backing library is unchanged and stays pinned by
    ``tests/test_ed25519_semantics.py``; this function no longer exposes it.
    """
    # Each input is read once, by what it stores (round 12, `canonical._bytes_von`): a `bytes` or
    # `bytearray` as plain `bytes`, anything else malformed. `bytes(x)` and `len(x)` of a subclass run
    # its own `__bytes__` and `__len__`, and the length checked below and the bytes verified could
    # then be two readings.
    public_key, signature, message = _bytes_von(public_key), _bytes_von(signature), _bytes_von(message)
    if public_key is None or signature is None or message is None:
        return False   # non-bytes (e.g. None) is malformed input → False, never a raise (contract).
        # adversarial re-audit: ``message`` was previously unguarded — a non-bytes ``message`` (None) reached
        # cryptography's .verify(sig, data) and raised a raw TypeError that the (InvalidSignature, ValueError)
        # except did NOT catch, defeating the never-raise contract one arg past where CB-01 stopped (key/sig).
    if len(public_key) != 32 or len(signature) != 64:
        return False

    def equation_holds() -> bool:
        try:
            # CB-01 (RE-GATE never-raise): a bytearray key or signature verifies as the bytes it holds; the
            # plain copy above is exact `bytes`, which Ed25519PublicKey.from_public_bytes / .verify require.
            Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
        except (InvalidSignature, ValueError, TypeError):
            return False   # TypeError belt-and-suspenders: any residual raw crypto-lib type crash -> False
        return True

    return _ed25519_profile_verdict(public_key, signature, equation_holds)


@_ein_stand
def verify_ecdsa_p256(public_key: bytes, signature: bytes, message: bytes) -> bool:
    """Return True iff ``signature`` is a valid ECDSA P-256 (ES256, RFC 7518 §3.4) signature
    over ``message``.

    ``public_key`` must be the 65-byte SEC1 UNCOMPRESSED point (``0x04 || X(32) || Y(32)`` —
    the same "raw" EC public-key convention WebCrypto's ``raw`` format uses) and ``signature``
    the 64-byte raw ``R || S`` JWS signature (RFC 7518 §3.4 — fixed-width concatenation, NOT
    the ASN.1 DER encoding ``cryptography``'s ECDSA verify natively expects; converted here via
    :func:`~cryptography.hazmat.primitives.asymmetric.utils.encode_dss_signature`, never
    hand-rolled). ``from_encoded_point`` also rejects a point that is not actually on the P-256
    curve (raises ``ValueError``, caught below) — a malformed/forged public key never silently
    verifies. Any malformed input returns False rather than raising, matching
    :func:`verify_ed25519`'s contract so callers get a boolean per check regardless of alg.

    Both spellings of a signature verify, ``(r, s)`` and ``(r, n - s)``; see
    :func:`canonical_es256_signature` for why that stays so and what an identity is formed over.
    """
    # One reading by what each input stores, as in `verify_ed25519` (round 12).
    public_key, signature, message = _bytes_von(public_key), _bytes_von(signature), _bytes_von(message)
    if public_key is None or signature is None or message is None:
        return False   # non-bytes (e.g. None) is malformed input → False, never a raise (contract).
        # adversarial re-audit: ``message`` guard mirrors verify_ed25519 — a non-bytes ``message`` reached
        # pub.verify(sig, data) and raised a raw TypeError the (InvalidSignature, ValueError) except missed.
    if len(public_key) != 65 or public_key[:1] != b"\x04" or len(signature) != 64:
        return False   # SEC1 uncompressed only (0x04 prefix) — compressed/hybrid points are rejected
    try:
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_key)
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        der_sig = encode_dss_signature(r, s)
        pub.verify(der_sig, message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False   # TypeError belt-and-suspenders: any residual raw crypto-lib type crash → False


@_ein_stand
def verify_ecdsa_p384(public_key: bytes, signature: bytes, message: bytes) -> bool:
    """Return True iff ``signature`` is a valid ECDSA P-384 with SHA-384 (ES384, RFC 7518 section 3.4)
    signature over ``message``.

    The P-384 counterpart of :func:`verify_ecdsa_p256`, with the same contract: ``public_key`` is the
    97-byte SEC1 UNCOMPRESSED point (``0x04 || X(48) || Y(48)``), ``signature`` the 96-byte raw
    ``R || S``, converted for ``cryptography`` with ``encode_dss_signature``. A point that is not on
    the curve, and any malformed input, returns False and never raises. Verification only: this
    package makes no ECDSA signature. Added for the TRACE Trust Record verifier
    (``adapters.trace_record``, section 3.2.1 of the TRACE specification names ES384).
    """
    public_key, signature, message = _bytes_von(public_key), _bytes_von(signature), _bytes_von(message)
    if public_key is None or signature is None or message is None:
        return False
    if len(public_key) != 97 or public_key[:1] != b"\x04" or len(signature) != 96:
        return False
    try:
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), public_key)
        r = int.from_bytes(signature[:48], "big")
        s = int.from_bytes(signature[48:], "big")
        pub.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA384()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def _ec_point_on_curve(crv: str, point: bytes) -> bool:
    """Whether ``point`` is a SEC1 uncompressed point on the named curve (``P-256`` or ``P-384``), for a
    caller that has to refuse a key before any signature is checked under it. Never raises."""
    curve = {"P-256": ec.SECP256R1, "P-384": ec.SECP384R1}.get(crv) if type(crv) is str else None
    if curve is None or type(point) is not bytes:
        return False
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(curve(), point)
        return True
    except (ValueError, TypeError):
        return False


#: The order n of the P-256 group (FIPS 186-5, SEC 2 secp256r1). The r and s of an ES256 signature
#: are integers modulo n.
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_HALF_N = _P256_N // 2


def _es256_other_spelling(signature: bytes) -> "bytes | None":
    """The second valid spelling ``R || (n - S)`` of a 64-byte ES256 signature, or None when ``S`` is
    not in ``(0, n)``: such a signature never verifies, so it has no second spelling."""
    s = int.from_bytes(signature[32:], "big")
    if not 0 < s < _P256_N:
        return None
    return signature[:32] + (_P256_N - s).to_bytes(32, "big")


@_ein_stand
def canonical_es256_signature(signature):
    """The one spelling of an ES256 signature that an identity is formed over: ``R || min(S, n - S)``.

    ECDSA verification computes a point from ``s`` and compares only its x-coordinate; ``n - s`` gives
    the negated point, which has the same x-coordinate. So whoever sees a valid ``(r, s)`` can write
    ``(r, n - s)`` without the key, and :func:`verify_ecdsa_p256` accepts it as well. It keeps accepting
    both, by the owner's decision on finding D1 (2026-09-26): RFC 7518 §3.4 does not require the low
    half, OpenSSL (which ``cryptography`` wraps) signs with either half and accepts both, and three of
    the five IETF SD-JWT VC examples vendored in ``tests/fixtures/sdjwtvc`` carry a high ``s`` (the
    fourth and the fifth in the issuer signature, the second in its Key Binding JWT).
    What must not follow from it is a second identity. Every identity, receipt root, dedup, replay or
    log key that proofbundle computes from bytes carrying an ES256 signature is computed over this
    function's output, the spelling with ``s <= n / 2``, so ``(r, s)`` and ``(r, n - s)`` have one
    identity. The bytes themselves are never rewritten: a signature made by someone else is passed
    on and returned as it came, because another signature can cover it (a Key Binding JWT's
    ``sd_hash`` covers the issuer JWT). Only a signature proofbundle makes itself carries the low
    ``s``; today proofbundle makes no ES256 signature. Its own signatures on these paths are
    Ed25519; it also signs with ML-DSA elsewhere (``pqsig.sign_mldsa``), and whether an ML-DSA
    signature has a second spelling was not measured.

    Anything that is not a 64-byte ``R || S`` with ``0 < S < n`` is returned unchanged: no such value
    verifies, so it has no second spelling to fold. A value of a mutable type (a ``bytearray``, a list) is
    returned as the one reading of it at the call (`canonical._ein_stand`), which equals it: the length check
    and the copy read a caller's ``bytearray`` at two times before. Never raises.
    """
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
        return signature
    sig = bytes(signature)
    if int.from_bytes(sig[32:], "big") > _P256_HALF_N:
        other = _es256_other_spelling(sig)
        if other is not None:
            return other
    return sig
