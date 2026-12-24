"""SCITT Transparent Statements with CCF receipts, the ``scitt-ccf/v1`` profile of ADR 0009 (EXPERIMENTAL).

Needs the ``[scitt]`` extra (cbor2, pinned to the measured version). Without it every entry point
refuses with status ``no_lib``; nothing here falls back to a weaker reader.

NOT AN ANCHOR TYPE YET. This module reads, recomputes and verifies. It is not registered with
``anchors.register_anchor_type`` and no verify path reaches it; that integration is a later work
package. It changes no verdict of any bundle.

FOUR VALUES, KEPT APART (ADR 0009, Decision 2):

1. hash envelope payload -- the statement's payload, an RFC 9995 digest of the anchored target;
   here it must be SHA-256 (label 258 = -16) and equal the ``canonical_root`` the caller supplies
2. local ToBeSigned ID -- not part of this API (owner decision Q4 c); the Sig_structure is built
   internally to check a signature and is never exposed as an identifier
3. CCF data-hash -- recomputed from the statement bytes by the rule measured in
   ``tools/scitt_ccf_external``: SHA-256 over ``d2 84 || protected || a0 || payload || signature``,
   the unprotected header cleared, every element as served
4. CCF Merkle root -- computed from each inclusion proof, draft-ietf-scitt-receipts-ccf-profile-06,
   section 3.2 (Figure 7); the detached payload over which the receipt signature is checked

THE DRAFT is -06, retrieved 2026-10-24 from
https://www.ietf.org/archive/id/draft-ietf-scitt-receipts-ccf-profile-06.txt (sha256
a61b704bcd39283d1e3f3a451c05987c9c845bae0009ee6bb50d1820ae398928). A line named in this module is a
line of that file. The reader stood on -05 until finding B53-6 of the CCF_7021 interop delivery.

TRUST comes only from ``rp_trust`` (ADR 0009, Decision 5):

* ``rp_trust["scitt_ccf_services"]``: ``{issuer: [key, ...]}``, the issuer compared as an exact
  string with the CWT ``iss`` in the receipt's protected header
* ``rp_trust["scitt_statement_keys"]``: ``[key, ...]`` for the statement signer, always required
  (owner decision Q3 b)

A key is SubjectPublicKeyInfo DER bytes, or ``{"spki": bytes, "kid": bytes}``; ``load_cose_keyset``
turns a COSE_KeySet as served by ``/.well-known/scitt-keys`` into that form. Only EC P-256, EC P-384
and RSA keys are built, each by its own constructor; a key of any other type is refused while it is
still bytes and counts as absent trust (owner decision A1). A kid only selects
among the keys the relying party already trusts for that issuer; a kid, a key embedded in the
evidence, an ``x5chain`` certificate or an algorithm label in a key set is never trust.

The statement's PROTECTED ``x5chain`` selects among the relying party's statement keys the same
way (owner answer N4 b): only a key equal to the end-entity certificate's key is tried, no such
key is ``needs_rp_trust``, and a selected key must verify. The certificate is never trust. An
``x5chain`` in the unprotected bucket selects nothing, and a statement without a protected one is
outside the profile (owner answer N7 b).

RESULTS are three separate booleans -- ``readable``, ``signature_valid``, ``profile_satisfied`` --
next to one status from a closed set (ADR 0009, Decisions 9 and 10). No result sets ``warn`` and
none carries a trusted time; the receipt's signed ``iat`` is reported as ``receipt_iat``,
informative only (owner decision Q2 a).
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from . import _scitt_second_reader as _second
from ._cbor_prescan import CborRefused, Tag, encode_head, scan
from ._membership import is_member
from ._scitt_second_reader import ScittUnavailable
from .canonical import _abbild_stand, _ein_stand
from .errors import BundleFormatError

PROFILE = "scitt-ccf/v1"

# COSE and SCITT labels (RFC 9052, RFC 9942, RFC 9943, RFC 9995)
_ALG, _CRIT, _CTY, _KID, _CWT, _X5CHAIN = 1, 2, 3, 4, 15, 33
_PAYLOAD_HASH_ALG, _PREIMAGE_CTY, _PAYLOAD_LOCATION = 258, 259, 260
_RECEIPTS, _VDS, _VDP, _INCLUSION, _CONSISTENCY = 394, 395, 396, -1, -2
_CCF_LEDGER_SHA256 = 2         # requested assignment in -06 (TBD_1, line 702), not yet made by IANA
_SHA256 = -16

#: Limits of the profile (ADR 0009, Decision 8), counted in bytes of encoded input.
MAX_STATEMENT_BYTES = 65536
MAX_DEPTH = 16
MAX_RECEIPTS = 8
MAX_INCLUSION_PROOFS = 8
MAX_PATH = 64
MAX_EVIDENCE_BYTES = 1024
MAX_TRUSTED_KEYS = 64

#: The own statuses of a CCF consistency receipt (draft-ietf-scitt-receipts-ccf-profile-06, section
#: 4), in the order that decides the result. A set of its own: a consistency receipt relates two roots
#: of one ledger and says nothing about any statement, so none of these is a statement's status. The
#: lines are those of the -06 text file (see verify_consistency_receipt).
CONSISTENCY_STATUS_ORDER = (
    "no_lib", "malformed", "outside_profile",
    "consistency_proof_missing",         # 4.1, lines 571-573: vdp MUST carry -2 with one or more proofs
    "consistency_payload_attached",      # 4.1, line 575: the payload (the newer root) MUST be detached
    "consistency_newer_roots_differ",    # 4.1, lines 575-578, and 5, lines 762-767: every proof MUST
                                         # compute to the same newer root
    "consistency_tree_sizes_invalid",    # 4, lines 511-513 and 545-546: 0 < m < n, for the sizes the
                                         # caller gives
    "consistency_newer_size_mismatch",   # PROOFBUNDLE'S OWN RULE, not a requirement of -06: the
                                         # caller's newer size is not the header txid's (G5)
    "consistency_anchor_not_canonical",  # 4, lines 541-546, Figure 9 line 646: the first element of
                                         # path MUST be a right sibling
    "consistency_older_root_mismatch",   # 4.2, Figure 9 lines 651-654: no proof recomputes the older
                                         # root the caller holds
    "consistency_issuer_mismatch",       # PROOFBUNDLE'S OWN RULE, not a requirement of -06: the older
                                         # root came from another service's receipt (SECTION4_WGLC.md, G3)
    "signature_invalid", "needs_rp_trust")
MAX_CONSISTENCY_PROOFS = 8
#: confirmed_without_tree_sizes means that every check of Figure 9 passed, and the rules of this
#: reader with it, without both tree sizes from the caller, so 0 < m < n was not checked. confirmed
#: means the same with both sizes, and 0 < m < n holds for them. Neither establishes m or n: "The
#: receipt carries no tree sizes and the signature covers only the newer root, so sizes cannot be
#: authenticated" (-06, 7.3, lines 845-846), and a verifier that needs m or n "MUST obtain them from a
#: source it trusts independently of the receipt" (lines 857-858), so neither is taken from it.
CONFIRMED_WITHOUT_TREE_SIZES = "confirmed_without_tree_sizes"
#: The largest tree size taken: a tree of more leaves has paths longer than 64, beyond MAX_PATH.
MAX_TREE_SIZE = 1 << 64
#: A CCF transaction ID "view.seqno" in ASCII digits without leading zeros, as CCF 7.0.17 writes it.
_TXID = re.compile(r"(0|[1-9][0-9]{0,19})\.(0|[1-9][0-9]{0,19})")

#: The closed set of statuses, in the order that decides an entry without a confirmed receipt.
STATUS_ORDER = ("no_lib", "malformed", "outside_profile", "unbound", "statement_signature_invalid",
                "root_mismatch", "signature_invalid", "receipt_not_bound", "needs_rp_trust")
CONFIRMED = "confirmed"

#: COSE algorithm -> (key kind, curve name or hash name, coordinate or salt length)
_ALGS = {
    -7: ("ec", "secp256r1", "SHA256", 32),
    -35: ("ec", "secp384r1", "SHA384", 48),
    -37: ("rsa-pss", None, "SHA256", 32),
    -38: ("rsa-pss", None, "SHA384", 48),
}
_RECEIPT_ALGS = (-7, -35)
_STATEMENT_ALGS = (-7, -35, -37, -38)
_RSA_BITS = (2048, 8192)

#: crit labels v1 processes (ADR 0009, Decision 7); anything else listed in crit is outside v1.
_STATEMENT_CRIT_PROCESSED = (_ALG, _PAYLOAD_HASH_ALG)
_RECEIPT_CRIT_PROCESSED = (_ALG, _KID, _CWT, _VDS)
#: Why a statement without a protected x5chain is outside the profile (owner answer N7 b).
_NO_X5CHAIN = "no protected x5chain: scitt-ccf/v1 selects the statement key by it (owner answer N7 b)"
_UNPROTECTED_X5CHAIN = "; the x5chain in the unprotected header is not integrity protected and selects nothing"
#: CWT claims that may carry tag 1 in a statement's protected header (owner decision Q8 a).
_CWT_TIME_CLAIMS = (4, 5, 6)


class ScittFormatError(BundleFormatError):
    """The bytes are not read under ``scitt-ccf/v1``. ``status`` is ``malformed`` or ``outside_profile``."""

    def __init__(self, status: str, detail: str):
        self.status = status
        super().__init__(f"{status}: {detail}")


# ``ScittUnavailable`` lives in ``_scitt_second_reader`` and is imported above, so ``scitt_ccf.ScittUnavailable`` stays
# the one class every caller catches.


# ------------------------------------------------------------------------------------------------
# The reader: our pre-scan decides, cbor2 must read the same values
# ------------------------------------------------------------------------------------------------
# THE SECOND READER IS A MODULE OF ITS OWN (owner answer B on card OA-c2b4d6d3e3): `_scitt_second_reader` holds every
# reference to cbor2, so this module, which judges only the values of the strict pre-scan, imports no decoding library
# (tests/test_strict_decoding_guard.py). The order is unchanged: without the extra the reader refuses with no_lib
# before it reads a byte.
def _read(data: bytes, *, tag_allowed, max_bytes: int = MAX_STATEMENT_BYTES):
    """Pre-scan, then cbor2 with its strict options; both must read the same value."""
    _second.library()
    try:
        sc = scan(data, max_bytes=max_bytes, max_depth=MAX_DEPTH, tag_allowed=tag_allowed)
    except CborRefused as exc:
        raise ScittFormatError("malformed", str(exc)) from exc
    why = _second.disagreement(data, sc.value, max_depth=MAX_DEPTH + 2)
    if why:
        raise ScittFormatError("malformed", why)
    return sc


def _root_18(path: tuple, number: int) -> bool:
    return path == () and number == 18


def _statement_protected_tags(path: tuple, number: int) -> bool:
    return number == 1 and len(path) == 2 and path[0] == _CWT and path[1] in _CWT_TIME_CLAIMS


def _no_tags(path: tuple, number: int) -> bool:
    return False


@dataclass(frozen=True)
class CoseSign1:
    """A COSE_Sign1 as served: the bytes, their four element spans, and the decoded headers."""

    raw: bytes
    tagged: bool
    spans: tuple
    protected_raw: bytes
    protected: dict
    unprotected: dict
    payload: Optional[bytes]
    signature: bytes

    def element(self, index: int) -> bytes:
        a, b = self.spans[index]
        return self.raw[a:b]


@_ein_stand
def decode_cose_sign1(data: bytes, *, role: str = "statement") -> CoseSign1:
    """Read a COSE_Sign1 (RFC 9052 section 4.2) under the profile's reader rules.

    ``role`` is ``statement`` or ``receipt``; it decides where tag 1 may stand (only around a CWT
    time claim of a statement's protected header). Raises ``ScittFormatError`` or
    ``ScittUnavailable``; the protected header is kept as the exact bytes served.

    This is the structural decoder under the CDDL pass, not the reader's boundary: it does not
    check header types. Every verdict surface of this module runs the pass on its result.
    """
    if role != "statement" and role != "receipt":
        raise ScittFormatError("malformed", "role must be 'statement' or 'receipt'")
    sc = _read(data, tag_allowed=_root_18)
    body = sc.value.value if isinstance(sc.value, Tag) else sc.value
    if not isinstance(body, list) or len(body) != 4 or len(sc.element_spans) != 4:
        raise ScittFormatError("malformed", "a COSE_Sign1 is an array of exactly four elements")
    prot_raw, unprot, payload, sig = body
    if not isinstance(prot_raw, bytes):
        raise ScittFormatError("malformed", "the protected header is not a byte string")
    if not isinstance(unprot, dict):
        raise ScittFormatError("malformed", "the unprotected header is not a map")
    if payload is not None and not isinstance(payload, bytes):
        raise ScittFormatError("malformed", "the payload is neither a byte string nor nil")
    if not isinstance(sig, bytes):
        raise ScittFormatError("malformed", "the signature is not a byte string")
    if prot_raw == b"":
        raise ScittFormatError("malformed", "the protected header is empty; alg must be protected")
    policy = _statement_protected_tags if role == "statement" else _no_tags
    prot = _read(prot_raw, tag_allowed=policy).value
    if not isinstance(prot, dict):
        raise ScittFormatError("malformed", "the protected header does not decode to a map")
    both = [k for k in prot if k in unprot]
    if both:
        raise ScittFormatError("malformed", f"label(s) {both!r} in both header buckets")
    return CoseSign1(raw=bytes(data), tagged=sc.tagged_with == 18, spans=sc.element_spans,
                     protected_raw=prot_raw, protected=prot, unprotected=unprot,
                     payload=payload, signature=sig)


def _sig_structure(protected_raw: bytes, payload: bytes) -> bytes:
    """RFC 9052 section 4.4 ToBeSigned for COSE_Sign1, external_aad empty by profile."""
    parts = [encode_head(3, 10) + b"Signature1",
             encode_head(2, len(protected_raw)) + protected_raw,
             encode_head(2, 0),
             encode_head(2, len(payload)) + payload]
    return encode_head(4, 4) + b"".join(parts)


def _data_hash(st: CoseSign1) -> bytes:
    """Value 3: SHA-256 over tag 18, the four-element head, the protected header, an empty map,
    payload and signature, each as served (measured rule, ADR 0009 Decision 3)."""
    return hashlib.sha256(b"\xd2\x84" + st.element(0) + b"\xa0" + st.element(2)
                          + st.element(3)).digest()


@_ein_stand
def recompute_data_hash(data: bytes) -> bytes:
    """Value 3 of a Transparent Statement, recomputed from its bytes. Raises ``ScittFormatError``
    for bytes outside the profile's reader, including an untagged statement, whose data-hash rule
    is not measured. The reader is the one the verifiers use: the statement's CDDL pass runs first
    (Codex, PR 279 round two), so a statement they refuse as malformed yields no digest here."""
    st, _selector = _validate_statement(data)
    if not st.tagged:
        raise ScittFormatError("outside_profile", "untagged COSE_Sign1; the data-hash rule is "
                                                  "measured for tag 18 only")
    return _data_hash(st)


# ------------------------------------------------------------------------------------------------
# Keys and signatures (cryptography), algorithm bound to key type and curve
# ------------------------------------------------------------------------------------------------
def _crit_ok(headers: dict, processed: tuple) -> Optional[str]:
    """The crit rules that are not shape: its shape, [+ label], is a rule of the CDDL pass.

    A LABEL WITH THE VALUE NULL IS THERE (Codex on pull request 406, thread PRRT_kwDOTKah0M6vyo0G, P2): `2: null`
    read as no crit. Only a label that is not in the header is no crit, here as in the pass. Every verdict surface
    runs the pass first, so there the pass refuses a crit of another shape before this is called; the check here
    keeps the rule for a caller of this function alone, and tests/test_scitt_ccf_cddl_first.py holds it directly."""
    if _CRIT not in headers:
        return None
    crit = headers[_CRIT]
    if not isinstance(crit, list) or not crit:
        return "crit is not a non-empty array"
    for label in crit:
        if label not in headers:
            return f"crit lists {label!r}, which is not in the protected header"
        if label not in processed:
            return f"crit lists {label!r}, which scitt-ccf/v1 does not process"
    return None


def _cwt_claims_outside(ph: dict, uh: dict) -> Optional[str]:
    # ONE RULE FOR BOTH SIDES (Codex on pull request 406, thread PRRT_kwDOTKah0M6v36Lg, P2): RFC 9943
    # section 6 asks the protected header of a Signed Statement and of a Receipt for CWT Claims with the
    # Issuer and the Subject Claim. The receipt side asked for a text iss alone, so a receipt with no sub,
    # a null or a number as the sub, or an empty iss confirmed.
    if _CWT in uh:
        return "label 15 (CWT Claims) in the unprotected header (RFC 9597 section 2, RFC 9943 section 6)"
    cwt = ph.get(_CWT)
    if not isinstance(cwt, dict) or any(not isinstance(cwt.get(c), str) or not cwt.get(c) for c in (1, 2)):
        return "no CWT Claims with a text iss and sub in the protected header (RFC 9943 section 6)"
    return None


#: SubjectPublicKeyInfo algorithm OIDs, as DER content bytes, of the key types v1 verifies: RFC 5480
#: id-ecPublicKey with the named curves P-256 and P-384, and RFC 3279 rsaEncryption.
_OID_EC = bytes.fromhex("2a8648ce3d0201")
_OID_RSA = bytes.fromhex("2a864886f70d010101")
_EC_CURVES = {bytes.fromhex("2a8648ce3d030107"): ("SECP256R1", 32),
              bytes.fromhex("2b81040022"): ("SECP384R1", 48)}


class _KeyRefused(Exception):
    """A key v1 does not verify with, refused before any key object exists."""


def _der(buf: bytes, pos: int, end: int) -> tuple:
    """One DER element in ``buf[pos:end]`` -> (tag, start of content, end of content). Definite,
    shortest-form lengths and low tag numbers only; anything else raises ``_KeyRefused``."""
    if end - pos < 2 or buf[pos] & 0x1F == 0x1F:
        raise _KeyRefused("not DER")
    tag, first, pos = buf[pos], buf[pos + 1], pos + 2
    if first & 0x80:
        n = first & 0x7F
        if not 1 <= n <= 4 or end - pos < n or buf[pos] == 0:
            raise _KeyRefused("not DER")
        length, pos = int.from_bytes(buf[pos:pos + n], "big"), pos + n
        if length < 0x80:
            raise _KeyRefused("not DER")
    else:
        length = first
    if end - pos < length:
        raise _KeyRefused("not DER")
    return tag, pos, pos + length


def _der_uint(buf: bytes, pos: int, end: int) -> tuple:
    """A DER INTEGER that is positive and in shortest form -> (value, end of the element)."""
    tag, s, e = _der(buf, pos, end)
    if tag != 0x02 or e == s or buf[s] & 0x80 or (e - s > 1 and buf[s] == 0 and not buf[s + 1] & 0x80):
        raise _KeyRefused("an RSA key whose modulus or exponent is not a positive DER INTEGER")
    return int.from_bytes(buf[s:e], "big"), e


def _key_from_spki(spki: bytes):
    """SubjectPublicKeyInfo DER -> a key object built by the constructor of its own type: EC on P-256
    or P-384 from its point, RSA from its modulus and exponent. Any other type, and any SPKI that is
    not DER, raises ``_KeyRefused`` before a key object exists. A generic loader is never called: it
    builds whatever type the bytes name, Ed25519 included, and the type is only known afterwards."""
    from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: PLC0415
    tag, s, e = _der(spki, 0, len(spki))
    if tag != 0x30 or e != len(spki):
        raise _KeyRefused("not a SubjectPublicKeyInfo")
    tag, a, a_end = _der(spki, s, e)
    if tag != 0x30:
        raise _KeyRefused("not a SubjectPublicKeyInfo")
    tag, o, o_end = _der(spki, a, a_end)
    tag_bits, b, b_end = _der(spki, a_end, e)
    if tag != 0x06 or tag_bits != 0x03 or b_end != e or b_end == b or spki[b] != 0:
        raise _KeyRefused("not a SubjectPublicKeyInfo")
    oid, params, bits = spki[o:o_end], spki[o_end:a_end], spki[b + 1:b_end]
    if oid == _OID_EC:
        tag, c, c_end = _der(params, 0, len(params)) if params else (None, 0, 0)
        curve = _EC_CURVES.get(params[c:c_end]) if tag == 0x06 and c_end == len(params) else None
        if curve is None:
            raise _KeyRefused("an EC key on a curve other than P-256 and P-384")
        name, n = curve
        if not ((len(bits) == 1 + 2 * n and bits[0] == 4) or (len(bits) == 1 + n and bits[0] in (2, 3))):
            raise _KeyRefused(f"an EC point that is not a {name} point")
        try:
            return ec.EllipticCurvePublicKey.from_encoded_point(getattr(ec, name)(), bits)
        except ValueError:
            raise _KeyRefused(f"an EC point that is not on {name}") from None
    if oid == _OID_RSA:
        if params != b"\x05\x00":
            raise _KeyRefused("an RSA key whose parameters are not NULL (RFC 3279)")
        tag, r, r_end = _der(bits, 0, len(bits))
        if tag != 0x30 or r_end != len(bits):
            raise _KeyRefused("an RSA key that is not an RSAPublicKey")
        modulus, r = _der_uint(bits, r, r_end)
        exponent, r = _der_uint(bits, r, r_end)
        if r != r_end:
            raise _KeyRefused("an RSA key that is not an RSAPublicKey")
        try:
            return rsa.RSAPublicNumbers(exponent, modulus).public_key()
        except ValueError:
            raise _KeyRefused("an RSA key with an invalid modulus or exponent") from None
    raise _KeyRefused(f"key type {_oid_text(oid)}, which v1 does not verify: only EC P-256, EC P-384 and RSA")


def _oid_text(content: bytes) -> str:
    arcs: list = []
    value = 0
    for byte in content:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
    if not arcs:
        return "without an OID"
    first = min(arcs[0] // 40, 2)
    return ".".join(str(a) for a in [first, arcs[0] - 40 * first, *arcs[1:]])


def _normalize_keys(entries) -> tuple[list, list]:
    """RP key entries -> [(spki, kid)] and the reasons entries were ignored. Malformed RP material
    can only ever be absent trust, never trust."""
    usable: list = []
    ignored: list = []
    if not isinstance(entries, (list, tuple)):
        return usable, ([] if entries is None else ["trusted keys are not a list"])
    for i, e in enumerate(entries[:MAX_TRUSTED_KEYS]):
        if isinstance(e, (bytes, bytearray)):
            spki, kid = bytes(e), None
        elif isinstance(e, dict) and isinstance(e.get("spki"), (bytes, bytearray)):
            spki = bytes(e["spki"])
            kid = e.get("kid")
            if kid is not None and not isinstance(kid, (bytes, bytearray)):
                ignored.append(f"key {i}: kid is not bytes")
                continue
            kid = None if kid is None else bytes(kid)
        else:
            ignored.append(f"key {i}: neither SPKI DER bytes nor {{'spki', 'kid'}}")
            continue
        try:
            _key_from_spki(spki)
        except _KeyRefused as exc:      # a key v1 does not verify with is absent trust
            ignored.append(f"key {i}: {exc}")
            continue
        usable.append((spki, kid))
    if len(entries) > MAX_TRUSTED_KEYS:
        ignored.append(f"keys beyond {MAX_TRUSTED_KEYS} ignored")
    return usable, ignored


def _derived_kid(spki: bytes) -> bytes:
    """The self-binding measured on every -05 receipt: hex(SHA-256(SubjectPublicKeyInfo)), ASCII."""
    return hashlib.sha256(spki).hexdigest().encode("ascii")


def _verify(alg: Any, spki: bytes, tbs: bytes, signature: bytes) -> bool:
    """True only if ``alg`` belongs to the key's type and curve AND the signature verifies."""
    from cryptography.exceptions import InvalidSignature  # noqa: PLC0415
    from cryptography.hazmat.primitives import hashes  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils  # noqa: PLC0415
    if isinstance(alg, bool) or not isinstance(alg, int) or not is_member(alg, _ALGS):
        return False
    kind, curve, hname, n = _ALGS[alg]
    try:
        key = _key_from_spki(spki)
    except _KeyRefused:
        return False
    h = getattr(hashes, hname)()
    try:
        if kind == "ec":
            if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != curve:
                return False
            if len(signature) != 2 * n:
                return False
            der = utils.encode_dss_signature(int.from_bytes(signature[:n], "big"),
                                             int.from_bytes(signature[n:], "big"))
            key.verify(der, tbs, ec.ECDSA(h))
            return True
        if kind == "rsa-pss":
            if not isinstance(key, rsa.RSAPublicKey):
                return False
            if not _RSA_BITS[0] <= key.key_size <= _RSA_BITS[1]:
                return False
            key.verify(signature, tbs, padding.PSS(mgf=padding.MGF1(h), salt_length=n), h)
            return True
    except InvalidSignature:
        return False
    return False


@_ein_stand
def load_cose_keyset(data: bytes) -> list:
    """A COSE_KeySet (as served by ``/.well-known/scitt-keys``) -> ``[{"spki": bytes, "kid": bytes}]``.

    EC2 keys on P-256 and P-384 only; any other key in the set is skipped. Raises
    ``ScittFormatError`` for bytes that are not a key set, ``ScittUnavailable`` without the extra.
    """
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric import ec  # noqa: PLC0415
    keys = _read(data, tag_allowed=_no_tags).value
    if not isinstance(keys, list):
        raise ScittFormatError("malformed", "a COSE_KeySet is an array")
    curves = {1: (ec.SECP256R1, 32), 2: (ec.SECP384R1, 48)}
    out = []
    for k in keys[:MAX_TRUSTED_KEYS]:
        if not isinstance(k, dict) or k.get(1) != 2:
            continue
        crv = k.get(-1)
        if isinstance(crv, bool) or not isinstance(crv, int) or crv not in curves:
            continue
        cls, n = curves[crv]
        x, y, kid = k.get(-2), k.get(-3), k.get(2)
        if not (isinstance(x, bytes) and isinstance(y, bytes) and len(x) == n and len(y) == n):
            continue
        if 2 in k and not isinstance(kid, bytes):   # a present kid is a bstr; null is not an absent kid
            continue
        try:
            pub = ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"),
                                                cls()).public_key()
        except ValueError:
            continue
        spki = pub.public_bytes(serialization.Encoding.DER,
                                serialization.PublicFormat.SubjectPublicKeyInfo)
        out.append({"spki": spki, "kid": kid if isinstance(kid, bytes) else None})
    return out


# ------------------------------------------------------------------------------------------------
# Results
# ------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class ReceiptCheck:
    """One receipt, read and checked on its own."""

    index: int
    status: str
    readable: bool = False
    signature_valid: Optional[bool] = None
    bound: Optional[bool] = None
    issuer: Optional[str] = None
    kid: Optional[bytes] = None
    kid_bound_to_key: Optional[bool] = None
    merkle_root: Optional[bytes] = None
    data_hashes: tuple = ()
    receipt_iat: Optional[int] = None
    ccf_txid: Optional[str] = None
    consistency_proofs_present: bool = False
    detail: str = ""


@dataclass(frozen=True)
class TransparentStatementCheck:
    """The verdict on one Transparent Statement: three separate results and one status."""

    status: str
    readable: bool
    signature_valid: bool
    profile_satisfied: bool
    statement_status: str
    statement_signature_valid: Optional[bool] = None
    payload_digest: Optional[bytes] = None
    data_hash: Optional[bytes] = None
    receipts: tuple = ()
    detail: str = ""
    profile: str = PROFILE
    ignored_trust: tuple = field(default=())

    def to_dict(self) -> dict:
        def conv(v):
            if isinstance(v, bytes):
                return v.hex()
            if isinstance(v, tuple):
                return [conv(x) for x in v]
            if isinstance(v, ReceiptCheck):
                return {k: conv(getattr(v, k)) for k in v.__dataclass_fields__}
            return v
        return {k: conv(getattr(self, k)) for k in self.__dataclass_fields__}


@dataclass(frozen=True)
class ConsistencyCheck:
    """One CCF consistency receipt against an older root the caller already holds (-06, section 4).

    It relates two roots of one ledger and establishes nothing about ledger contents on its own."""

    status: str
    readable: bool = False
    signature_valid: Optional[bool] = None
    older_root_matches: Optional[bool] = None
    newer_root: Optional[bytes] = None
    proofs: int = 0
    issuer: Optional[str] = None
    kid: Optional[bytes] = None
    kid_bound_to_key: Optional[bool] = None
    receipt_iat: Optional[int] = None
    ccf_txid: Optional[str] = None
    inclusion_proofs_present: bool = False
    older_size: Optional[int] = None
    newer_size: Optional[int] = None
    newer_size_source: Optional[str] = None
    detail: str = ""
    profile: str = PROFILE

    def to_dict(self) -> dict:
        return {k: (v.hex() if isinstance(v, bytes) else v)
                for k, v in ((k, getattr(self, k)) for k in self.__dataclass_fields__)}


def _first(statuses) -> str:
    present = [s for s in statuses if s != CONFIRMED]
    for s in STATUS_ORDER:
        if s in present:
            return s
    return CONFIRMED


# ------------------------------------------------------------------------------------------------
# The CDDL pass: every shape, before any status
# ------------------------------------------------------------------------------------------------
# Five Codex rounds on pull request 278 each found another early return that came before the shape
# was checked in full. The reader now validates each artifact completely first, and only then does
# any status logic run: the RFC 9052, RFC 9360 and RFC 9597 header types of the labels it reads, the
# RFC 9995 parameter types, the receipts array of RFC 9943, vds of RFC 9942, and for a CCF receipt
# the -05 CDDL with every proof family. The rule: a label or array that is present must have its
# CDDL type, or the artifact is malformed. Absence, and values the v1 profile does not take, are
# left to the status logic. readable is set in this pass and nowhere else. Every rule is one named
# entry of a table, so a test can take any one away and show that some case turns.
class _CddlRefused(ScittFormatError):
    """A shape outside the CDDL the reader checks: always ``malformed``, never readable."""

    def __init__(self, rule: str, reason: str):
        self.rule = rule
        super().__init__("malformed", reason)


@dataclass(frozen=True)
class _Rule:
    """One shape rule: ``check(subject)`` is None, or the reason the subject violates it."""

    name: str
    check: Callable[[Any], Optional[str]]


def _run(rules: tuple, subject: Any) -> None:
    for rule in rules:
        reason = rule.check(subject)
        if reason is not None:
            raise _CddlRefused(rule.name, reason)


def _int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _uint(v: Any) -> bool:
    return _int(v) and v >= 0


def _label(v: Any) -> bool:
    return _int(v) or isinstance(v, str)


def _cose_x509(v: Any) -> bool:
    """RFC 9360: ``COSE_X509 = bstr / [ 2*certs: bstr ]``."""
    return isinstance(v, bytes) or (isinstance(v, list) and len(v) >= 2
                                    and all(isinstance(c, bytes) for c in v))


def _typed(label: Any, ok: Callable[[Any], bool], what: str) -> Callable[[Any], Optional[str]]:
    """A rule body: wherever ``label`` stands, in either header bucket, ``ok`` accepts its value."""
    def check(m: "CoseSign1") -> Optional[str]:
        for bucket, headers in (("protected", m.protected), ("unprotected", m.unprotected)):
            if label in headers and not ok(headers[label]):
                return f"label {label!r} in the {bucket} header is not {what}"
        return None
    return check


def _cwt_claim(key: int, ok: Callable[[Any], bool], what: str) -> Callable[[Any], Optional[str]]:
    """A rule body: a CWT claim, where present, has its type, in the CWT claims map of either header
    bucket, as ``_typed`` checks a label (Codex, PR 279 round one: the protected bucket alone let a
    mistyped claim in the unprotected one through to the status logic)."""
    def check(m: "CoseSign1") -> Optional[str]:
        for bucket, headers in (("protected", m.protected), ("unprotected", m.unprotected)):
            cwt = headers.get(_CWT)
            if isinstance(cwt, dict) and key in cwt and not ok(cwt[key]):
                return f"CWT claim {key} in the {bucket} header is not {what}"
        return None
    return check


def _header_rules(role: str) -> tuple:
    return (
        _Rule(f"{role} alg is int / tstr", _typed(_ALG, lambda v: _int(v) or isinstance(v, str),
                                                  "int / tstr (RFC 9052)")),
        _Rule(f"{role} crit is [+ label]", _typed(_CRIT, lambda v: isinstance(v, list) and len(v) > 0
                                                  and all(_label(x) for x in v), "[+ label] (RFC 9052)")),
        _Rule(f"{role} content type is uint / tstr", _typed(_CTY, lambda v: _uint(v) or isinstance(v, str),
                                                            "uint / tstr (RFC 9052)")),
        _Rule(f"{role} kid is bstr", _typed(_KID, lambda v: isinstance(v, bytes), "bstr (RFC 9052)")),
        _Rule(f"{role} CWT claims are a map", _typed(_CWT, lambda v: isinstance(v, dict),
                                                     "a map (RFC 9597)")),
    )


#: The Signed Statement: its header types, the RFC 9995 parameter types among them.
_STATEMENT_RULES: tuple = _header_rules("statement") + (
    _Rule("statement x5chain is COSE_X509", _typed(_X5CHAIN, _cose_x509,
                                                   "COSE_X509 = bstr / [2* bstr] (RFC 9360)")),
    _Rule("258 is int", _typed(_PAYLOAD_HASH_ALG, _int, "int (RFC 9995)")),
    _Rule("259 is uint / tstr", _typed(_PREIMAGE_CTY, lambda v: _uint(v) or isinstance(v, str),
                                       "uint / tstr (RFC 9995)")),
    _Rule("260 is tstr", _typed(_PAYLOAD_LOCATION, lambda v: isinstance(v, str), "tstr (RFC 9995)")),
    # THE CWT ISSUER AND SUBJECT ARE TEXT ON BOTH SIDES (counter-reading of the merge with pull request 406, F2).
    # RFC 8392 gives iss and sub as StringOrURI; 406 asks both of a statement and a receipt, and the pass typed the
    # issuer of a receipt only, so a sub of 7 ended outside_profile and readable where an iss of 5 was malformed.
    _Rule("statement CWT issuer is tstr", _cwt_claim(1, lambda v: isinstance(v, str), "tstr (RFC 8392)")),
    _Rule("statement CWT subject is tstr", _cwt_claim(2, lambda v: isinstance(v, str), "tstr (RFC 8392)")),
)


def _receipts_of(st: "CoseSign1") -> Any:
    return st.unprotected.get(_RECEIPTS)


#: The Transparent Statement: label 394 carries one or more receipts, and at most the limit.
_TRANSPARENT_RULES: tuple = (
    _Rule("394 holds one or more receipts",
          lambda st: None if isinstance(_receipts_of(st), list) and len(_receipts_of(st)) > 0 else
          "no receipt under label 394: a Signed Statement is not a Transparent Statement (RFC 9943)"),
    _Rule("394 holds at most MAX_RECEIPTS",
          lambda st: None if not isinstance(_receipts_of(st), list) or len(_receipts_of(st)) <= MAX_RECEIPTS
          else f"more than {MAX_RECEIPTS} receipts"),
)

#: Every receipt: bytes, then its header types, vds of RFC 9942 and the CWT claims v1 reads.
_RECEIPT_BYTES_RULES: tuple = (
    _Rule("a receipt is a byte string",
          lambda raw: None if isinstance(raw, bytes) else "a receipt is a byte string (RFC 9943)"),
)
_RECEIPT_RULES: tuple = _header_rules("receipt") + (
    _Rule("receipt CWT issuer is tstr", _cwt_claim(1, lambda v: isinstance(v, str), "tstr (RFC 8392)")),
    _Rule("receipt CWT subject is tstr", _cwt_claim(2, lambda v: isinstance(v, str), "tstr (RFC 8392)")),
    _Rule("receipt CWT iat is int", _cwt_claim(6, _int, "an integer NumericDate (RFC 8392)")),
    _Rule("receipt vds is int", _typed(_VDS, _int, "int (RFC 9942)")),
    # Codex, PR 279 round four: vdp was typed in the unprotected bucket of a CCF receipt only, so a
    # present protected vdp, or the vdp of a receipt of another vds, reached the status logic untyped.
    # RFC 9942 registers vdp (396) with value type map, as it registers vds (395) with int.
    _Rule("receipt vdp is a map", _typed(_VDP, lambda v: isinstance(v, dict), "a map (RFC 9942)")),
)

_ABSENT = object()


def _vdp_of(rc: "CoseSign1") -> Any:
    return rc.unprotected.get(_VDP, _ABSENT)


def _family(rc: "CoseSign1", key: int) -> Any:
    vdp = _vdp_of(rc)
    return vdp.get(key, _ABSENT) if isinstance(vdp, dict) else _ABSENT


def _array_rules(key: int, name: str, limit: int, limit_name: str) -> tuple:
    return (
        _Rule(f"{key} is an array",
              lambda rc: None if _family(rc, key) is _ABSENT or isinstance(_family(rc, key), list)
              else f"the {name} proofs ({key}) are not an array"),
        _Rule(f"{key} holds one or more proofs",
              lambda rc: None if not isinstance(_family(rc, key), list) or len(_family(rc, key)) > 0
              else f"an empty {name}-proof array ({key}); -05 requires one or more"),
        _Rule(f"{key} holds at most {limit_name}",
              lambda rc: None if not isinstance(_family(rc, key), list) or len(_family(rc, key)) <= limit
              else f"more than {limit} {name} proofs"),
    )


#: A receipt whose vds is CCF_LEDGER_SHA256: the -05 CDDL of its protected alg and of every vdp family.
_CCF_RULES: tuple = (
    _Rule("-05 alg is int",
          lambda rc: None if _ALG not in rc.protected or _int(rc.protected[_ALG])
          else "label 1 (alg) is not int (-05 CDDL)"),
    _Rule("vdp holds -1 and -2 only",
          lambda rc: None if not isinstance(_vdp_of(rc), dict)
          or all(k in (_INCLUSION, _CONSISTENCY) for k in _vdp_of(rc))
          else f"vdp carries {[k for k in _vdp_of(rc) if k not in (_INCLUSION, _CONSISTENCY)]!r}; "
               "-05 defines -1 and -2 only"),
    _Rule("vdp holds -1 or -2",
          lambda rc: None if not isinstance(_vdp_of(rc), dict)
          or _INCLUSION in _vdp_of(rc) or _CONSISTENCY in _vdp_of(rc)
          else "vdp holds neither -1 nor -2 (-05 CDDL: at least one of them)"),
) + _array_rules(_INCLUSION, "inclusion", MAX_INCLUSION_PROOFS, "MAX_INCLUSION_PROOFS") \
  + _array_rules(_CONSISTENCY, "consistency", MAX_CONSISTENCY_PROOFS, "MAX_CONSISTENCY_PROOFS")


@dataclass(frozen=True)
class _ProofView:
    """One proof as bytes and, where it decoded, as a value; ``error`` is the decoder's refusal."""

    raw: Any
    value: Any = _ABSENT
    error: str = ""
    #: The lower bound of the path: one for a consistency proof (-06 section 4, ``[+ ccf-proof-element]``),
    #: zero for an inclusion proof (-06 section 3, ``[* ccf-proof-element]``, empty for a tree of size 1).
    min_path: int = 1


def _view(raw: Any, *, min_path: int = 1) -> _ProofView:
    if not isinstance(raw, bytes):
        return _ProofView(raw, min_path=min_path)
    try:
        return _ProofView(raw, _read(raw, tag_allowed=_no_tags).value, min_path=min_path)
    except ScittFormatError as exc:
        return _ProofView(raw, error=str(exc), min_path=min_path)


def _part(v: _ProofView, key: int) -> Any:
    return v.value.get(key, _ABSENT) if isinstance(v.value, dict) else _ABSENT


def _path_ok(e: Any) -> bool:
    return (isinstance(e, list) and len(e) == 2 and isinstance(e[0], bool)
            and isinstance(e[1], bytes) and len(e[1]) == 32)


#: Every proof of either family (-05, ccf-proof-element and the two proof maps).
_PROOF_RULES: tuple = (
    _Rule("a proof is a byte string", lambda v: None if isinstance(v.raw, bytes) else "a proof is not a byte string"),
    _Rule("a proof decodes", lambda v: f"a proof does not decode: {v.error}" if v.error else None),
    _Rule("a proof is exactly {1, 2}",
          lambda v: None if v.value is _ABSENT or (isinstance(v.value, dict) and len(v.value) == 2
                                                   and 1 in v.value and 2 in v.value)
          else "a proof is exactly {1: leaf or anchor, 2: path}"),
    _Rule("a path has min_path to MAX_PATH elements",
          lambda v: None if not isinstance(v.value, dict) or (isinstance(_part(v, 2), list)
                                                             and v.min_path <= len(_part(v, 2)) <= MAX_PATH)
          else f"a path has {v.min_path} to {MAX_PATH} elements"),
    _Rule("a path element is [bool, bstr .size 32]",
          lambda v: None if not isinstance(_part(v, 2), list) or all(_path_ok(e) for e in _part(v, 2))
          else "a path element is [bool, bstr .size 32]"),
)


def _leaf(v: _ProofView) -> Any:
    return _part(v, 1)


def _leaf_item(v: _ProofView, i: int) -> Any:
    leaf = _leaf(v)
    return leaf[i] if isinstance(leaf, list) and len(leaf) == 3 else _ABSENT


#: A ccf-inclusion-proof's leaf (-05, ccf-leaf).
_LEAF_RULES: tuple = (
    _Rule("a leaf has three components",
          lambda v: None if _leaf(v) is _ABSENT or (isinstance(_leaf(v), list) and len(_leaf(v)) == 3)
          else "a leaf has three components"),
    _Rule("internal-transaction-hash is bstr .size 32",
          lambda v: None if _leaf_item(v, 0) is _ABSENT or (isinstance(_leaf_item(v, 0), bytes)
                                                            and len(_leaf_item(v, 0)) == 32)
          else "internal-transaction-hash is not bstr .size 32"),
    _Rule("internal-evidence is tstr of 1 to MAX_EVIDENCE_BYTES bytes",
          lambda v: None if _leaf_item(v, 1) is _ABSENT or (isinstance(_leaf_item(v, 1), str)
                                                            and 1 <= len(_leaf_item(v, 1).encode("utf-8"))
                                                            <= MAX_EVIDENCE_BYTES)
          else f"internal-evidence is not tstr .size (1..{MAX_EVIDENCE_BYTES})"),
    _Rule("data-hash is bstr .size 32",
          lambda v: None if _leaf_item(v, 2) is _ABSENT or (isinstance(_leaf_item(v, 2), bytes)
                                                            and len(_leaf_item(v, 2)) == 32)
          else "data-hash is not bstr .size 32"),
)

#: A ccf-consistency-proof's anchor (-05 section 4).
_ANCHOR_RULES: tuple = (
    _Rule("the anchor is bstr .size 32",
          lambda v: None if _part(v, 1) is _ABSENT or (isinstance(_part(v, 1), bytes) and len(_part(v, 1)) == 32)
          else "the anchor is not bstr .size 32"),
)


def _inclusion_root(p: Any) -> tuple:
    """-06 section 3.2 compute_root of one ccf-inclusion-proof -> (root, data-hash of its leaf). An empty
    path is a tree of one leaf, whose root is the leaf hash (-06 section 3)."""
    v = _view(p, min_path=0)
    _run(_PROOF_RULES + _LEAF_RULES, v)
    itx, ev, dh = v.value[1]
    h = hashlib.sha256(itx + hashlib.sha256(ev.encode("utf-8")).digest() + dh).digest()
    for left, sib in v.value[2]:
        h = hashlib.sha256(sib + h if left else h + sib).digest()
    return h, dh


def _consistency_roots(p: Any) -> tuple:
    """-05 section 4.2 compute_roots of one ccf-consistency-proof -> (older, newer, tags).

    Folding the anchor with the left siblings alone gives the older root, with all siblings the
    newer one. The tags are returned because they decide whether the anchor is the one section 4
    requires: see ``verify_consistency_receipt``."""
    v = _view(p)
    _run(_PROOF_RULES + _ANCHOR_RULES, v)
    anchor, path = v.value[1], v.value[2]
    older = newer = anchor
    for left, sib in path:
        if left:
            older = hashlib.sha256(sib + older).digest()
            newer = hashlib.sha256(sib + newer).digest()
        else:
            newer = hashlib.sha256(newer + sib).digest()
    return older, newer, tuple(left for left, _sib in path)


def _is_tree_size(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and 1 <= x <= MAX_TREE_SIZE


def _txid_tree_size(txid: Optional[str]) -> Optional[int]:
    """The tree size a CCF signature at this txid covers: its seqno, leaf 0 counted.

    PROOFBUNDLE'S OWN RULE, not a requirement of the draft, which relates no txid to a tree size
    (SECTION4_WGLC.md, G5). Measured on CCF 7.0.17: the signature at seqno s signs the tree of s
    leaves, leaf 0 being 32 zero bytes. Anything but "view.seqno" in ASCII digits yields None.

    It only CROSS-CHECKS a newer size the caller gives (``consistency_newer_size_mismatch``) and is
    never the size itself: -06, section "Consistency Receipts", requires a verifier that needs m or
    n to obtain them from a source it trusts independently of the receipt, and this txid is part of
    the receipt."""
    hit = _TXID.fullmatch(txid) if isinstance(txid, str) else None
    return int(hit.group(2)) if hit else None


def _consistency_sizes(older_size: Any, newer_size: Any, txid: Optional[str], txid_da: bool = False) -> tuple:
    """(m, n, source of n, refusal): the sizes the anchor rule is checked with, refusal None or
    (status, detail). Both sizes are the caller's and must be tree sizes. The receipt's own txid is
    never taken as n (-06, section "Consistency Receipts": a source trusted independently of the
    receipt); it only has to agree with a newer size the caller gives.

    ``txid_da`` says that the protected header carries a ``ccf.v1`` txid at all, whatever its form
    (deep gate of 7.0.0, C700-L2-02): a txid "2.014", "02.14" or 14 named no tree size, so the
    agreement was skipped as if the header named none, and a receipt whose txid names seqno 14 passed
    beside a newer size of 13. A txid that is present but no "view.seqno" cannot agree with a newer
    size the caller gives, and is refused with the same status as a txid that disagrees. The same holds
    for a ``ccf.v1`` value that is present but no map (review round 1 of the fix): it names no txid this
    reader can take, so it counts as present and unreadable, not as absent."""
    header = _txid_tree_size(txid)
    for name, value in (("older_size", older_size), ("newer_size", newer_size)):
        if value is not None and not _is_tree_size(value):
            return None, None, None, ("consistency_tree_sizes_invalid",
                                      f"{name} is not a tree size, an int from 1 to 2^64")
    n, source = (newer_size, "caller") if newer_size is not None else (None, None)
    m = older_size
    refusal = None
    if m is not None and n is not None and not (_is_tree_size(n) and m < n):
        refusal = ("consistency_tree_sizes_invalid",
                   f"0 < m < n does not hold for m = {m} and n = {n} ({source}; section 4)")
    elif newer_size is not None and header is not None and header != newer_size:
        refusal = ("consistency_newer_size_mismatch",
                   f"newer_size is {newer_size}, the header's txid {txid!r} yields {header} "
                   "(proofbundle's own rule, not a requirement of the draft; SECTION4_WGLC.md, G5)")
    elif newer_size is not None and txid_da and header is None:
        refusal = ("consistency_newer_size_mismatch",
                   f"newer_size is {newer_size}, and the header's ccf.v1 txid is no CCF transaction ID "
                   "view.seqno in ASCII digits without leading zeros, so it names no tree size to agree with "
                   "(proofbundle's own rule, not a requirement of the draft; SECTION4_WGLC.md, G5)")
    return m, n, source, refusal


@dataclass(frozen=True)
class _ValidReceipt:
    """A receipt the CDDL pass accepted, with all the status logic may read, readable included."""

    rc: "CoseSign1"
    ccf: bool
    readable: bool
    kid: Optional[bytes]
    iss: Optional[str]
    iat: Optional[int]
    txid: Optional[str]
    vdp_present: bool
    inclusion_present: bool
    consistency_present: bool
    inclusion: tuple = ()       # ((root, data-hash), ...) of vdp -1
    consistency: tuple = ()     # ((older, newer, tags), ...) of vdp -2


def _validate_receipt(raw: Any, verifies: int) -> _ValidReceipt:
    """The CDDL pass over one receipt. ``verifies`` is the family the caller checks (-1 or -2): the
    receipt is readable when it is a CCF receipt and that family parsed. Raises ``ScittFormatError``."""
    _run(_RECEIPT_BYTES_RULES, raw)
    rc = decode_cose_sign1(raw, role="receipt")
    _run(_RECEIPT_RULES, rc)
    ccf = _is_ccf(rc)
    inclusion: tuple = ()
    consistency: tuple = ()
    if ccf:
        _run(_CCF_RULES, rc)
        found_inclusion, found_consistency = _family(rc, _INCLUSION), _family(rc, _CONSISTENCY)
        inclusion = tuple(_inclusion_root(p) for p in (found_inclusion if isinstance(found_inclusion, list) else ()))
        consistency = tuple(_consistency_roots(p)
                            for p in (found_consistency if isinstance(found_consistency, list) else ()))
    kid, iss, iat, txid = _receipt_head(rc)
    vdp = _vdp_of(rc)
    return _ValidReceipt(
        rc=rc, ccf=ccf,
        # A COSE_Sign1 of the profile is a tag 18 array (ADR 0009, the structure row): an untagged receipt's proofs
        # parse, but it is no receipt that parses under the -05 CDDL (Codex, PR 278, thread 4121760552).
        readable=ccf and rc.tagged and bool(inclusion if verifies == _INCLUSION else consistency),
        kid=kid, iss=iss, iat=iat, txid=txid,
        vdp_present=vdp is not _ABSENT,
        inclusion_present=isinstance(vdp, dict) and _INCLUSION in vdp,
        consistency_present=isinstance(vdp, dict) and _CONSISTENCY in vdp,
        inclusion=inclusion, consistency=consistency)


# ------------------------------------------------------------------------------------------------
# Statement side
# ------------------------------------------------------------------------------------------------
def _statement_alg_outside(ph: dict) -> Optional[str]:
    """None if the statement's protected alg is one v1 verifies with, else why it is outside the profile.

    ADR 0009, Decision 6: ES256, ES384, PS256 and PS384, and any other algorithm is outside_profile, never
    "invalid". One rule for both surfaces: verify_statement_signature reported a PS512 statement as
    statement_signature_invalid while verify_transparent_statement reported it outside_profile (finding
    B53-6 of the CCF_7021 interop delivery). Draft -06 sets no statement algorithm; its alg rule (lines
    706-707) is the receipt's."""
    alg = ph.get(_ALG)
    if isinstance(alg, bool) or not isinstance(alg, int) or alg not in _STATEMENT_ALGS:
        return f"statement algorithm {alg!r} is not in scitt-ccf/v1"
    return None


def _statement_crit_outside(st: CoseSign1) -> Optional[str]:
    """None if the statement's crit is one v1 processes, else why it is outside the profile.

    ADR 0009, Decision 7, from RFC 9052: crit stands in the protected bucket, and every label it lists is present there;
    v1 processes alg and 258 of a statement and no other label. A recipient that does not process a critical label
    rejects the message, so this rule decides whether a signature check means anything at all, and it is a rule of
    both statement surfaces, as the algorithm rule of Decision 6 is since finding B53-6. Deep gate D for 7.0.0,
    C700R2-L1-06 (P2): verify_statement_signature confirmed a statement whose crit listed a label v1 does not
    process, listed a label absent from the protected header, or stood in the unprotected header, where
    verify_transparent_statement reported the same statement outside_profile."""
    if _CRIT in st.unprotected:
        return "crit in the unprotected header"
    return _crit_ok(st.protected, _STATEMENT_CRIT_PROCESSED)


def _statement_profile(st: CoseSign1) -> Optional[str]:
    """None if the statement is a v1 hash envelope, else why it is outside the profile."""
    ph, uh = st.protected, st.unprotected
    if not st.tagged:
        return "the statement is not tagged 18"
    why = _statement_alg_outside(ph)
    if why:
        return why
    if _PAYLOAD_HASH_ALG not in ph:
        return "not an RFC 9995 hash envelope: label 258 absent from the protected header"
    if ph.get(_PAYLOAD_HASH_ALG) != _SHA256:
        return "label 258 is not -16 (SHA-256)"
    for label in (_PREIMAGE_CTY, _PAYLOAD_LOCATION):
        if label in uh:
            return f"label {label} in the unprotected header"
    if _CTY in ph or _CTY in uh:
        return "label 3 (content type) present in a hash envelope"
    # RFC 9943 section 6: the protected header of a Signed Statement carries CWT Claims with iss and sub.
    # Round 3 of the policy-boundary matrix measured the service refusing M-u15 (CWT Claims moved to the
    # unprotected header) while this profile confirmed it: a required protected label it did not check.
    why = _cwt_claims_outside(ph, uh) or _statement_crit_outside(st)
    if why:
        return why
    if _X5CHAIN not in ph:
        return _NO_X5CHAIN + (_UNPROTECTED_X5CHAIN if _X5CHAIN in uh else "")
    if st.payload is None:
        return "the payload is detached; the data-hash rule is measured for embedded payloads only"
    if len(st.payload) != 32:
        return f"a SHA-256 hash envelope payload is 32 bytes, not {len(st.payload)}"
    return None


@_ein_stand
def verify_statement_signature(data: bytes, *, statement_keys=None) -> tuple:
    """ToBeSigned of a statement and its signature under relying-party statement keys.

    Returns ``(status, valid)``: ``("confirmed", True)``, ``("statement_signature_invalid", False)``,
    ``("needs_rp_trust", None)`` without usable keys, or a reader status with ``None``. The
    algorithm is the protected header's; a key of another type or curve counts as a failed check.
    An algorithm v1 does not verify with is ``("outside_profile", None)`` before any key is
    looked at, as in ``verify_transparent_statement`` (ADR 0009, Decision 6), and so is a crit v1
    does not process: in the unprotected header, or listing a label absent from the protected header
    or one v1 does not process (Decision 7).
    """
    try:
        st, selector = _validate_statement(data)
        return _statement_signature(st, statement_keys, selector)[:2]
    except ScittUnavailable:
        return ("no_lib", None)
    except ScittFormatError as exc:
        return (exc.status, None)
    except BundleFormatError:
        return ("malformed", None)
    except Exception:  # noqa: BLE001 - a verifier must never crash its caller
        return ("malformed", None)


def _statement_key_selector(st: CoseSign1) -> tuple:
    """Owner answer N4 b: which relying-party statement keys are tried. A selector, never trust.

    Returns ``(mode, spki, note)``. ``mode`` is ``"x5chain"`` when the protected header carries
    label 33: then only a key equal to the end-entity certificate's key is tried (``spki``, None
    when that key cannot be loaded, so none can match). Without a protected ``x5chain`` ``mode`` is
    ``"none"``: v1 requires one (owner answer N7 b) and no key is tried. RFC 9360 (WG source,
    draft-ietf-cose-x509-08): ``COSE_X509 = bstr / [ 2*certs: bstr ]``, the first certificate is
    the end-entity one, and it MUST be integrity protected, so an unprotected ``x5chain`` selects
    nothing. Raises ``ScittFormatError`` for a protected ``x5chain`` of another shape or whose
    end-entity certificate is not DER X.509.
    """
    if _X5CHAIN not in st.protected:
        return ("none", None, _NO_X5CHAIN + (_UNPROTECTED_X5CHAIN if _X5CHAIN in st.unprotected else ""))
    chain = st.protected[_X5CHAIN]
    if isinstance(chain, bytes):
        leaf = chain
    elif isinstance(chain, list):
        if len(chain) < 2 or not all(isinstance(c, bytes) for c in chain):
            raise ScittFormatError("malformed", "x5chain is an array, but not of two or more "
                                                "certificates as byte strings (RFC 9360)")
        leaf = chain[0]
    else:
        raise ScittFormatError("malformed", "x5chain is neither a byte string nor an array (RFC 9360)")
    from cryptography import x509  # noqa: PLC0415

    from .signature import _panic_is_an_error  # noqa: PLC0415
    try:
        with _panic_is_an_error():
            cert = x509.load_der_x509_certificate(leaf)
    except Exception as exc:  # noqa: BLE001 - unreadable evidence is malformed, never a crash
        raise ScittFormatError("malformed", "the x5chain end-entity certificate is not DER X.509 "
                                            f"({type(exc).__name__})") from None
    # The key is read from the certificate's own SubjectPublicKeyInfo and built by its type, never
    # by Certificate.public_key(), which builds whatever type the certificate names.
    try:
        key = _key_from_spki(_tbs_spki(cert.tbs_certificate_bytes))
    except _KeyRefused as exc:
        return ("x5chain", None, f"the x5chain end-entity key cannot be loaded ({exc}), "
                                 "so no relying-party key can match")
    return ("x5chain", _canonical_spki(key), "statement key selected by the protected x5chain")


def _tbs_spki(tbs: bytes) -> bytes:
    """The subjectPublicKeyInfo element of a DER TBSCertificate (RFC 5280, section 4.1): after the
    optional version, serialNumber, signature, issuer, validity and subject."""
    tag, s, e = _der(tbs, 0, len(tbs))
    if tag != 0x30:
        raise _KeyRefused("a certificate without a SubjectPublicKeyInfo")
    pos = s
    for want in (None, 0x02, 0x30, 0x30, 0x30, 0x30):
        tag, _c, end = _der(tbs, pos, e)
        if want is None:
            if tag == 0xA0:
                pos = end
            continue
        if tag != want:
            raise _KeyRefused("a certificate without a SubjectPublicKeyInfo")
        pos = end
    tag, _c, end = _der(tbs, pos, e)
    if tag != 0x30:
        raise _KeyRefused("a certificate without a SubjectPublicKeyInfo")
    return tbs[pos:end]


def _canonical_spki(key) -> bytes:
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _statement_signature(st: CoseSign1, statement_keys, selector: tuple) -> tuple:
    """-> (status, valid, ignored trust, detail)."""
    why = _statement_alg_outside(st.protected) or _statement_crit_outside(st)
    if why:
        return ("outside_profile", None, [], why)
    if st.payload is None:
        return ("outside_profile", None, [], "the payload is detached")
    mode, leaf_spki, note = selector
    if mode == "none":
        return ("outside_profile", None, [], note)
    keys, ignored = _normalize_keys(statement_keys)
    if not keys:
        return ("needs_rp_trust", None, ignored,
                "no relying-party statement key (the statement signer is always required)")
    if mode == "x5chain":
        # compared as keys, not as encodings: both sides re-encoded from the loaded key
        candidates = [spki for spki, _kid in keys
                      if leaf_spki is not None and _canonical_spki(_key_from_spki(spki)) == leaf_spki]
        if not candidates:
            return ("needs_rp_trust", None, ignored,
                    f"{note}; no relying-party statement key is the x5chain end-entity key")
    else:
        raise ValueError(f"unknown selector mode {mode!r}")    # fail closed: no mode tries every key
    tbs = _sig_structure(st.protected_raw, st.payload)
    alg = st.protected[_ALG]
    for spki in candidates:
        if _verify(alg, spki, tbs, st.signature):
            return (CONFIRMED, True, ignored, "")
    return ("statement_signature_invalid", False, ignored,
            f"{note}; the statement signature fails under every key tried ({len(candidates)})")


# ------------------------------------------------------------------------------------------------
# Receipt side
# ------------------------------------------------------------------------------------------------
def _receipt_head(rc: CoseSign1) -> tuple:
    """(kid, issuer, iat, txid) of a receipt, each None where absent. The CDDL pass has checked the
    types of the first three; the CCF txid, outside the -05 CDDL, is reported only when it is text."""
    ph = rc.protected
    raw_kid, raw_cwt, raw_ccf = ph.get(_KID), ph.get(_CWT), ph.get("ccf.v1")
    cwt: dict = raw_cwt if isinstance(raw_cwt, dict) else {}
    ccf: dict = raw_ccf if isinstance(raw_ccf, dict) else {}
    raw_iss, raw_iat, raw_txid = cwt.get(1), cwt.get(6), ccf.get("txid")
    return (raw_kid if isinstance(raw_kid, bytes) else None,
            raw_iss if isinstance(raw_iss, str) else None,
            raw_iat if _int(raw_iat) else None,
            raw_txid if isinstance(raw_txid, str) else None)


def _receipt_outside(rc: CoseSign1, kid: Optional[bytes]) -> Optional[str]:
    """The protected-header rules every -06 receipt shares, inclusion or consistency (3.1, 4.1, section 5
    lines 696-710), with the algorithms, kid and issuer of scitt-ccf/v1 (ADR 0009)."""
    ph = rc.protected
    alg = ph.get(_ALG)
    if not rc.tagged:
        return "the receipt is not tagged 18"
    if isinstance(alg, bool) or not isinstance(alg, int) or alg not in _RECEIPT_ALGS:
        return f"receipt algorithm {alg!r} is not in scitt-ccf/v1"
    if ph.get(_VDS) != _CCF_LEDGER_SHA256 or isinstance(ph.get(_VDS), bool):
        return f"vds is {ph.get(_VDS)!r}, not {_CCF_LEDGER_SHA256} (CCF_LEDGER_SHA256)"
    if kid is None:
        return "the receipt has no kid"
    return _cwt_claims_outside(ph, rc.unprotected)


def _is_ccf(rc: CoseSign1) -> bool:
    """vds says CCF_LEDGER_SHA256, so the -06 CDDL applies to the proofs of this receipt."""
    vds = rc.protected.get(_VDS)
    return vds == _CCF_LEDGER_SHA256 and not isinstance(vds, bool)


def _receipt_crit(rc: CoseSign1) -> Optional[str]:
    if _CRIT in rc.unprotected:
        return "crit in the unprotected header"
    return _crit_ok(rc.protected, _RECEIPT_CRIT_PROCESSED)


def _receipt(index: int, raw: Any, verifies: int = _INCLUSION):
    """The CDDL pass over one receipt of a statement: its ``_ValidReceipt``, or a ``ReceiptCheck``
    carrying the refusal, never readable."""
    try:
        return _validate_receipt(raw, verifies)
    except ScittFormatError as exc:
        return ReceiptCheck(index, exc.status, detail=str(exc))


def _receipt_status(index: int, v: _ValidReceipt, data_hash: bytes, services: Any) -> ReceiptCheck:
    """The status of one receipt the CDDL pass accepted. It reads the validated receipt only, and
    takes readable from it: nothing here sets readable."""
    base: dict[str, Any] = dict(index=index, readable=v.readable, issuer=v.iss, kid=v.kid,
                                receipt_iat=v.iat, ccf_txid=v.txid,
                                consistency_proofs_present=v.consistency_present)

    def out(status: str, **kw) -> ReceiptCheck:
        return ReceiptCheck(status=status, **{**base, **kw})

    rc = v.rc
    why = _receipt_outside(rc, v.kid)
    if why is None and rc.payload is not None:
        why = "the receipt payload is attached; -06 requires it detached (3.1, lines 397-399)"
    if why is None:
        why = _receipt_crit(rc)
    if why:
        return out("outside_profile", detail=why)
    if not v.inclusion:
        return out("outside_profile", detail="no inclusion proof under 396 / -1")

    roots = [h for h, _dh in v.inclusion]
    hashes_ = [dh for _h, dh in v.inclusion]
    root = roots[0]
    base.update(merkle_root=root, data_hashes=tuple(hashes_))
    if any(r != root for r in roots):
        return out("root_mismatch", detail="inclusion proofs compute different roots")
    if any(newer != root for _older, newer, _first in v.consistency):
        return out("root_mismatch", detail="a consistency proof computes another newer root than the "
                                           "inclusion proofs (-06 section 5, lines 762-767: all proofs, one root)")
    bound = all(dh == data_hash for dh in hashes_)

    trusted = services.get(v.iss) if isinstance(services, dict) else None
    keys, _ignored = _normalize_keys(trusted)
    candidates = [(spki, k) for spki, k in keys if (k if k is not None else _derived_kid(spki)) == v.kid]
    if not candidates:
        # NOT receipt_not_bound, which says the receipt signature is valid (ADR 0009, Decision 9):
        # without a key nothing is authenticated, so an unverifiable receipt must not claim the
        # cross-binding verdict (Codex, PR 278). The unbound leaf stays reported as a fact.
        return out("needs_rp_trust", bound=bound,
                   detail="no relying-party key for this issuer and kid" + (
                       "" if bound else "; the leaf's data-hash is not this statement's, unauthenticated"))
    tbs = _sig_structure(rc.protected_raw, root)
    good = [spki for spki, _k in candidates if _verify(rc.protected.get(_ALG), spki, tbs, rc.signature)]
    if not good:
        return out("signature_invalid", signature_valid=False, bound=bound,
                   detail="the receipt signature does not verify over the computed root")
    kid_bound = _derived_kid(good[0]) == v.kid
    if not bound:
        return out("receipt_not_bound", signature_valid=True, bound=False, kid_bound_to_key=kid_bound,
                   detail="valid receipt for another statement: data-hash differs")
    return out(CONFIRMED, signature_valid=True, bound=True, kid_bound_to_key=kid_bound)


# ------------------------------------------------------------------------------------------------
# The whole Transparent Statement
# ------------------------------------------------------------------------------------------------
@_ein_stand(rp_trust=_abbild_stand)
def verify_transparent_statement(proof: bytes, *, canonical_root: bytes,
                                 rp_trust: Optional[dict] = None) -> TransparentStatementCheck:
    """Verify a Transparent Statement under ``scitt-ccf/v1`` against a target's canonical root.

    Never raises for any input: every refusal is a status. ``profile_satisfied`` holds only when the
    statement is a v1 hash envelope whose payload equals ``canonical_root``, its signature verifies
    under a relying-party statement key, and at least one receipt is confirmed under a
    relying-party service key and bound to this statement (owner decision Q5 a).
    """
    try:
        return _verify_transparent_statement(proof, canonical_root, rp_trust)
    except ScittUnavailable as exc:
        return TransparentStatementCheck(status="no_lib", readable=False, signature_valid=False,
                                         profile_satisfied=False, statement_status="no_lib",
                                         detail=str(exc))
    except Exception as exc:  # noqa: BLE001 - a verifier must never crash its caller
        return TransparentStatementCheck(status="malformed", readable=False, signature_valid=False,
                                         profile_satisfied=False, statement_status="malformed",
                                         detail=f"refused (fail-closed): {type(exc).__name__}")


def _validate_statement(data: bytes) -> tuple:
    """The CDDL pass over the Signed Statement: its COSE_Sign1 shape, its header types and its
    x5chain certificate -> (statement, key selector). Raises ``ScittFormatError``."""
    st = decode_cose_sign1(data, role="statement")
    _run(_STATEMENT_RULES, st)
    return st, _statement_key_selector(st)


def _verify_transparent_statement(proof, canonical_root, rp_trust) -> TransparentStatementCheck:
    def verdict(status, **kw):
        kw.setdefault("readable", False)
        kw.setdefault("signature_valid", False)
        kw.setdefault("statement_status", status)
        return TransparentStatementCheck(status=status, profile_satisfied=status == CONFIRMED, **kw)

    if not isinstance(proof, (bytes, bytearray)):
        return verdict("malformed", detail="the proof is not bytes")
    root_ok = isinstance(canonical_root, (bytes, bytearray)) and len(canonical_root) == 32
    trust = rp_trust if isinstance(rp_trust, dict) else {}

    # THE CDDL PASS, before any status (Nachtrag 4): the statement, label 394, every receipt with
    # every proof family. readable is decided here: at least one receipt passed and parsed -1.
    try:
        st, selector = _validate_statement(bytes(proof))
    except ScittFormatError as exc:
        return verdict(exc.status, detail=str(exc))
    try:
        _run(_TRANSPARENT_RULES, st)
        refused: Optional[ScittFormatError] = None
        passed = [_receipt(i, r) for i, r in enumerate(_receipts_of(st))]
    except _CddlRefused as exc:
        refused, passed = exc, []
    # ... and the statement itself is a tagged COSE_Sign1 (ADR 0009, Decision 10; Codex, PR 278, thread 4121760552).
    readable = st.tagged and refused is None and any(isinstance(v, _ValidReceipt) and v.readable for v in passed)

    # THE STATUS LOGIC, on what the pass accepted
    statement_status = CONFIRMED
    why = _statement_profile(st)
    payload_digest = st.payload if (st.payload is not None and len(st.payload) == 32) else None
    stmt_valid = None
    ignored: list = []
    if why:
        statement_status = "outside_profile"
    elif not root_ok:
        statement_status, why = "unbound", "canonical_root must be 32 bytes (a SHA-256 root)"
    elif st.payload != bytes(canonical_root):
        statement_status, why = "unbound", "the statement's payload is not this target's root"
    else:
        statement_status, stmt_valid, ignored, why = _statement_signature(
            st, trust.get("scitt_statement_keys"), selector)
    if refused is not None:
        return verdict("malformed", statement_status=statement_status,
                       statement_signature_valid=stmt_valid, payload_digest=payload_digest,
                       detail=str(refused))
    data_hash = _data_hash(st) if st.tagged else None
    services = trust.get("scitt_ccf_services")
    checks = tuple(_receipt_status(i, v, data_hash if data_hash is not None else b"", services)
                   if isinstance(v, _ValidReceipt) else v for i, v in enumerate(passed))
    receipt_statuses = [c.status for c in checks]
    best = CONFIRMED if CONFIRMED in receipt_statuses else _first(receipt_statuses)
    status = best if statement_status == CONFIRMED else _first([statement_status, best])
    # readable needs the statement itself to be a tagged COSE_Sign1 too (ADR 0009, Decision 10; Codex, PR 278,
    # thread 4121760552): an untagged statement whose receipts parse is outside the profile and not readable.
    return verdict(status,
                   readable=readable,
                   signature_valid=any(c.signature_valid is True for c in checks),
                   statement_status=statement_status,
                   statement_signature_valid=stmt_valid,
                   payload_digest=payload_digest,
                   data_hash=data_hash,
                   receipts=checks,
                   ignored_trust=tuple(ignored),
                   detail=why or "")


# ------------------------------------------------------------------------------------------------
# Consistency receipts (draft-ietf-scitt-receipts-ccf-profile-06, section 4)
# ------------------------------------------------------------------------------------------------
@_ein_stand(rp_trust=_abbild_stand)
def verify_consistency_receipt(consistency_receipt: bytes, *, older_root: bytes, older_issuer: str,
                               rp_trust: Optional[dict] = None, older_size: Optional[int] = None,
                               newer_size: Optional[int] = None) -> ConsistencyCheck:
    """Verify a CCF consistency receipt against an older root the caller has already verified.

    THE TEXT. draft-ietf-scitt-receipts-ccf-profile-06, retrieved 2026-10-24 from
    https://www.ietf.org/archive/id/draft-ietf-scitt-receipts-ccf-profile-06.txt (sha256
    a61b704bcd39283d1e3f3a451c05987c9c845bae0009ee6bb50d1820ae398928); every line named in this
    module is a line of that file.

    ``older_root`` must be a root the caller verified itself, typically ``merkle_root`` of a
    ``confirmed`` inclusion receipt, and ``older_issuer`` that receipt's issuer. -06 7.3, lines
    830-831: "Verifiers MUST compare the recomputed older root with a root they have already
    verified"; this function cannot tell where ``older_root`` came from, so that duty stays with
    the caller.

    Never raises. ``confirmed`` holds only when every rule of Figure 9 (lines 633-658) holds and the
    rules of this reader beside it: ``vdp`` carries one or more consistency proofs (4.1, lines
    571-573), the payload is detached (line 575), every proof, and every inclusion proof beside them,
    computes the same newer root (lines 575-578, section 5 lines 762-767), the first element of every
    path is a right sibling (section 4, lines 541-546, line 646), at least one proof recomputes
    ``older_root`` (lines 651-654), the receipt's issuer is ``older_issuer`` (proofbundle's own rule,
    not a requirement of -06; owner answer S1 a keeps it until the working group answers gap G3; 7.3,
    lines 831-833, leaves the accepted key to the verifier's trust policy), a relying-party key for
    that issuer and kid verifies the receipt signature over the newer root (line 657), and both tree
    sizes come from the caller with 0 < m < n. Without both sizes the same checks give
    ``confirmed_without_tree_sizes``. Anything else is one of ``CONSISTENCY_STATUS_ORDER``, the first
    that applies.

    THE TREE SIZES. Both are the caller's, and neither is established by the receipt: "The receipt
    carries no tree sizes and the signature covers only the newer root, so sizes cannot be
    authenticated; none is needed" (7.3, lines 845-846), and "A Verifier that needs m or n MUST obtain
    them from a source it trusts independently of the receipt" (lines 857-858). ``older_size`` is the
    size of the state ``older_root`` came from, bound by the caller like ``older_root``, typically
    the txid of the receipt that verified it; ``newer_size`` likewise, typically the txid of an
    inclusion receipt the caller verified for the newer state. What the sizes decide is 0 < m < n
    (section 4, lines 511-513 and 545-546). Where the caller gives ``newer_size`` and this receipt's
    protected header carries a ``ccf.v1`` txid, the two must agree
    (``consistency_newer_size_mismatch``): that the seqno of a txid is the tree size its signature
    covers is proofbundle's own rule, measured on CCF 7.0.17 with leaf 0 counted, not a requirement of
    -06, which defines no source of sizes (line 859; SECTION4_WGLC.md, G5).

    THE ANCHOR. Section 4 requires of the producer that the anchor be the root of T[m-2^t] ..
    T[m-1] (lines 527-529), and states one rule a verifier applies to it: a proof whose first
    element is a left sibling MUST be rejected (lines 541-546), so a proof for m = n is refused too.
    Beyond that it says "verification does not establish m, n, or that the anchor is the node
    required above" (lines 548-549), and that the comparison with older_root confirms that the anchor
    is a node of that state, "but not that it is the anchor required in Section 4, which is not
    needed for the guarantee the receipt provides" (lines 681-683; 7.3, lines 847-851). So the sizes
    decide no anchor here. S4-10 of ``tools/scitt_ccf_external/section4_vectors/`` (N1 = HASH(R_6
    || HASH(d[6])), signed as the root of 7 leaves) passes Figure 9 and is ``confirmed`` with m = 6
    and n = 7; that the signed value is no Merkle Tree Hash is the Transparency Service's to answer
    for (lines 685-688, 853-857). Until this change the reader refused it with both sizes
    (``consistency_anchor_position_mismatch``) and with m alone
    (``consistency_left_siblings_mismatch``), a rule of -05's reading B14 that -06 does not state.
    """
    try:
        return _verify_consistency(consistency_receipt, older_root, older_issuer, rp_trust, older_size,
                                   newer_size)
    except ScittUnavailable as exc:
        return ConsistencyCheck(status="no_lib", detail=str(exc))
    except Exception as exc:  # noqa: BLE001 - a verifier must never crash its caller
        return ConsistencyCheck(status="malformed", detail=f"refused (fail-closed): {type(exc).__name__}")


def _verify_consistency(receipt, older_root, older_issuer, rp_trust, older_size,
                        newer_size) -> ConsistencyCheck:
    if not isinstance(receipt, (bytes, bytearray)):
        return ConsistencyCheck(status="malformed", detail="the receipt is not bytes")
    # THE CDDL PASS, before any status (Nachtrag 4): readable is decided there, -2 parsed.
    try:
        v = _validate_receipt(bytes(receipt), _CONSISTENCY)
    except ScittFormatError as exc:
        return ConsistencyCheck(status=exc.status, detail=str(exc))
    rc = v.rc
    base: dict[str, Any] = dict(readable=v.readable, issuer=v.iss, kid=v.kid, receipt_iat=v.iat,
                                ccf_txid=v.txid, inclusion_proofs_present=v.inclusion_present,
                                proofs=len(v.consistency))

    def out(status: str, **kw) -> ConsistencyCheck:
        return ConsistencyCheck(status=status, **{**base, **kw})

    # THE STATUS LOGIC, on what the pass accepted
    kid, iss, computed = v.kid, v.iss, v.consistency
    inclusion_roots = [root for root, _dh in v.inclusion]
    why = _receipt_outside(rc, kid) or _receipt_crit(rc)
    if why:
        return out("outside_profile", detail=why)
    if not v.vdp_present:
        return out("consistency_proof_missing", detail="no vdp (396) in the unprotected header")
    if not computed:
        return out("consistency_proof_missing", detail="no consistency proof under 396 / -2 (4.1)")
    if rc.payload is not None:
        return out("consistency_payload_attached",
                   detail="the payload is attached; 4.1 requires the newer root detached")
    newer = computed[0][1]
    base.update(newer_root=newer)
    if any(n != newer for _o, n, _f in computed) or any(r != newer for r in inclusion_roots):
        return out("consistency_newer_roots_differ",
                   detail="the proofs of this receipt compute different newer roots (4.1, section 5)")
    older_ok = (isinstance(older_root, (bytes, bytearray)) and len(older_root) == 32
                and any(o == bytes(older_root) for o, _n, _f in computed))
    base.update(older_root_matches=older_ok)

    trusted = (rp_trust.get("scitt_ccf_services") if isinstance(rp_trust, dict) else None)
    trusted = trusted.get(iss) if isinstance(trusted, dict) else None
    keys, _ignored = _normalize_keys(trusted)
    candidates = [spki for spki, k in keys if (k if k is not None else _derived_kid(spki)) == kid]
    good = [spki for spki in candidates
            if _verify(rc.protected.get(_ALG), spki, _sig_structure(rc.protected_raw, newer), rc.signature)]
    if candidates:
        base.update(signature_valid=bool(good),
                    kid_bound_to_key=(_derived_kid(good[0]) == kid) if good else None)

    roh_ccf = rc.protected.get("ccf.v1")
    # C700-L2-02: a txid is present whatever its form. Its neighbour (review round 1 of the fix): a ccf.v1 value that is
    # present but no map holds no txid this reader can take, so it is present and unreadable too, not absent.
    txid_da = "ccf.v1" in rc.protected and (not isinstance(roh_ccf, dict) or "txid" in roh_ccf)
    m, n, source, refusal = _consistency_sizes(older_size, newer_size, v.txid, txid_da)
    checked = m is not None and n is not None and refusal is None
    base.update(older_size=m, newer_size=n, newer_size_source=source)
    if refusal:
        return out(refusal[0], detail=refusal[1])
    # THE SIZES DECIDE NO ANCHOR (finding B53-6). Until -06 this reader also required, with both sizes,
    # the tags of RFC 9162 2.1.4.1 for m and n, and with m alone popcount(m) - 1 left siblings; that
    # refused S4-10, which Figure 9 accepts. -06 4, lines 548-549: "verification does not establish m,
    # n, or that the anchor is the node required above"; 4.2, lines 681-683: the comparison with
    # older_root confirms that the anchor is a node of that state, "but not that it is the anchor
    # required in Section 4, which is not needed for the guarantee the receipt provides".
    if any(tags[0] for _o, _n, tags in computed):
        return out("consistency_anchor_not_canonical",
                   detail="a proof starts with a left sibling: its anchor is not the largest complete "
                          "subtree ending at the older tree's last transaction (-06 section 4, lines 541-546)")
    if not older_ok:
        return out("consistency_older_root_mismatch",
                   detail="no proof recomputes the older root the caller holds (-06 4.2, lines 651-654)")
    if not isinstance(older_issuer, str) or older_issuer != iss:
        return out("consistency_issuer_mismatch",  # proofbundle's own rule, not a requirement of -06
                   detail="the older root was verified from another service's receipt (proofbundle's "
                          "own rule, not a requirement of -06)")
    if not candidates:
        return out("needs_rp_trust", detail="no relying-party key for this issuer and kid")
    if not good:
        return out("signature_invalid", detail="the receipt signature does not verify over the newer root")
    if not checked:
        missing = " and ".join(name for name, size in (("older_size", m), ("newer_size", n)) if size is None)
        return out(CONFIRMED_WITHOUT_TREE_SIZES,
                   detail=f"0 < m < n was not checked: {missing} not known (both from the caller, from a "
                          "source independent of this receipt, -06 7.3, lines 857-858)")
    return out(CONFIRMED)
