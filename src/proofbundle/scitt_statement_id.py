"""EXPERIMENTAL: does a reference match a candidate Signed Statement under a named identification scheme?

The reader of draft-gruszka-scitt-statement-identification-03, Section 6, behind ``proofbundle scitt match``. It
takes a reference, the CBOR array ``[alg, scheme, digest]``, and a candidate COSE_Sign1, and reports the axes of
Section 6 for one scheme the caller names. Nothing in it is a verify path of this package: no verifier imports this
module, and the result is a statement about bytes, not a trust decision.

THE SCHEMES. The caller names the scheme and its hash algorithm; the reference never chooses it, and there is no
fallback to another scheme (Appendix A.3.14 of the draft, case C14).

* ``ToBeSigned``, Section 5.1 of the draft: the digest of the deterministic encoding of
  ``["Signature1", body_protected, external_aad, payload]``, where ``body_protected`` is the protected header byte
  string as received and a nil payload is replaced by the supplied detached payload. An embedded payload is used
  even when a detached one is supplied (case C1). An ``external_aad`` that is not supplied, and a detached payload
  that is needed and not supplied, give no ToBeSigned, so the match is INDETERMINATE and never a success.
* ``WholeBytes``, named by case C14 of the draft and defined here, by this reader, as a local experimental scheme:
  the digest of the candidate bytes exactly as given, tag and signature included, nothing removed or re-encoded. It
  needs neither ``external_aad`` nor a detached payload. A candidate that fails the read check below is not a
  statement under this scheme either.

THE AXES. ``ref_usable``: the reference is one CBOR data item, an array of exactly an integer alg that names a hash
function of :data:`HASHES`, a text scheme name and a byte string of that function's output length, and its alg and
name equal those of the named scheme. ``match``: MATCH or NO_MATCH when the comparison can be made, INDETERMINATE when
the reference is not usable or a required input is absent. ``is_scitt``: the candidate passes the read check of
Section 6 and carries tag 18; it is a structural check, not conformance to the SCITT envelope profile. A candidate
that fails the read check gives ``is_scitt`` False and NO_MATCH under a usable reference, INDETERMINATE under one
that is not.

THE READ CHECK, Section 6: the candidate, bare or with tag 18, is an array of exactly four elements, a protected header
byte string that is empty or encodes one map, an unprotected header map, a payload byte string or nil, and a signature
byte string. The candidate and its protected header are each one valid CBOR data item under RFC 8949 Section 5.3.1.
Both are read by :func:`proofbundle._strict_cbor.loads_strict_cbor`, which accepts what the section accepts (heads
that are not the shortest, indefinite lengths, tags not interpreted) and refuses duplicate keys and invalid UTF-8.

NO VERDICT. The strict reader does not represent some valid input: a map key that is an array, a map, a tag or a NaN,
and two distinct data items that are one Python dict key (1 and true, 0 and 0.0, 1 and 1.0). It also stops at its
budget (8 MiB of input, 64 levels of nesting, 200,000 array elements, map pairs and string chunks, where a chunk of an
indefinite string counts one level below its string). For such input this reader gives no verdict at all and raises
:class:`NoVerdict`: it does not report a candidate it could not read as "not a statement".

THE SIGNATURE. Section 6 defines ``sig_valid`` by four rules, and rule 2 asks that A and R have order L. This reader
does not apply rule 2 for R: proofbundle checks Ed25519 through ``cryptography`` under the profile of SPEC.md
section 4a, which since the fix of the small-order class refuses a key that is not of order L and a non-canonical
encoding of the key or of R, and does not ask that R have order L. ``sig_valid`` is still reported as not evaluated, with
the reason, and the result carries a separate axis, ``signature``: the outcome of
:func:`proofbundle.signature.verify_ed25519_pinned` over the ToBeSigned of Section 5.1, under the key the caller
supplies, which also refuses a malformed, non-canonical or small-order key (SPEC.md section 4b). On the 14 cases of
the draft ``signature`` equals the draft's ``sig_valid``; a signature whose R is the neutral point, and a key of mixed
order, are inputs where they differ in the library alone (it verifies both), and the tests keep both: ``signature`` is
true for the R at the neutral point and, since that fix, false for the key of mixed order.

THE ALGORITHM OF THE PROTECTED HEADER. The supplied key is an Ed25519 key, so a signature is checked only when label 1
(alg) of the protected header names Ed25519: -19 (RFC 9864), or -8 (EdDSA, RFC 9053), which under an Ed25519 key is
Ed25519, as :mod:`proofbundle.receipt_cose` reads it. A protected header that names another algorithm, or none, gives
``signature`` False with the reason, with or without a ToBeSigned; the unprotected header is not authenticated and is
not read for it. Only an integer key 1 is label 1, and only an integer value names an algorithm: a CBOR true or 1.0
is another key, and -19.0 is not -19, though Python finds and compares them as equal.

THE CRITICAL HEADER PARAMETERS (7.0.0). A protected header that carries crit (label 2) gives ``signature`` False with
the reason unless crit is a non-empty array whose every label is a label of the protected header that this reader
processes, and it processes alg (label 1) alone: RFC 9052 section 3.1 asks a recipient to refuse a message that lists a
label it does not understand, as `scitt_ccf` does (ADR 0009, Decision 7).

THE TWO HEADERS (7.0.0, deep gate E, finding C700E-L3-04). A signature is also checked only under headers that pass
three rules this reader takes from RFC 9052, asked in this order: every key of the protected and of the unprotected
header is a label, an integer or a text string (section 3); crit stands in the protected header alone (section 3.1); and
no label stands in both, which section 3 says an application SHOULD verify, and where it does not reject such a message
it takes the protected value, while this reader refuses it. Otherwise ``signature`` is False with the reason of the first
rule broken (third delta reading of deep gate E for 7.0.0, finding C700ED3-L2-03: this sentence and the reason ascribed
a prohibition to RFC 9052 section 3, which says SHOULD; thirteenth, finding L6E13-04: it named the rules in another order
than they are asked). `scitt_ccf` reads both headers so: a label in both buckets is malformed there,
crit in the unprotected header is outside the profile, and a key of another type does not pass its reader. This reader
reported ``signature`` true for crit [99] in the unprotected header, for alg in both headers, and for a protected key
2.0 with the value [99]. The unprotected header still names no algorithm; it is read for these three rules and for the
header values below. Until the thirteenth delta reading (finding C700ED13-L2-01) this sentence named the three rules as the
only ones. The other axes are unchanged.

THE HEADER VALUES (delta reading of deep gate E for 7.0.0, finding L3D-01). A signature is checked only under header
values that the statement rules of `scitt_ccf` accept, and they are read by those rules, `scitt_ccf._STATEMENT_RULES`,
not by a copy: kid is a byte string, content type an unsigned integer or a text string, the CWT claims a map, x5chain a
COSE_X509, the labels 258 to 260 of RFC 9995 of their types, and the CWT issuer and subject text, in either header. This
reader reported ``signature`` true for a kid of text or an integer, in either header, and for a content type of -1 or of
a byte string, where `scitt_ccf` answers ``malformed`` for the same bytes. The rules run after the three of THE TWO
HEADERS, which make every key a label, so a rule finds a label only under that label. LIMIT, said here: RFC 9052
section 3.1 also types IV (label 5) and Partial IV (label 6) as byte strings and says that the two "MUST NOT both be
present in the same security layer", which spans both headers of one message. Neither reader checks the type or the
pair yet, in one header or across both, so an IV of 7 does not keep a signature from being checked (second delta
reading of deep gate E for 7.0.0, findings L6E2-05 and C700ED2-L3-04; the third, finding C700ED3-L2-02, found the rule
quoted as "in the same header").
LIMIT, said here as well (second delta reading of deep gate E for 7.0.0, findings L6E2-04, C700ED2-L2-01 and
C700ED2-L3-01): `scitt_ccf` refuses more than its statement rules, and this sentence does not list what. Its CBOR reader
(`_cbor_prescan`) reads a statement only in the CBOR of its own profile, with limits on size and nesting, and its key
selection checks the end-entity certificate of a protected x5chain. This reader reads by Section 6 of the draft, which
accepts every valid CBOR data item (THE READ CHECK above), so valid CBOR that `scitt_ccf` refuses before its statement
rules, where `scitt_ccf` answers ``malformed``, is judged here by the rules of this reader alone, and that refusal
decides nothing: a value one of the statement rules refuses as this reader reads it leaves no signature checked (a kid
that is a float or undefined; a rule reads a CWT claim under the key true or 1.0 as under 1, as Python finds it, and
decides by its value, sixth delta reading, finding C700ED6-L2-01), a value no rule refuses does not keep a signature
from being checked, and a form the strict reader does not represent gives no verdict (NO VERDICT above; fifth delta
reading of deep gate E for 7.0.0, findings L6E5-08 and C700ED5-L2-01: this sentence promised the check for all three).
The two statements of this limit before named the refused forms one by one and were four short each time (third delta
reading, findings L6E3-05 and C700ED3-L2-01: a key that is neither an integer nor a text string inside a value, a
nesting deeper than 16, a statement over 65536 bytes, and tag 1 around a text). The test holds the limit for every
refusal of `_cbor_prescan` that valid CBOR can meet, read from that module, so a new refusal there turns it red.
"""
from __future__ import annotations

import hashlib
from typing import Any

from ._cbor_prescan import encode_head
from ._membership import is_member
from ._strict_cbor import CborBeyondLimits, CborInvalid, CborUnrepresentable, Tag, loads_strict_cbor
from .budget import render_safe
from .canonical import _ein_stand
from .errors import BundleFormatError

__all__ = ["HASHES", "SCHEMES", "NoVerdict", "match_statement"]

#: The schemes this reader knows. ``ToBeSigned`` is Section 5.1 of the draft; ``WholeBytes`` is defined above.
SCHEMES = ("ToBeSigned", "WholeBytes")

#: COSE algorithm number -> (hash name, output length in bytes): the hash functions of RFC 9054 with a fixed
#: output length, as registered in the IANA COSE Algorithms registry.
HASHES = {
    -14: ("SHA-1", 20),
    -15: ("SHA-256/64", 8),
    -16: ("SHA-256", 32),
    -17: ("SHA-512/256", 32),
    -18: ("SHAKE128", 32),
    -43: ("SHA-384", 48),
    -44: ("SHA-512", 64),
    -45: ("SHAKE256", 64),
}

#: What this reader says about Section 6 ``sig_valid``, on every result.
SIG_VALID_NOT_EVALUATED = ("rule 2 of Section 6 (A and R of order L) is not applied by this reader; see "
                           "signature, which follows the Ed25519 profile of SPEC.md section 4a")

_INDETERMINATE, _MATCH, _NO_MATCH = "INDETERMINATE", "MATCH", "NO_MATCH"

#: The COSE algorithms of the protected header under which a signature is checked with the supplied Ed25519 key: -19
#: (Ed25519, RFC 9864) and -8 (EdDSA, RFC 9053). The same pair as ``receipt_cose.ALGS``; a test holds them equal.
_ED25519_ALGS = (-19, -8)

_ABSENT = object()


def _header_label(header: dict, label: Any) -> Any:
    """The value of ``label`` in a protected header, or ``_ABSENT``. A label is an integer or a text string (RFC 9052
    section 3.1), and a key is that label only when it is of the same type and value: a CBOR true or 1.0 is another
    key than 1, though a Python dict finds it under 1."""
    for key, value in header.items():
        if type(key) is type(label) and type(key) in (int, str) and key == label:
            return value
    return _ABSENT


def _header_alg(header: dict) -> Any:
    """Label 1 (alg) of a protected header, or ``_ABSENT``."""
    return _header_label(header, 1)


#: The labels of the protected header this reader processes: alg (label 1) alone.
_PROCESSED_LABELS = (1,)


def _crit_refusal(header: dict) -> str | None:
    """Why a protected header with crit (label 2) asks this reader to refuse the message, or None.

    RFC 9052 section 3.1: crit is a non-empty array of labels, each a header parameter of the protected header that
    the recipient must understand, and a recipient refuses a message that lists one it does not process. The house
    reads crit so in `scitt_ccf._crit_ok` (ADR 0009, Decision 7). Deep gate D for 7.0.0, finding C700-L2-01, measured on
    main c8fabf2c: this reader checked the signature, and reported it true, under a protected header whose crit listed
    the unknown label 99 (present or absent) or was empty. This reader processes label 1 alone, and reads each label
    as `_header_label` reads it.

    LINEAR IN THE HEADER AND IN CRIT (review round 1 of the class fix, P2): a label is first held to the labels this
    reader processes, which needs no look into the header, and whether the one processed label is in the header is
    read once before the loop. The first form looked a label up in the whole header for each entry of crit, so a
    large header with a long crit cost the product of the two."""
    crit = _header_label(header, 2)
    if crit is _ABSENT:
        return None
    if type(crit) is not list or not crit:
        return "the protected header carries crit (label 2) that is not a non-empty array, so no signature is checked"
    alg_da = _header_alg(header) is not _ABSENT
    for label in crit:
        if type(label) is not int or not is_member(label, _PROCESSED_LABELS):
            return (f"crit lists {render_safe(label)}, which this reader does not process (it processes alg, label 1), "
                    "so no signature is checked")
        if not alg_da:
            return (f"crit lists {render_safe(label)}, which is not a label of the protected header, so no signature "
                    "is checked")
    return None


def _header_refusal(header: dict, unprotected: dict) -> str | None:
    """Why the two headers of a candidate are not ones under which a signature means anything, or None (THE TWO
    HEADERS above). Each key is looked at once, so the cost is linear in the two headers."""
    labels = []
    for bucket, headers in (("protected", header), ("unprotected", unprotected)):
        seen = set()
        for key in headers:
            if type(key) not in (int, str):
                return (f"the {bucket} header carries the key {render_safe(key)}, which is not a label (RFC 9052 section "
                        "3: an integer or a text string), so no signature is checked")
            seen.add((type(key), key))
        labels.append(seen)
    if (int, 2) in labels[1]:
        return ("the unprotected header carries crit (label 2), which RFC 9052 section 3.1 places in the protected header, "
                "so no signature is checked")
    both = labels[0] & labels[1]
    if both:
        return (f"the label {render_safe(min(both, key=repr)[1])} stands in both headers, which RFC 9052 section 3 "
                "says an application SHOULD verify, and this reader refuses, so no signature is checked")
    return None


def _value_refusal(header: dict, unprotected: dict) -> str | None:
    """Why a header value is not one `scitt_ccf` accepts for a Signed Statement, or None (THE HEADER VALUES above). The
    rules are those of `scitt_ccf` itself, so the two SCITT surfaces cannot read a header value differently; they look
    only at the two header maps."""
    from types import SimpleNamespace  # noqa: PLC0415
    from .scitt_ccf import _STATEMENT_RULES  # noqa: PLC0415
    koepfe = SimpleNamespace(protected=header, unprotected=unprotected)
    for rule in _STATEMENT_RULES:
        reason = rule.check(koepfe)
        if reason is not None:
            return f"{reason}, which scitt_ccf refuses ({rule.name}), so no signature is checked"
    return None


def _alg_refusal(header: dict) -> str | None:
    """Why the supplied Ed25519 key does not check a signature under this protected header, or None when it does."""
    alg = _header_alg(header)
    if alg is _ABSENT:
        return "the protected header names no algorithm (label 1), so the supplied Ed25519 key checks no signature"
    if type(alg) is int and is_member(alg, _ED25519_ALGS):
        return None
    return (f"the protected header names alg {render_safe(alg)}, not Ed25519 (-19) or EdDSA (-8), so the supplied "
            "Ed25519 key checks no signature")


class NoVerdict(BundleFormatError):
    """The input is beyond what this reader reads, so it gives no verdict. ``reason`` says why."""

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(f"no verdict: {reason}")


def _digest(alg: int, data: bytes) -> bytes:
    if alg == -14:
        return hashlib.sha1(data, usedforsecurity=False).digest()
    if alg == -15:
        return hashlib.sha256(data).digest()[:8]
    if alg == -16:
        return hashlib.sha256(data).digest()
    if alg == -17:
        return hashlib.new("sha512_256", data).digest()
    if alg == -18:
        return hashlib.shake_128(data).digest(32)
    if alg == -43:
        return hashlib.sha384(data).digest()
    if alg == -44:
        return hashlib.sha512(data).digest()
    if alg == -45:
        return hashlib.shake_256(data).digest(64)
    raise ValueError(f"no hash function for COSE algorithm {alg}")


def _read(data: bytes, what: str) -> Any:
    """One valid CBOR data item, or None when ``data`` is not one; NoVerdict when this reader does not read it."""
    try:
        return loads_strict_cbor(data)
    except (CborUnrepresentable, CborBeyondLimits) as exc:
        raise NoVerdict(f"the {what} is not read by this reader: {exc.reason}") from exc
    except CborInvalid:
        return None


def _bstr(data: bytes) -> bytes:
    return encode_head(2, len(data)) + data


def _to_be_signed(body_protected: bytes, external_aad: bytes, payload: bytes) -> bytes:
    """The Sig_structure of RFC 9052 Section 4.4 for COSE_Sign1 in the deterministic encoding of its Section 9. Its
    one caller hands it plain byte strings: the arguments `match_statement` read at its call, and what the strict
    reader built."""
    return encode_head(4, 4) + encode_head(3, 10) + b"Signature1" + _bstr(body_protected) + _bstr(external_aad) + \
        _bstr(payload)


def _reference_usable(reference: bytes, scheme: str, alg: int) -> tuple:
    """(usable, digest or None, reason)."""
    ref = _read(reference, "reference")
    if not (type(ref) is list and len(ref) == 3):
        return False, None, "the reference is not one CBOR array of three elements"
    r_alg, r_name, r_digest = ref
    if type(r_alg) is not int or not is_member(r_alg, HASHES):
        return False, None, "the reference alg is not an integer naming a hash function this reader knows"
    if type(r_name) is not str or type(r_digest) is not bytes:
        return False, None, "the reference scheme is not a text string or its digest is not a byte string"
    hash_name, size = HASHES[r_alg]
    if len(r_digest) != size:
        return False, None, f"the reference digest is {len(r_digest)} bytes, {hash_name} gives {size}"
    if r_alg != alg or r_name != scheme:
        return False, None, f"the reference names {r_name!r} with alg {r_alg}, not the scheme {scheme!r} with alg {alg}"
    return True, r_digest, None


def _read_candidate(candidate: bytes):
    """(tagged with 18, body_protected, the protected header map, the unprotected header map, payload or None for nil,
    signature), or None when it is not a statement. An empty protected header is the empty map."""
    top = _read(candidate, "candidate")
    tagged = type(top) is Tag
    if tagged:
        if top.number != 18:
            return None
        top = top.value
    if not (type(top) is list and len(top) == 4):
        return None
    protected, unprotected, payload, signature = top
    if type(protected) is not bytes or type(unprotected) is not dict or type(signature) is not bytes:
        return None
    if not (type(payload) is bytes or payload is None):
        return None
    header = _read(protected, "protected header") if protected else {}
    if type(header) is not dict:
        return None
    return tagged, protected, header, unprotected, payload, signature


@_ein_stand(fehler=ValueError)
def match_statement(reference: bytes, candidate: bytes, *, scheme: str, alg: int,
                    external_aad: bytes | None = None, detached_payload: bytes | None = None,
                    public_key: bytes | None = None) -> dict:
    """The axes of Section 6 for ``reference`` and ``candidate`` under the named scheme.

    ``external_aad`` and ``detached_payload`` are None when not supplied; an empty byte string is a supplied empty
    value. ``public_key`` is the 32-byte raw Ed25519 key for the ``signature`` axis, or None; it checks a signature
    only under a protected header that names Ed25519 (THE ALGORITHM OF THE PROTECTED HEADER above). Raises ValueError for a
    scheme or algorithm this reader does not know or an input that is not bytes, and :class:`NoVerdict` for input it
    does not read. Every argument is read once at the call (``canonical._ein_stand``) before the body reads it, and
    only an exact ``bytes`` is taken as bytes, so a subclass of bytes is refused as an input that is not bytes; a
    value that reading refuses raises an error that is also a ValueError."""
    if scheme not in SCHEMES:
        raise ValueError(f"unknown scheme {render_safe(scheme)}; this reader knows {', '.join(SCHEMES)}")
    if type(alg) is not int or not is_member(alg, HASHES):
        raise ValueError(f"alg {render_safe(alg)} names no hash function this reader knows")
    for name, value in (("reference", reference), ("candidate", candidate), ("external_aad", external_aad),
                        ("detached_payload", detached_payload), ("public_key", public_key)):
        if value is not None and type(value) is not bytes:
            raise ValueError(f"{name} must be bytes")
    reasons: list = []
    usable, ref_digest, why = _reference_usable(reference, scheme, alg)
    if why:
        reasons.append(why)
    result = {"scheme": scheme, "alg": alg, "ref_usable": usable, "match": _INDETERMINATE, "is_scitt": False,
              "sig_valid": None, "sig_valid_reason": SIG_VALID_NOT_EVALUATED, "signature": None,
              "digest": None, "reasons": reasons}
    read = _read_candidate(candidate)
    if read is None:
        reasons.append("the candidate is not a statement under the read check of Section 6")
        result["match"] = _NO_MATCH if usable else _INDETERMINATE
        return result
    tagged, protected, header, unprotected, payload, signature = read
    result["is_scitt"] = tagged
    if not tagged:
        reasons.append("the candidate carries no tag 18")
    if payload is None:
        payload = detached_payload
    tbs = None if payload is None or external_aad is None else _to_be_signed(protected, external_aad, payload)
    if tbs is None:
        reasons.append("no ToBeSigned: " + ("external_aad is not supplied" if external_aad is None
                                            else "the payload is nil and no detached payload is supplied"))
    covered = tbs if scheme == "ToBeSigned" else candidate
    if covered is not None:
        result["digest"] = _digest(alg, covered).hex()
    if usable and covered is not None:
        result["match"] = _MATCH if bytes.fromhex(result["digest"]) == ref_digest else _NO_MATCH
    # THE TWO HEADERS (C700E-L3-04) after alg and crit, so that a header the two rules refuse keeps its reason; THE HEADER
    # VALUES (L3D-01) last, since their rules look a label up and the two headers rule first makes every key a label
    refused = (_alg_refusal(header) or _crit_refusal(header) or _header_refusal(header, unprotected)
               or _value_refusal(header, unprotected))
    if public_key is None:
        reasons.append("signature is not evaluated: no public key is supplied")
    elif refused is not None:
        reasons.append(refused)
        result["signature"] = False
    elif len(signature) != 64:
        result["signature"] = False
    elif tbs is not None:
        from .signature import ed25519_trust_anchor_weakness, verify_ed25519_pinned  # noqa: PLC0415
        weakness = ed25519_trust_anchor_weakness(public_key)
        if weakness is not None:
            reasons.append(f"the public key is refused as a {weakness} Ed25519 key (SPEC.md section 4b)")
        result["signature"] = verify_ed25519_pinned(public_key, signature, tbs)
    return result
