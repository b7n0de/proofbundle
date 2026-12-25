"""B3 renewal chain — an ERS-compatible ArchiveTimeStampSequence (EXPERIMENTAL; ADR 0006).

The longevity mechanism: an anchor keeps its force across decades by RENEWAL before its algorithms age.
Modeled char-precise on RFC 4998 (Evidence Record Syntax):

* ``ArchiveTimeStamp`` (ATS) — the atomic archive timestamp over a digest of the covered objects, at a
  time, backed by a time anchor.
* ``ArchiveTimeStampChain`` — a run of ATS sharing ONE hash algorithm. **Timestamp renewal** appends a
  new ATS to the SAME chain (covering the prior ATS) when a timestamp's key/signature algorithm weakens.
* ``ArchiveTimeStampSequence`` — a run of chains. **Hash-tree renewal** starts a NEW chain whose first
  ATS covers ALL prior ATS *and* the data objects, under a new (stronger) hash algorithm, when the hash
  algorithm weakens.

Both runs are ordered strictly ascending by time. RFC 4998 operating rule: after each renewal only the
single newest ATS (``last_ats``) needs watching for expiry / algorithm weakening.

This is a JSON-native model (proofbundle serializes JSON, not ASN.1). An ASN.1 RFC-4998 / XMLERS export
for preservation-service interop is a separate adapter; where no offline reference validator is available
it is reported as a clean OPEN (see ADR 0006), never a fake pass.

The hash algorithm of every ATS is resolved through the B2 registry (``hashalg``): fail-closed on a
missing / unknown / deprecated algorithm — a renewal never introduces a weak hash.
"""
from __future__ import annotations

import base64
import functools
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, fields
from typing import Optional, cast

from .budget import int_magnitude_ok
from .budget import render_safe as _rs
from .canonical import (_abbild_stand, _bytes_von, _draussen, _ein_stand, _feld_von, _folge_von,
                        _zeichen_von)
from ._membership import type_name
from .errors import Check, ProofBundleError, VerificationResult
from .hashalg import HASH_REGISTRY, HashAlgError, compute_digest, resolve_hash_alg
from .pqsig import PQUnavailable, sign_mldsa, verify_hybrid, verify_mldsa
from .signature import TRUST_ANCHOR_REFUSAL, ed25519_trust_anchor_weakness, verify_ed25519_pinned
from ._wire_b64 import decode_b64

# ATS signature algorithms (the RFC-4998 TimeStampToken role, B3↔B5 wiring). A renewal may UPGRADE the
# algorithm (ed25519 → hybrid → mldsa65) so the signature layer migrates toward PQ before it weakens.
_SIG_ALGS = ("ed25519", "hybrid-ed25519-mldsa65", "mldsa65")

# A digest is lowercase hex — this excludes the _SEP separator, closing the delimiter-injection where a
# single crafted string equal to _SEP.join(real_digests) would hash identically to the multi-object set.
_HEXRE = re.compile(r"\A[0-9a-f]+\Z")

__all__ = [
    "ArchiveTimeStamp",
    "RenewalError",
    "RenewalPolicy",
    "StampKey",
    "StampPolicy",
    "VerifiedAnchorResult",
    "anchor_proof_digest",
    "build_initial_sequence",
    "renew_timestamp",
    "renew_hashtree",
    "verify_sequence",
    "last_ats",
    "evaluate_renewal_policy",
]

_CONFIRMED = "confirmed"
_SEP = "\n"
_SEP_B = _SEP.encode()


def _as_dict(v):
    """adversarial re-audit r5/r6 class-fix: Config-Sub-Feld als dict, sonst {} (das ``_as_dict(x.get(k))``-Idiom ersetzte nur FALSY)."""
    return v if isinstance(v, dict) else {}


def _refuse_giant_int(*values) -> None:
    """Signed-bytes guard (Deep-Gate iter9 Linse C, fix-the-CLASS not the instance): token()/_ats_content
    build the material a signature is computed over, so a shortened render is NOT an option — it would
    change the signed bytes. An ATS field that is an implausibly large INT trips CPython's int->str cap
    (CVE-2020-10735) the moment it is interpolated, raising a raw ValueError. EVERY field folded into the
    signed string carries that exposure, not just ``time`` (the one an earlier round guarded); refuse the
    magnitude with a typed error on all of them. The never-raise verify surfaces catch it fail-closed.

    THE BUDGET IS NO WRITABILITY BOUND (deep gate D for 7.0.0, C700R3-L6-02 and -06): the budget is 8192 bits, up to
    2467 digits, and under a limit a host lowered to 640 a time of 701 digits passed this guard and raised the raw
    ValueError from the f-string of `token()` and of `_ats_content` after all. This guard bounds the size; whether the
    time can be written is decided where it is written, once, by `_signierter_zeittext`."""
    for v in values:
        if isinstance(v, int) and not isinstance(v, bool) and not int_magnitude_ok(v):
            raise ProofBundleError(
                f"ATS field is an implausibly large integer ({int.bit_length(v)} bits) — refused before "
                "rendering the signed bytes (a shortened render would change them; over the integer budget)")


def _signierter_zeittext(time: int) -> str:
    """The decimal text of an ATS time, written ONCE where the signed bytes are built (7.0.0, codex round 1 at
    cd4d11a8, P1).

    `_refuse_giant_int` bounds the size by the integer budget, and the budget is no writability bound. The first fix
    of this round asked a separate check (`budget.int_writable`) before the f-string. Codex round 1 at cd4d11a8 showed
    that the int-to-str limit is process-wide: lowered by another thread between that answer and the f-string, a time
    of 701 digits passed the check and raised CPython's raw ValueError out of `token()` and `_ats_content`. The full
    suite at cd4d11a8 measured the cost of the second conversion: the chain at the integer limit crossed its cost
    bound. So the conversion that writes the bytes is the only one that decides, and there is one. The caller has required ``type(time) is int`` (`_refuse_malformed_signed_fields`), so this text is
    exactly what the f-string wrote before; a refusal is this module's typed error, which the never-raise verify
    surfaces catch fail-closed."""
    try:
        return int.__repr__(time)
    except ValueError as exc:
        raise ProofBundleError(
            "ATS time cannot be written as decimal text under the int-to-str limit of this interpreter — refused "
            "before rendering the signed bytes (a shortened render would change them)") from exc


def _refuse_malformed_signed_fields(hash_alg, covered_digest, sig_alg, time) -> None:
    """Signed-bytes fields must be exactly str/int (fix-the-CLASS, Deep-Gate Produkt-Linse Runde 2):
    token()/_ats_content interpolate them RAW into the signed material, so a CONTAINER field (e.g.
    sig_alg=[1<<100000]) renders a nested giant int and re-raises the int->str cap — a raw crash out of
    the never-raise verify callers. _refuse_giant_int caught only a SCALAR giant int; a malformed field
    TYPE cannot be signed bytes at all. Refuse it typed; the never-raise surfaces catch it fail-closed.

    EXACT TYPES, NOT `isinstance` (deep gate 6.2.0 at 2348f0a7, L2-620-RENEWAL-TIME-SIGNED-VS-JUDGED). The
    signed bytes interpolate each field with an f-string, which calls the value's own ``__format__``. An
    ``int`` subclass that stores 999 and formats as 5 passed ``isinstance``: the signature was checked over
    the time 5, and the ordering and the renewal policy judged 999, so an overdue anchor read as fresh. A
    field is a plain ``str`` or a plain ``int`` here, the one rule for a number (`_plain_value.plain_int`),
    so the bytes signed and the value judged are one reading. Every producer of this module writes plain
    values already (`_text_param`, `_time_param`)."""
    for name, v in (("hash_alg", hash_alg), ("covered_digest", covered_digest), ("sig_alg", sig_alg)):
        if type(v) is not str:
            raise ProofBundleError(
                f"ATS {name} must be a plain str for signed bytes, got {type_name(v)} (fail-closed)")
    if type(time) is not int:
        raise ProofBundleError(
            f"ATS time must be a plain int for signed bytes, got {type_name(time)} (fail-closed)")
    _refuse_giant_int(time)


def _never_raise_verdict(check_name: str):
    """Structural never-raise enforcement (fix-the-CLASS, Deep-Gate Produkt-Linse Runde 2). The deep gate
    crashed these renewal verify surfaces TWICE, each time on a sibling of a just-guarded field (now ->
    max_ats_age, scalar -> container giant int). Explicit guards give good diagnostics for the common
    cases, but the CONTRACT — a verify surface returns a VERDICT, never an exception — is enforced HERE by
    construction: any residual/future malformed-input crash becomes a fail-closed VerificationResult, not a
    raw traceback. It cannot silently mask a real regression: a logic bug that raised on VALID input would
    fail the positive-control tests (a valid sequence/policy must still verify ok=True)."""
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            try:
                return fn(*args, **kwargs)
            except Exception as exc:  # noqa: BLE001 — never-raise contract: malformed input -> fail-closed
                result = VerificationResult()
                result.checks.append(Check(
                    check_name, False,
                    f"malformed input rejected fail-closed ({type(exc).__name__})"))
                return result
        return wrapper
    return deco


class RenewalError(ProofBundleError):
    """A renewal was attempted without a confirmed prior anchor, or with a broken/weak input."""


@dataclass(frozen=True)
class ArchiveTimeStamp:
    """One RFC-4998 ArchiveTimeStamp: a covered digest under a hash algorithm, at a time, authenticated by
    a time-authority SIGNATURE (the RFC-4998 TimeStampToken role).

    ``covered_digest`` is the hex digest this ATS commits to (a hash-tree root over its covered objects).
    ``sig_alg`` is the signature algorithm (``ed25519`` | ``hybrid-ed25519-mldsa65`` | ``mldsa65``; ``""``
    = unsigned/legacy) and ``signatures`` a tuple of ``(alg-part, base64-signature)`` pairs over the ATS
    CONTENT (``_ats_content``). The signature is the real trust anchor: renewal migrates it toward PQ.
    ``anchor_status`` is the legacy structural marker, used only when no ``authority_keys`` are supplied to
    ``verify_sequence`` (a real signature check supersedes it). ``time`` orders the sequence + drives expiry.
    ``renewal_seed_evidence_class`` is provenance metadata (never part of ``token()``, purely descriptive):
    ``""`` for an ATS that is not itself a renewal (the initial ATS from ``build_initial_sequence``),
    ``"cryptographically_verified"`` when the renewal that produced this ATS was seeded from a bound,
    verified ``VerifiedAnchorResult`` (finding 09), or ``"self_asserted_status"`` when it was seeded from
    the legacy bare ``anchor_status`` label alone.

    ``external_token_type`` / ``external_token`` / ``external_token_frozen`` (Finding 14a-b, additive; ADR
    0006 B3 OPEN item "binding an ATS to a real external RFC-3161 token / OTS proof"): an OPTIONAL, DETACHED
    binding of THIS ATS's ``covered_digest`` to a real external time-stamp proof — ``"rfc3161-tsa"`` (an
    RFC 3161 DER token) or ``"opentimestamps"`` (a serialized OTS proof), verified by
    ``_verify_ats_external_token`` via the ALREADY-HARDENED standalone verifiers in ``anchors_rfc3161.py`` /
    ``anchors_ots.py`` (pure glue, no new cryptography). ``external_token_frozen`` mirrors ``anchors.py``'s
    own ``frozen`` block (chain material FROZEN at emit time, e.g. TSA root/cert DER or a Bitcoin block
    header — evidence, never trust; the caller's ``rp_trust`` at verify time is the trust source, same WP-A1
    discipline as ``anchors.py``). Like ``anchors.py``'s detached anchors, this is DELIBERATELY excluded from
    ``token()``: it is out-of-band CORROBORATING evidence about this ATS's own identity, not part of that
    identity — folding a multi-KB DER blob into every later renewal's covering hash would be both a design
    smell and needlessly expensive. Empty defaults (``""`` / ``b""`` / ``{}``) mean "no external token" and
    are fully backward compatible with every existing ATS/sequence."""

    hash_alg: str
    covered_digest: str
    time: int
    anchor_status: str = _CONFIRMED
    sig_alg: str = ""
    signatures: tuple = field(default_factory=tuple)
    renewal_seed_evidence_class: str = ""
    external_token_type: str = ""
    external_token: bytes = b""
    external_token_frozen: dict = field(default_factory=dict)

    def token(self) -> str:
        """The stable string a later ATS covers when it renews this one — RFC 4998 timestamp renewal covers
        the prior timestamp token INCLUDING its signature. Unsigned ATS keep the legacy (base) form so
        existing sequences are unaffected.

        THIS RENDER IS NOT A DIAGNOSTIC — it is the covered material. The `render_safe` helper used at
        the diagnostic sites must NOT be used here: shortening a huge value would change the signed
        bytes, and every existing signature over this token would stop verifying. A defensive
        abbreviation is worse than the crash it prevents when the string IS the contract.

        So the magnitude is REFUSED instead of rendered differently. A time whose decimal form would
        trip CPython's int->str cap (CVE-2020-10735) is not a legitimate timestamp under any reading —
        it is refused with a typed error, the same fail-closed direction the rest of this module takes.
        """
        # fix-the-CLASS (Deep-Gate iter9 Linse C): EVERY field folded into the covered token carries the
        # int->str exposure, not only `time`; refuse an implausible magnitude on all of them.
        _refuse_malformed_signed_fields(self.hash_alg, self.covered_digest, self.sig_alg, self.time)
        base = f"{self.hash_alg}:{self.covered_digest}:{_signierter_zeittext(self.time)}"
        if not self.sig_alg:
            return base
        # a malformed `signatures` (non-iterable container, or entries that are not (str, str) 2-tuples)
        # cannot be well-formed signed bytes — refuse it typed here, rather than let `sorted(...)` raise a
        # raw TypeError out of the covering check (which catches ProofBundleError, NOT TypeError). This is
        # token()'s OWN iteration; _verify_ats_signature guards a SEPARATE one, so both need the guard.
        # Read once, by what it stores, and each pair as plain texts (deep gate 6.2.0 at 2348f0a7): the check
        # and the sort iterated the caller's container twice, and each text was written through its own
        # `__format__` and ordered through its own `__lt__`.
        paare = _signaturpaare(self.signatures)
        if paare is None:
            raise ProofBundleError(
                "ATS signatures must be a sequence of (alg, base64) string pairs — refused before "
                "rendering the covered token (a malformed signatures field cannot be signed bytes)")
        sig_part = ";".join(f"{a}={s}" for a, s in sorted(paare))
        return f"{base}:{self.sig_alg}:{sig_part}"


def _signaturpaare(signatures) -> "list | None":
    """The (alg, base64) pairs an ATS's ``signatures`` field stores, as plain ``(str, str)`` tuples, read once
    (`_plain_value.plain_list`, which runs no method of the caller), or None when the field is no list or
    tuple of 2-tuples of texts. A pair is read by the base tuple's own iteration and each text by its
    characters, so no ``__iter__``, ``__format__`` or ``__lt__`` of the caller runs."""
    from ._plain_value import plain_list  # noqa: PLC0415
    folge = plain_list(signatures)
    if folge is None:
        return None
    paare = []
    for eintrag in folge:
        teile = plain_list(eintrag) if issubclass(type(eintrag), tuple) else None
        if teile is None or len(teile) != 2:
            return None
        alg, sig = _zeichen_von(teile[0]), _zeichen_von(teile[1])
        if alg is None or sig is None:
            return None
        paare.append((alg, sig))
    return paare


@dataclass(frozen=True)
class VerifiedAnchorResult:
    """Evidence that a specific PRIOR ArchiveTimeStamp was independently, cryptographically verified — e.g.
    a real OTS/Bitcoin confirmation check, an RFC-3161 TSA verification, or an authority-signature check
    via ``verify_sequence(..., authority_keys=...)`` — rather than trusted from its bare ``anchor_status``
    label (finding 09: ``anchor_status="confirmed"`` is ALSO proofbundle's own default field value AND
    ``build_initial_sequence``'s default, so an unsigned, never-actually-anchored ATS satisfies the label
    trivially; ``verify_sequence`` is fail-closed about this, but ``renew_timestamp``/``renew_hashtree``
    historically were not).

    ``proof_digest`` BINDS this result to the EXACT prior ATS being renewed (``anchor_proof_digest(prior)``,
    i.e. SHA-256 of ``prior.token()``) — a verification performed for one ArchiveTimeStamp must not be
    replayable onto a different one, even a later link in the SAME renewal chain. ``verifier_id`` /
    ``policy_digest`` / ``verified_at`` are provenance (who verified it, under which policy, when);
    construct this from the output of a real verification, never hand-typed alongside ``verified=True``
    (No-Fake)."""

    verified: bool
    proof_digest: str
    verifier_id: str
    policy_digest: str
    verified_at: int


_ANCHOR_PROOF_HASH = "sha256"


@_ein_stand
def anchor_proof_digest(ats: ArchiveTimeStamp) -> str:
    """The canonical binding digest for a ``VerifiedAnchorResult.proof_digest`` over ``ats``: SHA-256
    (fixed, independent of ``ats.hash_alg`` — evidence about WHICH ArchiveTimeStamp was verified is a
    separate concern from what hash that ATS's own covering commits under) of ``ats.token()`` (which
    already folds in the ATS's hash algorithm, covered digest, time, and signature — so a verification
    bound to one ATS cannot be silently satisfied by a structurally different one)."""
    return compute_digest(ats.token().encode(), _ANCHOR_PROOF_HASH)


def _ats_content(hash_alg: str, covered_digest: str, time: int, sig_alg: str) -> bytes:
    """The exact bytes a time authority SIGNS for an ATS (domain-separated, pre-signature).

    ``sig_alg`` IS bound into the signed bytes (algorithm-confusion defense, JWT-``alg`` class): a
    signature produced under one algorithm label cannot be relabeled to a weaker one and re-verified — a
    hybrid ATS's ed25519 leg, if relabeled ``sig_alg="ed25519"``, would be checked against DIFFERENT bytes
    and fail. Without this binding a post-quantum attacker could downgrade a hybrid/mldsa65 ATS to its
    classical leg with no forgery."""
    # Deep-Gate iter9 Linse C (fix-the-CLASS): this builds the SIGNED bytes, so — like token() — an
    # implausible magnitude is REFUSED, never shortened. The earlier guard covered only `time`; every
    # field interpolated here (sig_alg/hash_alg/covered_digest as a giant int too) has the same int->str
    # exposure. _verify_ats_signature, a never-raise surface, catches this typed refusal fail-closed.
    _refuse_malformed_signed_fields(hash_alg, covered_digest, sig_alg, time)
    return f"archivetimestamp/v1\n{sig_alg}\n{hash_alg}\n{covered_digest}\n{_signierter_zeittext(time)}".encode()


def _sign_ats_content(content: bytes, sig_alg: str, signers: dict) -> tuple:
    """Produce the ``signatures`` tuple for ``content`` under ``sig_alg`` from ``signers`` (a dict
    ``{"ed25519": ed25519_private_key, "mldsa65": mldsa65_private_key}``). Fail-closed on a missing signer
    or an unknown algorithm."""
    if sig_alg not in _SIG_ALGS:
        raise RenewalError(f"unknown ATS signature algorithm {_rs(sig_alg)} (one of {_SIG_ALGS})")
    sigs: list[tuple[str, str]] = []
    if sig_alg in ("ed25519", "hybrid-ed25519-mldsa65"):
        ed = signers.get("ed25519")
        if ed is None:
            raise RenewalError(f"sig_alg {sig_alg!r} needs an 'ed25519' signer")
        from .signature import _ed25519_signatur_von  # noqa: PLC0415
        ed_sig = _ed25519_signatur_von(ed.sign(content))
        if ed_sig is None:
            raise RenewalError("the 'ed25519' signer returned no 64-byte Ed25519 signature, so no timestamp is "
                               "returned")
        sigs.append(("ed25519", base64.b64encode(ed_sig).decode("ascii")))
    if sig_alg in ("mldsa65", "hybrid-ed25519-mldsa65"):
        m = signers.get("mldsa65")
        if m is None:
            raise RenewalError(f"sig_alg {sig_alg!r} needs an 'mldsa65' signer")
        sigs.append(("mldsa65", base64.b64encode(sign_mldsa(m, content)).decode("ascii")))
    return tuple(sigs)


def _verify_ats_signature(ats: ArchiveTimeStamp, authority_keys: dict) -> bool:
    """True iff the ATS carries a valid time-authority signature under ``authority_keys`` (a dict of raw
    public keys ``{"ed25519": bytes, "mldsa65": bytes}``). Fail-closed: an unsigned ATS, a missing key for
    the declared algorithm, or a bad/absent signature is False. A hybrid ATS requires BOTH legs valid.

    The keys are read by what ``authority_keys`` stores and as the bytes each key stores (deep gate 6.2.0
    at 2348f0a7, the neighbour of L2-620-RENEWAL-*): the dict's own ``get`` and a ``bytes`` subclass's own
    ``__bytes__`` ran here, and a key that stored the trusted key T anchored a signature of another key
    through ``bytes(pub)``. A value that is no dict holds no key (fail-closed, as `_as_dict` answered).

    Both keys come from the one reading of the call of the public function (`canonical._stand`; a verify lens of the
    fix of the gate at d388ed3d, the class of L4-620v5-T5-SECOND-READING-01): the hybrid leg read the Ed25519 key and
    the ML-DSA key in two readings of the caller's map, so a gc callback that changed both in between paired the key
    of one state with the key of the other."""
    _gelesen = {teil: _bytes_von(_feld_von(authority_keys, teil)) for teil in ("ed25519", "mldsa65")}

    def _schluessel(teil: str):
        return _gelesen[teil]

    if not ats.sig_alg:
        return False
    try:
        content = _ats_content(ats.hash_alg, ats.covered_digest, ats.time, ats.sig_alg)
    except ProofBundleError:
        # _ats_content refuses an implausible field magnitude by raising (it builds signed bytes); this is
        # a never-raise verdict surface, so a malformed ATS is a fail-closed False, not a propagated
        # exception (fix-the-CLASS: the refusal and its catch are the two ends of one contract).
        return False
    # robust against a malformed signatures field (None / non-2-tuple entries) — fail-closed, never raise
    sigmap: dict[str, str] = {}
    # Deep-Gate iter9 Linse 3c: eine non-iterable .signatures (int/bool/float/object) crasht die
    # for-Schleife roh ('object is not iterable'); der bestehende Kommentar deckte nur None/non-2-tuple
    # EINTRAEGE, nicht einen non-iterable CONTAINER.
    # One reading of the pairs, the one `token()` reads (`_signaturpaare`, deep gate 6.2.0 at 2348f0a7): a
    # malformed field holds no pair here, as a non-list field held none before.
    for a, s in (_signaturpaare(ats.signatures) or []):
        sigmap[a] = s

    def _dec(part: str) -> bytes:
        try:
            return decode_b64(sigmap.get(part, ""))
        except (ValueError, TypeError):
            return b""

    if ats.sig_alg == "ed25519":
        pub = _schluessel("ed25519")
        # authority_keys come from the relying party (WP-A1): the trust-anchor rule applies (Z195).
        return pub is not None and verify_ed25519_pinned(pub, _dec("ed25519"), content)
    # adversarial re-audit round 5: an attacker-presented ATS merely LABELS sig_alg='mldsa65'/'hybrid'; on a build
    # without FIPS-204 ML-DSA (the common case) verify_mldsa/verify_hybrid raise PQUnavailable (a
    # ProofBundleError sibling) which escaped verify_sequence raw. A verdict-returning verify surface must fail
    # closed on attacker-influenceable PQ input, never raise — parity with trust_pack._verify_signature_for_alg.
    if ats.sig_alg == "mldsa65":
        pub = _schluessel("mldsa65")
        try:
            return pub is not None and verify_mldsa(pub, _dec("mldsa65"), content)
        except PQUnavailable:
            return False
    if ats.sig_alg == "hybrid-ed25519-mldsa65":
        edp, mp = _schluessel("ed25519"), _schluessel("mldsa65")
        if edp is None or mp is None:
            return False
        try:
            return verify_hybrid(classical_pub=edp, classical_sig=_dec("ed25519"),
                                 pq_pub=mp, pq_sig=_dec("mldsa65"), message=content)
        except PQUnavailable:
            return False
    return False


def _verify_ats_external_token(ats: ArchiveTimeStamp, *, rp_trust: Optional[dict] = None,
                               now: Optional[int] = None) -> dict:
    """Finding 14a-b glue: verify ``ats``'s DETACHED ``external_token`` against its OWN ``covered_digest``
    via the ALREADY-HARDENED standalone anchor verifiers (``anchors_rfc3161.verify_rfc3161`` /
    ``anchors_ots.verify_opentimestamps``) — pure dispatch, no new cryptography (ADR 0006 B3 OPEN item).

    ``canonical_root`` is ``ats.covered_digest`` decoded from hex — exactly the bytes an RFC 3161 / OTS
    proof would timestamp for this ATS, the SAME role ``anchors.py`` gives a receipt's ``canonicalRoot``.
    ``rp_trust`` is the caller's OWN relying-party trust material (TSA roots / Bitcoin block headers, WP-A1)
    — ``ats.external_token_frozen`` is producer-controlled EVIDENCE, never trust, exactly mirroring
    ``anchors_rfc3161.py`` / ``anchors_ots.py``'s own documented discipline.

    Returns the verifier's own ``{ok, warn, status, detail, ...}`` dict. Never raises (mirrors
    ``_verify_ats_signature``'s never-raise, fail-closed contract): an absent/unknown token type, a
    non-hex ``covered_digest``, a missing optional-extra import, or a raising verifier all come back as
    ``{"ok": False, ...}``, never propagate an exception to the caller."""
    # The token type by its characters (deep gate 6.2.0 at 2348f0a7): `not in` and `==` asked a `str`
    # subclass's reflected `__eq__` first, so the caller's method chose which verifier ran.
    typ = _zeichen_von(ats.external_token_type)
    if typ not in ("rfc3161-tsa", "opentimestamps") or not ats.external_token:
        return {"ok": False, "warn": False, "status": "absent", "detail": "no external token on this ATS"}
    try:
        canonical_root = bytes.fromhex(ats.covered_digest)
    except (ValueError, TypeError):
        return {"ok": False, "warn": False, "status": "malformed",
                "detail": "covered_digest is not valid hex — cannot bind the external token"}
    frozen = ats.external_token_frozen if isinstance(ats.external_token_frozen, dict) else {}
    try:
        if typ == "rfc3161-tsa":
            from . import anchors_rfc3161  # noqa: PLC0415
            return anchors_rfc3161.verify_rfc3161(ats.external_token, canonical_root, frozen=frozen,
                                                  now=now, rp_trust=rp_trust)
        from . import anchors_ots  # noqa: PLC0415
        return anchors_ots.verify_opentimestamps(ats.external_token, canonical_root, frozen=frozen,
                                                 now=now, rp_trust=rp_trust)
    except Exception as exc:  # noqa: BLE001 - a verifier must never crash the caller (fail-closed contract)
        return {"ok": False, "warn": False, "status": "verifier_error",
                "detail": f"external token verifier error (fail-closed): {exc}"}


def _is_deprecated_hash(alg: str) -> bool:
    """True iff ``alg`` is a KNOWN but deprecated registry hash (sha1/md5). An unknown/absent alg is not
    'deprecated' (it fails the resolvable-hash check instead)."""
    # Deep-Gate iter9 Linse 3b: ein unhashable hash_alg (list/dict) crasht HASH_REGISTRY.get(alg) roh.
    # Ein Nicht-String ist kein bekannter Algorithmus -> nicht deprecated (faellt sonst am Resolve-Check).
    if not isinstance(alg, str):
        return False
    spec = HASH_REGISTRY.get(alg)
    return spec is not None and spec.status == "deprecated"


def _validate_digests(data_digests: Sequence[str]) -> None:
    """Fail closed unless every data digest is lowercase hex — this excludes the ``_SEP`` separator, so a
    single crafted string cannot masquerade as ``_SEP.join`` of several real digests (set/cardinality
    confusion). A sha256/sha512/sha3 digest is always lowercase hex."""
    for d in data_digests:
        if not (isinstance(d, str) and _HEXRE.match(d)):
            raise RenewalError(
                f"data digest must be a non-empty lowercase-hex string (no separators), got {_rs(d)}")


def _cover_data(data_digests: Sequence[str], hash_alg: str, *, allow_deprecated: bool = False) -> str:
    """Hash-tree root over the DATA objects (order-independent: sorted) under ``hash_alg``."""
    _validate_digests(data_digests)
    payload = _SEP.join(sorted(data_digests)).encode()
    return compute_digest(payload, hash_alg, allow_deprecated=allow_deprecated)


def _cover_prior_and_data(prior: Sequence[ArchiveTimeStamp], data_digests: Sequence[str],
                          hash_alg: str, *, allow_deprecated: bool = False) -> str:
    """Hash-tree root over ALL prior ATS (in time order) PLUS the data objects, under ``hash_alg`` — the
    covered digest of a hash-tree-renewal ATS (RFC 4998: a new chain covers everything before it)."""
    _validate_digests(data_digests)
    items = [a.token() for a in prior] + sorted(data_digests)
    return compute_digest(_SEP.join(items).encode(), hash_alg, allow_deprecated=allow_deprecated)


class _PraefixDeckung:
    """Dieselbe Deckung wie ``_cover_prior_and_data``, ueber einen WACHSENDEN Praefix — in linearer Zeit.

    DER FUND (deep gate 6.0.0, L2-600-01, P2). ``verify_sequence`` traegt seit Finding 15b eine
    Schranke gegen Ueberlastung: ``budget.renewal_ats_chain`` = 10.000 ArchiveTimeStamp. Die Schranke
    feuert korrekt — und begrenzte trotzdem nichts, weil der Durchlauf DAHINTER quadratisch war. Jeder
    Kettenanfang deckt ALLE vorherigen ATS (RFC 4998), und ``_cover_prior_and_data`` baute diese
    Tokenliste fuer jeden Kettenanfang neu. Gemessen auf diesem Baum am 2026-09-05: 10.000 Eintraege —
    der GROESSTE ZUGELASSENE Wert, denn ``budget.within`` prueft ``value <= limit`` — kosteten 59,5 s
    Rechenzeit aus rund 1,26 MB Eingabe, waehrend der erste ABGEWIESENE Wert mit 10.001 Eintraegen in
    0,002 s zurueckkam. Eine Schranke gegen die LAENGE der Eingabe begrenzt die Kosten nur, solange der
    geschuetzte Durchlauf linear ist.

    DIE FORM DES FIXES. Die gehashten BYTES bleiben Zeichen fuer Zeichen dieselben —
    ``_SEP.join([token je vorherigem ATS] + sorted(data_digests))``. Nur der Weg dorthin ist anders: ein
    Praefix waechst ausschliesslich am Ende, und ein Hash-Zustand, der ihn schon gefressen hat, laesst
    sich kopieren (``hashlib``-Objekte koennen ``copy()``). Also je ATS EINMAL fuettern, je Kettenanfang
    eine Kopie plus den (immer gleichen) Daten-Schwanz: aus O(n^2) wird O(n). Dass beide Wege
    byte-identisch rechnen, ist nicht behauptet, sondern gegen den naiven Weg als Orakel geprueft
    (``tests/test_renewal_praefix_deckung_orakel.py``) — waere es nicht so, wuerde jede existierende
    Sequenz aufhoeren zu verifizieren.

    WARUM DIE ALGORITHMEN VORHER FESTSTEHEN MUESSEN. Ein Hash-Zustand laesst sich nur vorwaerts fuellen;
    ein erst spaet angeforderter Algorithmus haette den Praefix nie gesehen, und ihn nachzubauen
    braeuchte die Praefix-BYTES — genau den Speicher, den diese Form vermeidet. Der Aufrufer nennt die
    Algorithmen deshalb vorab; es sind genau die der Kettenanfaenge, denn nur die fragen eine Deckung an.
    Zuerst wurden schlicht alle sieben Registry-Eintraege mitgefuehrt: dieselbe Ordnung, aber sieben mal
    die Token-Bytes, und im teuersten zulaessigen Fall (10.000 ATS mit einer 8192-Bit-``time``) waren das
    gemessen 0,224 s statt 0,013 s. Wer eine nicht genannte Kennung anfragt, bekommt eine typisierte
    Absage — kein stiller Fehldigest.

    FEHLER-REIHENFOLGE. ``_cover_prior_and_data`` prueft in dieser Reihenfolge: erst die Datendigests,
    dann die Tokens, zuletzt den Hash-Algorithmus. Diese Reihenfolge ist hier nachgebaut, damit dieselbe
    Eingabe dieselbe Fehlermeldung bekommt. Ein Token, das wirft, vergiftet den Praefix: der naive Weg
    wirft dann bei JEDEM spaeteren Kettenanfang erneut, weil er die Liste jedes Mal neu baut — hier
    wird derselbe Fehler gemerkt und unveraendert erneut geworfen. Die Formen, die diesen Durchlauf
    ueberhaupt erreichen, sind eine ``.time``, die keine Zahl ist, ein ``sig_alg``, das keine
    Zeichenkette ist, und ein ``signatures``-Feld ohne (alg, base64)-Paare; eine implausibel GROSSE
    ``.time`` kommt nicht bis hierher, die faengt der Magnitude-Check weiter oben mit einem eigenen
    Rueckgabepunkt ab.

    DIE OFFENE ACHSE, JETZT GESCHLOSSEN (Review Runde 2, B1). ``data_digests`` traegt am Kettenanfang
    denselben Daten-Schwanz — konstant ueber den ganzen Durchlauf, aber an JEDEM Kettenanfang neu an
    den (kopierten) Hash-Zustand angehaengt (``deckung()`` unten), weil ein Standard-Hash keinen fixen
    Suffix vor einem VARIIERENDEN Praefix ueberspringen kann, ohne die Bytes erneut zu verarbeiten —
    das waere nur mit einer anderen Drahtform (Daten ZUERST, Tokens DANACH) vermeidbar, und das
    braeche jede bestehende Signatur. Ein unbegrenztes ``data_digests`` multiplizierte deshalb die
    bereits begrenzte ``renewal_ats_chain``-Achse zurueck in eine unbegrenzte: 10.000 Kettenanfaenge
    (das ``renewal_ats_chain``-Limit) mal 50.000 Datendigests kosteten gemessen 16,2 s Rechenzeit.
    ``budget.data_digests`` (2.000) schliesst das jetzt als EIGENE Dimension, siehe
    ``tests/test_budget_kostenkurve.py``.

    DIE SPEICHERFORMEL (Review Runde 2, B3), deterministisch und gemessen (``tracemalloc``, siehe
    dieselbe Datei): der ZUSAETZLICHE Speicher dieses Durchlaufs ist O(A) Hash-Zustaende fester Groesse
    (``A`` = Zahl der angemeldeten Algorithmen, durch ``HASH_REGISTRY`` auf eine kleine Konstante
    begrenzt — ``h.copy()`` dupliziert nur den internen Zustand, nie die bereits verarbeiteten Bytes)
    PLUS O(D) fuer ``self._daten_bytes`` (D = Bytes von ``data_digests``, sortiert und verbunden, GENAU
    EINMAL gecacht in ``_daten()``) — UNABHAENGIG von der Zahl der Kettenanfaenge: kein Token, kein
    Praefix-Byte wird je zusaetzlich zu den laufenden Hash-Zustaenden aufbewahrt. Gemessen bestaetigt:
    KORREKTUR AN DIESER STELLE (Owner-Auflage 2026-09-05). Die erste Fassung belegte die Formel mit
    zwei Messpunkten, die N FESTHIELTEN und D variierten (10.000 Kettenanfaenge gegen 1 bzw. gegen 2.000
    Datendigests, ~2,43 und ~2,60 MiB) — und schloss daraus, der Speicher wachse "UNABHAENGIG von der
    Zahl der Kettenanfaenge". Das ist die falsche Achse fuer diese Aussage: wer die Unabhaengigkeit von N
    behauptet, muss N variieren. Nachgemessen am 2026-09-05 mit festem D=2.000 ueber ``verify_sequence``:
    N=10 -> 0,27 MiB · N=100 -> 0,27 · N=1.000 -> 0,36 · N=5.000 -> 1,30 · N=10.000 -> 2,48 MiB.

    Der Speicher WAECHST also mit N — nur nicht in dieser Klasse. Die Formel oben gilt fuer
    ``_PraefixDeckung`` und stimmt (kein Token, kein Praefix-Byte wird zusaetzlich zu den laufenden
    Hash-Zustaenden aufbewahrt); der beobachtete Zuwachs kommt aus der Check-Liste in
    ``VerificationResult``, die je ATS einen Eintrag bekommt — ein vorbestehender, von dieser Klasse
    unabhaengiger Mechanismus, aber eben einer, den ein Leser dieses Docstrings sonst nicht erwartet.
    Zur Einordnung dieselbe Achse anders herum, N=1.000 fest: D=1 -> 0,23 MiB · D=100 -> 0,24 ·
    D=2.000 -> 0,36 MiB. Zeit multipliziert sich ueber ATS mal Digests mal Algorithmen (siehe oben und
    ``budget.renewal_work``), Speicher waechst additiv in N und D — zwei verschiedene Kostenarten mit
    verschiedenem Verhalten, keine Annahme, dass eine begrenzte Zeit begrenzten Speicher bedeutet.
    """

    def __init__(self, data_digests: Sequence[str], hash_algs: "Iterable[str]", *,
                 allow_deprecated: bool = False) -> None:
        self._data_digests = data_digests
        self._allow_deprecated = allow_deprecated
        self._daten_geprueft = False
        self._daten_fehler: Optional[ProofBundleError] = None
        self._daten_bytes = b""
        self._daten_leer = True
        self._token_fehler: Optional[ProofBundleError] = None
        self._praefix_leer = True
        self._laufend: dict = {}
        for alg in hash_algs:
            try:
                spec = resolve_hash_alg(alg, allow_deprecated=allow_deprecated)
            except ProofBundleError:
                continue        # ein nicht aufloesbarer Algorithmus faellt in deckung() an derselben
                                # Stelle wie bisher — hier wird nur kein Zustand dafuer angelegt
            self._laufend.setdefault(spec.id, spec.new())

    def aufnehmen(self, ats: ArchiveTimeStamp) -> None:
        """Ein weiteres ATS an den Praefix haengen — in genau der Reihenfolge des Durchlaufs."""
        if self._token_fehler is not None:
            return                      # der Praefix ist vergiftet; weiterfuettern aenderte nichts mehr
        try:
            roh = ats.token().encode()
        except ProofBundleError as exc:
            self._token_fehler = exc
            return
        for h in self._laufend.values():
            if not self._praefix_leer:
                h.update(_SEP_B)
            h.update(roh)
        self._praefix_leer = False

    def deckung(self, hash_alg: str) -> str:
        """Der gedeckte Digest eines Kettenanfangs AN DIESER STELLE des Durchlaufs.

        Mit leerem Praefix ist das ``_cover_data(data_digests, hash_alg)`` (der allererste ATS), mit
        gefuelltem ``_cover_prior_and_data(bisherige, data_digests, hash_alg)``. Ein Ausdruck, zwei
        Faelle, weil ``_cover_data(d, a)`` genau ``_cover_prior_and_data([], d, a)`` ist.
        """
        daten = self._daten()                                       # 1. die Datendigests
        if self._token_fehler is not None:                          # 2. die Tokens der vorherigen ATS
            raise self._token_fehler
        spec = resolve_hash_alg(hash_alg, allow_deprecated=self._allow_deprecated)   # 3. der Algorithmus
        laufend = self._laufend.get(spec.id)
        if laufend is None:
            # Der Aufrufer hat diese Kennung nicht angemeldet, also hat kein Zustand den Praefix
            # gesehen. Lieber eine typisierte Absage (der Cover-Check macht daraus einen fail-closed
            # Check) als ein Digest ueber einen unvollstaendigen Praefix, der zufaellig passen koennte.
            raise RenewalError(
                f"internal: no prefix state for hash algorithm {_rs(spec.id)} — the covering walk must "
                "declare every chain-start algorithm up front (fail-closed)")
        h = laufend.copy()
        if not self._daten_leer:
            if not self._praefix_leer:
                h.update(_SEP_B)
            h.update(daten)
        return h.hexdigest()

    def _daten(self) -> bytes:
        """Die Datendigests EINMAL pruefen, sortieren und verbinden — nicht je Kettenanfang erneut."""
        if not self._daten_geprueft:
            self._daten_geprueft = True
            try:
                _validate_digests(self._data_digests)
                sortiert = sorted(self._data_digests)
                self._daten_leer = not sortiert
                self._daten_bytes = _SEP.join(sortiert).encode()
            except ProofBundleError as exc:
                self._daten_fehler = exc
        if self._daten_fehler is not None:
            raise self._daten_fehler
        return self._daten_bytes


def _make_ats(hash_alg: str, covered: str, time: int, anchor_status: str,
              sig_alg: str, signers: Optional[dict], *,
              renewal_seed_evidence_class: str = "") -> ArchiveTimeStamp:
    """Construct an ATS, signing its content when ``sig_alg`` is set (the RFC-4998 TimeStampToken).
    ``renewal_seed_evidence_class`` tags HOW the prior anchor was established when this ATS is itself a
    renewal (finding 09); the default ``""`` is for a non-renewal (initial) ATS."""
    sigs: tuple = ()
    if sig_alg:
        sigs = _sign_ats_content(_ats_content(hash_alg, covered, time, sig_alg), sig_alg, signers or {})
    return ArchiveTimeStamp(hash_alg, covered, time, anchor_status, sig_alg, sigs,
                            renewal_seed_evidence_class)


def _text_param(value, name: str, *, optional: bool = False):
    """A text parameter of a renewal producer read ONCE from its storage, or `RenewalError` (lens run 8
    at fddc00f4, the sweep of finding B). The hash algorithm was resolved through the registry lookup
    (the caller's `__hash__`/`__eq__`) and written into the token through `__format__`; the anchor
    status is written into the ArchiveTimeStamp and judged by the next renewal through `__ne__`."""
    from .signature import plain_text  # noqa: PLC0415
    if value is None and optional:
        return None
    text = plain_text(value)
    if text is None:
        raise RenewalError(f"{name} must be text, got {type(value).__name__} (fail-closed)")
    return text


def _alg_text(value):
    """A hash algorithm id read once as the text it holds; a value that is not text is handed on
    unchanged, so `resolve_hash_alg` gives its own typed refusal (`MissingHashAlgId`)."""
    from .signature import plain_text  # noqa: PLC0415
    text = plain_text(value)
    return text if text is not None else value


def _time_param(value) -> int:
    """The time of a new ArchiveTimeStamp as an exact `int` (`_plain_value.plain_int`): it is compared
    with the prior time and written into the signed token, and a subclass of `int` answered the
    comparison and the rendering through its own methods."""
    from ._plain_value import plain_int  # noqa: PLC0415
    number = plain_int(value)
    if number is None:
        raise RenewalError(f"renewal time must be an int, got {type(value).__name__} (fail-closed)")
    return number


def _digests_once(data_digests) -> list:
    """The data digests read once, as a plain list of the texts they hold. A list subclass was measured
    through `__len__`, validated through one `__iter__` and sorted through another, and each digest
    compared through its own `__lt__`. A non-text entry is kept as it is, so `_validate_digests` names it."""
    from ._plain_value import plain_list  # noqa: PLC0415
    from .signature import plain_text  # noqa: PLC0415
    stored = plain_list(data_digests)
    seq = stored if stored is not None else list(data_digests)
    return [plain_text(d) if plain_text(d) is not None else d for d in seq]


def _sequence_once(sequence) -> list:
    """The caller's sequence of chains read once from storage, as a list of lists. The newest ATS was
    taken through `__getitem__` and the chains copied through `__iter__`, so the ATS a renewal covered
    could be another than the one the returned sequence carries."""
    from ._plain_value import plain_list  # noqa: PLC0415

    def _liste(x):
        stored = plain_list(x)
        if stored is not None:
            return stored
        # any other iterable once through its iterator, as the renewal read it before; text, bytes and
        # a mapping are no sequence of chains
        if not isinstance(x, (str, bytes, bytearray, dict)):
            try:
                return list(x)
            except TypeError:
                pass
        raise RenewalError(f"a renewal sequence is a list of chains (lists), got {type(x).__name__}")
    return [_liste(chain) for chain in _liste(sequence)]


def _ketten_einmal(sequence) -> "list | None":
    """The sequence a verifier judges, read ONCE by what it stores (deep gate 6.2.0 at 2348f0a7, the
    neighbour of L2-620-RENEWAL-*): a list of lists, each level copied with `_plain_value.plain_list`, which
    runs no method of the caller, and every entry a plain ``ArchiveTimeStamp``. None for any other shape,
    which the verifier reports as ``renewal:shape``.

    Before, the shape guard, the flat list of ATS, the covering walk and the newest ATS were four readings
    of the caller's list through its own ``__iter__`` and ``__getitem__``, so a list that answered each
    iteration with another sequence judged the order, the covering and the anchor over different
    sequences. An ``ArchiveTimeStamp`` subclass is refused: its own ``token()`` would decide the covered
    material the covering check recomputes.

    EACH ENTRY IS A FRESH ``ArchiveTimeStamp`` BUILT FROM WHAT THE CALLER'S ONE STORES (`_ats_wie_gespeichert`),
    found by the verify lane on pull request 312: an exact ``ArchiveTimeStamp`` can still carry a ``token``
    of its own in its instance dict, and a field can hold a ``str`` subclass whose own ``__ne__`` passed the
    covering compare or whose own ``__eq__`` and ``__hash__`` met ``require_current_hash``. A field whose
    value is a subclass of a built-in type is refused with the sequence; a plain value of the wrong type
    passes on as before and is refused, typed, where it is read."""
    from ._plain_value import plain_list  # noqa: PLC0415
    aussen = plain_list(sequence)
    if aussen is None:
        return None
    ketten = []
    for kette in aussen:
        innen = plain_list(kette)
        if innen is None or not all(type(a) is ArchiveTimeStamp for a in innen):
            return None
        frisch = [_ats_wie_gespeichert(a) for a in innen]
        if any(a is None for a in frisch):
            return None
        ketten.append(frisch)
    return ketten


#: The built-in types an ATS field may hold as they are. A value of a SUBCLASS of one of them runs methods
#: its author wrote (`__eq__`, `__ne__`, `__hash__`, `__format__`), so it is refused (`_ats_wie_gespeichert`).
_EINGEBAUTE_FELDTYPEN = (str, int, float, bool, bytes, bytearray, list, tuple, dict, set, frozenset, type(None))


def _ats_wie_gespeichert(a: "ArchiveTimeStamp") -> "ArchiveTimeStamp | None":
    """A fresh ``ArchiveTimeStamp`` with the field values ``a`` stores, or None when one of them is an
    instance of a subclass of a built-in type. ``type(a) is ArchiveTimeStamp`` holds already, so reading a
    field runs no method of the caller; the fresh instance carries nothing the caller put into the instance
    dict beside the fields (such as a ``token`` of its own)."""
    werte = {}
    for feld in fields(ArchiveTimeStamp):
        wert = getattr(a, feld.name)
        typ = type(wert)
        if typ not in _EINGEBAUTE_FELDTYPEN and any(issubclass(typ, b) for b in _EINGEBAUTE_FELDTYPEN[:-1]):
            return None
        werte[feld.name] = wert
    return ArchiveTimeStamp(**werte)


@_ein_stand(aussen={"signers": "signierer_je_name"})
def build_initial_sequence(data_digests: Sequence[str], *, hash_alg: str, time: int,
                           anchor_status: str = _CONFIRMED, sig_alg: str = "",
                           signers: Optional[dict] = None) -> list[list[ArchiveTimeStamp]]:
    """The original evidence: one chain with one ATS over the data objects' hash-tree root.

    When ``sig_alg`` + ``signers`` are given the ATS is authenticated by a time-authority signature (the
    RFC-4998 TimeStampToken; verify with ``authority_keys``). Fail-closed on a weak/unknown hash.

    Each parameter that is checked and written is read once (lens run 8, the sweep of finding B)."""
    hash_alg = _alg_text(hash_alg)
    resolve_hash_alg(hash_alg)  # current-only: never seed a sequence with a deprecated hash
    time = _time_param(time)
    anchor_status = _text_param(anchor_status, "anchor_status")
    sig_alg = _text_param(sig_alg, "sig_alg")
    data_digests = _digests_once(data_digests)
    if not data_digests:
        raise RenewalError("cannot anchor an empty set of data objects")
    ats = _make_ats(hash_alg, _cover_data(data_digests, hash_alg), time, anchor_status, sig_alg, signers)
    return [[ats]]


def _newest(sequence: list[list[ArchiveTimeStamp]]) -> ArchiveTimeStamp:
    if not sequence or not sequence[-1]:
        raise RenewalError("sequence has no ArchiveTimeStamp")
    return sequence[-1][-1]


def _all_ats(sequence: list[list[ArchiveTimeStamp]]) -> list[ArchiveTimeStamp]:
    return [a for chain in sequence for a in chain]


def _require_prior_anchor(prior: ArchiveTimeStamp, *,
                          prior_verification: Optional[VerifiedAnchorResult],
                          require_verified_prior: bool) -> str:
    """Fail-closed gate on the PRIOR ArchiveTimeStamp a renewal is about to extend. Returns the evidence
    class actually relied on (finding 09), tagged by the caller onto the new ATS's
    ``renewal_seed_evidence_class``: ``"cryptographically_verified"`` when a bound, verified
    ``VerifiedAnchorResult`` was supplied, else ``"self_asserted_status"`` (the legacy bare
    ``anchor_status`` label — a HONEST, documented compat boundary: the DEFAULT behavior of every
    existing caller is unchanged, since ``anchor_status="confirmed"`` is also the field default and
    ``build_initial_sequence``'s default; only ``require_verified_prior=True`` or an explicitly supplied
    ``prior_verification`` raises the bar).

    RFC 4998: a renewal extends a VALID prior timestamp. Renewing over an unanchored (pending) prior — or,
    when ``prior_verification`` is supplied, over one whose verification does not hold or does not BIND to
    THIS exact prior — is meaningless: there is nothing whose validity is being carried forward.
    """
    if prior_verification is not None:
        if not isinstance(prior_verification, VerifiedAnchorResult):
            raise RenewalError("prior_verification must be a VerifiedAnchorResult")
        expected_digest = anchor_proof_digest(prior)
        if not (prior_verification.verified is True
                and isinstance(prior_verification.proof_digest, str)
                and prior_verification.proof_digest == expected_digest):
            raise RenewalError(
                "prior_verification does not verify, or its proof_digest does not bind to this prior "
                "ArchiveTimeStamp (expected sha256(prior.token())) — a verification result computed for "
                "a DIFFERENT ArchiveTimeStamp (e.g. an earlier link in the same chain) cannot seed this "
                "renewal (fail-closed, finding 09)")
        return "cryptographically_verified"
    if require_verified_prior:
        raise RenewalError(
            "require_verified_prior=True but no prior_verification (VerifiedAnchorResult) was supplied — "
            "the bare anchor_status label is a self-asserted marker, not cryptographic proof, and "
            "anchor_status='confirmed' is also proofbundle's own default value (fail-closed, finding 09)")
    # legacy path: trust the bare structural marker (self-asserted, no cryptographic proof) — unchanged
    # default behavior, the documented finding-09 compat boundary.
    if prior.anchor_status != _CONFIRMED:
        raise RenewalError(
            f"cannot renew: the prior ArchiveTimeStamp is not confirmed (anchor_status="
            f"{_rs(prior.anchor_status)}) — renew_without_prior_anchor is a fail-closed error")
    return "self_asserted_status"


def _require_int_time(time, prior: "ArchiveTimeStamp") -> None:
    # renew_timestamp/renew_hashtree vergleichen `time <= prior.time`; ein non-int auf einer Seite
    # crashte diesen Vergleich ROH, bevor die RenewalError darunter feuern konnte (Deep-Gate iter9 L2).
    # Das sind raise-Idiom-Konstruktoren (keine never-raise-Verifizierer), also ist der Fix ein
    # typisierter RenewalError — dieselbe fail-closed-Richtung, die das Modul sonst nimmt.
    for label, t in (("renewal", time), ("prior ATS", prior.time)):
        if not isinstance(t, int) or isinstance(t, bool):
            raise RenewalError(f"{label} time must be an int, got {type(t).__name__} (fail-closed)")


@_ein_stand(aussen={"signers": "signierer_je_name"})
def renew_timestamp(sequence: list[list[ArchiveTimeStamp]], *, time: int,
                    anchor_status: str = _CONFIRMED, sig_alg: Optional[str] = None,
                    signers: Optional[dict] = None,
                    prior_verification: Optional[VerifiedAnchorResult] = None,
                    require_verified_prior: bool = False) -> list[list[ArchiveTimeStamp]]:
    """Timestamp renewal: append an ATS to the LAST chain (SAME hash algorithm), covering the prior ATS.

    Used when a timestamp's key/signature algorithm weakens but the hash is still strong. This is where the
    signature layer MIGRATES: pass a stronger ``sig_alg`` (e.g. ``hybrid-ed25519-mldsa65`` → ``mldsa65``)
    + ``signers`` to re-sign the covered prior token under the upgraded algorithm. ``sig_alg=None`` keeps
    the prior algorithm. Time strictly after the prior; fail-closed if the prior anchor is not confirmed.

    ``prior_verification`` (finding 09): an optional ``VerifiedAnchorResult`` proving the PRIOR ATS was
    independently, cryptographically verified (not merely labeled ``anchor_status="confirmed"`` — which is
    also the field default). When supplied it must verify and its ``proof_digest`` must bind to this exact
    prior; ``require_verified_prior=True`` makes it MANDATORY (no bare-label fallback). Neither argument
    changes the default (unverified-label) behavior of an existing caller — additive, fail-closed only when
    opted into. The produced ATS's ``renewal_seed_evidence_class`` records which path was taken."""
    sequence = _sequence_once(sequence)          # lens run 8, the sweep of finding B: one read
    anchor_status = _text_param(anchor_status, "anchor_status")
    sig_alg = _text_param(sig_alg, "sig_alg", optional=True)
    prior = _newest(sequence)
    evidence_class = _require_prior_anchor(
        prior, prior_verification=prior_verification, require_verified_prior=require_verified_prior)
    _require_int_time(time, prior)
    time = _time_param(time)
    if time <= prior.time:
        raise RenewalError(f"renewal time {_rs(time)} must be strictly after the prior ATS time {_rs(prior.time)}")
    covered = compute_digest(prior.token().encode(), prior.hash_alg)
    new_sig_alg = prior.sig_alg if sig_alg is None else sig_alg
    new = _make_ats(prior.hash_alg, covered, time, anchor_status, new_sig_alg, signers,
                    renewal_seed_evidence_class=evidence_class)
    out = [list(chain) for chain in sequence]
    out[-1].append(new)
    return out


@_ein_stand(aussen={"signers": "signierer_je_name"})
def renew_hashtree(sequence: list[list[ArchiveTimeStamp]], data_digests: Sequence[str], *,
                   new_hash_alg: str, time: int, anchor_status: str = _CONFIRMED,
                   sig_alg: Optional[str] = None,
                   signers: Optional[dict] = None,
                   prior_verification: Optional[VerifiedAnchorResult] = None,
                   require_verified_prior: bool = False) -> list[list[ArchiveTimeStamp]]:
    """Hash-tree renewal: start a NEW chain whose first ATS covers all prior ATS + the data objects under
    ``new_hash_alg``. Used when the hash algorithm weakens. Like ``renew_timestamp`` the signature layer may
    migrate (``sig_alg`` + ``signers``). Time strictly after the prior; fail-closed on a weak/unknown new
    hash or an unconfirmed prior anchor.

    ``prior_verification`` / ``require_verified_prior`` (finding 09): same contract as
    ``renew_timestamp`` — an optional (or, with ``require_verified_prior=True``, mandatory) bound,
    cryptographically verified proof of the prior ATS, additive and fail-closed only when opted into."""
    new_hash_alg = _alg_text(new_hash_alg)
    resolve_hash_alg(new_hash_alg)  # current-only
    sequence = _sequence_once(sequence)          # lens run 8, the sweep of finding B: one read
    data_digests = _digests_once(data_digests)
    anchor_status = _text_param(anchor_status, "anchor_status")
    sig_alg = _text_param(sig_alg, "sig_alg", optional=True)
    prior = _newest(sequence)
    evidence_class = _require_prior_anchor(
        prior, prior_verification=prior_verification, require_verified_prior=require_verified_prior)
    _require_int_time(time, prior)
    time = _time_param(time)
    if time <= prior.time:
        raise RenewalError(f"renewal time {_rs(time)} must be strictly after the prior ATS time {_rs(prior.time)}")
    covered = _cover_prior_and_data(_all_ats(sequence), data_digests, new_hash_alg)
    new_sig_alg = prior.sig_alg if sig_alg is None else sig_alg
    new_chain = [_make_ats(new_hash_alg, covered, time, anchor_status, new_sig_alg, signers,
                           renewal_seed_evidence_class=evidence_class)]
    return [list(chain) for chain in sequence] + [new_chain]


@_ein_stand
def last_ats(sequence: list[list[ArchiveTimeStamp]]) -> ArchiveTimeStamp:
    """The single newest ATS — the ONLY one RFC 4998 requires watching for expiry (operating rule)."""
    return _newest(sequence)


# --- stamp policy: every ArchiveTimeStamp signature, key windows, hash horizons, verification time -------------

#: The signature parts a stamp key may carry (the parts of `_SIG_ALGS`).
_STAMP_KEY_PARTS = ("ed25519", "mldsa65")
_STAMP_POLICY_FIELDS = ("keys", "hash_horizons", "verification_time", "data_hash_alg")
_STAMP_KEY_FIELDS = ("key_id", "public_keys", "not_before", "not_after")


@dataclass(frozen=True)
class StampKey:
    """One trusted time-stamp key of a `StampPolicy`, with its validity window.

    ``public_keys`` holds the raw public keys of the key, by signature part, in the form of
    ``verify_sequence(authority_keys=...)`` (``{"ed25519": bytes}``, ``{"mldsa65": bytes}`` or both for a hybrid
    key). ``not_before`` and ``not_after`` are integers in the unit of an ATS ``time`` and bound the window
    inclusively. ``key_id`` names the key in diagnostics only; it is never read from the sequence.

    The parts decide what the key verifies (7.0.0): a key of one part only stamps of that part's algorithm, and a
    hybrid key only ``hybrid-ed25519-mldsa65`` stamps with both legs, never a stamp of one of its legs alone."""

    key_id: str
    public_keys: dict
    not_before: int
    not_after: int


@dataclass(frozen=True)
class StampPolicy:
    """The verifier's policy for an ArchiveTimeStampSequence, an input of the relying party, never part of the
    sequence (WP-A1). It names the trusted stamp keys with their windows (``keys``, a tuple of `StampKey`), one
    horizon per hash algorithm (``hash_horizons``, ``{hash_alg: int}``; an algorithm is relied on only strictly
    before its horizon) and the verification time V (``verification_time``). All times are integers in the unit
    of an ATS ``time``.

    Under this policy ``verify_sequence`` judges EVERY stamp, not only the newest (RFC 4998 section 5.3): the
    reference time of a stamp is the signed time of the next stamp, and the newest stamp is judged at V; each
    stamp's signature verifies under a policy key whose window holds the stamp's own time and its reference time;
    each stamp's hash algorithm is before its horizon at the reference time; and each hash-tree renewal comes
    before the horizon of every hash algorithm of the chain it renews. A hash algorithm without a horizon is
    never read as one without a limit (fail-closed).

    THE DATA DIGESTS (7.0.0, deep gate E, finding C700E-L3-05). ``data_hash_alg`` names the hash algorithm under
    which the caller computed the ``data_digests`` of ``verify_sequence``. The sequence never re-hashes the data (a
    departure from RFC 4998 section 5.2 the release notes name), so the binding of the stamps to the data rests on
    that algorithm until V: it must be one this verifier knows, every data digest must have its length, and its
    horizon must lie after V (``renewal:data_digests:horizon``). A policy that names none (the default None) or an
    algorithm without a horizon is never read as one without a limit (fail-closed). Until this field a policy
    judged the algorithm of every stamp and never the one of the data, so SHA-1 data digests verified under a
    policy whose SHA-1 horizon lay before V."""

    keys: tuple
    hash_horizons: dict
    verification_time: int
    data_hash_alg: Optional[str] = None

    @classmethod
    @_ein_stand(aussen={"cls": "klasse"})
    def from_dict(cls, obj: dict) -> "StampPolicy":
        """Load a policy from JSON-shaped data (public keys as lowercase hex). Every field is required and of
        exactly its type; a field that is missing, unknown or of another type is refused with `RenewalError`,
        never read as no limit (the rule of `RenewalPolicy.from_dict`)."""
        if type(obj) is not dict:
            raise RenewalError(f"stamp policy must be an object, got {type_name(obj)} (fail-closed)")
        _genau_die_felder(obj, _STAMP_POLICY_FIELDS, "stamp policy")
        roh_keys, roh_h, v = obj["keys"], obj["hash_horizons"], obj["verification_time"]
        dha = obj["data_hash_alg"]
        if type(dha) is not str or not dha:
            raise RenewalError(f"stamp policy data_hash_alg must name a hash algorithm, got {type_name(dha)} (fail-closed)")
        if type(roh_keys) is not list or not roh_keys:
            raise RenewalError(f"stamp policy keys must be a non-empty list, got {type_name(roh_keys)} (fail-closed)")
        keys = []
        for eintrag in roh_keys:
            if type(eintrag) is not dict:
                raise RenewalError(f"stamp policy key must be an object, got {type_name(eintrag)} (fail-closed)")
            _genau_die_felder(eintrag, _STAMP_KEY_FIELDS, "stamp policy key")
            kid, pks = eintrag["key_id"], eintrag["public_keys"]
            if type(kid) is not str:
                raise RenewalError(f"stamp policy key_id must be text, got {type_name(kid)} (fail-closed)")
            if type(pks) is not dict or not pks:
                raise RenewalError(f"stamp policy public_keys must be a non-empty object, got {type_name(pks)} "
                                   "(fail-closed)")
            roh = {}
            for teil, wert in pks.items():
                if teil not in _STAMP_KEY_PARTS:
                    raise RenewalError(f"stamp policy public key part must be one of {_STAMP_KEY_PARTS}, got "
                                       f"{_rs(teil)} (fail-closed)")
                if type(wert) is not str or not _HEXRE.match(wert) or len(wert) % 2:
                    raise RenewalError("stamp policy public key must be lowercase hex (fail-closed)")
                roh[teil] = bytes.fromhex(wert)
                weakness = ed25519_trust_anchor_weakness(roh[teil]) if teil == "ed25519" else None
                if weakness is not None:
                    raise RenewalError(f"stamp policy public key ed25519 is refused as a trusted key ({weakness}): "
                                       f"{TRUST_ANCHOR_REFUSAL[weakness]} (fail-closed)")
            nb, na = eintrag["not_before"], eintrag["not_after"]
            for name, wert in (("not_before", nb), ("not_after", na)):
                if type(wert) is not int:
                    raise RenewalError(f"stamp policy {name} must be an integer, got {type_name(wert)} (fail-closed)")
            if nb > na:
                raise RenewalError("stamp policy key window has not_before after not_after (fail-closed)")
            keys.append(StampKey(key_id=kid, public_keys=roh, not_before=nb, not_after=na))
        if type(roh_h) is not dict or not roh_h:
            raise RenewalError(f"stamp policy hash_horizons must be a non-empty object, got {type_name(roh_h)} "
                               "(fail-closed)")
        for alg, wert in roh_h.items():
            if type(alg) is not str or type(wert) is not int:
                raise RenewalError("stamp policy hash_horizons maps a hash algorithm name to an integer horizon; "
                                   f"got {type_name(wert)} for {_rs(alg)} (fail-closed)")
        if type(v) is not int:
            raise RenewalError(f"stamp policy verification_time must be an integer, got {type_name(v)} (fail-closed)")
        return cls(keys=tuple(keys), hash_horizons=dict(roh_h), verification_time=v, data_hash_alg=dha)


def _genau_die_felder(obj: dict, felder: tuple, was: str) -> None:
    fehlt = [f for f in felder if f not in obj]
    fremd = [k for k in obj if k not in felder]
    if fehlt or fremd:
        raise RenewalError(f"{was} must have exactly the fields {', '.join(felder)}; missing "
                           f"{', '.join(fehlt) or 'none'}, unknown {', '.join(_rs(k) for k in fremd) or 'none'} "
                           "(fail-closed)")


@dataclass(frozen=True)
class _GelesenePolitik:
    keys: tuple          # of (key_id, {part: bytes}, not_before, not_after)
    hash_horizons: dict  # {str: int}
    verification_time: int
    data_hash_alg: Optional[str]   # None: the policy names none, and the data rule fails closed


def _stamp_policy_once(policy) -> "_GelesenePolitik | str":
    """The stamp policy as plain values, read once, or the reason it is malformed. Never raises: the verifier
    reports a malformed policy as a failed ``renewal:stamp_policy_malformed`` check."""
    if type(policy) is not StampPolicy:
        return f"stamp_policy must be a StampPolicy, got {type_name(policy)} (fail-closed)"
    roh_keys, roh_h, v = policy.keys, policy.hash_horizons, policy.verification_time
    dha = policy.data_hash_alg
    if dha is not None and type(dha) is not str:
        return f"stamp_policy.data_hash_alg must be the plain text of a hash algorithm or None, got {type_name(dha)} (fail-closed)"
    if type(v) is not int or not int_magnitude_ok(v):
        return f"stamp_policy.verification_time must be a plain int, got {type_name(v)} (fail-closed)"
    if type(roh_keys) not in (tuple, list):
        return f"stamp_policy.keys must be a tuple of StampKey, got {type_name(roh_keys)} (fail-closed)"
    keys = []
    for k in roh_keys:
        if type(k) is not StampKey:
            return f"stamp_policy.keys holds {type_name(k)}, not a StampKey (fail-closed)"
        kid, pks, nb, na = k.key_id, k.public_keys, k.not_before, k.not_after
        if type(nb) is not int or type(na) is not int or not int_magnitude_ok(nb) or not int_magnitude_ok(na):
            return "a StampKey window bound is not a plain int (fail-closed)"
        if nb > na:
            return "a StampKey window has not_before after not_after (fail-closed)"
        if type(pks) is not dict or not pks:
            return "a StampKey public_keys is not a non-empty dict (fail-closed)"
        teile = {}
        for teil, wert in dict.items(pks):
            if type(teil) is not str or teil not in _STAMP_KEY_PARTS or type(wert) is not bytes:
                return "a StampKey public_keys maps a signature part to raw key bytes (fail-closed)"
            teile[teil] = wert
        keys.append((_zeichen_von(kid) or "?", teile, nb, na))
    if type(roh_h) is not dict:
        return f"stamp_policy.hash_horizons must be a dict, got {type_name(roh_h)} (fail-closed)"
    horizonte = {}
    for alg, wert in dict.items(roh_h):
        if type(alg) is not str or type(wert) is not int or not int_magnitude_ok(wert):
            return "stamp_policy.hash_horizons maps a hash algorithm name to a plain int (fail-closed)"
        horizonte[alg] = wert
    return _GelesenePolitik(keys=tuple(keys), hash_horizons=horizonte, verification_time=v, data_hash_alg=dha)


def _alg_des_schluessels(teile: dict) -> Optional[str]:
    """The signature algorithm a stamp key verifies, by the parts it holds: a key of both parts is a hybrid key.
    ``teile`` is the key's parts as `_stamp_policy_once` read them, plain text of `_STAMP_KEY_PARTS` each."""
    ed, ml = "ed25519" in teile, "mldsa65" in teile
    if ed and ml:
        return "hybrid-ed25519-mldsa65"
    return "ed25519" if ed else ("mldsa65" if ml else None)


def _signed_by_policy_key(a: ArchiveTimeStamp, pol: _GelesenePolitik) -> list:
    """The policy keys under which ``a`` carries a valid signature (fail-closed: an unsigned stamp has none).

    A KEY VERIFIES A STAMP ONLY UNDER THE ALGORITHM ITS PARTS NAME (deep gate D for 7.0.0, finding C700-L2-04): a key
    of one part the algorithm of that part, a key of both parts, a hybrid key, a hybrid stamp with both legs only.
    Measured on main c8fabf2c: under a policy whose one key is hybrid, a sequence whose stamps were labelled
    ``ed25519`` and signed with the classical leg alone verified with ``renewal:every_stamp`` passing, because
    `_verify_ats_signature` checks the leg the stamp's own label names. So whoever could sign with, or forge, the
    Ed25519 leg met a policy that names a hybrid key, and the ML-DSA leg was never used. The rule is the one
    ``verify_trust_pack`` holds for a policy-declared hybrid key (docs/predicates/trust-pack.md: no downgrade)."""
    alg = _zeichen_von(a.sig_alg)
    return [k for k in pol.keys
            if alg is not None and alg == _alg_des_schluessels(k[1])
            and _verify_ats_signature(a, k[1])]


def _data_digests_refusal(data_digests: list, pol: _GelesenePolitik) -> Optional[str]:
    """Why the policy does not bound the data digests at V, or None (THE DATA DIGESTS of `StampPolicy`)."""
    alg = pol.data_hash_alg
    if alg is None:
        return ("the stamp policy names no hash algorithm for the data digests (data_hash_alg); data digests under no "
                "named algorithm are never read as bound without a limit (fail-closed)")
    try:
        laenge = len(compute_digest(b"", alg, allow_deprecated=True))
    except ProofBundleError:
        return (f"the stamp policy names {_rs(alg)} for the data digests, which is no hash algorithm this verifier "
                "knows (fail-closed)")
    if any(type(d) is not str or len(d) != laenge for d in data_digests):
        return (f"a data digest is not of the {laenge} hex characters {_rs(alg)} gives, so it is no digest under the "
                "algorithm the stamp policy names (fail-closed)")
    horizon = pol.hash_horizons.get(alg)
    if horizon is None:
        return (f"the stamp policy names no horizon for {_rs(alg)}, the algorithm of the data digests; a missing horizon "
                "is never read as no limit (fail-closed)")
    if pol.verification_time >= horizon:
        return (f"the data digests under {_rs(alg)} are relied on at V={_rs(pol.verification_time)}, not before its "
                f"horizon {_rs(horizon)}: the sequence never re-hashes the data, so their algorithm must hold at V")
    return None


def _check_every_stamp(result: VerificationResult, sequence: list, flat: list, pol: _GelesenePolitik,
                       data_digests: list) -> None:
    """RFC 4998 section 5.3 over every stamp of ``sequence`` under ``pol`` (see `StampPolicy`), and the algorithm of
    the data digests at V (C700E-L3-05). Appends one failing check per broken rule and the aggregate
    ``renewal:every_stamp``."""
    times = [a.time for a in flat]
    if not all(type(t) is int for t in times):
        result.checks.append(Check("renewal:every_stamp", False,
                                   "ATS times are not integers; no stamp can be judged at its reference time"))
        return
    v = pol.verification_time
    if v < times[-1]:
        result.checks.append(Check(
            "renewal:every_stamp", False,
            f"the verification time V={_rs(v)} is before the newest stamp's time {_rs(times[-1])} (fail-closed)"))
        return
    broken = 0
    i = 0
    for ci, chain in enumerate(sequence):
        if ci > 0:
            start = chain[0]
            late = []
            for alg in dict.fromkeys(_zeichen_von(a.hash_alg) for a in sequence[ci - 1]):
                horizon = pol.hash_horizons.get(alg) if alg is not None else None
                if horizon is None or start.time >= horizon:
                    late.append(f"{_rs(alg)} (horizon {_rs(horizon) if horizon is not None else 'none in policy'})")
            if late:
                broken += 1
                result.checks.append(Check(
                    f"renewal:renewal_before_horizon:c{ci}", False,
                    f"the hash-tree renewal at {_rs(start.time)} is not before the horizon of "
                    + ", ".join(late)))
        for ai, a in enumerate(chain):
            ref = times[i + 1] if i + 1 < len(times) else v
            i += 1
            signers = _signed_by_policy_key(a, pol)
            if not signers:
                broken += 1
                result.checks.append(Check(
                    f"renewal:stamp:c{ci}a{ai}:signature", False,
                    "no key of the stamp policy verifies this stamp's signature under the algorithm the key's parts "
                    "name (a hybrid key is met only by a hybrid stamp, never by one of its legs)"))
            elif not any(nb <= a.time and ref <= na for (_kid, _pk, nb, na) in signers):
                broken += 1
                result.checks.append(Check(
                    f"renewal:stamp:c{ci}a{ai}:window", False,
                    f"the key {_rs(signers[0][0])} that signed this stamp is outside its window "
                    f"[{_rs(signers[0][2])}, {_rs(signers[0][3])}] at the stamp's time {_rs(a.time)} or its "
                    f"reference time {_rs(ref)}"))
            alg = _zeichen_von(a.hash_alg)
            horizon = pol.hash_horizons.get(alg) if alg is not None else None
            if horizon is None:
                broken += 1
                result.checks.append(Check(
                    f"renewal:stamp:c{ci}a{ai}:horizon", False,
                    f"the stamp policy names no horizon for {_rs(a.hash_alg)}; a missing horizon is never read as "
                    "no limit (fail-closed)"))
            elif ref >= horizon:
                broken += 1
                result.checks.append(Check(
                    f"renewal:stamp:c{ci}a{ai}:horizon", False,
                    f"{_rs(alg)} is relied on at the reference time {_rs(ref)}, not before its horizon "
                    f"{_rs(horizon)}"))
    daten_grund = _data_digests_refusal(data_digests, pol)
    if daten_grund is not None:
        broken += 1
        result.checks.append(Check("renewal:data_digests:horizon", False, daten_grund))
    if broken:
        result.checks.append(Check("renewal:every_stamp", False,
                                   f"{broken} rule(s) of the stamp policy broken over {len(flat)} ArchiveTimeStamp"))
    else:
        result.checks.append(Check(
            "renewal:every_stamp", True,
            f"every one of {len(flat)} ArchiveTimeStamp signatures verified under a policy key whose window holds "
            f"its time and its reference time, every hash before its horizon, the data digests under "
            f"{_rs(pol.data_hash_alg)} before its horizon at V, verification time V={_rs(v)}"))


@_ein_stand(aussen={"anchor_verifier": "rueckruf"}, rp_trust=_abbild_stand)
@_never_raise_verdict("renewal:internal_fail_closed")
def verify_sequence(sequence: list[list[ArchiveTimeStamp]], data_digests: Sequence[str], *,
                    authority_keys: Optional[dict] = None,
                    anchor_verifier: Optional[Callable[[ArchiveTimeStamp], bool]] = None,
                    allow_unauthenticated_anchor: bool = False,
                    require_pq: bool = False,
                    require_current_hash: bool = False,
                    rp_trust: Optional[dict] = None,
                    require_external_token: bool = False,
                    known_newest_token_digest: Optional[str] = None,
                    stamp_policy: Optional[StampPolicy] = None,
                    ) -> VerificationResult:
    """Verify an ArchiveTimeStampSequence end-to-end, walking the newest strong anchor back to the origin.

    Fail-closed checks:
      * every ATS uses a resolvable (non-weak) hash algorithm;
      * the sequence is strictly ascending in time (``sequence_ordered_ascending_by_time``);
      * each timestamp-renewal ATS covers exactly the prior ATS in its chain, and each new chain's first
        ATS covers all-prior-ATS + the data objects (``break_in_sequence_fails``);
      * the covered data recomputes from ``data_digests`` (``tamper_after_renewal_fails``);
      * the newest ATS is authenticated (see the anchor modes below);
      * with ``stamp_policy``, EVERY ATS (see ``stamp_policy`` below).

    ``stamp_policy`` (a `StampPolicy`, the relying party's input, never part of the sequence): every ATS's
    signature is verified under a policy key whose window holds the stamp's time and its reference time (the
    signed time of the next stamp, V for the newest), every hash algorithm is before its horizon at the reference
    time, every hash-tree renewal is before the horizon of the chain it renews, and the algorithm the policy names
    for ``data_digests`` (``StampPolicy.data_hash_alg``) is known, fits each digest and is before its horizon at V
    (``renewal:stamp:*``, ``renewal:renewal_before_horizon:*``, ``renewal:data_digests:horizon``, aggregate
    ``renewal:every_stamp``). Without ``authority_keys`` and
    ``anchor_verifier`` the policy keys also anchor the newest ATS (mode "stamp policy"). WITHOUT a stamp policy
    only the newest ATS is authenticated, as before, and the result says so in a passing check of its own,
    ``renewal:older_stamps_unchecked`` (NOT CHECKED: the older signatures, windows and horizons), so an ``.ok``
    without a stamp policy is never the same result as one with it. A malformed policy fails closed
    (``renewal:stamp_policy_malformed``).

    ANCHOR — safe by default. An authenticated anchor is REQUIRED unless the caller explicitly opts into
    the weak structural-only mode:
      * ``authority_keys`` (RECOMMENDED, B3↔B5 wiring): a dict of the relying party's trusted time-authority
        public keys ``{"ed25519": bytes, "mldsa65": bytes}``. The newest ATS MUST carry a valid signature
        (``_verify_ats_signature``) under those keys — a real cryptographic anchor, PQ-capable. A hybrid ATS
        needs both legs. The key material comes from the relying party (WP-A1), never the sequence itself.
      * ``anchor_verifier``: a caller callback bound to an external proof (e.g. an OTS proof), when the
        anchor is not a native ATS signature. Only the exact ``True`` anchors: any other answer, a truthy
        one included (``1``, ``"true"``, ``"false"``, a non-empty list, an object whose ``__bool__``
        says True), leaves the newest ATS not anchored, the answer's own ``__bool__`` is never called,
        and when the answer is not a bool at all the ``renewal:last_anchor`` detail says so.
      * ``allow_unauthenticated_anchor=True`` (EXPLICIT opt-in): fall back to the bare ``anchor_status``
        string, which is NOT cryptographically bound (excluded from ``token()``) — a STRUCTURAL check only.
        A PASS here means "structurally consistent", never "cryptographically anchored". Only the exact
        ``True`` opts in: the flag was read by its truth, so ``"false"`` switched this weak mode on
        (measured: ok true). A value that is not a bool now leaves the newest ATS unanchored, and the
        ``renewal:last_anchor`` detail says the flag is not a bool and names its type.
      * NONE of the above: fail closed — the newest-anchor check is FALSE with a clear message. This makes
        a naive ``verify_sequence(seq, data)`` refuse to certify an unauthenticated anchor (API-safety audit).

    ``require_pq`` (PQ floor): the newest ATS's PQ signature must be VERIFIED, not merely labeled. A PQ leg
    is only cryptographically checked in ``authority_keys`` mode (``_verify_ats_signature`` verifies the
    hybrid/mldsa65 signature); in ``anchor_verifier`` / unauthenticated / no-anchor modes the ATS signature
    is never checked, so a ``sig_alg`` label alone is not proof — ``require_pq`` fails closed there (No-Fake).

    ``require_current_hash`` (hash-strength floor): by default a DEPRECATED newest hash is TOLERATED (a
    hash-tree-renewed sequence must stay verifiable while its once-used hash ages; ``evaluate_renewal_policy``
    is what flags a deprecated newest as renewal-overdue). A deprecated newest hash is always SURFACED as a
    ``renewal:current_hash`` check so ``.ok`` alone never hides it; ``require_current_hash=True`` makes it a
    hard fail-closed error for a relying party that wants one call to reject a weak-hash anchor.

    ``rp_trust`` / ``require_external_token`` (Finding 14a-b, additive; ADR 0006 B3 OPEN item): an OPTIONAL,
    ADDITIONAL corroboration of the newest ATS against a REAL external RFC-3161/OTS proof, when the newest
    ATS carries ``external_token_type`` (glue over the already-hardened standalone verifiers via
    ``_verify_ats_external_token`` — never a replacement for the PRIMARY anchor modes above). Not surfaced
    at all when the newest ATS has no ``external_token_type`` (fully backward compatible with every existing
    sequence). ``rp_trust`` is the caller's own relying-party trust material (TSA roots / Bitcoin block
    headers, WP-A1 — mirrors ``anchors.py`` exactly: the ATS's own frozen chain material is evidence, never
    trust). A legitimate non-final external-token state (OTS ``pending`` / ``needs_rp_trust``) is TOLERATED
    by default (``renewal:external_token`` stays ``ok`` — mirrors the WARN tolerance ``anchors.verify_anchors``
    already uses); ``require_external_token=True`` demands the FULL verified state, not merely pending.

    ``known_newest_token_digest`` (Finding 14a-c, additive; ADR 0006 B3 OPEN item "truncation/rollback
    detection... needs an external append-only log, RFC 4998 does not solve this inherently"): RFC 4998 does
    not itself defend against presenting a STALE PREFIX of a legitimately-renewed sequence — dropping the
    later renewal ATS yields a structurally valid (shorter) sequence that verifies unchanged. No
    ``RelyingPartyStateStore`` exists yet in this repo, so this is the additive-parameter fallback: pass the
    ``anchor_proof_digest`` of the newest ATS the relying party last observed for this evidence chain (from
    its own persisted state); the ``renewal:no_rollback`` check FAILS when that remembered ATS is no longer
    present ANYWHERE in the presented sequence (truncated away) and PASSES when it is still present —
    whether unchanged or followed by legitimate further renewals (forward progress). Not surfaced when
    omitted (fully backward compatible).
    """
    result = VerificationResult()

    # shape guard: an untrusted/deserialized sequence must be a list of chains (lists) of ArchiveTimeStamp
    # — a malformed shape fails closed, never an uncaught crash (the never-raise contract). The sequence is
    # read once, by what it stores, and everything below reads that copy (`_ketten_einmal`).
    ketten = _ketten_einmal(sequence)
    if ketten is None:
        result.checks.append(Check(
            "renewal:shape", False,
            "sequence must be a list of chains (lists) of ArchiveTimeStamp"))
        return result
    sequence = ketten

    # fix-the-CLASS: data_digests is iterated (_cover_data/_validate_digests); a non-sequence (int/None)
    # crashed this never-raise surface with a raw TypeError. Guard it like the sequence shape. Read once,
    # as the texts it stores (`_digests_once`): it was iterated twice and sorted through each digest's own
    # `__lt__` (deep gate 6.2.0 at 2348f0a7).
    if not (issubclass(type(data_digests), list) or issubclass(type(data_digests), tuple)):
        result.checks.append(Check(
            "renewal:data_digests_shape", False,
            "data_digests must be a list/tuple of lowercase-hex strings (fail-closed)"))
        return result
    # The budget BEFORE the copy, on the stored length (the base type's own `__len__`, which runs no method
    # of the caller): a cap that is applied after copying bounds nothing (the class of L2-620-MERKLE-CAP-
    # AFTER-COPY). The check further down stays; it reads the copy and gives the same verdict.
    from .budget import DEFAULT_BUDGET as _BUDGET  # noqa: PLC0415
    _gespeichert = (list.__len__(cast(list, data_digests)) if issubclass(type(data_digests), list)
                    else tuple.__len__(cast(tuple, data_digests)))
    if not _BUDGET.within("data_digests", _gespeichert):
        result.checks.append(Check(
            "renewal:budget:data_digests", False,
            f"data_digests has {_gespeichert} entries (> budget.data_digests={_BUDGET.data_digests}) — "
            "refusing before it is read (DoS guard, data_digests axis)"))
        return result
    data_digests = _digests_once(data_digests)

    def _default_anchor(a: ArchiveTimeStamp) -> bool:
        # By its characters (deep gate 6.2.0 at 2348f0a7): a `str` subclass's own `__eq__` never anchors.
        return _zeichen_von(a.anchor_status) == _CONFIRMED

    def _signature_anchor(a: ArchiveTimeStamp) -> bool:
        # Handed on as it is: `_verify_ats_signature` reads what it stores (`_feld_von`). `or {}` asked the
        # caller's dict whether it is empty through its own `__len__` (found by the extended sweep).
        return _verify_ats_signature(a, authority_keys if authority_keys is not None else {})

    def _no_anchor(_a: ArchiveTimeStamp) -> bool:
        return False

    def _caller_anchor(a: ArchiveTimeStamp) -> bool:
        # The caller's callable runs as the caller's code (`canonical._draussen`): a public function it calls reads
        # its arguments as every call from the caller does (verify lane V8 on 085869313, F5: a `functools.partial` of
        # a public function, called under the name `verify_anchor` outside such a block, read nothing).
        with _draussen():
            return anchor_verifier(a)  # type: ignore[misc]

    _politik = None
    if stamp_policy is not None:
        _gelesen = _stamp_policy_once(stamp_policy)
        if isinstance(_gelesen, str):
            result.checks.append(Check("renewal:stamp_policy_malformed", False, _gelesen))
            return result
        _politik = _gelesen

    def _policy_anchor(a: ArchiveTimeStamp) -> bool:
        return bool(_signed_by_policy_key(a, cast(_GelesenePolitik, _politik)))

    anchor_mode: str
    if authority_keys is not None:
        verify_anchor: Callable[[ArchiveTimeStamp], bool] = _signature_anchor
        anchor_mode = "authority signature"
    elif anchor_verifier is not None:
        verify_anchor = _caller_anchor
        anchor_mode = "caller anchor_verifier"
    elif _politik is not None:
        verify_anchor = _policy_anchor
        anchor_mode = "stamp policy"
    elif allow_unauthenticated_anchor is True:
        verify_anchor = _default_anchor
        anchor_mode = "structural-only (unauthenticated, opted-in)"
    elif type(allow_unauthenticated_anchor) is not bool:
        # Never the weak mode for a flag that is not a bool ("false" is truthy); say why nothing anchors, and
        # name the type (type_name runs no code of the caller). This never-raise verifier refuses in its
        # verdict: _never_raise_verdict would turn a raise into a failed check anyway.
        verify_anchor = _no_anchor
        anchor_mode = (f"none supplied — allow_unauthenticated_anchor is not a bool (a value of type "
                       f"{type_name(allow_unauthenticated_anchor)}); only the exact True opts into the "
                       "structural-only mode")
    else:
        verify_anchor = _no_anchor
        anchor_mode = "none supplied"
    flat = _all_ats(sequence)
    if not flat:
        result.checks.append(Check("renewal:nonempty", False, "sequence has no ArchiveTimeStamp"))
        return result
    # Finding 15b (DoS guard): refuse an absurdly long renewal sequence BEFORE the covering-check loop below
    # runs — a hash-tree-renewal chain-start covers ALL prior ATS tokens (`_cover_prior_and_data`), so a
    # sequence with many chain-starts is O(n) per chain-start, O(n * chain-starts) worst case for the whole
    # walk. A legitimate renewal history (decades of periodic algorithm-ageing renewals) is nowhere near
    # this bound; an attacker-assembled sequence with millions of ATS is.
    from .budget import DEFAULT_BUDGET  # noqa: PLC0415
    if not DEFAULT_BUDGET.within("renewal_ats_chain", len(flat)):
        result.checks.append(Check(
            "renewal:budget", False,
            f"sequence has {len(flat)} ArchiveTimeStamp entries (> budget.renewal_ats_chain="
            f"{DEFAULT_BUDGET.renewal_ats_chain}) — refusing (DoS guard, Finding 15b)"))
        return result

    # Review Runde 2, B1 (L2-600-01 follow-up): renewal_ats_chain bounds the chain-start COUNT, but each
    # chain-start's covering digest re-appends the FULL data-digest tail (_PraefixDeckung.deckung) — an
    # UNBOUNDED data_digests axis multiplies an already-bounded axis right back into an unbounded one.
    # Measured on this tree 2026-09-05: 10,000 chain-starts (the renewal_ats_chain limit) x 50,000 data
    # digests cost 16.2s CPU; the same 10,000 chain-starts against ONE data digest cost 0.04s. Refuse
    # BEFORE the covering-check loop, same shape as the renewal_ats_chain guard just above.
    if not DEFAULT_BUDGET.within("data_digests", len(data_digests)):
        result.checks.append(Check(
            "renewal:budget:data_digests", False,
            f"data_digests has {len(data_digests)} entries (> budget.data_digests="
            f"{DEFAULT_BUDGET.data_digests}) — refusing (DoS guard, data_digests axis, "
            "Review Runde 2 B1)"))
        return result

    # DIE DRITTE ACHSE, und warum sie eine eigene Pruefung braucht (Gegenlesung 2026-09-05, Linse 3).
    # _PraefixDeckung haelt je DISTINKTEM Kettenanfangs-Algorithmus einen eigenen laufenden Hash-Zustand,
    # und aufnehmen() fuettert JEDES ATS-Token in JEDEN davon. Die Kosten wachsen linear in der Zahl der
    # Algorithmen — und beide Achsen darueber melden dabei nichts, weil jede fuer sich eingehalten ist.
    # Gemessen (Farmer, 24 Kerne, Lastmittel 51, 10.000 ATS x 2.000 Digests, Maximum aus 3 Laeufen):
    # A=1 0,813 s · A=2 1,577 s · A=3 1,944 s · A=5 3,621 s. Die Latte des Kostenkurven-Tests liegt bei
    # drei Achsen auf 3,0 s; der A=5-Fall reisst sie. Erst das PRODUKT ist hier eine Decke.
    _start_algs = {c[0].hash_alg for c in sequence if c and isinstance(c[0].hash_alg, str)}
    _arbeit = len(flat) * max(1, len(data_digests)) * max(1, len(_start_algs))
    if not DEFAULT_BUDGET.within("renewal_work", _arbeit):
        result.checks.append(Check(
            "renewal:budget:renewal_work", False,
            f"the covering walk would cost {_arbeit} units ({len(flat)} ATS x {len(data_digests)} data "
            f"digests x {len(_start_algs)} chain-start hash algorithms) (> budget.renewal_work="
            f"{DEFAULT_BUDGET.renewal_work}) — refusing the COMBINATION although every single axis is "
            "within its own budget (DoS guard, Gegenlesung zu Review Runde 2 B1)"))
        return result

    # 1) strictly ascending time across the whole sequence. Guard non-int times (fail-closed, never raise
    #    a TypeError on a hand-built/deserialized sequence with a str time — the "malformed → False" contract).
    # A time is a plain int (the one rule for a number, `_plain_value.plain_int`): an int subclass passed
    # `isinstance` here and ordered through its own `__lt__` (deep gate 6.2.0 at 2348f0a7).
    times = [a.time for a in flat]
    if not all(type(t) is int for t in times):
        result.checks.append(Check("renewal:ordered", False, f"ATS times must be integers: [{', '.join(_rs(t) for t in times)}]"))
        ordered = False
    elif not all(int_magnitude_ok(t) for t in times):
        # DIE GROESSE, NICHT NUR DER TYP — und der Check gehoert HIERHIN, nicht in `token()`.
        #
        # `token()` refuses an implausible magnitude by RAISING, because there the rendered string
        # IS the signed material and a shortened form would break every existing signature. But
        # this function is a never-raise surface: it owes the caller a VERDICT. Left to `token()`
        # (called further down at the covering check), the refusal would escape as an exception —
        # typed, but still an exception out of a surface whose contract forbids one.
        #
        # Same magnitude, two correct answers, because the two places have different contracts.
        result.checks.append(Check(
            "renewal:ordered", False,
            "ATS time is implausibly large: ["
            + ", ".join(_rs(t) for t in times) + "] — refused fail-closed"))
        # UND ZURUECK, nicht nur markiert. Die erste Fassung setzte `ordered = False` wie der
        # Typ-Check daneben und liess die Funktion weiterlaufen — bis zum `prior.token()` weiter
        # unten, das dann doch warf. Der Typ-Check darf weiterlaufen (ein `str` rendert harmlos),
        # dieser nicht: die Groesse ist genau das, woran das Rendern scheitert. Dieselbe Form wie
        # der Ketten-Budget-Check ein paar Zeilen hoeher, der ebenfalls sofort zurueckgibt.
        return result
    else:
        ordered = all(times[i] < times[i + 1] for i in range(len(times) - 1))
        result.checks.append(Check("renewal:ordered", ordered,
                                   "ATS strictly ascending by time" if ordered
                                   else f"ATS not strictly ascending: [{', '.join(_rs(t) for t in times)}]"))

    # 2) each ATS uses a KNOWN hash algorithm. A now-DEPRECATED algorithm is TOLERATED here: the whole
    #    point of renewal is that a hash-tree-renewed sequence survives the ageing of an algorithm it once
    #    used — verifying a historical chain must not crash or hard-fail just because its (superseded) hash
    #    later became deprecated (the renewal POLICY, evaluate_renewal_policy, is what flags a deprecated
    #    NEWEST ATS as overdue). Only an UNKNOWN/absent algorithm — which cannot be computed at all — fails.
    algs_ok = True
    for a in flat:
        try:
            resolve_hash_alg(a.hash_alg, allow_deprecated=True)
        except HashAlgError as exc:
            algs_ok = False
            result.checks.append(Check(f"renewal:hashalg:{_rs(a.hash_alg)}", False, str(exc)))
    if algs_ok:
        result.checks.append(Check("renewal:hashalg", True, "all ATS use a known hash algorithm"))

    # 3) covering: walk each chain; the first ATS of chain 0 covers the data, the first ATS of every
    #    later chain covers (all ATS before it) + data, and each subsequent ATS in a chain covers the
    #    prior ATS's token.
    #    L2-600-01 (deep gate 6.0.0): dieser Durchlauf war quadratisch INNERHALB der Schranke, die ihn
    #    begrenzen sollte — jeder Kettenanfang baute die Tokenliste aller vorherigen ATS neu. Die
    #    Deckung waechst nur am Ende, also wird sie inkrementell mitgefuehrt (_PraefixDeckung): gleiche
    #    Bytes, gleiche Fehlerreihenfolge, aus O(n^2) wird O(n). Gemessen am Limit 10.000: 59,5 s -> 0,04 s.
    # Die Kennungen der Kettenanfaenge sind genau die, die eine Praefix-Deckung anfragen. Der
    # isinstance-Filter steht VOR dem Mengenaufbau: eine unhashbare hash_alg (list/dict) wuerde sonst
    # hier roh werfen, statt wie bisher als EINZELNER fail-closed Cover-Check zu erscheinen.
    # _start_algs steht oben, beim Produktbudget — dieselbe Menge, einmal berechnet.
    deckung = _PraefixDeckung(data_digests, _start_algs, allow_deprecated=True)
    covering_ok = True
    for ci, chain in enumerate(sequence):
        for ai, a in enumerate(chain):
            try:
                # allow_deprecated: a historical chain's superseded hash must still recompute (see check 2);
                # an unknown/absent algorithm raises HashAlgError → this ATS fails closed (no crash).
                if not (isinstance(a.covered_digest, str) and _HEXRE.match(a.covered_digest)):
                    raise HashAlgError("covered digest is not lowercase hex")
                if ai == 0:
                    expect = deckung.deckung(a.hash_alg)
                else:
                    prior = chain[ai - 1]
                    expect = compute_digest(prior.token().encode(), a.hash_alg, allow_deprecated=True)
            except ProofBundleError as exc:  # base class (HashAlgError/RenewalError sind Subtypen):
                # faengt AUCH token()s Magnitude-Guard auf eine Riesen-.time (Deep-Gate iter9 L2) —
                # diese exportierte Flaeche ist never-raise, ein malformer ATS faellt beim Cover-Check
                covering_ok = False
                result.checks.append(Check(f"renewal:cover:c{ci}a{ai}", False,
                                           f"covered digest not verifiable: {exc}"))
                deckung.aufnehmen(a)
                continue
            if a.covered_digest != expect:
                covering_ok = False
                result.checks.append(Check(
                    f"renewal:cover:c{ci}a{ai}", False,
                    "covered digest does not recompute (a break in the sequence or tampered data)"))
            deckung.aufnehmen(a)
    if covering_ok:
        result.checks.append(Check("renewal:cover", True,
                                   "every ATS covers its prior objects; data recomputes"))

    # 3b) truncation / rollback detection (Finding 14a-c, ADR 0006 B3 OPEN item, additive): a STALE PREFIX
    #     of a legitimately-renewed sequence is itself a structurally valid (shorter) sequence — the covering
    #     check above says nothing about whether LATER renewals were dropped. Only evaluated when the caller
    #     supplies known_newest_token_digest (its own persisted last-observed state); absent -> not surfaced.
    if known_newest_token_digest is not None:
        # By its characters (deep gate 6.2.0 at 2348f0a7, L2-620-RENEWAL-ROLLBACK-EQ): `==` asked a `str`
        # subclass's reflected `__eq__` first, and a truncated sequence passed. A value that is no text is
        # present nowhere (fail-closed).
        _bekannt = _zeichen_von(known_newest_token_digest)
        _known_present = _bekannt is not None and any(anchor_proof_digest(a) == _bekannt for a in flat)
        result.checks.append(Check(
            "renewal:no_rollback", _known_present,
            "the relying party's previously-known newest ArchiveTimeStamp is still present in this "
            "sequence (no truncation/rollback)" if _known_present else
            "known_newest_token_digest is not present anywhere in this sequence — possible truncation/"
            "rollback to an older prefix (fail-closed)"))

    # 3c) every stamp (RFC 4998 section 5.3) under the relying party's stamp policy. Without one only the newest
    #     ATS is authenticated below, and the result says what was NOT checked, so that `.ok` without a policy is
    #     never the same result as `.ok` with one.
    if _politik is None:
        result.checks.append(Check(
            "renewal:older_stamps_unchecked", True,
            "NOT CHECKED: no stamp_policy supplied, so only the newest ArchiveTimeStamp is authenticated; the "
            "signatures of the older stamps, the key windows and the hash horizons were NOT checked"))
    else:
        _check_every_stamp(result, sequence, flat, _politik, data_digests)

    # 4) the newest ATS must be anchored (only the last ATS is watched, RFC 4998 operating rule). The
    #    anchor_mode is surfaced in the detail so a reader can tell a real signature from the weak
    #    structural fallback (API-safety audit: the PASS text must not conflate the two).
    newest = flat[-1]
    # WHAT THE CHECKS BELOW READ OF THE NEWEST ATS IS READ BEFORE THE CALLBACK RUNS (deep gate at 7409b123,
    # L3-620-T3-02). The caller's anchor_verifier was handed this verifier's own copy of the newest ATS, and
    # external_token_type, sig_alg and hash_alg were read from it afterwards: a callback that answered True and
    # cleared external_token_type with object.__setattr__ skipped a failing external token, and one that relabelled
    # a sha1 ATS as sha256 passed require_current_hash. The external token is judged here, before the callback,
    # against the relying party's material as it stands now; the two labels are kept in locals; and the callback
    # gets a copy of its own (`_ats_wie_gespeichert`), so nothing it writes reaches this verifier's copy.
    _ext_typ = _zeichen_von(newest.external_token_type)   # by its characters, not its own __bool__
    _ext = _verify_ats_external_token(newest, rp_trust=rp_trust) if _ext_typ else None
    _neuester_alg, _neuester_sig = newest.hash_alg, newest.sig_alg
    # The registry's verdict on the newest hash is read here too (verify lens on the cross-check fix at bc3d275f,
    # 2026-09-29): HASH_REGISTRY is module state a callback can rewrite, and a callback that replaced the sha1
    # entry with one whose status is "current" passed require_current_hash.
    newest_dep = _is_deprecated_hash(_neuester_alg)
    _spec = HASH_REGISTRY.get(_neuester_alg) if isinstance(_neuester_alg, str) else None
    newest_current = _spec is not None and _spec.status == "current"
    # Only the exact True anchors. In the "caller anchor_verifier" mode verify_anchor is the caller's
    # callback, and bool(answer) would anchor on 1, "true", "false", [0] or any object whose __bool__
    # says True (and run that __bool__). The house verifiers above return exact bools (_default_anchor
    # whenever anchor_status is a str). The answer is never rendered into the detail (rendering could run
    # caller code as well).
    answer = verify_anchor(cast(ArchiveTimeStamp, _ats_wie_gespeichert(newest)))
    anchored = answer is True
    if anchored:
        anchor_detail = f"newest ATS anchored via {anchor_mode}"
    elif type(answer) is not bool:
        anchor_detail = (f"newest ATS not anchored (mode: {anchor_mode}) — the anchor verifier answered "
                         "something other than True; only the exact True anchors")
    else:
        anchor_detail = (f"newest ATS not anchored (mode: {anchor_mode}) — supply authority_keys "
                         "for a cryptographic anchor")
    result.checks.append(Check("renewal:last_anchor", anchored, anchor_detail))

    # 4b) optional, ADDITIONAL corroboration of the newest ATS against a REAL external RFC-3161/OTS proof
    #     (Finding 14a-b, ADR 0006 B3 OPEN item, pure glue — never a replacement for the anchor modes above).
    #     Only surfaced when the newest ATS actually carries an external_token_type (fully backward
    #     compatible with every existing sequence that does not use this additive field). Judged above, before
    #     the anchor callback ran.
    if _ext is not None:
        _ext_ok = bool(_ext.get("ok"))
        if not require_external_token:
            # a legitimate non-final state (OTS pending / needs_rp_trust) is tolerated by default, mirroring
            # anchors.verify_anchors' own WARN-does-not-hard-fail discipline; require_external_token demands
            # the FULL verified state.
            _ext_ok = _ext_ok or bool(_ext.get("warn"))
        result.checks.append(Check(
            "renewal:external_token", _ext_ok,
            f"newest ATS external token ({_rs(_ext_typ)}): {_ext.get('detail', '')}"))
    elif require_external_token:
        # Fail-closed (crypto-review, 2026-07-15): external_token_type/external_token are DELIBERATELY
        # excluded from the signed ATS bytes (token()/_ats_content()), so an attacker or MITM can strip them
        # from an otherwise authority-signed ATS without breaking any other check. A caller that DEMANDS the
        # external token (require_external_token=True) must therefore get a FAILING check when it is absent —
        # otherwise the whole external-token block is silently skipped and .ok is unaffected (a no-op "require").
        result.checks.append(Check(
            "renewal:external_token", False,
            "require_external_token=True but the newest ATS carries no external_token_type — a detached "
            "RFC-3161/OTS proof is not part of the signed ATS bytes, so its absence (or MITM stripping) is "
            "only caught here; fail-closed."))

    # 5) optional post-quantum strength floor: the newest ATS's signature must carry a PQ leg (mldsa65 or
    #    hybrid), so a relying party that wants PQ protection is not satisfied by a (forgeable-after-quantum)
    #    ed25519-only anchor even while it still holds the ed25519 key for legacy validation.
    if require_pq:
        # No-Fake: require_pq means the PQ leg was actually VERIFIED, not merely labeled. The mldsa leg is
        # only cryptographically checked in authority-signature mode (_verify_ats_signature verifies the
        # hybrid/mldsa65 signature over _ats_content); in anchor_verifier / unauthenticated / no-anchor modes
        # the ATS signature is never checked, so a PQ label on newest.sig_alg proves nothing — fail closed.
        # fix-the-CLASS: a non-str sig_alg (attacker-built ATS) crashed `"mldsa" in (int or "")` with a
        # raw TypeError; normalize for the membership test, render every field through _rs.
        _sig_label = _neuester_sig if isinstance(_neuester_sig, str) else ""
        _sig_modes = ("authority signature", "stamp policy")
        pq_verified = anchored and anchor_mode == "authority signature" and "mldsa" in _sig_label
        # A stamp policy verifies the newest stamp's signature as well, whatever the anchor mode: beside
        # authority_keys or an anchor_verifier the policy check still runs (Codex review round 1 on PR 560, P2: with
        # an anchor_verifier answering True the mode was "caller anchor_verifier" and a PQ leg the policy had
        # verified did not count). So a PQ leg verified under a policy key counts in every mode. A line of its own:
        # the mutation operator F1 names the line above.
        pq_verified = pq_verified or (anchored and _politik is not None and "mldsa" in _sig_label
                                      and _policy_anchor(newest))
        if pq_verified:
            pq_detail = (f"newest ATS carries a VERIFIED PQ leg (sig_alg {_rs(_neuester_sig)}, authority "
                         "signature)")
        elif anchor_mode not in _sig_modes and _politik is None:
            pq_detail = (f"require_pq needs authority_keys or a stamp_policy to verify a PQ signature; anchor mode is "
                         f"{anchor_mode!r} (a PQ label on sig_alg alone is not verification, fail-closed)")
        else:
            pq_detail = f"newest ATS sig_alg {_rs(_neuester_sig)} has no verified PQ leg (require_pq)"
        result.checks.append(Check("renewal:pq_floor", pq_verified, pq_detail))

    # hash-strength floor: a DEPRECATED newest hash is tolerated by default (historical-chain survival) but
    # must never be hidden behind .ok — surface it as a check, and fail closed when require_current_hash.
    # require_current_hash demands a KNOWN CURRENT hash: a deprecated OR unknown newest hash fails closed
    # (an unknown hash also fails the resolvable-hash check above; here it is never mislabeled "current").
    # newest_dep and newest_current were read before the anchor callback ran (above).
    if newest_dep or require_current_hash:
        hash_ok = newest_current if require_current_hash else True
        if newest_dep:
            hash_detail = (f"newest ATS hash {_rs(_neuester_alg)} is deprecated"
                           + (" (require_current_hash, fail-closed)" if require_current_hash
                              else " — .ok reflects structure, not hash strength; call evaluate_renewal_policy "
                                   "or pass require_current_hash=True to reject"))
        elif newest_current:
            hash_detail = f"newest ATS hash {_rs(_neuester_alg)} is current"
        else:
            hash_detail = f"newest ATS hash {_rs(_neuester_alg)} is not a known current hash (require_current_hash)"
        result.checks.append(Check("renewal:current_hash", hash_ok, hash_detail))
    return result


# --- B4 renewal policy and triggers ------------------------------------------------------------

#: What the entry scan of `RenewalPolicy.from_dict` answers when every entry is text.
_KEIN_EINTRAG = object()


@dataclass(frozen=True)
class RenewalPolicy:
    """When the newest ArchiveTimeStamp must be renewed. Purely local — NEVER fetches anything.

    ``deprecated_algs`` are hash algorithms considered weak by policy (a renewal is overdue regardless of
    age when the newest ATS uses one). ``max_ats_age`` is the maximum age (in the same integer unit as an
    ATS ``time``) before the newest ATS is overdue. ``strictness`` decides the report: ``warn`` (an overdue
    renewal is a WARN) or ``fail`` (an overdue renewal is a hard FAIL). Following the RFC-4998 operating
    rule, ONLY the newest ATS is examined."""

    deprecated_algs: frozenset[str] = frozenset()
    max_ats_age: Optional[int] = None
    strictness: str = "warn"

    @classmethod
    @_ein_stand(aussen={"cls": "klasse"})
    def from_dict(cls, obj: dict) -> "RenewalPolicy":
        strictness = obj.get("strictness", "warn")
        if strictness not in ("warn", "fail"):
            raise RenewalError(f"renewal policy strictness must be 'warn' or 'fail', got {_rs(strictness)}")
        # fix-the-CLASS (Deep-Gate Produkt-Linse Runde 2): from_dict parses UNTRUSTED policy JSON. A giant
        # int strictness crashed the {!r} render (now _rs); an unhashable deprecated_algs element crashed
        # frozenset(); a non-int max_ats_age flowed to a raw comparison crash downstream. Refuse/normalize
        # them HERE (a raise-idiom constructor); keep only str hash-alg names.
        _mage = obj.get("max_ats_age")
        if _mage is not None and not (isinstance(_mage, int) and not isinstance(_mage, bool)):
            raise RenewalError(
                f"renewal policy max_ats_age must be an int or None, got {type(_mage).__name__}")
        # A PRESENT deprecated_algs OF ANOTHER TYPE IS REFUSED, never read as no deprecated algorithm (the
        # cross-check of 2026-09-29 on main 52231c95, the class of the P1 at 7409b123). `_as_list` turned 5,
        # "sha256", {}, None and True into [], and a Python set into [] as well, so `{"deprecated_algs":
        # {"sha256"}, "strictness": "fail"}` reported renewal:policy True over a sha256 ATS. from_dict is the
        # only loader of this policy and no CLI path takes it, so this is where the rule stands. The containers
        # evaluate_renewal_policy accepts (list, tuple, set, frozenset) are read through the base type's own
        # iteration (`_folge_von`). An entry that is no text is refused as well (the verify lens on this fix):
        # it was dropped, so `[b"sha256"]` or a nested `[["sha256"]]` deprecated nothing; the loader of the trust
        # policy refuses such an entry in every list of names.
        _veraltet = obj.get("deprecated_algs", [])
        _vtyp = type(_veraltet)
        if not any(issubclass(_vtyp, t) for t in (list, tuple, set, frozenset)):
            raise RenewalError(
                f"renewal policy deprecated_algs must be a list of hash algorithm names, got {type_name(_veraltet)}; "
                "a value of another type is refused, never read as no deprecated algorithm (fail-closed)")
        _eintraege = _folge_von(_veraltet)
        _fremd = next((x for x in _eintraege if not isinstance(x, str)), _KEIN_EINTRAG)
        if _fremd is not _KEIN_EINTRAG:
            raise RenewalError(
                f"renewal policy deprecated_algs holds an entry of type {type_name(_fremd)}; every entry is a hash "
                "algorithm name, and an entry of another type is refused, never read as no algorithm (fail-closed)")
        return cls(
            # each name as the plain text it holds (`_zeichen_von`): no `__hash__` of a caller's str subclass runs
            deprecated_algs=frozenset(_zeichen_von(x) for x in _eintraege),
            max_ats_age=_mage,
            strictness=strictness,
        )


@_ein_stand
@_never_raise_verdict("renewal:internal_fail_closed")
def evaluate_renewal_policy(sequence: list[list[ArchiveTimeStamp]], *, policy: RenewalPolicy,
                            now: int) -> VerificationResult:
    """Report whether the newest ArchiveTimeStamp is overdue for renewal, per ``policy`` (no network).

    Examines ONLY the newest ATS (``watch_only_last_ats``). It is overdue when its hash algorithm is in
    ``policy.deprecated_algs`` OR (``max_ats_age`` set AND ``now - newest.time > max_ats_age``). An overdue
    renewal is a WARN or a FAIL per ``policy.strictness``; a fresh, strong newest ATS is a PASS."""
    result = VerificationResult()
    # 6-lens gate L3-02: a type-confused sequence ('notlist', [123], [['x']], [[{}]], ...) reached
    # _newest(sequence).hash_alg as a raw AttributeError/TypeError, and an empty sequence raised RenewalError,
    # out of this exported never-raise surface. Fail closed with the SAME renewal:shape / renewal:nonempty
    # checks the sibling verify_sequence already carries (a shared shape contract), never an uncaught crash.
    # Read once, by what it stores (`_ketten_einmal`, deep gate 6.2.0 at 2348f0a7).
    ketten = _ketten_einmal(sequence)
    if ketten is None:
        result.checks.append(Check("renewal:shape", False,
                                   "sequence must be a list of chains (lists) of ArchiveTimeStamp"))
        return result
    sequence = ketten
    if not sequence or not sequence[-1]:
        result.checks.append(Check("renewal:nonempty", False, "sequence has no ArchiveTimeStamp"))
        return result
    # THE POLICY IS READ ONCE (verify lane on pull request 312): a `RenewalPolicy` subclass whose own
    # `max_ats_age` property answered a plain int to the type check and another value to the comparison made
    # an overdue anchor pass. Only the exact type is a policy, and each field is read once into a local.
    if type(policy) is not RenewalPolicy:
        result.checks.append(Check("renewal:policy_malformed", False,
                                   f"policy must be a RenewalPolicy, got {type_name(policy)} (fail-closed)"))
        return result
    _max_alter, _veraltet_roh, _strenge = policy.max_ats_age, policy.deprecated_algs, policy.strictness
    newest = _newest(sequence)
    # ONE RULE FOR A NUMBER, ONE READING OF A TEXT (deep gate 6.2.0 at 2348f0a7, L2-620-RENEWAL-POLICY-NOW-INTSUB
    # and -TIME-SIGNED-VS-JUDGED). The three numbers below were checked with `isinstance`, so an int subclass
    # passed and `now - newest.time` and `newest.time > now` ran its own `__sub__` and `__gt__`: a clock that
    # answered 0 made an overdue anchor fresh, where statuslist.verify_status_snapshot refuses the same
    # relying-party clock since round 12. They are plain ints now (`_plain_value.plain_int`), and the
    # strictness and the hash algorithm are compared by their characters.
    # Deep-Gate iter9 L2: eine non-int newest.time erreichte `now - newest.time` als rohen TypeError
    # aus dieser never-raise-Flaeche. Fail-closed mit typisiertem Check, gleiche Richtung wie der Shape-Guard.
    if type(newest.time) is not int:
        result.checks.append(Check("renewal:time_malformed", False,
                                   f"newest ATS time must be an int, got {type(newest.time).__name__} (fail-closed)"))
        return result
    # fix-the-CLASS (Deep-Gate iter9 Linse C): `now` is the OTHER operand of `now - newest.time` below; an
    # earlier round guarded newest.time but left the caller's `now` unchecked, so a non-int `now` still
    # crashed this never-raise surface with a raw TypeError. Same guard, same fail-closed direction.
    if type(now) is not int:
        result.checks.append(Check("renewal:now_malformed", False,
                                   f"now must be a plain int, got {type_name(now)} (fail-closed)"))
        return result
    # fix-the-CLASS (Deep-Gate Produkt-Linse Runde 2, DEFECT 1): max_ats_age is the OTHER operand of the
    # `(now - newest.time) > policy.max_ats_age` comparison below; the earlier round guarded `now` but left
    # its sibling. A non-int max_ats_age (untrusted policy JSON) crashed here with a raw TypeError.
    # deprecated_algs is the `in` operand a few lines down — guard both, same fail-closed direction.
    if _max_alter is not None and type(_max_alter) is not int:
        result.checks.append(Check("renewal:policy_malformed", False,
                                   f"policy.max_ats_age must be a plain int or None, got "
                                   f"{type_name(_max_alter)} (fail-closed)"))
        return result
    _veraltet_typ = type(_veraltet_roh)
    if not (issubclass(_veraltet_typ, (set, frozenset)) or issubclass(_veraltet_typ, (list, tuple))):
        result.checks.append(Check("renewal:policy_malformed", False,
                                   f"policy.deprecated_algs must be a set/list, got "
                                   f"{type_name(_veraltet_roh)} (fail-closed)"))
        return result
    # The deprecated algorithms through the base type's own iteration, each by its characters, and the
    # newest algorithm by its characters: no `__hash__`, `__eq__` or `__iter__` of the caller decides it.
    # An entry that is no text is refused, never dropped (the verify lens on the cross-check fix at bc3d275f):
    # `RenewalPolicy(deprecated_algs=[b"sha256"])` deprecated nothing and a sha256 ATS was within policy.
    _veraltet = {_zeichen_von(x) for x in _folge_von(_veraltet_roh)}
    if None in _veraltet:
        result.checks.append(Check("renewal:policy_malformed", False,
                                   "policy.deprecated_algs holds an entry that is no text; every entry is a hash "
                                   "algorithm name (fail-closed)"))
        return result
    _neuester_alg = _zeichen_von(newest.hash_alg)

    reasons = []
    if _neuester_alg is not None and _neuester_alg in _veraltet:
        reasons.append(f"newest ATS uses policy-deprecated hash {_rs(_neuester_alg)}")
    # Future-dated guard (No-Fake): a newest.time AFTER `now` is anomalous — the freshness/age test below
    # ((now - newest.time) > max_ats_age) goes NEGATIVE for a future time and would report it as perpetually
    # fresh, so a future date could otherwise permanently evade the renewal-due signal. Flag it as overdue.
    _ints = all(type(v) is int for v in (newest.time, now))
    if _ints and newest.time > now:
        reasons.append(f"newest ATS time {_rs(newest.time)} is in the future (now={_rs(now)}) — anomalous, not fresh")
    if _max_alter is not None and (now - newest.time) > _max_alter:
        reasons.append(f"newest ATS age {_rs(now - newest.time)} exceeds max {_rs(_max_alter)}")

    if not reasons:
        result.checks.append(Check("renewal:policy", True,
                                   f"newest ATS ({_rs(newest.hash_alg)}, age {_rs(now - newest.time)}) is within "
                                   "policy — no renewal due"))
        return result

    # By its characters (deep gate 6.2.0 at 2348f0a7): a `str` subclass that stores "fail" and whose own
    # `__eq__` claims "warn" turned a FAIL into ok=True. Anything that is not the text "warn" is FAIL.
    overdue_ok = _zeichen_von(_strenge) == "warn"  # WARN → not a hard fail; FAIL → ok=False
    label = "WARN" if overdue_ok else "FAIL"
    detail = f"renewal overdue ({label}): " + "; ".join(reasons)
    result.checks.append(Check("renewal:policy", overdue_ok, detail))
    return result
