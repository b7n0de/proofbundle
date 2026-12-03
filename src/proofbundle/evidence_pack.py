"""B6 evidence-pack hardening for offline long-term verification (EXPERIMENTAL; ADR 0006).

Goal: a pack built from a receipt verifies OFFLINE on a second machine from bundled data — no calendar,
no network. The OTS anchor already verifies offline from a relying-party Bitcoin block header
(``anchors_ots.verify_opentimestamps``); this module adds the PACK layer around it:

* ``ots_upgraded_proof_is_self_contained`` — a proof with a Bitcoin block-header attestation is upgraded
  and self-contained (the calendar is no longer needed to verify existence-in-Bitcoin). A pending-only or
  malformed proof is not.
* ``build_evidence_pack`` — assemble the self-contained proof + the canonical root + the calendars the
  proof carries in its retained attestations (``provenCalendars``, embedded-but-UNVERIFIED transparency,
  NOT redundancy evidence: a ``PendingAttestation`` URI is unauthenticated and offline-constructible) kept
  separate from producer-DECLARED calendars (``declaredCalendars``, ``verified: false``) and, optionally, a
  COPY of the Bitcoin block headers as EVIDENCE.
* ``verify_evidence_pack`` — verify the pack with NO network I/O, delegating to the OTS verifier.

WP-A1 boundary (never crossed). The header a pack bundles is producer-controlled EVIDENCE, never trust —
a producer could bundle a self-committed, backdated header. Confirmation therefore still needs a
RELYING-PARTY header (``rp_trust.bitcoin_block_headers``). That header can be an OFFLINE trusted Bitcoin
checkpoint the relying party ships, so "needs a relying-party header" does NOT mean "needs the network".
A pack with a bundled header but no relying-party trust is honestly ``needs_rp_trust``, not a pass.

Honesty on scope. The MECHANISM here is complete and tested. Producing a pack from a REAL confirmed
receipt (submitting to public calendars, waiting for Bitcoin confirmation, ``ots upgrade``) is an
Owner-gated external anchor submission and is tracked as the OPEN end-to-end step in ADR 0006 — not
claimed here.
"""
from __future__ import annotations

import base64
from typing import Optional

from .anchors_ots import (OtsProofTooLarge, _calendar_uris_of, _classify, _deserialize_detached,
                          _unwritable_heights, calendar_operators, verify_opentimestamps)
from .budget import render_safe
from .canonical import _abbild_stand, _ein_stand, _plain_for_jcs
from ._wire_b64 import decode_b64

__all__ = [
    "ots_upgraded_proof_is_self_contained",
    "build_evidence_pack",
    "verify_evidence_pack",
    "describe_proof",
]


#: The members `build_evidence_pack` writes (DELTA2 N3). The verifier refuses any other member and any
#: other `type` or `packVersion`: a member nobody reads is a member a producer can put anything into.
_PACK_TYPE = "opentimestamps-evidence-pack"
_PACK_VERSION = "v0.2"
_PACK_MEMBERS = frozenset({
    "type", "packVersion", "canonicalRoot", "proof", "selfContained", "provenCalendars",
    "provenCalendarOperators", "operatorRedundancy", "bundledHeaderEvidence", "declaredCalendars",
    "declaredCalendarOperators", "declaredCalendarsVerified", "frozen"})
#: EVERY PACK VERSION A RELEASE WROTE IS ITS OWN CLOSED SET (2026-11-10). proofbundle 3.2.0 to 3.3.0
#: wrote `packVersion` v0.1 with `calendars` and `calendarRedundancy`; since 3.6.0 the builder writes
#: v0.2 and exactly `_PACK_MEMBERS`, measured on the builder's source at every tag. Judging every pack
#: against the v0.2 set alone turned a pack that a released version built, and that main verified by its
#: proof, into `malformed_pack`. A pack is judged against the set of ITS version: the old pack stays
#: readable, and a member of the other version, an unknown version or a foreign member is still refused.
#: The formats are pairs, and a pack's `packVersion` is compared with each version by equality. A dict
#: keyed by version hashed the value from outside, and only `isinstance(version, str)` stood between an
#: unhashable value and a TypeError; equality hashes nothing (the membership guard, PR 515).
_PACK_FORMATS = (
    ("v0.1", frozenset({"type", "packVersion", "canonicalRoot", "proof", "selfContained", "calendars",
                        "calendarRedundancy", "bundledHeaderEvidence", "frozen"})),
    (_PACK_VERSION, _PACK_MEMBERS),
)


def _as_dict(v):
    """adversarial re-audit r5/r6 class-fix: Config-Sub-Feld als dict, sonst {} (das ``_as_dict(x.get(k))``-Idiom ersetzte nur FALSY)."""
    return v if isinstance(v, dict) else {}


def _as_list(v):
    return v if isinstance(v, (list, tuple)) else []


@_ein_stand
def ots_upgraded_proof_is_self_contained(proof: bytes) -> bool:
    """True iff ``proof`` is an UPGRADED OTS proof (a Bitcoin block-header attestation) — self-contained,
    so verifying existence-in-Bitcoin no longer needs a calendar. A pending-only or malformed proof is
    False (fail-closed; never over-claim a pending proof as self-contained)."""
    try:
        dtf = _deserialize_detached(proof)
    except Exception:   # no [anchors] extra, malformed, or over the cap (anchors_ots._MAX_OTS_PROOF_BYTES): not self-contained
        return False
    has_bitcoin, _heights, _has_pending = _classify(dtf.timestamp)
    return has_bitcoin


@_ein_stand
def build_evidence_pack(canonical_root: bytes, proof: bytes, *,
                        declared_calendars: Optional[list[str]] = None,
                        bundled_headers: Optional[dict[str, str]] = None) -> dict:
    """Assemble an offline-verifiable evidence pack around an OTS proof.

    Calendar figures are split by FIELD PROVENANCE into two classes — but neither is cryptographic
    redundancy evidence (adversarial deep audit 2026-07-16 split proven-vs-declared; the 2026-07-17 follow-up
    corrects the residual overclaim that the proof-embedded set was "proven"/evidence). The ONLY
    cryptographic guarantees a reviewer may rely on are (a) the structural binding of the proof to the
    canonical root and (b) the Bitcoin confirmation against a RELYING-PARTY header — NOT the count of
    calendar URIs, from either class:

    * ``provenCalendars`` — the calendar URIs the proof carries in its retained PendingAttestations (read
      from ``proof``). These are embedded IN the proof bytes but UNVERIFIED: a ``PendingAttestation`` URI is
      unauthenticated and can be constructed offline by a producer (the test helper
      ``_upgraded_proof_retaining_pending`` does exactly that), so ``operatorRedundancy`` (the count of
      distinct hostname-operators behind them) is a transparency hint, NOT audit evidence. An UPGRADED proof
      that no longer retains any pending attestation honestly yields ``provenCalendars == []`` and
      ``operatorRedundancy == 0``: after upgrade the calendar dependency is discharged and which calendars
      carried the stamp is no longer recoverable FROM THE PROOF.
    * ``declaredCalendars`` — producer testimony (``declared_calendars``, the CLI ``--calendar-declared``
      flag), recorded verbatim for documentation with ``declaredCalendarsVerified: false``. It NEVER feeds
      ``operatorRedundancy`` — a producer could list any calendars it never used. The only difference from
      ``provenCalendars`` is WHERE the field comes from (proof bytes vs a CLI flag); both are unverified.

    ``bundled_headers`` (a ``height -> block merkle-root hex`` map) is copied into the pack as EVIDENCE only
    (``frozen`` block, WP-A1: never trusted by the verifier). The pack never contains a secret.

    The proof is deserialized ONCE for both figures below (the same class as 229A-01 in
    ``describe_proof``; here the two deserializations ran one after the other, doubling the work, not the
    peak).

    The proof and the bundled headers are read once (lens run 8 at fddc00f4, the sweep of finding B):
    the figures derived from the proof and the proof written into the pack are one byte string, read
    from storage (a `bytes` or `bytearray`), and the header map that decides `bundledHeaderEvidence` is
    the one copied into `frozen`."""
    from ._plain_value import plain_json  # noqa: PLC0415
    from .errors import BundleFormatError  # noqa: PLC0415
    from .signature import plain_bytes  # noqa: PLC0415
    proof_bytes = plain_bytes(proof)
    if proof_bytes is None:
        raise BundleFormatError(f"the OTS proof must be bytes or bytearray, got {type(proof).__name__}")
    proof = proof_bytes
    if bundled_headers is not None and isinstance(bundled_headers, dict):
        bundled_headers = plain_json(bundled_headers, what="bundled_headers", error=BundleFormatError)
    try:
        timestamp = _deserialize_detached(proof).timestamp
    except Exception:   # no [anchors] extra, malformed, or over the cap: no calendars, not self-contained
        timestamp = None
    # embedded in the proof bytes, but UNVERIFIED
    proven = _calendar_uris_of(timestamp) if timestamp is not None else []
    proven_operators = calendar_operators(proven)
    pack: dict = {
        "type": _PACK_TYPE,
        "packVersion": _PACK_VERSION,
        "canonicalRoot": base64.b64encode(canonical_root).decode(),
        "proof": base64.b64encode(proof).decode(),
        "selfContained": _classify(timestamp)[0] if timestamp is not None else False,
        "provenCalendars": proven,
        "provenCalendarOperators": proven_operators,
        # WP-B1: operator count = distinct hostname-operators the proof EMBEDS in its retained
        # PendingAttestations. This is an UNVERIFIED transparency figure, NOT redundancy evidence — the URIs
        # are unauthenticated and offline-constructible (see the docstring); cryptographic assurance comes
        # only from root-binding + Bitcoin confirmation. It is 0 for an upgraded proof that retains no
        # pending attestation, which is honest.
        "operatorRedundancy": len(proven_operators),
        "bundledHeaderEvidence": bool(bundled_headers),
    }
    declared = sorted(set(declared_calendars or []))
    if declared:
        # producer testimony only — recorded for documentation, flagged unverified, NEVER counted as
        # redundancy evidence (No-Fake: a producer could list calendars it never submitted to).
        pack["declaredCalendars"] = declared
        pack["declaredCalendarOperators"] = calendar_operators(declared)
        pack["declaredCalendarsVerified"] = False
    if bundled_headers:
        # producer-controlled EVIDENCE, surfaced in the frozen block; verify_opentimestamps treats it as
        # frozenEvidence and never as trust (WP-A1).
        pack["frozen"] = {"bitcoinBlockHeaderMerkleRootsByHeight": dict(bundled_headers)}
    return pack


@_ein_stand(rp_trust=_abbild_stand)
def verify_evidence_pack(pack: dict, *, rp_trust: Optional[dict] = None,
                         now: Optional[int] = None) -> dict:
    """Verify an evidence pack OFFLINE (no network I/O). Delegates to the OTS verifier with the pack's
    proof + canonical root; the pack's bundled header is passed as ``frozen`` EVIDENCE, and confirmation
    happens only against a relying-party header (``rp_trust``), which may be an offline checkpoint.

    Returns the OTS verifier's result dict ({ok, detail, warn, status, …}). Fail-closed on a malformed
    pack (missing/!b64 proof or root) and on an OVER-BUDGET pack (``status: over_budget``).

    Structural budget (deep gate wf_cfe249d0-ee8, finding L2-01, P1). This is a DIRECT-DICT surface: the
    caller hands over an already-parsed ``dict``, so the ``input_bytes`` cap that ``loads_strict`` applies
    on the str/file path is inert here — there are no bytes to measure. Without the compensating bound a
    ~13 MB ``proof`` string reached ``base64.b64decode`` below and was expanded uncapped, and the
    resulting ``MemoryError`` escaped RAW from a surface documented as fail-closed. The bound therefore
    runs BEFORE the decode, not after.

    The typed budget error is mapped to THIS surface's own failure convention — a result dict — rather
    than being re-raised. That follows the two covered members: ``anchors.receipt_canonical_root`` maps it
    to ``BundleFormatError`` and ``policy`` maps it to ``PolicyError``, each to the failure form its own
    contract documents. The finding's oracle is worded as "raises"; raising here would change the contract
    of a public surface whose every other failure is a dict, so the invariant kept is the one both
    precedents actually implement: the bound is applied before any size-proportional allocation, and the
    outcome is typed and fail-closed instead of a raw exception."""
    from ._strict_json import enforce_structural_budget  # noqa: PLC0415 - local import avoids an import cycle
    from .errors import ProofBundleError  # noqa: PLC0415
    try:
        enforce_structural_budget(pack)
    except ProofBundleError as exc:
        return {"ok": False, "warn": False, "status": "over_budget",
                "detail": f"evidence pack exceeds the verification budget (fail-closed): {exc}"}
    # ONE READING (round 12; lens run 11 named it, not measured): after the budget, the pack is read
    # into the plain copy of what it stores, and the proof and root are decoded from that copy. At
    # cd5d39f4 the budget walked the stored contents and `pack["proof"]` then read the caller's own
    # `__getitem__`, so the size the budget bounded and the proof decoded were two readings.
    try:
        pack = _plain_for_jcs(pack, ValueError)
    except ValueError as exc:
        return {"ok": False, "warn": False, "status": "malformed_pack",
                "detail": f"evidence pack is not a JSON object: {exc}"}
    if not isinstance(pack, dict):
        return {"ok": False, "warn": False, "status": "malformed_pack",
                "detail": f"evidence pack must be a JSON object, got {type(pack).__name__}"}
    # The pack's own values are written bounded (7.0.0, the first item by the owner's choice of 2026-11-22):
    # with `!r` a `type` or a `packVersion` that is an integer of 701 digits raised ValueError out of this
    # dict-returning surface under the lowest int-to-str limit.
    if pack.get("type") != _PACK_TYPE:
        return {"ok": False, "warn": False, "status": "malformed_pack",
                "detail": f"evidence pack type is {render_safe(pack.get('type'))}, not {_PACK_TYPE!r}"}
    version = pack.get("packVersion")
    erlaubt = next((mitglieder for v, mitglieder in _PACK_FORMATS if v == version), None)
    if erlaubt is None:
        return {"ok": False, "warn": False, "status": "malformed_pack",
                "detail": f"evidence pack packVersion is {render_safe(version)}, not one of "
                          f"{sorted(v for v, _m in _PACK_FORMATS)!r}"}
    fremd = sorted((k for k in pack if k not in erlaubt), key=repr)
    if fremd:
        return {"ok": False, "warn": False, "status": "malformed_pack",
                "detail": f"evidence pack {version} carries member(s) its pack format does not have: "
                          + ", ".join(repr(k) for k in fremd)}
    try:
        proof = decode_b64(pack["proof"])
        canonical_root = decode_b64(pack["canonicalRoot"])
    except (KeyError, ValueError, TypeError) as exc:
        return {"ok": False, "warn": False, "status": "malformed_pack",
                "detail": f"evidence pack is missing or has a non-base64 proof/canonicalRoot: {exc}"}
    frozen = _as_dict(pack.get("frozen"))
    return verify_opentimestamps(proof, canonical_root, frozen=frozen, now=now, rp_trust=rp_trust)


@_ein_stand
def describe_proof(proof: bytes) -> dict:
    """Lifecycle transparency for a raw OTS proof (WP-B1) — for ``proofbundle anchor inspect`` and the
    upgrade report. Returns ``{state, selfContained, bitcoinHeights, provenCalendars,
    provenCalendarOperators, operatorRedundancy}``, and ``unwritableBitcoinHeights`` only when it is not zero:
    ``bitcoinHeights`` lists the heights `anchors_ots._height_writable` accepts, and ``unwritableBitcoinHeights``
    counts the others, a height that cannot be written as decimal under the int-to-str limit and a height over the
    integer budget of 8192 bits even where it could be written (deep gate of 7.0.0, C700-L1-01). ``state`` is one of
    ``pending`` | ``upgraded`` |
    ``empty`` | ``malformed`` | ``over_budget`` | ``no_lib``. Every calendar figure here is read from the proof's own retained
    attestations — embedded IN the proof bytes but UNVERIFIED (a ``PendingAttestation`` URI is
    unauthenticated and offline-constructible), so ``operatorRedundancy`` is a transparency hint, NOT
    redundancy evidence. Read-only and fail-closed: it reports state, it never trusts the proof
    (confirmation is still the relying party's job via ``verify``/``verify_evidence_pack``)."""
    base = {"state": "malformed", "selfContained": False, "bitcoinHeights": [],
            "provenCalendars": [], "provenCalendarOperators": [], "operatorRedundancy": 0}
    try:
        dtf = _deserialize_detached(proof)
    except ImportError:
        return {**base, "state": "no_lib"}
    except OtsProofTooLarge:
        return {**base, "state": "over_budget"}
    except Exception:
        return base
    has_bitcoin, heights, has_pending = _classify(dtf.timestamp)
    cals = _calendar_uris_of(dtf.timestamp)     # the same deserialization, not a second one (229A-01)
    ops = calendar_operators(cals)
    state = "upgraded" if has_bitcoin else ("pending" if has_pending else "empty")
    out = {"state": state, "selfContained": has_bitcoin, "bitcoinHeights": sorted(heights),
           "provenCalendars": cals, "provenCalendarOperators": ops, "operatorRedundancy": len(ops)}
    # C700-L1-01: `bitcoinHeights` lists only heights that can be written; how many could not stands beside it,
    # and only when there are any, so the report of an ordinary proof keeps its members
    unwritable = _unwritable_heights(dtf.timestamp)
    if unwritable:
        out["unwritableBitcoinHeights"] = unwritable
    return out
