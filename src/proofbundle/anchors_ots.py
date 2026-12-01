"""OpenTimestamps anchor (EXPERIMENTAL; the `[anchors]` extra).

Honest lifecycle (this is where OTS is easy to over-claim):

* A fresh stamp is submitted to public calendars and is **PENDING** — it commits your root but is not
  yet anchored in Bitcoin. A pending proof is a WARN, never a full-strength anchor.
* ``ots upgrade`` embeds the Bitcoin block-header path; only then is the proof **upgraded** and
  self-contained (no calendar needed to verify).
* Verifying an upgraded proof still needs the Bitcoin **block header** for the attested height — per the
  documented client path, a local (pruned) Bitcoin node. There is no documented "header file instead of
  a node" mode, and we do not claim one. If the caller supplies the block header (its Merkle root) in the
  anchor's ``frozen`` block, we verify against it offline; otherwise we report, honestly, that the proof
  is upgraded but Bitcoin verification needs a node/header — we never silently PASS it.

``proof`` is the serialized detached OTS proof; ``canonicalRoot`` is the exact bytes that were stamped.
"""
from __future__ import annotations

from typing import Optional

from ._membership import is_member   # an unhashable status is not bound, and does not raise
from .budget import int_magnitude_ok
from .canonical import _abbild_stand, _ein_stand

#: The largest serialized OTS proof this package deserializes, in bytes (deep gate Z195, finding
#: L2-Z195-OTS-WORK-AMPLIFICATION-01, P3, jury 3 of 3). Why a second bound: the package's structural
#: budget (`budget.VerificationBudget`, a separate check) bounds the base64 STRING of a proof
#: (string_len), not the work the OpenTimestamps deserializer does on it: every fork creates a
#: Timestamp holding its own copy of the message, so one append op of about 4 KB followed by forks of
#: about 26 bytes each multiplied the proof. Measured by the gate: a 732 KB proof inside every budget
#: peaked at about 137 MiB in `verify_evidence_pack` and at about 300 MB RSS in `anchor verify-pack`.
#: Sized from the proofs this repository carries, measured 2026-09-26: the largest is 1510 bytes (a
#: confirmed anchor in the conformance corpus), the upgraded `hello-world` example is 688. The cap
#: leaves more than forty times that, and bounds the fork count, and with it the copies, by the proof
#: length. Checked before any deserialization, in the one helper every reader here uses.
_MAX_OTS_PROOF_BYTES = 65_536


class OtsProofTooLarge(ValueError):
    """A proof over `_MAX_OTS_PROOF_BYTES`: refused before the deserializer does any work."""


#: The statuses `verify_opentimestamps` returns only after it READ the proof and found that it commits
#: exactly the canonical root. A caller asking "is this proof bound?" reads membership in this set, never
#: the absence of a refusal: when the cap added `over_budget`, the three callers that listed the refusals
#: instead ("unbound", "malformed", "no_lib") read a proof nobody had read as bound — a rootcommit anchor
#: whose proof commits a different digest came out binding=True, reject=False once it was padded past the
#: cap (gate on the cap, lens B, 229B-01 and its neighbours). A status added later is unbound until it is
#: listed here. `malformed` stays out although two of its returns come after the binding check: the same
#: word also means "the proof did not deserialize", and a word with two meanings is read as the worse one.
_BINDING_HELD = frozenset({"pending", "empty", "needs_rp_trust", "confirmed", "null_op",
                           "block_mismatch", "bad_header", "upgraded_unverified"})
#: Every other status `verify_opentimestamps` returns. Written out as a set of its own so a test can
#: hold the partition: each status the function can return is in exactly one of the two sets.
_BINDING_NOT_HELD = frozenset({"no_lib", "over_budget", "malformed", "unbound"})


@_ein_stand
def ots_binding_held(result) -> bool:
    """True iff `result`, a verdict of `verify_opentimestamps`, says the proof was read and commits the
    canonical root. Deny by default: an unknown status, a missing one, or a non-dict is not bound.

    The binding only, never a confirmation (`null_op` and `block_mismatch` are bound and not confirmed),
    and only for a verdict of `verify_opentimestamps` itself. A verifier that forwards these statuses
    verbatim, as `anchors_markovian` does behind its own envelope checks, is not read through this.

    The status is read with `dict.get`, not with the object's own `get`: a dict subclass that overrides
    `get` can neither raise out of here nor name a status its contents do not hold (gate run 3, 229-3-02).
    STATED LIMIT, since the fix of deep gate run 6 at fda55f98 the one of the reading at the call
    (`canonical._ein_stand`): a status of the caller's own class reaches here as a stand-in that holds nothing of
    the caller, which is no member of the statuses that say the binding held, so it is not bound and none of its
    code runs; a dict holding a key whose hash would be the caller's code is refused at the call with
    `canonical._StandUnkopierbar`, a `ProofBundleError`. Until then such a key or status raised what its own
    `__eq__` or `__hash__` raised, the line `_membership.is_member` draws. Only a caller can build such an object;
    parsed JSON cannot, and `verify_opentimestamps` returns literal dicts with string keys."""
    return isinstance(result, dict) and is_member(dict.get(result, "status"), _BINDING_HELD)


def _deserialize_detached(proof):
    """The one way this package deserializes a detached OTS proof: the length cap first, then the
    library. Raises `OtsProofTooLarge` over the cap, `ImportError` without the `[anchors]` extra, and
    whatever the library raises for a malformed proof; each caller maps these to its own verdict.

    EVERY BYTES-LIKE PROOF IS MEASURED IN BYTES, and anything else is refused before the library reads
    it (`TypeError`, which every caller maps to its malformed verdict). The first version measured only
    `bytes` and `bytearray` and had no else branch, so a `memoryview` of any length went to the library
    uncapped: measured with 70 MB on 83dca0f5, found by a lens of another model family."""
    from opentimestamps.core.serialize import BytesDeserializationContext  # noqa: PLC0415
    from opentimestamps.core.timestamp import DetachedTimestampFile  # noqa: PLC0415
    try:
        laenge = memoryview(proof).nbytes
    except TypeError:
        raise TypeError(f"an OTS proof is a bytes-like object, not {type(proof).__name__} "
                        "(refused before the library reads it)") from None
    if laenge > _MAX_OTS_PROOF_BYTES:
        raise OtsProofTooLarge(f"OTS proof is {laenge} bytes, over the {_MAX_OTS_PROOF_BYTES}-byte "
                               "cap (checked before deserializing, fail-closed)")
    return DetachedTimestampFile.deserialize(BytesDeserializationContext(proof))


def _height_writable(height) -> bool:
    """True iff ``height`` is a Bitcoin height this package can write as decimal text and look up.

    The proof sets the height (a varuint without an upper bound in the OpenTimestamps format), so the
    attacker does. A height that CPython cannot write as decimal under ``sys.get_int_max_str_digits()``
    (4300 digits by default, as low as 640 on a host that lowers it), or that is over the integer budget
    (``budget.int_magnitude_ok``), raised ValueError out of the details of ``verify_opentimestamps`` and
    the key ``str(height)`` it looks up, and it made the report of ``describe_proof`` unwritable, so
    ``anchor inspect`` ended with exit 2 (deep gate of 7.0.0, finding C700-L1-01, P1). Such a height names no block a relying
    party can supply a header for, so it is treated as a branch that cannot be confirmed: skipped, never
    written, never a key. A genuine branch next to it still confirms (WP-A1.b). Never raises."""
    if isinstance(height, bool) or not isinstance(height, int) or height < 0:
        return False
    if not int_magnitude_ok(height):
        return False
    try:
        str(height)
    except ValueError:
        return False
    return True


def _classify(timestamp):
    """Return (has_bitcoin, bitcoin_heights, has_pending) over all attestations in the proof.

    ``has_bitcoin`` counts every Bitcoin attestation; ``bitcoin_heights`` lists only the heights that
    :func:`_height_writable` accepts (C700-L1-01), so no caller writes a height that cannot be written."""
    from opentimestamps.core.notary import (  # noqa: PLC0415
        BitcoinBlockHeaderAttestation, PendingAttestation,
    )
    heights, has_bitcoin, has_pending = [], False, False
    for _msg, att in timestamp.all_attestations():
        if isinstance(att, BitcoinBlockHeaderAttestation):
            has_bitcoin = True
            if _height_writable(att.height):
                heights.append(att.height)
        elif isinstance(att, PendingAttestation):
            has_pending = True
    return (has_bitcoin, heights, has_pending)


def _unwritable_heights(timestamp) -> int:
    """How many Bitcoin attestations of the proof carry a height :func:`_height_writable` refuses."""
    from opentimestamps.core.notary import BitcoinBlockHeaderAttestation  # noqa: PLC0415
    return sum(1 for _msg, att in timestamp.all_attestations()
               if isinstance(att, BitcoinBlockHeaderAttestation) and not _height_writable(att.height))


def _bitcoin_confirmations(timestamp):
    """Yield ``(attested_msg, height, has_hash_op)`` for every ``BitcoinBlockHeaderAttestation`` in the
    proof tree — ONLY a Bitcoin attestation (a Litecoin or any other chain's attestation with a colliding
    integer height is NOT a Bitcoin confirmation) — where ``has_hash_op`` is True iff at least one
    CRYPTOGRAPHIC hash operation (``CryptOp``, e.g. ``OpSHA256``) lies on the op path from the root
    ``file_digest`` down to the attestation.

    WP-A1.c (Null-Op hardening, 2026-07-17). A genuine Bitcoin timestamp always descends through the
    block's SHA-256 merkle path, so ``has_hash_op`` is always True for it. A SELF-FABRICATED pack can plant
    a ``BitcoinBlockHeaderAttestation`` DIRECTLY on the file digest (leaf == root, zero ops) or under a
    hash-free append/prepend-only chain — then the producer freely set ``file_digest == canonicalRoot ==
    the attested block merkle root`` with NO hashing at all, which is not a timestamp. Such a branch yields
    ``has_hash_op=False`` and the caller MUST NOT treat it as a confirmation (fail-closed). ``getattr`` on
    the height is deliberately avoided (the WP-A1.b confirm loop used to read ``getattr(att, 'height')``,
    which a Litecoin attestation also carries — that colliding-height branch is closed here by the
    ``isinstance`` filter)."""
    from opentimestamps.core.notary import BitcoinBlockHeaderAttestation  # noqa: PLC0415
    from opentimestamps.core.op import CryptOp  # noqa: PLC0415
    stack = [(timestamp, False)]
    while stack:
        ts, seen_hash = stack.pop()
        for att in ts.attestations:
            if isinstance(att, BitcoinBlockHeaderAttestation):
                yield (ts.msg, att.height, seen_hash)
        for op, child in ts.ops.items():
            stack.append((child, seen_hash or isinstance(op, CryptOp)))


@_ein_stand(frozen=_abbild_stand, rp_trust=_abbild_stand)
def verify_opentimestamps(proof: bytes, canonical_root: bytes, *, frozen: dict,
                          now: Optional[int] = None, rp_trust: Optional[dict] = None) -> dict:
    """Fail-closed OTS verify. Returns {ok, detail, warn, status}. A pending proof is warn (status
    'pending'); an upgraded proof with no RELYING-PARTY block header is not-ok-but-not-warn honest report
    (status 'needs_rp_trust'); an upgraded proof verified against an RP-supplied header is ok (status
    'confirmed').

    WP-A1 (Owner-GO, trust from the relying party): the Bitcoin block header that turns an upgraded proof
    into a CONFIRMED anchor is trust material and MUST come from the relying party (``rp_trust`` — CLI
    ``--bitcoin-header`` / policy ``anchors.bitcoin_block_headers``), NEVER from the bundle's own ``frozen``
    block (which the producer controls and could backdate with a self-committed header). A frozen header is
    reported as EVIDENCE (``frozenEvidence``) but is never trusted. Without RP trust material an upgraded
    proof is honestly ``needs_rp_trust`` (ok=False), so ``--require-anchor`` is unmet → exit 3."""
    try:
        dtf = _deserialize_detached(proof)
    except ImportError:
        return {"ok": False, "warn": False, "status": "no_lib",
                "detail": "opentimestamps anchor needs proofbundle[anchors] (opentimestamps)"}
    except OtsProofTooLarge as exc:
        return {"ok": False, "warn": False, "status": "over_budget", "detail": str(exc)}
    except Exception as exc:   # any malformed proof → FAIL (fail-closed)
        return {"ok": False, "warn": False, "status": "malformed",
                "detail": f"OTS proof did not deserialize: {exc}"}
    # structural binding: the proof must commit to EXACTLY the canonical root
    if dtf.file_digest != canonical_root:
        return {"ok": False, "warn": False, "status": "unbound",
                "detail": "OTS proof does not commit to the target canonical root"}
    has_bitcoin, heights, has_pending = _classify(dtf.timestamp)
    if not has_bitcoin:
        if has_pending:
            return {"ok": False, "warn": True, "status": "pending",
                    "detail": "OTS proof is PENDING (submitted to calendars, not yet on Bitcoin) — "
                              "run `ots upgrade`; not a full anchor yet"}
        return {"ok": False, "warn": False, "status": "empty",
                "detail": "OTS proof has no Bitcoin or pending attestation"}
    # upgraded: to verify offline we need the block's Merkle root for the attested height. WP-A1: that root
    # is TRUST material — it must come from the RELYING PARTY (rp_trust.bitcoin_block_headers, i.e. their
    # own trusted/pruned Bitcoin node), NEVER from the producer-controlled `frozen` block. A frozen header
    # is surfaced as evidence only. BitcoinBlockHeaderAttestation's own check is exactly
    # `attestation_message == block_header.hashMerkleRoot`; we do that comparison directly against the
    # RP-supplied root (equivalent, and avoids reconstructing a full CBlockHeader).
    # Typ-Konfusions-Guard (Deep-Gate iter9, dieselbe Klasse wie anchors_rfc3161:78-82): eine
    # container-typisierte Eingabe, die KEIN Mapping ist, darf nie ein blankes `.get` erreichen.
    # Lens-3-Exploit war zweistufig — `frozen=[]` (Nicht-Mapping) UND `rp_trust={"bitcoin_block_headers":
    # [1,2]}` (Mapping mit Nicht-Mapping-WERT) → beide fuehrten zu rohem `AttributeError`. Fail-closed als
    # VERDIKT statt Raise: OTS gibt ueberall Verdikte zurueck, und `verify_markovian` delegiert hierher und
    # darf keine rohe Ausnahme erben (sein Vertrag ist „never raises for an ordinary bad proof").
    from collections.abc import Mapping as _Mapping  # noqa: PLC0415

    def _nutzbares_mapping(x) -> bool:
        # isinstance(x, Mapping) allein beweist `.get` NICHT: `collections.abc.Mapping.register(cls)`
        # macht isinstance True, OHNE die Mixin-Methoden zu vererben (Deep-Gate iter9 Linse 3a). Das ist
        # ueber den dokumentierten Extension-Point `register_anchor_type` erreichbar, nicht nur malizioes —
        # also auch die `.get`-Aufrufbarkeit pruefen. Der exotische Rest (ein Mapping, dessen `.get` selbst
        # wirft) bleibt eine Aussage ueber ein vom Aufrufer gebautes feindliches Objekt, ausserhalb des
        # Bedrohungsmodells. (anchors_rfc3161:78-82 traegt dasselbe Muster — Folge-Kandidat.)
        return isinstance(x, _Mapping) and callable(getattr(x, "get", None))

    if not _nutzbares_mapping(frozen):
        return {"ok": False, "warn": False, "status": "malformed",
                "detail": f"frozen must be a usable mapping, got {type(frozen).__name__} (fail-closed)"}
    if rp_trust is not None and not _nutzbares_mapping(rp_trust):
        return {"ok": False, "warn": False, "status": "malformed",
                "detail": f"rp_trust must be a usable mapping, got {type(rp_trust).__name__} (fail-closed)"}
    # ONE READING of both mappings (`canonical._abbild_von`, verify lane on pull request 312): a header map
    # whose own `get` answered a header it does not store confirmed the proof. Every read below is of the
    # plain copy; a mapping that holds a value that is no JSON value is malformed.
    from .canonical import _abbild_von  # noqa: PLC0415
    _frozen_name, _rp_name = type(frozen).__name__, type(rp_trust).__name__
    frozen = _abbild_von(frozen)
    if frozen is None:
        return {"ok": False, "warn": False, "status": "malformed",
                "detail": f"frozen ({_frozen_name}) holds a value that is no JSON value (fail-closed)"}
    if rp_trust is not None:
        rp_trust = _abbild_von(rp_trust)
        if rp_trust is None:
            return {"ok": False, "warn": False, "status": "malformed",
                    "detail": f"rp_trust ({_rp_name}) holds a value that is no JSON value (fail-closed)"}
    rp_headers = (rp_trust or {}).get("bitcoin_block_headers") or {}
    if not _nutzbares_mapping(rp_headers):
        return {"ok": False, "warn": False, "status": "malformed",
                "detail": ("rp_trust.bitcoin_block_headers must be a usable mapping height->root, got "
                           f"{type(rp_headers).__name__} (fail-closed)")}
    frozen_headers = frozen.get("bitcoinBlockHeaderMerkleRootsByHeight") or {}
    if not rp_headers:
        # no RP trust material → cannot confirm. Frozen alone is NOT trust (it could be a self-committed
        # backdated header). Honest not-ok report; --require-anchor stays unmet (exit 3).
        return {"ok": False, "warn": False, "status": "needs_rp_trust", "needs_rp_trust": True,
                "frozenEvidence": bool(frozen_headers),
                # `heights` holds only heights `_height_writable` accepted, so the plain text is safe and stays
                # byte for byte what it was (render_safe would elide a list wider than eight, C700 fix A r1)
                "detail": f"OTS proof is upgraded (Bitcoin height {heights}) but confirming "
                          "it needs a relying-party-supplied Bitcoin block header (--bitcoin-header / policy "
                          "anchors.bitcoin_block_headers). The bundle's own frozen header is producer-"
                          "controlled evidence, not trust; not claiming a pass"}
    # WP-A1.b (adversarial deep audit, 2026-07-16): a proof can carry SEVERAL Bitcoin attestations (independent
    # calendar branches, a reorg-era re-anchor, a bad/tampered branch alongside a good one). Because the
    # structural binding above pins EVERY attestation's message to the same canonical root (the walk starts
    # at `file_digest`, which must equal `canonical_root`), confirming on ANY branch whose attested block
    # matches the relying-party header is sound — the branch cannot commit an unrelated root. So we scan ALL
    # RP-covered heights and confirm as soon as one matches; a single wrong/tampered branch must NEVER
    # short-circuit and mask a genuinely confirmable one (that would be a False-REJECT / DoS).
    #
    # WP-A1.c (Null-Op hardening, 2026-07-17): a confirmable Bitcoin branch must also sit at the END of a
    # REAL op chain (>=1 cryptographic hash op below the file digest). `_bitcoin_confirmations` filters to
    # BitcoinBlockHeaderAttestation only (a Litecoin attestation with a colliding height is not a Bitcoin
    # confirmation) and reports `has_hash_op`; a branch attested DIRECTLY on the file digest (leaf==root, no
    # ops) is a self-fabricated Null-Op pack, not a timestamp, and is refused (fail-closed) even if its
    # attested value equals the relying-party header. This is defense-in-depth only: the canonical
    # `verify --require-anchor` path is unaffected — it independently binds the anchor to the receipt's
    # recomputed root, so it never trusts a self-declared canonicalRoot.
    #
    # Per-branch diagnostics are retained: if no branch confirms we surface whether a covered branch was a
    # fabricated Null-Op (null_op), present-and-wrong (block_mismatch, a tamper signal), carried bad
    # relying-party hex (bad_header), or was simply uncovered (upgraded_unverified).
    mismatch_heights: list = []
    bad_header_heights: list = []
    null_op_heights: list = []
    for att_msg, height, has_hash_op in _bitcoin_confirmations(dtf.timestamp):
        if not _height_writable(height):
            # C700-L1-01: a height that cannot be written names no block a relying party can supply a header
            # for; it is an uncovered branch, and `str(height)` below would raise for it
            continue
        merkle_root_hex = rp_headers.get(str(height))
        if not merkle_root_hex:
            continue
        try:
            expected = bytes.fromhex(merkle_root_hex)
        except (ValueError, TypeError):
            # a malformed RP header for THIS height must not short-circuit — another branch may confirm.
            # ValueError = bad hex; TypeError = the value is not even a str (e.g. a list/int slipped into
            # rp_trust.bitcoin_block_headers[height]). The top guard proves rp_headers IS a mapping, but a
            # mapping does not prove its VALUES are hex strings — the neighbour one level down (iter9
            # fix-the-class: guarding the container is not guarding its leaves).
            bad_header_heights.append(height)
            continue
        if att_msg != expected:
            mismatch_heights.append(height)
            continue
        if not has_hash_op:
            # leaf==root / hash-free chain: a self-fabricated Null-Op pack, never a confirmation. Record it
            # but KEEP scanning — a genuine branch (if any) must still be able to confirm (WP-A1.b).
            null_op_heights.append(height)
            continue
        return {"ok": True, "warn": False, "status": "confirmed", "rp_trusted": True,
                # WP-A2: a Bitcoin HEIGHT is the proof's native trusted-time unit — reported
                # structured, never converted to a wall-clock guess (the header time is not
                # part of the supplied material).
                "trustedTime": {"source": "bitcoin_block", "height": height},
                "detail": f"OTS proof confirmed: committed in the Bitcoin block at height {height} "
                          "(merkle root supplied by the relying party)"}
    # No genuine RP-covered branch matched. Fall through with an honest, tamper-visible diagnostic; the
    # fabricated Null-Op case is the most severe (it matched but was never a real timestamp) — surface it
    # first, but keep the other per-branch signals for the relying party.
    if null_op_heights:
        return {"ok": False, "warn": False, "status": "null_op", "rp_trusted": True,
                "nullOpHeights": sorted(null_op_heights),
                "mismatchHeights": sorted(mismatch_heights),
                "badHeaderHeights": sorted(bad_header_heights),
                "detail": f"OTS proof's Bitcoin attestation(s) at height(s) {sorted(null_op_heights)} sit "
                          "directly on the canonical root with no cryptographic op chain (leaf==root) — a "
                          "self-fabricated Null-Op pack, not a real Bitcoin timestamp; not confirmed. The "
                          "relying party must bind the anchor independently (verify --require-anchor)"}
    if mismatch_heights:
        return {"ok": False, "warn": False, "status": "block_mismatch", "rp_trusted": True,
                "mismatchHeights": sorted(mismatch_heights),
                "badHeaderHeights": sorted(bad_header_heights),
                "detail": f"no OTS Bitcoin attestation matched the relying-party block merkle root: "
                          f"present-and-wrong at height(s) {sorted(mismatch_heights)}"
                          + (f", invalid relying-party hex at height(s) {sorted(bad_header_heights)}"
                             if bad_header_heights else "")}
    if bad_header_heights:
        return {"ok": False, "warn": False, "status": "bad_header", "rp_trusted": True,
                "badHeaderHeights": sorted(bad_header_heights),
                "detail": f"relying-party Bitcoin block merkle root is not valid hex for height(s) "
                          f"{sorted(bad_header_heights)}, and no other covered branch confirmed"}
    return {"ok": False, "warn": False, "status": "upgraded_unverified", "needs_rp_trust": True,
            "frozenEvidence": bool(frozen_headers),
            "detail": f"OTS proof is upgraded (Bitcoin height {heights}) but the relying "
                      "party supplied no block header for any attested height; not claiming a pass"}


# ── Calendar transparency (WP-B1) ──────────────────────────────────────────────────────────────────
# A stamp is created with the aid of MULTIPLE remote calendars — the OpenTimestamps client submits to
# three default endpoints across at least two independent operators (a/b.pool.opentimestamps.org run by
# OpenTimestamps, a.pool.eternitywall.com run by Eternity Wall), and requires at least two to reply.
# Surfacing WHICH calendars carry a proof is an embedded-but-UNVERIFIED transparency hint (a
# PendingAttestation URI is unauthenticated and offline-constructible), NOT cryptographic redundancy
# evidence: an outage or defunding of any one calendar removes none of the others' PendingAttestations,
# and verifying an UPGRADED proof needs no calendar at all. These helpers are pure transparency: they
# read a proof, never trust it, never raise.

_KNOWN_CALENDAR_OPERATORS = (
    ("opentimestamps.org", "opentimestamps"),
    ("eternitywall.com", "eternitywall"),
    ("catallaxy.com", "catallaxy"),
)


@_ein_stand
def calendar_operator(uri: str) -> str:
    """Best-effort operator label for a calendar URI. Operator redundancy (distinct OPERATORS), not URL
    count, is what tolerates an outage or a defunding — two URLs on one operator are one point of
    failure. Maps a known calendar host to its operator; an unknown host falls back to its last two
    host labels so a distinct third-party or self-hosted calendar still counts as a distinct operator.
    Never raises (a transparency helper must not break a verify path).

    BLIND SPOT (documented, not hidden — adversarial deep audit 2026-07-16): this is a bare-hostname heuristic,
    NOT a verified-independent-entity claim. The last-two-labels fallback does not know the public-suffix
    boundary, so a ccSLD host like ``cal.example.co.uk`` collapses to ``co.uk`` (and ``example.com.au`` to
    ``com.au``): two genuinely independent operators under the same ccSLD would be counted as one, and the
    label itself is a registrable-domain guess, not an attestation of who runs the calendar. It is a
    transparency hint only; for a real independence claim, pin the operators you trust. An optional
    ``tldextract`` dependency would resolve the public-suffix boundary; it is deliberately not added here,
    so this stays a heuristic."""
    if not isinstance(uri, str) or not uri:
        return "unknown"
    from urllib.parse import urlparse  # noqa: PLC0415
    host = (urlparse(uri if "://" in uri else "https://" + uri).hostname or "").lower()
    if not host:
        return "unknown"
    for needle, label in _KNOWN_CALENDAR_OPERATORS:
        if host == needle or host.endswith("." + needle):
            return label
    parts = [p for p in host.split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


@_ein_stand
def calendar_uris(proof: bytes) -> list[str]:
    """The distinct calendar URIs whose PendingAttestations carry ``proof`` (WP-B1 transparency).
    Fail-closed: without the ``[anchors]`` extra, or on a malformed proof, returns ``[]`` (never raises).
    An UPGRADED proof that no longer retains pending attestations honestly returns ``[]`` — its calendar
    dependency is already discharged, which is precisely the calendar-independence being surfaced."""
    try:
        dtf = _deserialize_detached(proof)
    except Exception:   # no [anchors] extra (ImportError), malformed, or over the cap → no calendars,
        return []       # never raise (fail-closed transparency)
    return _calendar_uris_of(dtf.timestamp)


def _calendar_uris_of(timestamp) -> list[str]:
    """``calendar_uris`` on an already deserialized timestamp, so a reader that needs the calendars AND
    something else deserializes the proof once (gate on the cap, lens A, 229A-01: `describe_proof`
    deserialized the same proof twice, both copies alive at once, and a proof just under the cap peaked at
    36.5 MiB where one deserialization peaks at 18.2 MiB). Never raises."""
    try:
        from opentimestamps.core.notary import PendingAttestation  # noqa: PLC0415
    except ImportError:
        return []
    uris: set[str] = set()
    for _msg, att in timestamp.all_attestations():
        if isinstance(att, PendingAttestation):
            uri = getattr(att, "uri", None)
            if isinstance(uri, bytes):
                try:
                    uri = uri.decode("utf-8")
                except Exception:
                    continue
            if isinstance(uri, str) and uri:
                uris.add(uri)
    return sorted(uris)


@_ein_stand
def calendar_operators(uris) -> list[str]:
    """The distinct, sorted operator labels behind a list of calendar URIs (WP-B1). ``len(...)`` is the
    OPERATOR redundancy — the number that survives an outage, unlike a raw URL count."""
    return sorted({calendar_operator(u) for u in (uris or [])})
