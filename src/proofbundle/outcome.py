"""Action Outcome Receipt predicate `action-outcome/v0.1` — hand-rolled, fail-closed validation.

The core of proofbundle 3.2.0 (EXPERIMENTAL). Third link of the receipt chain
``eval-result → decision-receipt → action-outcome``: an EXECUTOR (a policy role distinct from the
decisionMaker) signs what was actually done, bound by digest to a Decision Receipt (``decisionRef``).

Like the rest of proofbundle it does NOT depend on a runtime jsonschema library;
``schemas/action-outcome-v0.1.schema.json`` is the external/docs schema, this module is the enforced one.
Fail-closed: unknown fields, missing required fields, bad enums, non-RFC3339-``Z`` timestamps and malformed
digests are errors, never silently accepted.

No-Overclaim (§1.4): ``status == executed`` attests only WHO signed WHAT happened, never that the effect was
good, correct or desired. Role separation (executor ≠ decisionMaker) is ENFORCED at verify time when the
bound decision's maker id is supplied, not merely recommended.

Field names are lowerCamelCase (ITE-9).
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Callable

from ._statement_payload import load_statement_strict, refuse_an_unwritable_subject
from .assurance import _is_key_material
from .budget import render_safe
from .canonical import (_FEHLT, _abschnitt_von, _bytes_von, _draussen, _ein_stand, _eine_kopie, _plain_for_jcs,
                        _pruefkopie, _richtlinie_von, _stand, _zeichen_von)
from .errors import BundleFormatError, ProofBundleError
from .subject_binding import nested_closure_violations, nested_type_violations
from ._membership import is_member, require_switch
# RFC3339-Z, 64-hex and 0.1.x as the schema reads them (ECMA-262): one definition, not a copy.
from ._schema_shapes import RFC3339_Z as _RFC3339_Z, SEMVER_0_1_X as _SEMVER_0_1_X, SHA256_HEX as _SHA256_HEX
from ._schema_shapes import is_sha256_digest

ACTION_OUTCOME_PREDICATE_TYPE = "https://b7n0de.com/proofbundle/predicates/action-outcome/v0.1"
OUTCOME_SCHEMA_VERSION = "0.1.0"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
INTOTO_STATEMENT_PAYLOAD_TYPE = "application/vnd.in-toto+json"

_OUTCOME_STATUS = {"executed", "refused", "failed", "partial"}
_OUTCOME_POLICY_PURPOSE = "outcome"

_REQUIRED_ALWAYS = (
    "schemaVersion", "outcomeId", "decisionRef", "executor", "requestedActionDigest",
    "status", "performedAt",
)
_OPTIONAL = ("actualActionDigest", "responseDigest", "effectDigest", "recordedAt", "policyPurpose",
             "traceContext", "limitations", "validity",
             # Finding 16 (self-fixable part, additive): receiverRefs / sequence — see the module-level
             # note above `_OUTCOME_RECEIVER_ROLE` for what each closes and its honest, documented limit.
             "receiverRefs", "sequence",
             # relation/v0.1 (EXPERIMENTAL, 3.3.0): typed signed lineage edges — validated fail-closed
             # by relation.validate_relationships (incl. per-edge closure), not by the generic walker.
             "relationships")
_ALLOWED_TOP = set(_REQUIRED_ALWAYS) | set(_OPTIONAL)

_DIGEST_FIELDS = ("requestedActionDigest", "actualActionDigest", "responseDigest", "effectDigest")
_TIME_PATHS = ("performedAt", "recordedAt")

# Nested schema closure (Finding 04 / subject_binding.nested_closure_violations): a top-level
# additionalProperties:false does NOT, by itself, close traceContext/validity — an undeclared key inside
# one of them previously rode along silently. Verified against `outcome init`'s CLI template
# (traceContext={"traceparent": ""}) and tests/test_outcome_verify.py's validity={"audience", "nonce"}.
_NESTED_ALLOWED: dict[str, tuple[str, ...]] = {
    "traceContext": ("traceparent",),
    "validity": ("audience", "nonce"),
    # Finding 16 (additive): receiverRefs[] mirrors decision.py's evidenceRefs[] shape exactly (digest-bound
    # third-party corroboration refs); sequence is the optional run/seq gap-detection pair.
    "receiverRefs[]": ("relation", "digest", "receiverId", "receiverKeyId", "artifactDigest"),
    "sequence": ("runId", "seq"),
}

# Nested value types the schema declares and no check above reads (gate on 3562dc71, lens A, 228bcA-02,
# measured with the ECMA-reading generator: every wrong type at these three paths passed, strict or not).
# The same table-and-walker as decision._NESTED_TYPES; the other nested fields have their own checks.
_NESTED_TYPES: dict[str, "str | tuple[str, ...]"] = {
    "traceContext.traceparent": "string",
    "validity.audience": "array",
    "validity.nonce": "string",
}


def _as_dict(v):
    """adversarial re-audit r5/r6 class-fix: Config-Sub-Feld als dict, sonst {} (das ``_as_dict(x.get(k))``-Idiom ersetzte nur FALSY)."""
    return v if isinstance(v, dict) else {}


def _as_list(v):
    return v if isinstance(v, (list, tuple)) else []


class OutcomeReceiptError(ProofBundleError):
    """An Action Outcome Receipt predicate is malformed (fail-closed)."""


def _is_digest(obj: Any) -> bool:
    return is_sha256_digest(obj)   # key-closed like the schema's `sha256Digest` (228bcA-01)


@_ein_stand
def validate_outcome_predicate(predicate: Any, *, strict: bool = False) -> list[str]:
    """Return a list of fail-closed errors for an ``action-outcome/v0.1`` predicate (empty = valid).

    strict currently adds no extra required fields beyond _REQUIRED_ALWAYS (the outcome predicate is small and
    fully required by default); the flag is kept for signature parity with decision.py and future §-gates."""
    try:
        predicate = _pruefkopie(predicate)   # one reading, by what it stores (round 12)
    except ValueError as exc:
        return [f"predicate is not a JSON value: {exc}"]
    errors: list[str] = []
    if not isinstance(predicate, dict):
        return ["predicate must be a JSON object"]

    # additionalProperties:false — any unknown top-level key is fail-closed.
    for k in predicate:
        if not is_member(k, _ALLOWED_TOP):
            errors.append(f"unknown field {k!r} (additionalProperties:false)")

    for req in _REQUIRED_ALWAYS:
        if req not in predicate:
            errors.append(f"missing required field {req!r}")

    sv = predicate.get("schemaVersion")
    if "schemaVersion" in predicate and not (isinstance(sv, str) and _SEMVER_0_1_X.match(sv)):
        errors.append("schemaVersion must match 0.1.x")

    oid = predicate.get("outcomeId")
    if "outcomeId" in predicate and not (isinstance(oid, str) and oid):
        errors.append("outcomeId must be a non-empty string")

    # decisionRef binds to the Decision Receipt content root (a sha256 digest object).
    if "decisionRef" in predicate and not _is_digest(predicate.get("decisionRef")):
        errors.append("decisionRef must be a sha256 digest object (content root of the bound decision)")

    ex = predicate.get("executor")
    if "executor" in predicate:
        if not isinstance(ex, dict) or not isinstance(ex.get("id"), str) or not ex.get("id"):
            errors.append("executor must be an object with a non-empty string 'id'")
        else:
            for k in ex:
                if k not in ("id", "keyId"):
                    errors.append(f"executor.{k} is not an allowed field")
            if "keyId" in ex and not isinstance(ex.get("keyId"), str):
                errors.append("executor.keyId, when present, must be a string")

    for df in _DIGEST_FIELDS:
        if df in predicate and not _is_digest(predicate.get(df)):
            errors.append(f"{df}, when present, must be a sha256 digest object")

    st = predicate.get("status")
    if "status" in predicate and not is_member(st, _OUTCOME_STATUS):
        errors.append(f"status must be one of {sorted(_OUTCOME_STATUS)}, got {render_safe(st)}")

    for tp in _TIME_PATHS:
        v = predicate.get(tp)
        if tp in predicate and not (isinstance(v, str) and _RFC3339_Z.match(v)):
            errors.append(f"{tp} must be an RFC3339 UTC 'Z' timestamp")

    # policyPurpose (optional): when present it MUST be exactly 'outcome' — a wrong purpose is a
    # confusion/misrouting signal, fail-closed: a structure finding, so the CLI exits 2 before any policy is judged.
    if "policyPurpose" in predicate and predicate.get("policyPurpose") != _OUTCOME_POLICY_PURPOSE:
        errors.append(
            f"policyPurpose must be {_OUTCOME_POLICY_PURPOSE!r} for an outcome receipt, "
            f"got {render_safe(predicate.get('policyPurpose'))}")

    lim = predicate.get("limitations")
    if "limitations" in predicate and not (isinstance(lim, list) and all(isinstance(x, str) for x in lim)):
        errors.append("limitations must be a list of strings")

    tc = predicate.get("traceContext")
    if "traceContext" in predicate and not isinstance(tc, dict):
        errors.append("traceContext must be an object")

    # receiverRefs (Finding 16, additive, optional): third-party receiver/observer corroboration of this
    # outcome, digest-bound EXACTLY like decision.py's evidenceRefs[] (`relation` + a sha256 content-root
    # `digest`); `receiverId`/`receiverKeyId` optionally identify the corroborating party (`receiverKeyId`
    # is what `receiver_trusted_by_role` checks against a Trust Pack's `outcomeReceivers` role).
    recv = predicate.get("receiverRefs")
    if isinstance(recv, list):
        for i, ref in enumerate(recv):
            if (not isinstance(ref, dict) or not isinstance(ref.get("relation"), str)
                    or not ref.get("relation") or not _is_digest(ref.get("digest"))):
                errors.append(f"receiverRefs[{i}] needs a non-empty string 'relation' and a sha256 'digest'")
                continue
            if "receiverId" in ref and not isinstance(ref.get("receiverId"), str):
                errors.append(f"receiverRefs[{i}].receiverId, when present, must be a string")
            if "receiverKeyId" in ref and not isinstance(ref.get("receiverKeyId"), str):
                errors.append(f"receiverRefs[{i}].receiverKeyId, when present, must be a string")
            if "artifactDigest" in ref and not _is_digest(ref.get("artifactDigest")):
                errors.append(f"receiverRefs[{i}].artifactDigest, when present, must be a sha256 digest")
    elif "receiverRefs" in predicate:
        errors.append("receiverRefs must be a list")

    # sequence (Finding 16, additive, optional): a monotone (runId, seq) counter an executor MAY opt into so
    # `detect_outcome_sequence_gaps` can spot a SUPPRESSED outcome later in the same run (a missing seq
    # number). Honest limit: an executor that omits `sequence` entirely (unchanged default) stays invisible
    # to gap detection — this only helps when the executor opts in.
    seqobj = predicate.get("sequence")
    if "sequence" in predicate:
        if not isinstance(seqobj, dict):
            errors.append("sequence must be an object")
        else:
            rid = seqobj.get("runId")
            if not (isinstance(rid, str) and rid):
                errors.append("sequence.runId must be a non-empty string")
            sq = seqobj.get("seq")
            if not (isinstance(sq, int) and not isinstance(sq, bool) and sq >= 0):
                errors.append("sequence.seq must be a non-negative integer")

    # validity (Finding 04): previously had NO structural check at all — a scalar validity (e.g. the bare
    # string "n-1") silently reached verify_outcome_receipt, which only guards with
    # `_val if isinstance(_val, dict) else {}` and so treated it as an absent validity object without ever
    # flagging the malformed shape.
    val = predicate.get("validity")
    if "validity" in predicate and not isinstance(val, dict):
        errors.append("validity must be an object")

    # relationships (optional, relation/v0.1 EXPERIMENTAL): typed, SIGNED lineage edges — inside the
    # predicate so the DSSE signature covers them; closure/enums/digests enforced fail-closed by the
    # relation module itself.
    if "relationships" in predicate:
        from .relation import validate_relationships
        errors.extend(f"relationships: {e}" if not e.startswith("relationships") else e
                      for e in validate_relationships(predicate.get("relationships")))

    # Nested schema closure (Finding 04): additionalProperties:false at the TOP level does not, by itself,
    # close traceContext/validity — an undeclared key inside either previously rode along silently.
    errors.extend(nested_closure_violations(predicate, _NESTED_ALLOWED))
    errors.extend(nested_type_violations(predicate, _NESTED_TYPES))

    return errors


@_ein_stand
def require_valid_outcome_predicate(predicate: Any, *, strict: bool = False) -> None:
    """Raise :class:`OutcomeReceiptError` if the predicate is invalid; return ``None`` if valid."""
    errs = validate_outcome_predicate(predicate, strict=strict)
    if errs:
        raise OutcomeReceiptError("invalid action-outcome predicate: " + "; ".join(errs))


@_ein_stand
def outcome_execution_proven(predicate: Any) -> bool | None:
    """Whether ``status == executed`` is backed by a digest of what was actually done/effected.

    Returns None when status is not 'executed' (not applicable), True when an executed outcome carries an
    ``effectDigest`` or ``actualActionDigest`` (a digest of the real effect/action), False when 'executed' is
    self-asserted with no such digest (the honesty limit — a signed claim, not proof of the effect)."""
    if not isinstance(predicate, dict) or predicate.get("status") != "executed":
        return None
    return _is_digest(predicate.get("effectDigest")) or _is_digest(predicate.get("actualActionDigest"))


# Finding 01 (2026-07 verify-layer hardening): trust_pack.py DECLARES an `outcomeExecutors` role (the
# identity an outcome's executor is meant to be checked against) but no verify_* path ever CONSUMED it —
# docs/predicates/action-outcome.md §7 lists this explicitly as open/future work. This closes that gap.
_OUTCOME_EXECUTOR_ROLE = "outcomeExecutors"


@_ein_stand
def pack_key_binds_signer(key_id: Any, trust_pack: Any, public_key: Any) -> bool:
    """True iff ``trust_pack.keys[key_id].publicKey`` decodes to exactly ``public_key`` — the 32 raw
    Ed25519 bytes the receipt was VERIFIED under. Deep gate 2026-09-05, finding L1-600-02 (P2, fail-open):
    a role check that only asks "is this keyId a member of the role" trusts a LABEL the signer wrote into
    its own predicate. A receipt signed by any key and carrying ``executor.keyId = root-0`` read as a
    trusted executor and reached ``safeForAutomation=true``, although the pack carried root-0's real
    key material next to the role. The invariant: a role from the pack applies only to the key that
    actually signed. Only an ``ed25519`` key (``alg`` absent or exactly ``"ed25519"``) binds: an outcome
    receipt carries one Ed25519 DSSE signature, and 6.2.1 key identity Fund 2 (Z309) showed that a key
    declared ``hybrid-ed25519-mldsa65`` was met by that signature over its classical half alone, a
    downgrade of the declared identity. A hybrid key or an ``mldsa65`` key therefore never binds an
    Ed25519 signature. A keyId without key material in the pack cannot be bound and is False (the pack
    contract requires every role key id in ``keys``).

    Never raises on malformed input. The key id must be a plain ``str`` and the key a plain ``bytes`` or
    ``bytearray`` object (``type()``, not ``isinstance()``, which believes an object's own ``__class__``:
    an object claiming to be ``bytes`` was read with its own ``__len__`` and ``__bytes__``, and one whose
    ``__bytes__`` returned a str raised a raw TypeError out of this function). The pack is read once, by
    what it holds (round 12): its plain copy."""
    trust_pack = _plain_pack(trust_pack)
    if trust_pack is None or type(key_id) is not str or not key_id:
        return False
    if not _is_key_material(public_key) or len(public_key) != 32:
        return False
    keys = trust_pack.get("keys")
    kv = keys.get(key_id) if isinstance(keys, dict) else None
    if not isinstance(kv, dict) or not isinstance(kv.get("publicKey"), str):
        return False
    alg = kv.get("alg", "ed25519")
    if type(alg) is not str or alg != "ed25519":
        return False
    from ._wire_b64 import decode_b64  # noqa: PLC0415
    try:
        raw = decode_b64(kv["publicKey"])
    except (ValueError, TypeError):
        return False
    return len(raw) == 32 and raw == public_key


def _plain_pack(trust_pack: Any) -> Any:
    """The trust-pack predicate as the plain copy of what it stores, or None when it is no JSON object
    (round 12). The role checks below read it once: at cd5d39f4 `roles`, `revoked` and `keys` were
    three reads of the caller's object through its own `get`, so the membership judged and the key
    material bound could come from two different packs."""
    if not issubclass(type(trust_pack), dict):
        return None
    try:
        return _plain_for_jcs(trust_pack, ValueError)
    except ValueError:
        return None


def _widerrufen(trust_pack: dict, key_id: str) -> bool:
    """True when the pack's ``revoked`` list names ``key_id``, and when the pack holds a ``revoked`` that is no
    list of key id strings, which revokes every key (fail-closed). ``trust_pack`` is the plain copy.

    THE FINDING (verify lens on the cross-check fix at bc3d275f, 2026-09-29): both role checks asked
    ``isinstance(revoked, list) and key_id in revoked``, so a ``revoked`` of another type ("kid-exec",
    ``{"kid-exec": true}``, 5, True, null) revoked nobody, and ``verify_outcome_receipt`` reported a revoked
    executor as ``executor_role_trusted`` True with ``ok`` and ``safeForAutomation`` True.
    ``trust_pack.validate_trust_pack_predicate`` refuses each of these values ("revoked must be a list of
    keyId strings"); a pack handed in directly reached the check without that validator."""
    if "revoked" not in trust_pack:
        return False
    revoked = trust_pack["revoked"]
    if not (type(revoked) is list and all(type(k) is str for k in revoked)):
        return True
    return key_id in revoked


def _attestierte_kennungen(trust_pack: dict, key_id: Any) -> "tuple[str, ...] | None":
    """The executor identifiers ``trust_pack.keys[key_id].executorIds`` names, as a tuple of plain strings.

    None when the key entry carries no ``executorIds``: the pack binds no identifier to that key, and
    ``executor.id`` stays the signer's own statement. An ``executorIds`` that is not a list of plain non-empty
    strings binds nothing (the empty tuple, fail-closed): a pack handed in directly reaches this without
    ``trust_pack.validate_trust_pack_predicate``, and a string there would answer ``in`` as a substring test.
    ``trust_pack`` is the plain copy."""
    keys = trust_pack.get("keys")
    kv = keys.get(key_id) if isinstance(keys, dict) and type(key_id) is str else None
    if not isinstance(kv, dict) or "executorIds" not in kv:
        return None
    ids = kv["executorIds"]
    if type(ids) is not list or not all(type(x) is str and x for x in ids):
        return ()
    return tuple(ids)


@_ein_stand
def executor_trusted_by_role(executor: Any, trust_pack: dict, *, public_key: Any = None) -> bool:
    """True iff ``executor.keyId`` is a member of ``trust_pack``'s ``outcomeExecutors`` role, is NOT
    revoked and — when ``public_key`` (the 32 raw Ed25519 bytes the receipt was verified under) is
    supplied — that key id's ``keys[keyId].publicKey`` IS the signing key (:func:`pack_key_binds_signer`).
    ``trust_pack`` MUST be the PREDICATE of an ALREADY-authenticated Trust Pack — the caller is
    responsible for having separately verified its own signature/threshold via
    ``trust_pack.verify_trust_pack`` (mirrors how ``policy`` elsewhere in this repo is caller-trusted local
    config that verify_* never re-verifies itself). Without ``public_key`` this is a ROLE MEMBERSHIP
    check only (a label check); ``verify_outcome_receipt`` always passes the signing key, so the role
    verdict it reports is bound to the key that signed, never to a self-declared keyId (deep gate
    2026-09-05, L1-600-02).

    N43 (security-fix 6.2.0): this function reports ROLE MEMBERSHIP, which is NOT trust. A genesis pack
    self-authenticates with no relying-party input, so membership alone must never read as trusted.
    ``verify_outcome_receipt`` reports ``executor_role_trusted`` True only when, in addition to this
    membership + key-binding, the pack is bound to a relying-party ANCHOR (``trust_pack.trust_pack_is_pinned``
    is True). A caller using this helper directly must apply the same gate.

    Fail-closed: a missing/malformed role, a missing/malformed ``executor.keyId``, a revoked key, or a
    keyId whose pack key material is absent or differs from the signing key are all False — never a
    silent pass. Never raises on malformed input. The executor and the pack are read once, into the
    plain copies of what they store (round 12)."""
    trust_pack = _plain_pack(trust_pack)
    executor = _plain_pack(executor)
    if executor is None or trust_pack is None:
        return False
    key_id = executor.get("keyId")
    # type(), not isinstance(): a key id whose __class__ says str passed, and its own __eq__ then decided
    # membership in the role's keyIds (measured: True for a key id that is not in the role).
    if type(key_id) is not str or not key_id:
        return False
    roles = trust_pack.get("roles")
    role = roles.get(_OUTCOME_EXECUTOR_ROLE) if isinstance(roles, dict) else None
    key_ids = role.get("keyIds") if isinstance(role, dict) else None
    if not isinstance(key_ids, list) or key_id not in key_ids:
        return False
    if _widerrufen(trust_pack, key_id):   # a revoked list of another type revokes every key (fail-closed)
        return False
    if public_key is not None and not pack_key_binds_signer(key_id, trust_pack, public_key):
        return False
    return True


# Finding 16 (self-fixable part of "outcome is overwhelmingly executor-self-attested"): the GENUINE gap a
# receipt cannot close from inside proofbundle alone is producing an independent receiver signature —
# whether a downstream/receiving system is willing to sign an acknowledgement is ecosystem adoption outside
# this repo's control (SOTA motivation: Notarized Agents arXiv:2606.04193, Proof of Execution
# arXiv:2607.05397). What IS self-fixable and built here: the CAPABILITY to CARRY such a receiver's
# corroboration once it exists — a `receiverRefs[]` field (digest-bound exactly like decision.py's
# `evidenceRefs[]`), an `outcomeReceivers` Trust Pack role (mirrors `outcomeExecutors`) analogous to
# `executor_trusted_by_role`, and wiring into `assurance.classify_receiver_corroboration`. VERIFYING the
# referenced receiver statement is NOT built in 6.2.0: a resolver answer does not reach
# `EvidenceLevel.INDEPENDENTLY_ATTESTED` (N47 — see `assurance.INDEPENDENTLY_ATTESTED_NOT_VERIFIED`), which
# stays honestly unreachable here, and `verify_outcome_receipt` never reports `receiver_role_trusted` True
# from a resolver answer; the verified path (statement + digest + signature) comes after the tag.
# `EvidenceLevel.EFFECT_OBSERVED` stays honestly unreachable too (see
# `assurance.EFFECT_OBSERVED_NOT_IMPLEMENTED`) — even a signed receiver receipt is a RECEIPT about the
# effect, never a live observation of the real-world effect itself.
_OUTCOME_RECEIVER_ROLE = "outcomeReceivers"

#: The expected receiver key for a pack entry that holds no usable key: plain bytes no 32-byte signer key equals,
#: so `assurance.classify_receiver_corroboration` binds nothing to it and never promotes on a bare True.
_KEIN_NUTZBARER_SCHLUESSEL = b""


@_ein_stand
def receiver_trusted_by_role(receiver_key_id: Any, trust_pack: dict) -> bool:
    """True iff ``receiver_key_id`` (a ``receiverRefs[]`` entry's ``receiverKeyId``) is a non-revoked member
    of ``trust_pack``'s ``outcomeReceivers`` role (Finding 16, mirrors :func:`executor_trusted_by_role`
    exactly). ``trust_pack`` MUST be the PREDICATE of an ALREADY-authenticated Trust Pack — same caller
    contract as ``executor_trusted_by_role``: this function checks ROLE MEMBERSHIP only, it never re-derives
    trust in the pack itself. This function returns role MEMBERSHIP (True/False) only; it is NOT the
    ``receiver_role_trusted`` verdict of :func:`verify_outcome_receipt`. N43 (security-fix 6.2.0): membership is
    not trust — a positive verdict would also require the pack to be bound to a relying-party anchor
    (``trust_pack.trust_pack_is_pinned`` is True). N47 (6.2.0): and even then ``verify_outcome_receipt`` never
    reports ``receiver_role_trusted`` True from a resolver answer — it is at most ``None``/``False`` until the
    verified receiver path (statement + digest + signature) lands after the tag.

    Fail-closed: a missing/malformed role, a missing/malformed ``receiver_key_id``, or a revoked key are all
    False — never a silent pass. Never raises on malformed input. The key id must be a plain ``str``
    (``type()``, not ``isinstance()``): one whose ``__class__`` says str had its own ``__eq__`` decide
    membership in the role. The pack is read once, by what it holds (round 12)."""
    trust_pack = _plain_pack(trust_pack)
    if type(receiver_key_id) is not str or not receiver_key_id or trust_pack is None:
        return False
    roles = trust_pack.get("roles")
    role = roles.get(_OUTCOME_RECEIVER_ROLE) if isinstance(roles, dict) else None
    key_ids = role.get("keyIds") if isinstance(role, dict) else None
    if not isinstance(key_ids, list) or receiver_key_id not in key_ids:
        return False
    if _widerrufen(trust_pack, receiver_key_id):   # a revoked list of another type revokes every key
        return False
    return True


@_ein_stand
def resolve_receiver_ref(ref: dict, *, receiver_payload: bytes | None = None,
                         artifact_bytes: bytes | None = None) -> dict:
    """Offline check of one ``receiverRefs[]`` entry against resolved evidence (no network) — Finding 16,
    mirrors ``decision.resolve_evidence_ref`` exactly (same content-root/artifact-pin contract, applied to a
    receiver/observer's corroborating statement instead of a decision's evidence).

    ``receiver_payload`` is the EXACT DSSE payload bytes of the referenced receiver/observer Statement; its
    content root is ``sha256`` over exactly these bytes (invariant under counter-signing/key rotation of
    that statement, changes only when its CONTENT changes). ``artifact_bytes`` is a fetched blob checked
    against the optional ``artifactDigest``. Returns ``{content_root_ok, artifact_ok, detail}``; a check not
    requested is ``None``. WHO signed the receiver statement (and whether that differs from the executor) is
    the caller's job via a ``receiver_attestation_resolver`` passed to ``verify_outcome_receipt`` — this
    function only resolves CONTENT, mirroring the same layering ``resolve_evidence_ref`` uses."""
    from . import anchors as _anchors_mod  # noqa: PLC0415
    out: dict[str, Any] = {"content_root_ok": None, "artifact_ok": None, "detail": ""}
    # One reading of each input, by what it holds (round 12), as in decision.resolve_evidence_ref.
    gelesen: Any
    try:
        gelesen = _pruefkopie(ref)
    except ValueError:
        gelesen = None
    ref = gelesen
    if artifact_bytes is not None and _bytes_von(artifact_bytes) is not None:
        artifact_bytes = _bytes_von(artifact_bytes)
    want = _as_dict(ref.get("digest")).get("sha256") if isinstance(ref, dict) else None
    if receiver_payload is not None:
        got = _anchors_mod.statement_content_root(receiver_payload).hex()
        out["content_root_ok"] = (got == want)
        if out["content_root_ok"] is False:
            out["detail"] = "receiver content root != receiverRefs[].digest (receiver content changed?)"
    if artifact_bytes is not None and isinstance(ref, dict) and "artifactDigest" in ref:
        got_a = hashlib.sha256(artifact_bytes).hexdigest()
        out["artifact_ok"] = (got_a == _as_dict(ref.get("artifactDigest")).get("sha256"))
        if out["artifact_ok"] is False:
            out["detail"] = (out["detail"] + "; " if out["detail"] else "") + "artifactDigest != fetched blob"
    return out


@_ein_stand
def detect_outcome_sequence_gaps(predicates) -> dict:
    """Best-effort gap detection across a set of outcome predicates that share an executor + ``sequence.runId``
    (Finding 16, additive) — a way to spot a SUPPRESSED outcome: an executor who silently omits emitting a
    failed/refused receipt in the middle of a run leaves a hole in its own opted-in ``seq`` counter.

    Groups by ``(executor.id, sequence.runId)``, collects the distinct ``seq`` values, and reports any
    missing integer between the observed min and max as a gap. Returns
    ``{(executorId, runId): {"seqs": sorted_list, "gaps": missing_ints, "complete": bool}}``.

    HONEST LIMIT (No-Overclaim, this is the documented boundary of the self-fixable part of Finding 16): gap
    detection works ONLY when the executor OPTS IN to the ``sequence`` field. An executor that omits
    ``sequence`` entirely (the unchanged default) is INVISIBLE to this check — a suppressed receipt with no
    sequence numbering leaves no trace for the outcome layer alone to detect; this closes the "detectable
    IF instrumented" gap, not the "executor chooses not to instrument" gap (an adoption question, same class
    as the receiver-signature limit above).

    Caller contract: ``predicates`` SHOULD already be crypto-verified by the caller — this is a pure
    structural scan over already-trusted predicate dicts, it performs no signature checking itself. Never
    raises: a predicate with a missing/malformed ``executor.id`` or ``sequence`` is simply skipped (not
    counted in any group), not a crash of the whole scan."""
    groups: dict[tuple[str, str], list[int]] = {}
    for p in predicates:
        if not isinstance(p, dict):
            continue
        ex = p.get("executor")
        seq = p.get("sequence")
        if not (isinstance(ex, dict) and isinstance(ex.get("id"), str) and ex.get("id")):
            continue
        if not isinstance(seq, dict):
            continue
        run_id = seq.get("runId")
        seq_no = seq.get("seq")
        if not (isinstance(run_id, str) and run_id
                and isinstance(seq_no, int) and not isinstance(seq_no, bool) and seq_no >= 0):
            continue
        key = (ex["id"], run_id)
        groups.setdefault(key, []).append(seq_no)
    out: dict = {}
    for key, seqs in groups.items():
        seqs_sorted = sorted(set(seqs))
        gaps = [n for n in range(seqs_sorted[0], seqs_sorted[-1] + 1) if n not in seqs_sorted]
        out[key] = {"seqs": seqs_sorted, "gaps": gaps, "complete": not gaps}
    return out


# ── Emit / verify (DSSE in-toto Statement) ──────────────────────────────────
def _rfc8785_bytes(obj: Any) -> bytes:
    """RFC-8785 (JCS) canonical bytes — shared ``canonical.canonicalize_statement`` primitive (ADR 0002), so
    the content root is computed from ONE definition. A missing ``[eval]`` extra surfaces as the predicate-
    local :class:`OutcomeReceiptError` (never a raw ImportError)."""
    from . import canonical  # noqa: PLC0415
    try:
        return canonical.canonicalize_statement(obj)
    except canonical.CanonicalizerUnavailable as exc:
        raise OutcomeReceiptError(
            "outcome receipts need the RFC 8785 (JCS) canonicalizer — install proofbundle[eval]") from exc
    except canonical.NOT_CANONICALIZABLE as exc:
        # Everything the shared path refuses, the canonicalizer's own refusal and the structural
        # budget's before it, leaves as this module's typed error (canonical.NOT_CANONICALIZABLE); the
        # verify path already reads it as a verdict.
        raise OutcomeReceiptError(
            f"an outcome receipt value is not RFC 8785 (JCS) canonicalizable: {exc}") from exc


def _rfc8785_available() -> bool:
    try:
        import rfc8785  # noqa: F401, PLC0415
        return True
    except Exception:
        return False


def _predicate_once(predicate):
    """The caller's predicate read ONCE from its storage (`_plain_value.plain_json`), so that the
    validator, the subject digest and the signed statement read one value (lens run 8 at fddc00f4,
    finding B, the sweep). The validator read a dict subclass through its `get` and `__getitem__`
    while the canonicaliser wrote what `dict(obj)` and `float(obj)` return; a subclass could have one
    predicate validated and another signed. A value that cannot be read this way is refused."""
    if not issubclass(type(predicate), dict):   # its own type: `isinstance` reads `__class__`
        return predicate          # the validator's own refusal names a predicate that is no object
    from ._plain_value import plain_json  # noqa: PLC0415
    return plain_json(predicate, what="the action-outcome predicate",
                      error=lambda m: OutcomeReceiptError(f"invalid action-outcome predicate: {m}"))


@_ein_stand
def build_outcome_statement(predicate: dict, *, subject_name: str | None = None,
                            subject_sha256: str | None = None) -> dict:
    """Build a STANDARD in-toto Statement v1 whose predicate is the Outcome Receipt. The subject is by DEFAULT
    a commitment to the predicate: sha256 over its RFC-8785 canonical form. A caller-supplied override is
    self-attested and NOT cross-checked (No-Overclaim, same discipline as build_decision_statement)."""
    predicate = _predicate_once(predicate)  # lens run 8, finding B: one read, checked and signed
    predicate = _eine_kopie(predicate, OutcomeReceiptError, "action-outcome predicate")   # one reading (round 12)
    errs = validate_outcome_predicate(predicate, strict=False)
    if errs:
        raise OutcomeReceiptError("invalid action-outcome predicate: " + "; ".join(errs))
    name = subject_name or f"outcome:{predicate.get('outcomeId', '')}"
    sha = subject_sha256 or hashlib.sha256(_rfc8785_bytes(predicate)).hexdigest()
    return refuse_an_unwritable_subject({
        "_type": STATEMENT_TYPE,
        "subject": [{"name": name, "digest": {"sha256": sha}}],
        "predicateType": ACTION_OUTCOME_PREDICATE_TYPE,
        "predicate": predicate,
    }, OutcomeReceiptError)


@_ein_stand(aussen={"signer": "signierer"})
def emit_outcome_receipt(predicate: dict, signer, *, subject_name: str | None = None,
                         subject_sha256: str | None = None, keyid: str | None = None,
                         strict: bool = True) -> dict:
    """Sign an Outcome Receipt as a DSSE-signed in-toto Statement. Emission is RFC-8785 canonical. Fail-closed:
    an invalid predicate raises before signing.

    ``strict`` (default True) must be a bool; anything else raises
    :class:`~proofbundle.errors.SwitchTypeError` before the predicate is validated or signed. The validator
    reads no ``strict`` today, so nothing relaxed yet; the check keeps a falsy value that is not a bool
    from relaxing it the day the validator does (``emit_decision_receipt`` shows the shape)."""
    from . import dsse  # noqa: PLC0415
    require_switch(strict, "strict")
    predicate = _predicate_once(predicate)  # lens run 8, finding B: one read, checked and signed
    predicate = _eine_kopie(predicate, OutcomeReceiptError, "action-outcome predicate")   # one reading (round 12)
    errs = validate_outcome_predicate(predicate, strict=strict)
    if errs:
        raise OutcomeReceiptError("invalid action-outcome predicate: " + "; ".join(errs))
    statement = build_outcome_statement(predicate, subject_name=subject_name, subject_sha256=subject_sha256)
    body = _rfc8785_bytes(statement)
    return dsse.sign_envelope(body, signer, payload_type=INTOTO_STATEMENT_PAYLOAD_TYPE, keyid=keyid)


def _empty_result() -> dict:
    return {
        "ok": None, "structure_ok": None, "crypto_ok": None,
        "predicate_type_ok": None, "decision_bound": None, "role_separation_ok": None,
        "execution_proven": None, "audience_ok": None, "nonce_ok": None,
        "subject_binding": None, "subject_derived_ok": None,
        # Finding 01 / Finding 03 (2026-07 verify-layer hardening, additive): executor_role_trusted is None
        # unless a trust_pack is supplied (outcomeExecutors role membership); automation/evidence_levels are
        # computed at the end of verify — none of these three change the fields above.
        "executor_role_trusted": None, "executor_key_bound": None, "automation": None, "evidence_levels": None,
        # 6.6.0 (additive): whether the trust pack's executorIds for executor.keyId name executor.id. None when
        # no trust_pack is supplied, when the key is not a bound role member, or when the pack names no
        # executorIds for that key (then executor.id is bound to nothing, and a warning says so).
        "executor_id_bound": None,
        # Finding 16 (additive): receiver_bound mirrors decision.py's evidence_bound (digest-shape only,
        # None when receiverRefs is absent/empty); receiver_role_trusted is None unless BOTH trust_pack and
        # a non-empty receiverRefs are supplied. Neither is wired into the aggregate `ok` (receiverRefs is
        # OPTIONAL supplementary evidence, not core to the outcome's own validity — see verify docstring).
        "receiver_bound": None, "receiver_role_trusted": None, "receiver_key_bound": None,
        "lineage": None, "lineage_ok": None,
        # WP-B (3.4.0): the relations trust-policy verdict on the OUTCOME path — identical gate + codes
        # as the decision path; None until a relations policy is supplied. policy_ok is the relations
        # verdict here (distinct from executor_role_trusted, which stays the trust_pack role gate).
        "policy_ok": None, "lineage_requirement_failed": None,
        "relations_policy_failed": None, "relations_policy_codes": None,
        # Section 3.4 of draft-gruszka-audit-decision-receipts-05 (finding B2, vectors F6, F7, F8): the expected
        # executor.id (step 5), the effect bytes (step 6) and the decision receipt the outcome is bound to (steps 4,
        # 5 and 7). Each is None when its input was not given.
        "executor_id_ok": None, "effect_bytes_ok": None, "bound_decision_ok": None,
        # Case 3 of Section 3.3 (finding B3, vectors F17, F54): None unless case="executed" was chosen.
        "case_ok": None,
        "warnings": [], "errors": [],
    }


def _finalize_failclosed(r: dict) -> dict:
    """Finalize a never-raise fail-closed verify result (parse/structure failure over untrusted input):
    ok=False plus a consistent automation verdict, mirroring the full-run shape. PB-2026-0717-07."""
    from .automation_verdict import automation_summary  # noqa: PLC0415
    r["ok"] = False
    r["automation"] = automation_summary(r, required_checks={
        "crypto": "crypto_ok", "structure": "structure_ok", "policy": "executor_role_trusted",
        "references": ["decision_bound", "role_separation_ok", "audience_ok", "nonce_ok",
                       "subject_derived_ok", "lineage_ok", "executor_id_ok", "effect_bytes_ok",
                       "bound_decision_ok", "case_ok"],
    })
    return r


def _gebundene_entscheidung(predicate: dict, envelope: Any, decision_key: Any, outcome_key: Any,
                            expected_maker: "str | None", now: Any) -> "tuple[bool, list[str], dict | None]":
    """Steps 4, 5 (the part against the decision) and 7 of Section 3.4 of draft-gruszka-audit-decision-receipts-05
    against the decision receipt the outcome names (finding B2, vectors F8, F64, F66).

    Step 4 binds the outcome to the decision receipt "that passed Section 3.2", so the decision is verified first,
    under ``decision_key`` and at the relying party's evaluation time ``now`` (POSIX seconds; None reads the wall
    clock once, in ``verify_decision_receipt``): strict, with a derived subject, and its whole verdict counts, ``ok``,
    so an expired decision, one with a malformed ``now`` and one any other check of that verifier refuses does not
    bind. Its decisionMaker.id MUST be ``expected_maker``, the identifier the relying party's trust policy binds to
    the decision key (step 8 of Section 3.2, an input of Section 3.1); a bound decision without that expectation is
    refused. Review 1 of the B1 to B4 series, finding 1: at e200c107 only signature, structure, predicate type and
    derived subject were read from the verdict. Step 7 compares performedAt with the decision's times only, never
    with T. This is the verdict of proofbundle's decision verifier, not the whole of Section 3.2: the rules that
    verifier does not apply (decidedAt <= T, decisionType preActionAuthorization only, non-empty reason codes, the
    narrower timestamp form of a coming revision of the draft) are not applied here either; docs/NON_CLAIMS.md
    gives measured examples.
    Returns (whether every step holds, the reasons it does not, the decision predicate read here or None).
    """
    if envelope is None or decision_key is None:
        return False, ["a bound decision needs both the decision receipt and its key (Section 3.4, fail-closed)"], None
    from . import dsse  # noqa: PLC0415
    from .budget import DEFAULT_BUDGET  # noqa: PLC0415
    from .decision import DECISION_RECEIPT_PREDICATE_TYPE, _mikrosekunden, verify_decision_receipt  # noqa: PLC0415
    urteil = verify_decision_receipt(envelope, decision_key, strict=True, require_derived_subject=True, now=now)
    if urteil.get("ok") is not True or urteil.get("subject_derived_ok") is not True:
        return False, ["the bound decision receipt does not pass decision verify under the decision key at the "
                       "evaluation time (fail-closed)"] + [f"bound decision: {render_safe(e, quote=False)}"
                                                 for e in _as_list(urteil.get("errors"))], None
    try:
        _echt, body = dsse._verify_and_load(envelope, decision_key, payload_type=INTOTO_STATEMENT_PAYLOAD_TYPE)
        statement = load_statement_strict(body, budget=DEFAULT_BUDGET)
    except (ProofBundleError, ValueError, UnicodeDecodeError):
        return False, ["the bound decision receipt could not be read a second time (fail-closed)"], None
    wurzel = hashlib.sha256(body).hexdigest()
    if (not _echt or wurzel != urteil.get("verified_payload_digest") or not isinstance(statement, dict)
            or statement.get("predicateType") != DECISION_RECEIPT_PREDICATE_TYPE
            or not isinstance(statement.get("predicate"), dict)):
        return False, ["the bound decision receipt read twice gave two answers (fail-closed)"], None
    dp = statement["predicate"]
    gruende: list[str] = []
    # step 8 of Section 3.2, through the input of Section 3.1: the decision maker the relying party expects
    if expected_maker is None:
        gruende.append("a bound decision needs the expected decisionMaker.id (Section 3.1, step 8 of Section 3.2)")
    elif _as_dict(dp.get("decisionMaker")).get("id") != expected_maker:
        gruende.append("decisionMaker.id of the bound decision is not the expected decision maker (step 8 of "
                       "Section 3.2)")
    # step 4: the content root R and the requested action
    if _as_dict(predicate.get("decisionRef")).get("sha256") != wurzel:
        gruende.append("decisionRef is not the content root of the bound decision receipt (step 4)")
    pd = _as_dict(_as_dict(dp.get("proposedAction")).get("parametersDigest")).get("sha256")
    if not (isinstance(pd, str) and _as_dict(predicate.get("requestedActionDigest")).get("sha256") == pd):
        gruende.append("requestedActionDigest is not the parametersDigest of the bound decision (step 4)")
    # step 5, the part against the decision: two keys and two identities
    if bytes(outcome_key) == bytes(decision_key):
        gruende.append("the outcome key is the decision maker's key (step 5)")
    ex_id = _as_dict(predicate.get("executor")).get("id")
    if not isinstance(ex_id, str) or ex_id == _as_dict(dp.get("decisionMaker")).get("id"):
        gruende.append("executor.id is the decision maker's id (step 5)")
    # step 7: decidedAt <= performedAt < validity.expiresAt of the decision
    getan = _mikrosekunden(predicate.get("performedAt"))
    entschieden = _mikrosekunden(dp.get("decidedAt"))
    ablauf = _mikrosekunden(_as_dict(dp.get("validity")).get("expiresAt"))
    if getan is None or entschieden is None or ablauf is None:
        gruende.append("performedAt, or decidedAt or validity.expiresAt of the bound decision, is absent or not a "
                       "timestamp of the draft's form (step 7)")
    elif not entschieden <= getan < ablauf:
        gruende.append("performedAt is not within decidedAt <= performedAt < validity.expiresAt of the bound "
                       "decision (step 7)")
    return not gruende, [g + ", fail-closed" for g in gruende], dp


def _trust_pack_predicate_digest(predicate: Any) -> "str | None":
    """N45 (security-fix 6.2.0, nachbesserung to N43): the content root ``sha256(JCS(predicate))`` of the
    trust-pack PREDICATE passed to ``verify_outcome_receipt`` — the exact value ``trust_pack_is_pinned``'s
    genesis anchor compares and ``build_trust_pack_statement`` writes as the subject digest. None when it cannot
    be canonicalised (no RFC-8785), so a binding comparison fails closed rather than guessing."""
    from .trust_pack import _rfc8785_bytes  # noqa: PLC0415
    try:
        return hashlib.sha256(_rfc8785_bytes(predicate)).hexdigest()
    except Exception:  # noqa: BLE001 — cannot canonicalise ⇒ no digest to bind against (fail-closed)
        return None


def _trust_pack_digest_eq(forwarded: Any, pred_digest: "str | None") -> bool:
    """N45: exact equality of a forwarded content digest with this predicate's digest, fail-closed. Both must be
    non-empty ``str`` (a forwarded digest of any other type, or a missing predicate digest, never matches). The
    values are PUBLIC content roots, so plain equality is the correct test; the type guards make a non-str
    forwarded value a non-match instead of a raise."""
    return (type(forwarded) is str and type(pred_digest) is str
            and forwarded != "" and forwarded == pred_digest)


def _trust_pack_envelope_binds_predicate(envelope: Any, pred_digest: "str | None", *,
                                         expected_root_keys: Any, now=None) -> bool:
    """N45 (Vertrag 3): True iff ``envelope`` is a trust-pack DSSE envelope whose threshold signature verified
    UNDER the relying-party-pinned root keys AND whose VERIFIED predicate content is exactly this predicate.
    outcome holds only the predicate and checks no signature, so the root-key anchor counts here only together
    with the envelope verified by ``verify_trust_pack``. Two independent verifies isolate the two anchors through
    ``pinned`` (each with a SINGLE anchor supplied), so a match on one anchor can never stand in for the other:

      (1) ``expected_root_keys`` only  → ``ok`` (a threshold of the pack's declared root validly signed its
          content) AND ``pinned`` (declared root ⊆ the pinned set) ⇒ a threshold of the PINNED root keys signed;
      (2) ``expected_genesis_digest=pred_digest`` only → ``ok`` AND ``pinned`` ⇒ the envelope's verified
          predicate content digest equals this predicate's (content binding to exactly what outcome uses).

    Fail-closed: a missing predicate digest, a non-dict envelope, a missing root-key pin, any non-True verdict,
    or a raise is a non-binding (False) — never a positive and never an exception out of the never-raise caller."""
    if pred_digest is None or not isinstance(envelope, dict) or expected_root_keys is None:
        return False
    try:
        from .trust_pack import verify_trust_pack  # noqa: PLC0415
        vr_identity = verify_trust_pack(envelope, expected_root_keys=expected_root_keys, now=now)
        if vr_identity.get("ok") is not True or vr_identity.get("pinned") is not True:
            return False
        vr_content = verify_trust_pack(envelope, expected_genesis_digest=pred_digest, now=now)
        return vr_content.get("ok") is True and vr_content.get("pinned") is True
    except Exception:  # noqa: BLE001 — an unverifiable envelope is simply not a binding anchor
        return False


@_ein_stand(aussen={"evidence_resolver": "rueckruf", "receiver_attestation_resolver": "rueckruf"})
def verify_outcome_receipt_or_raise(envelope: dict, public_key: bytes, *, strict: bool = False,
                                    expected_decision_ref: str | None = None,
                                    decision_maker_id: str | None = None,
                                    expected_audience: str | None = None,
                                    expected_nonce: str | None = None,
                                    require_derived_subject: bool = False,
                                    trust_pack: dict | None = None,
                                    trust_pack_expected_genesis_digest: str | None = None,
                                    trust_pack_expected_root_keys: dict | None = None,
                                    trust_pack_pinned: bool | None = None,
                                    trust_pack_envelope: dict | None = None,
                                    trust_pack_pinned_digest: str | None = None,
                                    evidence_resolver: Callable[[dict], bool] | None = None,
                                    receiver_attestation_resolver: Callable[[dict], bool] | None = None,
                                    related: dict | None = None, policy: dict | None = None,
                                    expected_executor_id: str | None = None,
                                    effect_bytes: bytes | None = None,
                                    decision_envelope: dict | None = None,
                                    decision_public_key: bytes | None = None,
                                    case: str | None = None, now: int | None = None) -> dict:
    """Explicit-exception variant of :func:`verify_outcome_receipt`: raises :class:`BundleFormatError`
    when the payload is not a well-formed in-toto Statement, instead of returning a fail-closed verdict.
    Use :func:`verify_outcome_receipt` (never-raise) for untrusted input (PB-2026-0717-07). The explicit
    signature (not ``*args``) keeps it a first-class, fuzz-soakable/parity-discoverable verify surface."""
    return verify_outcome_receipt(
        envelope, public_key, strict=strict, expected_decision_ref=expected_decision_ref,
        decision_maker_id=decision_maker_id, expected_audience=expected_audience,
        expected_nonce=expected_nonce, require_derived_subject=require_derived_subject,
        trust_pack=trust_pack, trust_pack_expected_genesis_digest=trust_pack_expected_genesis_digest,
        trust_pack_expected_root_keys=trust_pack_expected_root_keys, trust_pack_pinned=trust_pack_pinned,
        trust_pack_envelope=trust_pack_envelope, trust_pack_pinned_digest=trust_pack_pinned_digest,
        evidence_resolver=evidence_resolver,
        receiver_attestation_resolver=receiver_attestation_resolver, related=related, policy=policy,
        expected_executor_id=expected_executor_id, effect_bytes=effect_bytes,
        decision_envelope=decision_envelope, decision_public_key=decision_public_key, case=case, now=now,
        _raise_on_malformed=True)


@_ein_stand(aussen={"evidence_resolver": "rueckruf", "receiver_attestation_resolver": "rueckruf"})
def verify_outcome_receipt(envelope: dict, public_key: bytes, *, strict: bool = False,
                           expected_decision_ref: str | None = None, decision_maker_id: str | None = None,
                           expected_audience: str | None = None, expected_nonce: str | None = None,
                           require_derived_subject: bool = False, trust_pack: dict | None = None,
                           trust_pack_expected_genesis_digest: str | None = None,
                           trust_pack_expected_root_keys: dict | None = None,
                           trust_pack_pinned: bool | None = None,
                           trust_pack_envelope: dict | None = None,
                           trust_pack_pinned_digest: str | None = None,
                           evidence_resolver: Callable[[dict], bool] | None = None,
                           receiver_attestation_resolver: Callable[[dict], bool] | None = None,
                           related: dict | None = None, policy: dict | None = None,
                           expected_executor_id: str | None = None, effect_bytes: bytes | None = None,
                           decision_envelope: dict | None = None, decision_public_key: bytes | None = None,
                           case: str | None = None, now: int | None = None,
                           _raise_on_malformed: bool = False) -> dict:
    """Verify a DSSE-signed Outcome Receipt. Crypto first, then structure over the EXACT signed bytes.

    Outcome-specific fail-closed checks (each applies only after crypto passes; non-applicable = None):

    - ``decision_bound`` — when ``expected_decision_ref`` is supplied, the predicate's ``decisionRef.sha256``
      MUST equal it. Replay of an outcome against a DIFFERENT decision fails (False + error).
    - ``role_separation_ok`` — when ``decision_maker_id`` is supplied, the executor's id MUST differ from it.
      An executor witnessing their own decision fails (False + error).
    - ``execution_proven`` — status=executed with a real effect/action digest is True; self-asserted executed
      is False + a No-Overclaim warning (not a hard aggregate fail — it is an honest limit, not tampering).
    - ``executor_role_trusted`` (Finding 01, additive; N43 hardened) — when ``trust_pack`` is supplied (the
      PREDICATE of an ALREADY-authenticated Trust Pack, verified separately by the caller via
      ``trust_pack.verify_trust_pack``), the executor's ``keyId`` MUST be a non-revoked member of the pack's
      ``outcomeExecutors`` role (``outcome.executor_trusted_by_role``), bound to the signing key AND the pack
      MUST be bound to a RELYING-PARTY ANCHOR that binds the CONTENT of EXACTLY this predicate. Role membership
      is a fact about the pack; it becomes TRUST only under such an anchor — a genesis pack self-authenticates
      with no caller input, so membership alone must not read as trusted (N43, security-fix 6.2.0). N45
      (nachbesserung to N43): the anchor MUST bind this predicate's content, because outcome verifies no
      signature over the predicate. Supply ONE of:
      ``trust_pack_expected_genesis_digest`` (the content-root ``sha256(JCS(predicate))`` — content-bound);
      ``trust_pack_envelope`` together with ``trust_pack_expected_root_keys`` (the pack's DSSE envelope, verified
      here by ``verify_trust_pack`` so a threshold of the PINNED root keys signed it AND its content is exactly
      this predicate — a root-key set that only matches the declared root identity, with no verified envelope, is
      NOT accepted); or ``trust_pack_pinned=True`` together with ``trust_pack_pinned_digest`` equal to
      ``sha256(JCS(predicate))`` (a rotation needs the old root, not recomputable here, so its verdict is
      forwarded — but bound to this predicate's content; a bare ``trust_pack_pinned=True`` is NOT accepted). Fail-
      closed when a pack is supplied without a matching content-bound anchor (``executor_role_trusted`` False,
      ``TRUST_PACK_NOT_ANCHORED``); stays None (not evaluated) when ``trust_pack`` is omitted — the no-trust_pack
      path is fully backward compatible.
    - ``executor_id_bound`` (6.6.0, additive) — when the executor key is a bound member of ``outcomeExecutors``
      and the pack's entry for ``executor.keyId`` names ``executorIds``, ``executor.id`` MUST be one of them;
      otherwise ``executor_id_bound`` is False, ``executor_role_trusted`` is False (``EXECUTOR_ID_NOT_ATTESTED``).
      A key entry without ``executorIds`` binds no identifier: ``executor_id_bound`` stays None and a warning
      (``EXECUTOR_ID_NOT_BOUND``) says that ``executor.id`` is the signer's own statement.

    Read ``ok`` (or ``crypto_ok``) — never an individual ``*_ok`` alone. On a forged envelope every trust-
    derived field stays None and an error is recorded, so a consumer cannot read a claim about unsigned bytes.

    ``evidence_resolver`` (Finding 03, additive): an optional callable ``f(digest_obj) -> bool`` checking a
    digest against ACTUALLY RESOLVED content; when supplied, ``evidence_levels["effect"]`` may reach
    ``assurance.EvidenceLevel.CONTENT_RESOLVED`` instead of stopping at ``REFERENCE_WELL_FORMED``, and only
    when it answers the exact ``True``: any other answer, a truthy one included (``1``, ``"true"``,
    ``"false"``, a non-empty list, an object whose ``__bool__`` says True), does not promote. Never
    changes ``execution_proven`` (unchanged, additive) or the aggregate ``ok``.

    ``receiverRefs`` / Finding 16 (self-fixable part, additive) — third-party receiver/observer
    corroboration of this outcome, digest-bound exactly like ``evidenceRefs[]``:

    - ``receiver_bound`` — mirrors ``evidence_bound``: True iff every present ``receiverRefs[]`` entry is
      digest-shaped, ``None`` when ``receiverRefs`` is absent/empty (nothing to bind is not "bound").
    - ``evidence_levels["receiverRefs"]`` — the STRONGEST applicable entry (OR semantics: one corroborating
      receiver suffices), classified via ``assurance.classify_receiver_corroboration``, which is CAPPED at
      ``CONTENT_RESOLVED``. ``evidence_resolver`` (reused, same param) lets an entry reach ``CONTENT_RESOLVED``;
      the ``receiver_attestation_resolver`` (an optional callable ``f(digest_obj) -> bool``) does NOT promote
      beyond it in 6.2.0: ``assurance.EvidenceLevel.INDEPENDENTLY_ATTESTED`` is NOT reachable from a resolver
      answer (N47), because the library does not itself verify the referenced receiver statement (it neither
      fetches the statement for the digest nor checks a signature under the resolver-returned key). Its answer is
      still read in one fixed way (the exact ``True`` or the 32-byte signer key in a plain ``bytes`` or
      ``bytearray`` object; any other answer, a truthy one or an object that only claims to be ``bytes``
      included, runs none of its methods and nothing it does escapes this function — the same rule decides
      ``receiver_role_trusted`` and ``receiver_key_bound`` below), but even an answer that passes every gate
      confers no attestation and no trust. See ``assurance.INDEPENDENTLY_ATTESTED_NOT_VERIFIED``; the verified
      path (statement + digest + signature) comes after the tag.
      ``EvidenceLevel.EFFECT_OBSERVED`` stays honestly unreachable too (see
      ``assurance.EFFECT_OBSERVED_NOT_IMPLEMENTED``, the INHERENT half proofbundle cannot itself close).
    - ``receiver_role_trusted`` (Finding 16, additive; N45B hardened; N47 capped) — in 6.2.0 it is at most
      ``None`` or ``False``, NEVER ``True`` from a resolver answer, because the library does not itself verify
      the referenced receiver statement. ``False`` when a resolved key does NOT bind to the pack key for its
      ``receiverKeyId`` (``receiver_key_bound`` False), or when ``receiverRefs`` name no role member at all.
      ``None`` (N45B) when a member is present by LABEL only — no signer key was resolved to bind it —
      because a label is not a positive trust statement without the key that carries it (``RECEIVER_ROLE_NOT_BOUND``,
      with the by-LABEL-only warning). ``None`` also when there is nothing to evaluate (no ``trust_pack``); and
      (N47) when a resolved key WOULD bind — role membership plus a bound signer key — BOTH ``receiver_role_trusted``
      and ``receiver_key_bound`` are still ``None`` with ``RECEIVER_STATEMENT_NOT_VERIFIED``, never ``True``: the
      positive receiver verdict (statement + digest + signature verified) comes after the tag. Deliberately NOT
      wired into the aggregate ``ok`` (unlike ``executor_role_trusted``): ``receiverRefs`` is OPTIONAL
      supplementary evidence, so neither an untrusted-labeled nor a label-only receiver breaks an otherwise-valid
      outcome's own core verdict — it only affects the STRENGTH classification above.

    None of the receiverRefs/sequence additions change any field documented above them, or the aggregate
    ``ok`` — fully backward compatible with every existing caller.

    The inputs of Section 3.4 of draft-gruszka-audit-decision-receipts-05 (finding B2 of 2 November 2026, vectors F6,
    F7 and F8; additive, each None by default and then not judged):

    - ``executor_id_ok`` — ``expected_executor_id``: executor.id MUST equal it, compared by its characters (step 5).
      Supplying it next to ``public_key`` is the relying party's statement that this key may attest that id.
    - ``effect_bytes_ok`` — ``effect_bytes``: effectDigest MUST be present, whatever the status, and the SHA-256 of
      the bytes MUST equal it (step 6). The first sentence of step 6, an executed outcome without effectDigest, stays
      the ``execution_proven`` warning here.
    - ``bound_decision_ok`` — ``decision_envelope`` with ``decision_public_key``: the decision receipt MUST pass
      ``verify_decision_receipt`` under that key at the evaluation time ``now``, by its whole verdict (strict,
      derived subject, freshness included; the draft rules that verifier does not apply are named in
      docs/NON_CLAIMS.md), and its decisionMaker.id MUST be ``decision_maker_id``, the
      identifier the relying party expects (step 8 of Section 3.2; without it the binding is refused). Then
      decisionRef MUST be its content root and requestedActionDigest its parametersDigest (step 4), the two keys and
      the two identities MUST differ (step 5), and decidedAt <= performedAt < validity.expiresAt of the decision
      (step 7; the fractions are compared padded to six digits, a rule of a coming revision of the draft). One of
      the two without the other is False.
    - ``now`` — the evaluation time T of Section 3.1 in POSIX seconds, used for the bound decision only (no step of
      Section 3.4 compares the outcome with T). None reads the wall clock once; a value that is no POSIX-seconds
      integer in range fails the bound decision closed, never re-read from the wall clock.
    - ``case_ok`` — ``case="executed"``, Case 3 of Section 3.3: before its status is read, the outcome passes the
      checks of Section 3.4 this verifier applies: its structure and a subject that is the digest of its predicate
      (steps 1 to 3), ``bound_decision_ok`` (steps 4, 5 and 7), the expected executor.id supplied and equal and a
      supplied trust pack permitting the key (step 5), a non-null effectDigest on an executed outcome and supplied
      effect bytes that match it (step 6). Then the decision's verdict is ALLOW and the status executed. The draft's
      narrower field rules this verifier does not apply, such as the timestamp form of a coming revision, are not
      applied here either.

    Each is judged over authenticated bytes only; a False fails ``ok`` and blocks automation.
    """
    from . import dsse  # noqa: PLC0415
    from .budget import DEFAULT_BUDGET  # noqa: PLC0415
    r = _empty_result()
    # ONE READING OF THE TRUST PACK (round 12; lens run 11 named it read twice, not measured): the plain
    # copy of what it stores, taken once, and both role checks and the receiver key lookup below read
    # that copy. At cd5d39f4 `roles`, `revoked` and `keys` were separate reads through the caller's own
    # `get`. A supplied pack that is no JSON object is an empty pack: no role, no key, nothing trusted,
    # which is what the checks answered for it before.
    if trust_pack is not None:
        trust_pack = _plain_pack(trust_pack)
        if trust_pack is None:
            trust_pack = {}
    # N43 (security-fix 6.2.0): a Trust Pack confers TRUST on a role only when the relying party has PINNED it to
    # an anchor — membership + key-binding is a fact about the pack, trust is the relying party's act.
    # N45 (security-fix 6.2.0, nachbesserung to N43): at outcome the anchor must bind to the CONTENT of EXACTLY
    # this trust-pack predicate. outcome holds only the predicate and verifies NO signature over it, so two N43
    # paths were not content binding and are removed here:
    #   - the root-key anchor of trust_pack_is_pinned is only a DECLARED-identity match (declared root ⊆ pinned)
    #     — a naked predicate copying the public pinned root keys matched it; so expected_root_keys is NOT passed
    #     to the bare call below. It now counts only via a verified ENVELOPE (anchor B).
    #   - a bare forwarded trust_pack_pinned=True was bound to no predicate; it now counts only with the digest
    #     of the verified predicate (anchor C).
    # Three content-bound anchors, any ONE suffices:
    #   A) pinned genesis/content digest: sha256(JCS(predicate)) == trust_pack_expected_genesis_digest.
    #   B) a verified pack ENVELOPE whose threshold signature verified UNDER the pinned root keys AND whose
    #      verified content is exactly this predicate (trust_pack_envelope + trust_pack_expected_root_keys).
    #   C) a forwarded rotation verdict trust_pack_pinned=True carrying trust_pack_pinned_digest ==
    #      sha256(JCS(this predicate)) (a rotation needs the old root, not recomputable here, so it is forwarded —
    #      but bound to this predicate's content).
    # None (no anchor supplied) and False (an anchor was supplied but none matched) both leave every derived role
    # statement NOT positive (fail-closed). An empty/malformed pack is never pinned.
    _tp_pinned: bool | None = None
    if trust_pack:
        from .trust_pack import trust_pack_is_pinned  # noqa: PLC0415
        _pred_digest = _trust_pack_predicate_digest(trust_pack)
        # Anchor A — pinned genesis/content digest (content-bound). expected_root_keys intentionally omitted.
        _tp_pinned = trust_pack_is_pinned(
            trust_pack, expected_genesis_digest=trust_pack_expected_genesis_digest)
        # Anchor B — a verified envelope under the pinned root keys, content == this predicate.
        if (_tp_pinned is not True and trust_pack_envelope is not None
                and trust_pack_expected_root_keys is not None
                and _trust_pack_envelope_binds_predicate(
                    trust_pack_envelope, _pred_digest,
                    expected_root_keys=trust_pack_expected_root_keys, now=None)):
            _tp_pinned = True
        # Anchor C — a forwarded rotation verdict bound to this predicate's content digest.
        if (_tp_pinned is not True and trust_pack_pinned is True
                and _trust_pack_digest_eq(trust_pack_pinned_digest, _pred_digest)):
            _tp_pinned = True
    # ONE READING OF THE KEY AND THE POLICY (deep gate 6.2.0 at 2348f0a7, L1-620-T3-01 and L4-620-01), as in
    # decision.verify_decision_receipt: the key the signature was checked under was read again for the
    # executor key binding and the relation-signer pin, after the caller's resolvers ran, and the policy
    # was read through its own `get` and `__getitem__` at the relations gate. Both are read once here.
    schluessel = _bytes_von(public_key)
    if schluessel is None:
        schluessel = public_key
    richtlinie = _richtlinie_von(policy)
    # The inputs of Section 3.4 (finding B2) are read here once as well, by what they store: the effect bytes and the
    # decision key as plain bytes (a value that is no bytes stays None and is refused below, never "not given").
    _wirkung = _bytes_von(effect_bytes) if effect_bytes is not None else None
    _entscheider = _bytes_von(decision_public_key) if decision_public_key is not None else None
    # The expected decisionMaker.id, read once by its characters: the role separation below and the bound decision
    # (step 8 of Section 3.2) judge the same value. One that is no text is no expectation (fail-closed in both).
    _entscheider_id = _zeichen_von(decision_maker_id) if decision_maker_id is not None else None

    try:
        # PB-2026-0718-11 RE-GATE never-raise: dsse.verify_envelope / load_payload budget-check the payload
        # (_payload_bytes raises BudgetExceeded on an OVERSIZED envelope) BEFORE the parse, and loads_strict's
        # node/byte caps raise BudgetExceeded on a WIDE payload — all ProofBundleError SIBLINGS of
        # BundleFormatError. So the crypto verify + body load + budget + parse ALL live inside the never-raise
        # try and the except catches ProofBundleError, else an oversized/over-wide untrusted envelope raised a
        # raw uncaught BudgetExceeded DoS out of verify() (breaking never-raise + API/CLI parity).
        # ONE READING (round 11, class A, owner decision option A): `body` is the payload the signature was
        # checked over, read once from the plain copy of the envelope (`dsse._verify_and_load`). At fa555f13
        # verify_envelope and load_payload read the caller's envelope twice, and a dict subclass answering
        # the second read with another statement got ok=True for a statement the key never signed.
        crypto_ok, body = dsse._verify_and_load(envelope, schluessel, payload_type=INTOTO_STATEMENT_PAYLOAD_TYPE)
        r["crypto_ok"] = bool(crypto_ok)
        if not r["crypto_ok"]:
            r["errors"].append(dsse._unverified_sentence(envelope, INTOTO_STATEMENT_PAYLOAD_TYPE))
        # Finding 15b: the input_bytes budget runs before any JSON parsing work, inside the ONE Statement
        # oracle, which since deep gate Z195 (L3-Z195-01) also refuses a `_type` that is not in-toto
        # Statement v1 (mirror of decision.py). It reads the bytes the signature covers.
        # The oracle checks input_bytes too; this line keeps the site in the budget call-site registry
        # (tests/test_budget_aufrufpunkte_sind_vollstaendig_erfasst.py), which cannot see inside it.
        DEFAULT_BUDGET.check("input_bytes", len(body))
        statement = load_statement_strict(body, budget=DEFAULT_BUDGET)
    except (ProofBundleError, ValueError, UnicodeDecodeError) as exc:
        # PB-2026-0717-07 / -0718-11 never-raise: untrusted unparseable/oversized/over-wide input -> STABLE
        # fail-closed verdict, never a raw exception. The reason is preserved in errors[].
        # verify_outcome_receipt_or_raise() is the explicit exception variant.
        r["structure_ok"] = False
        r["errors"].append(f"DSSE payload is not a well-formed in-toto Statement: {exc}")
        if _raise_on_malformed:
            raise BundleFormatError(f"DSSE payload is not a well-formed in-toto Statement: {exc}") from exc
        return _finalize_failclosed(r)

    ptype = statement.get("predicateType") if isinstance(statement, dict) else None
    r["predicate_type_ok"] = ptype == ACTION_OUTCOME_PREDICATE_TYPE
    if not r["predicate_type_ok"]:
        r["errors"].append(f"predicateType is {ptype!r}, expected action-outcome/v0.1 (confusion attack?)")

    predicate = statement.get("predicate") if isinstance(statement, dict) else None
    struct_errs = validate_outcome_predicate(predicate, strict=strict)
    r["errors"].extend(struct_errs)

    # hash_binding: received bytes must BE their own RFC-8785 canonicalization (verify never re-canonicalizes).
    # PB-2026-0717-06 (Owner-GO 3.6.1): rfc8785 is a HARD core dependency; an absent canonicalizer is a broken
    # install, not a lenient mode. The security-verify path fails closed REGARDLESS of `strict` — never a
    # silent ok=true over possibly non-canonical bytes (the strict=False False Accept). Only present+equal passes.
    canonical_ok = None
    if _rfc8785_available():
        try:
            canonical_ok = _rfc8785_bytes(statement) == body
        except Exception:
            canonical_ok = False
        if canonical_ok is False:
            r["errors"].append("payload is not RFC-8785 canonical (hash_binding fail-closed)")
    else:
        r["errors"].append(
            "RFC-8785 (JCS) canonicalizer unavailable — proofbundle requires rfc8785 (core dependency); "
            "hash_binding fail-closed, cannot verify canonicality")

    canonicality_ok = canonical_ok is True  # absent (None) or non-canonical (False) never passes (fail-closed)
    r["structure_ok"] = (not struct_errs) and bool(r["predicate_type_ok"]) and canonicality_ok

    # Nachtrag 46c: the single reading of supersededByAttached, reused by the relation origin stamp below. Bound
    # here, before the block that reads the predicate: a signed statement whose predicate is no object skips that
    # block, and the relations gate below raised UnboundLocalError for it (second reading of 4be8f120, F2).
    _sw = None
    # The predicate of the bound decision, from the one reading in _gebundene_entscheidung; Case 3 reads its verdict.
    _entscheidung_p: "dict | None" = None
    if isinstance(predicate, dict) and r["crypto_ok"]:
        # decisionRef binding (replay against another decision fails).
        _dref = _as_dict(predicate.get("decisionRef")).get("sha256") if isinstance(predicate.get("decisionRef"), dict) else None
        if expected_decision_ref is not None:
            # By its characters (round 12, lens run 11 O1's siblings): at cd5d39f4 a `str` subclass's
            # own `__eq__` answered True for another decision. An expectation that is no string never
            # binds.
            _erwartet = _zeichen_von(expected_decision_ref)
            r["decision_bound"] = _erwartet is not None and _dref == _erwartet
            if not r["decision_bound"]:
                r["errors"].append(
                    "decisionRef mismatch — this outcome is bound to a DIFFERENT decision than expected "
                    "(replay across decisions?, fail-closed)")

        # role separation (executor must differ from the decision maker).
        _exid = _as_dict(predicate.get("executor")).get("id") if isinstance(predicate.get("executor"), dict) else None
        if decision_maker_id is not None:
            # By its characters, so a `str` subclass's own `__ne__` cannot declare two ids different
            # (round 12). An id that is no text cannot show two parties differ, so separation is not
            # established (fail-closed): `executor.id` is a non-empty string by the validator, so an int,
            # a bool, a float or bytes never equals it and `!=` was vacuously True (verify lens on the
            # cross-check fix at bc3d275f: decision_maker_id=12345 beside executor.id "12345" gave
            # role_separation_ok and ok True, where the sibling expectations refuse a value that is no text).
            _dm = _entscheider_id
            r["role_separation_ok"] = bool(_exid) and _dm is not None and _exid != _dm
            if not r["role_separation_ok"]:
                r["errors"].append(
                    "role separation violated — executor.id equals the decisionMaker id; whoever decides "
                    "must not witness their own execution (fail-closed)")

        # Section 3.4 of draft-gruszka-audit-decision-receipts-05 (finding B2), over authenticated bytes only.
        # Step 5 (F6): executor.id MUST equal the expected identifier, compared by its characters; an expectation
        # that is no text never matches.
        if expected_executor_id is not None:
            _erwartet = _zeichen_von(expected_executor_id)
            r["executor_id_ok"] = isinstance(_exid, str) and _erwartet is not None and _exid == _erwartet
            if not r["executor_id_ok"]:
                r["errors"].append("executor.id is not the expected executor (step 5 of Section 3.4, fail-closed)")
        # Step 6 (F7, F69): where effect bytes are supplied, effectDigest MUST be present, whatever the status, and
        # their SHA-256 MUST equal it.
        if effect_bytes is not None:
            _ed = _as_dict(predicate.get("effectDigest")).get("sha256")
            if _wirkung is None:
                r["effect_bytes_ok"] = False
                r["errors"].append("effect bytes must be bytes — the requested effect binding cannot be checked "
                                   "(fail-closed)")
            elif not (isinstance(_ed, str) and _SHA256_HEX.match(_ed)):
                r["effect_bytes_ok"] = False
                r["errors"].append("effect bytes supplied but the outcome carries no effectDigest (step 6 of "
                                   "Section 3.4, fail-closed)")
            else:
                r["effect_bytes_ok"] = hashlib.sha256(_wirkung).hexdigest() == _ed
                if not r["effect_bytes_ok"]:
                    r["errors"].append("effect bytes do not match effectDigest (step 6 of Section 3.4, fail-closed)")
        # Steps 4, 5 and 7 (F8, F64, F66) against the decision receipt the outcome is bound to.
        if decision_envelope is not None or decision_public_key is not None:
            r["bound_decision_ok"], _gruende, _entscheidung_p = _gebundene_entscheidung(
                predicate, decision_envelope, _entscheider, schluessel, _entscheider_id, now)
            r["errors"].extend(_gruende)
        # relation/v0.1 (EXPERIMENTAL, additive): evaluate the OPTIONAL relationships edges against
        # caller-attached targets (offline --with-related). Only over AUTHENTICATED bytes; NEVER feeds
        # the crypto verdict (lattice monotonicity) — a lineage FAIL surfaces via errors[] + policy.
        # Read from what the map stores, never through the caller's own `__bool__` or `__len__`, and read ONCE
        # (`relation._related_lesen`), as on the decision path: whether there are targets, the edges and
        # `supersededByAttached` are all judged over that one reading (deep gate run 5 at d388ed3d, L4-620v5-T5-SECOND-READING-01, two of
        # three jurors P1). `verify_relationship_edges` and `successor_warning` read the map twice, and a gc
        # callback of the caller that emptied it between the two hid an attached retraction while the edge to the
        # parent stayed VERIFIED, so ok came out True under a policy that refuses the full map and the empty one.
        from .relation import _kanten_urteil, _related_lesen, _related_traegt_eintraege  # noqa: PLC0415
        _related_gelesen = _related_lesen(related)
        if "relationships" in predicate or _related_traegt_eintraege(_related_gelesen):
            from . import anchors as _anchors_for_rel  # noqa: PLC0415
            try:
                _subject_hex = _anchors_for_rel.statement_content_root(body).hex()
            except Exception:
                _subject_hex = None
            r["lineage"] = _kanten_urteil(predicate.get("relationships"), _related_gelesen, subject_hex=_subject_hex)
            # Set by the engine over the one reading of the map, and only read here (and passed to the origin stamp).
            _sw = r["lineage"].get("supersededByAttached")
            if _sw:
                r["warnings"].append(f"lineage: {_sw}")
            if r["lineage"]["lineage"] == "FAIL":
                r["errors"].extend(r["lineage"]["errors"] or ["relation: lineage verification FAILED"])
            # No-Fake (6-Linsen-Audit L2): mirror of the decision path — a REQUESTED lineage FAIL is
            # visible in `ok`/`automation`, not only at the CLI exit code. FAIL->False, else None.
            r["lineage_ok"] = False if r["lineage"]["lineage"] == "FAIL" else None
            # B22 on this command too (deep gate 6.6.0 at d8881edc, iteration 1, review of the fix of finding Z4):
            # an attached target that is not a verified dict fails the requested lineage check, also where no edge
            # names it, over the same one reading `_related_gelesen`, as `verify_decision_receipt` does.
            _unbelegt = [lbl for lbl, ziel, _grund in _related_gelesen[1]
                         if not (type(ziel) is dict and ziel.get("verified") is True)]
            if _unbelegt and r["lineage"]["lineage"] != "FAIL":
                r["lineage_ok"] = False
                r["errors"].append(f"relation:target_verification_failed: {len(_unbelegt)} attached related "
                                   "target(s) did not verify under their key (fail-closed)")

        # execution proof (honesty limit, warning not hard-fail).
        r["execution_proven"] = outcome_execution_proven(predicate)
        if r["execution_proven"] is False:
            r["warnings"].append(
                "status=executed is self-asserted (no effectDigest/actualActionDigest) — a signed claim, "
                "not proof the effect occurred")

        # Finding 01: independent attestation of executor.id via the trust pack's outcomeExecutors role
        # (docs/predicates/action-outcome.md §7 "open, not yet built" — now closed additively).
        if trust_pack is not None:
            _ex = predicate.get("executor")
            _member = executor_trusted_by_role(_ex, trust_pack)
            # Deep gate 2026-09-05, L1-600-02: membership of a self-declared keyId is a LABEL. The role
            # applies only if the pack's key material for that keyId IS the key this receipt was just
            # verified under (crypto_ok above). Otherwise: not trusted, and a NAMED blocker so a consumer
            # can tell "wrong signer for this keyId" from "keyId not in the role".
            _bound = _member and pack_key_binds_signer(
                _ex.get("keyId") if isinstance(_ex, dict) else None, trust_pack, schluessel)
            # N43: membership + key-binding is a FACT about the pack; it becomes TRUST only when the relying
            # party has pinned the pack to an anchor (_tp_pinned). Unpinned → not positive (fail-closed).
            _anchored = _tp_pinned is True
            # 6.6.0: the key attests only the executor ids the pack names for it (draft-gruszka-audit-decision-
            # receipts-05 section 3.4 step 5). Before, an anchored executor key could sign under any executor.id
            # it wrote and each such outcome was trusted. A pack that names no executorIds binds no id: None.
            if _member and _bound:
                _ids = _attestierte_kennungen(trust_pack, _ex.get("keyId") if isinstance(_ex, dict) else None)
                _exid_text = _ex.get("id") if isinstance(_ex, dict) else None
                if _ids is None:
                    r["warnings"].append(
                        "EXECUTOR_ID_NOT_BOUND: the trust pack names no executorIds for executor.keyId, so "
                        "executor.id is the signer's own statement and is bound to nothing "
                        "(docs/predicates/action-outcome.md §7)")
                else:
                    r["executor_id_bound"] = type(_exid_text) is str and _exid_text in _ids
                    if not r["executor_id_bound"]:
                        r["errors"].append(
                            "EXECUTOR_ID_NOT_ATTESTED: executor.id is not among the executorIds the trust pack "
                            "names for executor.keyId — the signing key attests only those identifiers "
                            "(fail-closed)")
            r["executor_role_trusted"] = bool(_member and _bound and _anchored
                                              and r["executor_id_bound"] is not False)
            if not _member:
                r["errors"].append(
                    "executor.keyId is not a non-revoked member of the trust pack's outcomeExecutors role "
                    "(fail-closed — independent executor attestation requested via trust_pack but not met)")
            elif not _bound:
                r["executor_key_bound"] = False
                r["errors"].append(
                    "KEY_ID_NOT_BOUND_TO_SIGNER: executor.keyId is a member of outcomeExecutors, but the trust "
                    "pack's key material for that keyId is not the key this receipt verified under — a "
                    "self-declared keyId is a label, not a signer (fail-closed)")
            else:
                r["executor_key_bound"] = True
                if not _anchored:
                    r["errors"].append(
                        "TRUST_PACK_NOT_ANCHORED: executor.keyId is a bound member of outcomeExecutors, but the "
                        "trust pack is not bound to a relying-party anchor that binds THIS predicate's content "
                        "(N45) — role membership is not trust. Pass trust_pack_expected_genesis_digest "
                        "(sha256(JCS(predicate))); or trust_pack_envelope together with trust_pack_expected_root_keys "
                        "(a pack envelope whose threshold signature verifies under the pinned root keys and whose "
                        "content is this predicate); or trust_pack_pinned=True together with trust_pack_pinned_digest "
                        "equal to sha256(JCS(predicate)) from a rotation-authorized verify_trust_pack. A bare "
                        "trust_pack_pinned=True or a root-key set that only matches the declared root identity is "
                        "not accepted here (fail-closed)")

        # Finding 03 (additive): classify the same execution-proof digest(s) onto the EvidenceLevel ladder.
        # OR semantics (mirrors outcome_execution_proven: either digest satisfies the claim) — the STRONGER
        # of the two applicable fields wins. Never changes execution_proven above (unchanged, for compat).
        from . import assurance as _assurance  # noqa: PLC0415
        _exec_applicable = predicate.get("status") == "executed"
        r["evidence_levels"] = {
            "effect": _assurance.evidence_ladder_best(
                _assurance.classify_digest_evidence(predicate.get("effectDigest"), applicable=_exec_applicable,
                                                    evidence_resolver=evidence_resolver),
                _assurance.classify_digest_evidence(predicate.get("actualActionDigest"),
                                                    applicable=_exec_applicable,
                                                    evidence_resolver=evidence_resolver),
            ),
        }

        # Finding 16 (additive, self-fixable part): receiverRefs — third-party receiver/observer
        # corroboration, digest-bound exactly like decision.py's evidenceRefs[]. receiver_bound mirrors
        # evidence_bound (shape-only, None when there is nothing to bind — mirrors the vacuous-None
        # convention decision.py already documents). evidence_levels["receiverRefs"] uses OR semantics (one
        # corroborating receiver suffices) over classify_receiver_corroboration. N47: that classifier is capped
        # at CONTENT_RESOLVED — INDEPENDENTLY_ATTESTED is NOT reachable from a resolver answer (the library does
        # not verify the referenced receiver statement), honestly unreachable like EFFECT_OBSERVED
        # (assurance.INDEPENDENTLY_ATTESTED_NOT_VERIFIED, assurance.EFFECT_OBSERVED_NOT_IMPLEMENTED).
        _recv = predicate.get("receiverRefs")
        if isinstance(_recv, list) and _recv:
            r["receiver_bound"] = all(isinstance(x, dict) and _is_digest(x.get("digest")) for x in _recv)
            # Structural independence (crypto-review, 2026-07-15): pass the executor's own key id so
            # classify_receiver_corroboration can REFUSE to promote a receiver that is the executor itself
            # (self-corroboration). Distinctness is one gate inside that classifier; N47 then caps the result at
            # CONTENT_RESOLVED regardless — INDEPENDENTLY_ATTESTED is not reachable from a resolver answer at all.
            _executor = predicate.get("executor")
            _executor_key_id = _executor.get("keyId") if isinstance(_executor, dict) else None
            # L1-600-02 (receiver half): when a trust pack names key material for a receiverKeyId, the
            # label is bound to the signer the resolver reports (32-byte key) — a bare True never binds.
            # The resolver's answers are remembered per entry so receiver_role_trusted below judges the
            # same evidence the ladder did, without calling the caller's resolver twice. A key in a
            # `bytearray` is remembered as the bytes it held when it was answered, and the ladder gets those
            # bytes too (deep gate at 7409b123, L3-620-T3-03): the answer object was kept and read again
            # after the resolver's next call, which could rewrite it, so the role loop bound a receiver label
            # to a key the ladder had refused. `bytes` is key material exactly as `bytearray` is
            # (`assurance._is_key_material`), and reading a plain `bytearray` runs no code of the caller.
            _recv_answers: dict[int, Any] = {}

            def _remembering_resolver(idx: int):
                if receiver_attestation_resolver is None:
                    return None

                def _f(d):
                    with _draussen():   # the resolver is the caller's code (`canonical._draussen`)
                        res = receiver_attestation_resolver(d)
                    res = _stand(res)   # the answer as one state (verify lane V2)
                    if type(res) is bytearray:
                        res = bytes(res)
                    _recv_answers[idx] = res
                    return res
                return _f

            def _expected_key(x):
                # None only when the pack names no key for the label: no pack, no `keys`, or no entry for the
                # receiverKeyId. An entry the pack DOES hold that is no usable 32-byte key (a publicKey of
                # another type, one that does not decode, 31 bytes, an entry that is no object) and a `keys`
                # that is no object answer an expectation no signer key equals (verify lens on the cross-check
                # fix at bc3d275f): answering None read the malformed entry as "the pack names no key", and a
                # resolver's bare True then reached INDEPENDENTLY_ATTESTED, where the well-formed entry keeps
                # CONTENT_RESOLVED. The pack validator refuses each such entry.
                if trust_pack is None or not isinstance(x, dict):
                    return None
                kid = x.get("receiverKeyId")
                if type(kid) is not str:
                    return None
                keys = trust_pack.get("keys") if isinstance(trust_pack, dict) else None
                if keys is None:
                    return None
                if not isinstance(keys, dict):
                    return _KEIN_NUTZBARER_SCHLUESSEL
                if kid not in keys:
                    return None
                kv = keys[kid]
                if not isinstance(kv, dict) or not isinstance(kv.get("publicKey"), str):
                    return _KEIN_NUTZBARER_SCHLUESSEL
                from ._wire_b64 import decode_b64  # noqa: PLC0415
                try:
                    raw = decode_b64(kv["publicKey"])
                except (ValueError, TypeError):
                    return _KEIN_NUTZBARER_SCHLUESSEL
                return raw if len(raw) == 32 else _KEIN_NUTZBARER_SCHLUESSEL

            r["evidence_levels"]["receiverRefs"] = _assurance.evidence_ladder_best(*[
                _assurance.classify_receiver_corroboration(
                    x.get("digest") if isinstance(x, dict) else None,
                    evidence_resolver=evidence_resolver,
                    independent_attestation_resolver=_remembering_resolver(i),
                    executor_key_id=_executor_key_id,
                    receiver_key_id=x.get("receiverKeyId") if isinstance(x, dict) else None,
                    expected_receiver_public_key=_expected_key(x))
                for i, x in enumerate(_recv)
            ])
            # Finding 16: outcomeReceivers role membership (mirrors executor_role_trusted, but NEVER wired
            # into the aggregate `ok` below — receiverRefs is optional supplementary evidence; an untrusted-
            # labeled receiver only affects the strength classification above, not the outcome's own core
            # verdict, see the verify docstring). L1-600-02: membership of a LABEL is reported as trusted
            # only if no signer key contradicts it; when the resolver returned the signer key it must be the
            # pack's key for that receiverKeyId, and a bound entry is recorded in receiver_key_bound.
            if trust_pack is not None and _tp_pinned is not True:
                # N43: a supplied pack that the relying party has NOT pinned confers no receiver trust — the
                # role membership below is a fact, not a trust statement (fail-closed, mirrors the executor gate).
                r["receiver_role_trusted"] = False
                r["errors"].append(
                    "TRUST_PACK_NOT_ANCHORED: receiverRefs name an outcomeReceivers role, but the trust pack is "
                    "not bound to a relying-party anchor that binds THIS predicate's content (N45) — role "
                    "membership is not trust. Pass trust_pack_expected_genesis_digest (sha256(JCS(predicate))); or "
                    "trust_pack_envelope with trust_pack_expected_root_keys (a pack envelope whose threshold "
                    "signature verifies under the pinned root keys and whose content is this predicate); or "
                    "trust_pack_pinned=True with trust_pack_pinned_digest == sha256(JCS(predicate)). A bare "
                    "trust_pack_pinned=True or a declared-root-identity-only match is not accepted here "
                    "(fail-closed — receiverRefs never gates ok)")
            elif trust_pack is not None:
                # N45B (KRAXO-CLOUD-N45B, Z309) required a RESOLVED and BINDING signer key for receiver-role trust.
                # N47 (`KRAXO-CLOUD-N47-EMPFAENGER-NICHT-AUS-RESOLVER-ANTWORT-01`, Z309) narrows this further: a
                # resolver answer never makes receiver_role_trusted/receiver_key_bound True, because the library
                # does not itself verify the referenced receiver statement (no statement bytes, digest match or
                # signature check) — a byte-match of a resolver-returned key is not verification. So in 6.2.0 these
                # fields are at most None: a member whose resolved key byte-matches the pack key is None (reason:
                # statement not verified), and a member seen by LABEL only is None (reason: not bound). A resolved
                # key that does NOT bind stays False; a non-member stays False. receiverRefs never gate ok (point 3).
                _bound = False        # a member entry whose resolved signer key BINDS to the pack key
                _nonbind = False      # a member entry whose resolved signer key does NOT bind
                _label_only = False   # a member entry with NO resolved signer key (label only)
                for i, x in enumerate(_recv):
                    _kid = x.get("receiverKeyId") if isinstance(x, dict) else None
                    if not receiver_trusted_by_role(_kid, trust_pack):
                        continue
                    _ans = _recv_answers.get(i)
                    # The ladder's rule (assurance._is_key_material): an answer that only claims to be bytes
                    # is not key material here either, so bytes() never runs its __bytes__ (a str from it
                    # raised a raw TypeError out of this never-raise function) and it binds nothing.
                    if _is_key_material(_ans):
                        if pack_key_binds_signer(_kid, trust_pack, bytes(_ans)):
                            _bound = True
                        else:
                            _nonbind = True
                            r["errors"].append(
                                "KEY_ID_NOT_BOUND_TO_SIGNER: receiverRefs[%d].receiverKeyId is a member of "
                                "outcomeReceivers, but the referenced statement is signed by a different key than "
                                "the trust pack holds for it (advisory: receiverRefs never gates ok)" % i)
                    else:
                        _label_only = True
                        r["warnings"].append(
                            "receiverRefs[%d].receiverKeyId is a role member by LABEL only — no signer key "
                            "was resolved to bind it (return the 32-byte signer key from "
                            "receiver_attestation_resolver to bind the label)" % i)
                # N47 (`KRAXO-CLOUD-N47-EMPFAENGER-NICHT-AUS-RESOLVER-ANTWORT-01`, Z309): a resolver answer never
                # makes receiver_role_trusted/receiver_key_bound True. The attestation resolver is handed only the
                # receiverRef digest; a key it returns that byte-equals the pack key for the receiverKeyId is NOT a
                # verified statement — the library never fetched the referenced receiver statement, checked that its
                # bytes hash to the digest, or verified a signature under the returned key. So a "bound" entry is
                # None, not True (receiver_key_bound None), with a named reason. A resolved key that does NOT bind
                # stays False; a member seen by LABEL only stays None; receiverRefs that name no role member stay
                # False (the non-member case, unchanged). receiverRefs never gate ok (point 3). The verified path
                # (statement bytes + digest + signature) comes with the unified anchor check after the tag.
                if _bound:
                    r["receiver_role_trusted"] = None
                    r["receiver_key_bound"] = None
                    r["errors"].append(
                        "RECEIVER_STATEMENT_NOT_VERIFIED: receiverRefs name an outcomeReceivers role member and "
                        "the attestation resolver returned a key that matches the trust pack key for it, but the "
                        "library does not verify the referenced receiver statement (it neither fetches the "
                        "statement for the digest nor checks a signature under the returned key), so "
                        "receiver_role_trusted is None, not positive (N47) — a resolver answer cannot confer "
                        "receiver trust (advisory: receiverRefs never gates ok)")
                elif _nonbind:
                    r["receiver_role_trusted"] = False
                    r["receiver_key_bound"] = False
                elif _label_only:
                    r["receiver_role_trusted"] = None
                    r["receiver_key_bound"] = None
                    r["errors"].append(
                        "RECEIVER_ROLE_NOT_BOUND: receiverRefs name an outcomeReceivers role member, but no signer "
                        "key of the receiver statement was resolved to bind the label — receiver_role_trusted is "
                        "None, not positive (N45B). Return the 32-byte signer key from receiver_attestation_resolver "
                        "to bind it (advisory: receiverRefs never gates ok)")
                else:
                    r["receiver_role_trusted"] = False
                    r["receiver_key_bound"] = None
        else:
            r["evidence_levels"]["receiverRefs"] = None

        # PB-2026-0717-08: the legacy digest-presence booleans (execution_proven, receiver_bound) OVERSTATE —
        # True on a mere well-formed digest (REFERENCE_WELL_FORMED, attacker-choosable content), a STRONGER
        # name than the additive evidence_levels ladder. They stay for backward compat (3.x format frozen,
        # §0.8) but are DEPRECATED: the ladder is the normative assurance semantic. Warn when a proven/bound
        # True is not backed by a CONTENT_RESOLVED (or stronger) ladder level.
        _EL = _assurance.EvidenceLevel
        _eff = r["evidence_levels"].get("effect")
        _recvlvl = r["evidence_levels"].get("receiverRefs")
        _exec_overstated = r["execution_proven"] is True and not (
            isinstance(_eff, dict) and isinstance(_eff.get("level"), int)
            and _eff["level"] >= _EL.CONTENT_RESOLVED)
        _recv_overstated = r["receiver_bound"] is True and not (
            isinstance(_recvlvl, dict) and isinstance(_recvlvl.get("level"), int)
            and _recvlvl["level"] >= _EL.CONTENT_RESOLVED)
        if _exec_overstated or _recv_overstated:
            r["warnings"].append(
                "DEPRECATED: execution_proven / receiver_bound are digest-presence booleans "
                "(evidence_levels REFERENCE_WELL_FORMED — attacker-choosable content), NOT a content proof. "
                "Use evidence_levels; only CONTENT_RESOLVED or stronger is a real binding. These legacy fields "
                "will be removed in the next breaking format version.")

        # replay/audience binding (fail-closed when requested), mirrors decision.py.
        _val = predicate.get("validity")
        _validity = _val if isinstance(_val, dict) else {}
        if expected_audience is not None:
            # By its characters (round 12), as in decision.py.
            _aud = _validity.get("audience")
            _erwartet = _zeichen_von(expected_audience)
            r["audience_ok"] = isinstance(_aud, list) and _erwartet is not None and _erwartet in _aud
            if not r["audience_ok"]:
                r["errors"].append(
                    "audience mismatch or absent validity.audience — requested audience binding cannot be "
                    "enforced (cross-audience replay?, fail-closed)")
        if expected_nonce is not None:
            _erwartet = _zeichen_von(expected_nonce)   # by its characters (round 12)
            r["nonce_ok"] = _erwartet is not None and _validity.get("nonce") == _erwartet
            if not r["nonce_ok"]:
                r["errors"].append(
                    "nonce mismatch or absent validity.nonce — requested replay binding cannot be enforced "
                    "(replay?, fail-closed)")

    # Subject binding (release-review #4): classify whether the subject genuinely commits to the predicate so a
    # consumer never gets ZERO signal on a subject-rehang. An EXTERNAL_ATTESTED subject is ALWAYS warned;
    # require_derived_subject makes it a hard fail-closed error (opt-in, preserves the documented override use).
    if isinstance(statement, dict) and r["crypto_ok"]:
        if _rfc8785_available():
            from . import subject_binding as _sb  # noqa: PLC0415
            try:
                _cls = _sb.classify_subject(statement)
            except Exception:  # noqa: BLE001
                _cls = None
            if _cls is not None:
                r["subject_binding"] = {"mode": _cls["mode"], "matches": _cls["matches"]}
                if _cls["mode"] == "AMBIGUOUS":
                    # Deep gate 2026-09-05, L4-02 (F1/outcome): [derived, foreign] used to bind silently to
                    # subject[0] and reach safeForAutomation=true. Undecided is its own state, order-invariant.
                    r["warnings"].append(
                        "subject is AMBIGUOUS — the statement carries more than one subject; which object it "
                        "commits to is undecided (never silently the first one)")
                elif not _cls["matches"]:
                    r["warnings"].append(
                        "subject is EXTERNAL_ATTESTED — it does not commit to this predicate (subject-rehang); "
                        "trust it only via a policy that pins the external attester")
                if require_derived_subject:
                    r["subject_derived_ok"] = _cls["matches"]
                    if not _cls["matches"]:
                        r["errors"].append(
                            "require_derived_subject: subject is not a DERIVED commitment to the predicate "
                            + ("(AMBIGUOUS: more than one subject) " if _cls["mode"] == "AMBIGUOUS" else "")
                            + "(fail-closed)")
            elif require_derived_subject:
                # classify_subject raised (e.g. a predicate the JCS canonicalizer rejects). Do NOT silently pass
                # the gate on a coincidence elsewhere — make the fail-closed explicit (release-review #4 hardening).
                r["subject_derived_ok"] = False
                r["errors"].append(
                    "require_derived_subject: could not classify the subject binding (canonicalization raised) "
                    "— fail-closed")
        elif require_derived_subject:
            r["subject_derived_ok"] = False
            r["errors"].append(
                "require_derived_subject but RFC-8785 canonicalizer unavailable — cannot verify subject "
                "derivation (install proofbundle[eval]), fail-closed")

    # Case 3 of Section 3.3, executed (finding B3, vectors F17, F54): chosen by the relying party, never by the
    # receipt. The outcome MUST pass the checks of Section 3.4 this verifier applies, and they are judged before the
    # status (review 1 of the B1 to B4 series, finding 2: at e200c107 the case read only the bound decision, its
    # verdict and the status, so an executed outcome without the expected executor or without effectDigest passed it).
    # Judged here, after the subject binding, over authenticated bytes only:
    #   steps 1 to 3  the outcome's structure, and a subject that is the digest of its predicate (step 2);
    #   step 4, 5, 7  the bound decision (bound_decision_ok: decision verify at T, binding, separation, window);
    #   step 5        the expected executor.id is supplied and equal, and a supplied trust pack permits the key;
    #   step 6        an executed outcome carries a non-null effectDigest (an actualActionDigest is none), and
    #                 supplied effect bytes match it.
    # Then the decision's verdict is ALLOW (read from the one reading of the bound decision) and the status executed.
    if case is not None and isinstance(predicate, dict) and r["crypto_ok"]:
        _fall = _zeichen_von(case)
        _gruende3: list[str] = []
        if _fall != "executed":
            _gruende3.append("the case of an outcome receipt must be 'executed' (Section 3.3)")
        elif decision_envelope is None or _entscheider is None:
            _gruende3.append("case executed needs the bound decision receipt and its key")
        else:
            _sb_klasse = r.get("subject_binding")
            if r["structure_ok"] is not True:
                _gruende3.append("the outcome does not pass steps 1 to 3 of Section 3.4 (its structure)")
            if not (isinstance(_sb_klasse, dict) and _sb_klasse.get("matches") is True):
                _gruende3.append("the outcome's subject is not the digest of its predicate (step 2 of Section 3.4)")
            if r["bound_decision_ok"] is not True:
                _gruende3.append("the outcome does not pass Section 3.4 against the bound decision (steps 4, 5, 7)")
            if expected_executor_id is None:
                _gruende3.append("case executed needs the expected executor.id (Section 3.1, step 5 of Section 3.4)")
            elif r["executor_id_ok"] is not True:
                _gruende3.append("executor.id is not the expected executor (step 5 of Section 3.4)")
            if r["executor_role_trusted"] is False:
                _gruende3.append("the trust pack does not permit the outcome key to attest executor.id (step 5 of "
                                 "Section 3.4)")
            if predicate.get("status") == "executed" and not _is_digest(predicate.get("effectDigest")):
                _gruende3.append("an executed outcome carries no effectDigest (step 6 of Section 3.4)")
            if r["effect_bytes_ok"] is False:
                _gruende3.append("the effect bytes do not match effectDigest (step 6 of Section 3.4)")
            if not _gruende3:
                if _as_dict(_as_dict(_entscheidung_p).get("decision")).get("verdict") != "ALLOW":
                    _gruende3.append("the bound decision's verdict is not ALLOW")
                if predicate.get("status") != "executed":
                    _gruende3.append("the outcome's status is not executed")
        r["case_ok"] = not _gruende3
        r["errors"].extend(f"case executed: {g} (Section 3.3, fail-closed)" for g in _gruende3)

    # WP-B (3.4.0): the relations trust-policy gate — enforced IDENTICALLY to the decision path
    # (require_relation_resolution, reject_superseded, relation_signer, require_relation_target) via the
    # SAME shared evaluator. NEVER touches crypto (lattice monotonicity); a violation lands only in
    # policy_ok (exit-3 class at the CLI). trust_pack role auth (executor_role_trusted) is unchanged and
    # SEPARATE — this comes DAZU, it replaces nothing.
    if policy is not None and not issubclass(type(policy), dict):
        # RE-GATE never-raise (F2 / REGATE-CRYPTO-02): a caller-supplied non-dict `policy` (a JSON scalar
        # or list) must be a fail-closed policy verdict, not a raw AttributeError from policy.get('relations')
        # — the crash fired even on an unauthenticated envelope (the `.get` runs before the crypto_ok term in
        # the old `and` chain). A requested-but-malformed policy is NEVER a silent pass (fail-open). The
        # argument's own type decides: an object that claims to be a dict through `__class__` is no policy.
        r["policy_ok"] = False
        r["errors"].append("trust policy must be a JSON object — malformed policy argument (fail-closed)")
    else:
        # The relations section by what the policy stores (`_abschnitt_von`, deep gate 6.2.0, L4-620-01):
        # from the one copy, or as stored when the policy holds a value that is no JSON value, so the gate
        # still refuses an unreadable section with its own code.
        _rel = _abschnitt_von(policy, richtlinie, "relations", _FEHLT)
        # Every present section goes to the gate, which refuses one that is no dict with its own code (deep gate
        # at 7409b123, the sweep of L4-620b-01): `{"relations": [...]}` judged an attached retraction with no rule
        # and gave ok True, and so did `{"relations": null}` (the cross-check of 2026-09-29, on main 52231c95 and
        # at 2a2d59b2). Only an absent section is no relations rule.
        if _rel is not _FEHLT and r["crypto_ok"]:
            import base64 as _b64_rel  # noqa: PLC0415
            from .relation import _abschnitt_urteil, _stamp_lineage_origin  # noqa: PLC0415
            # Nachtrag 48/48b (Z309, F2): bind relation_signer to the verified successor receipt by stamping the
            # lineage result with the key this receipt verified under (only on a passing signature, as required here).
            _successor_b64 = _b64_rel.b64encode(schluessel).decode()
            _stamp_lineage_origin(r.get("lineage"), _successor_b64, _sw)
            _viol = _abschnitt_urteil(
                _rel, _as_dict(r.get("lineage")),
                successor_key_b64=_successor_b64)
            r["policy_ok"] = not _viol
            if _viol:
                r["relations_policy_failed"] = True
                _codes = {v["code"] for v in _viol}
                if "LINEAGE_REQUIREMENT_FAILED" in _codes:
                    r["lineage_requirement_failed"] = True
                for v in _viol:
                    r["errors"].append(f"{v['code']}: {v['message']}")
                r["relations_policy_codes"] = sorted(_codes)
        if richtlinie is None and policy is not None:
            # A dict that holds a value that is no JSON value cannot be read as a whole; a requested policy
            # that cannot be read is never a silent pass, whatever its relations section says.
            r["policy_ok"] = False
            r["errors"].append("trust policy holds a value that is no JSON value — not evaluated (fail-closed)")
        elif richtlinie is not None:
            # The loader's rule over the whole policy (verify lens on the cross-check fix at bc3d275f): this
            # verifier judges only the relations section, so a top-level typo such as "relationz" read as no
            # relations rule and an attached retraction passed, where load_policy and the decision verifier
            # refuse the policy. A policy the loader refuses is refused here with its message.
            from .policy import _abgelehnt_vom_loader, _gemeinsame_fehler, _regelfehler  # noqa: PLC0415
            _grund = _abgelehnt_vom_loader(richtlinie)
            if _grund is not None:
                r["policy_ok"] = False
                r["errors"].append("trust policy rejected before evaluation (fail-closed, the same rule "
                                   f"load_policy applies): {_grund}")
            elif r["crypto_ok"]:
                # Every rule the policy sets is one this verifier applies (T16, `policy._regelfehler`), and the
                # shared fields apply here as on every receipt path (owner point 6): an expired policy, one not yet
                # valid, one for another path and a raw template fail it. Measured at fda55f98: each passed here.
                _regel = _regelfehler(richtlinie, "outcome")
                _fehler = ([_regel] if _regel is not None else []) + _gemeinsame_fehler(richtlinie, "outcome")
                if _fehler:
                    r["policy_ok"] = False
                    r["errors"].extend(_fehler)

    r["ok"] = bool(
        r["crypto_ok"] and r["structure_ok"] and r["predicate_type_ok"]
        and r["decision_bound"] is not False and r["role_separation_ok"] is not False
        and r["audience_ok"] is not False and r["nonce_ok"] is not False
        and r["subject_derived_ok"] is not False
        # Finding 01 (additive, backward compatible): None (no trust_pack supplied, the pre-existing
        # default for every caller) passes exactly like every other optional check above; only an explicit
        # False (a trust_pack WAS supplied and the executor is not a trusted role member) fails ok.
        and r["executor_role_trusted"] is not False
        and r["lineage_ok"] is not False
        and r["policy_ok"] is not False
        and r["executor_id_ok"] is not False and r["effect_bytes_ok"] is not False
        and r["bound_decision_ok"] is not False and r["case_ok"] is not False)

    # Finding 01 (additive): the STRICTER automation-safety verdict — never changes `ok` above. Outcome has
    # no separate trust-policy layer (yet); executor_role_trusted (the outcomeExecutors role gate) is the
    # closest analog to decision.py's policy_ok, so it fills the "policy" dimension here.
    from .automation_verdict import automation_summary  # noqa: PLC0415
    r["automation"] = automation_summary(r, required_checks={
        "crypto": "crypto_ok", "structure": "structure_ok", "policy": "executor_role_trusted",
        "references": ["decision_bound", "role_separation_ok", "audience_ok", "nonce_ok",
                       "subject_derived_ok", "lineage_ok", "executor_id_ok", "effect_bytes_ok",
                       "bound_decision_ok", "case_ok"],
    })
    # Bug-hunt follow-up (3.6.2, P1) + adversarial re-audit (P1 sibling): outcome's automation_summary maps the
    # "policy" dimension to executor_role_trusted, NOT policy_ok — so ANY policy_ok=False (a relations
    # violation LINEAGE_REQUIREMENT_FAILED/reject_superseded, OR a malformed non-dict `policy` argument that
    # fail-closed at :787) reached NO automation dimension, leaving a crypto-valid outcome with a trusted
    # executor at safeForAutomation=True despite the requested policy failing. The decision path wires this
    # correctly (its policy dimension IS policy_ok); mirror the effect here: clamp on policy_ok is False,
    # name the blocker (the relations code(s), else POLICY_FAILED), and clear referencesResolved on a real
    # relations violation. Only ever ADDS a blocker (never turns it true); a satisfied/absent policy is untouched.
    if isinstance(r.get("automation"), dict) and r.get("executor_key_bound") is False:
        # L1-600-02: the policy dimension already reads executor_role_trusted=False (blocked); name WHY.
        _blk_kid = r["automation"].setdefault("automationBlockers", [])
        if "KEY_ID_NOT_BOUND_TO_SIGNER" not in _blk_kid:
            _blk_kid.append("KEY_ID_NOT_BOUND_TO_SIGNER")
        r["automation"]["safeForAutomation"] = False
    # 6.6.0: the key is the pack's key for executor.keyId, but the pack does not name executor.id among the
    # executorIds that key attests — the policy dimension already blocks; name WHY.
    if isinstance(r.get("automation"), dict) and r.get("executor_id_bound") is False:
        _blk_id = r["automation"].setdefault("automationBlockers", [])
        if "EXECUTOR_ID_NOT_ATTESTED" not in _blk_id:
            _blk_id.append("EXECUTOR_ID_NOT_ATTESTED")
        r["automation"]["safeForAutomation"] = False
    # N43: the executor was a bound role member, but the pack was never anchored by the relying party — the
    # policy dimension already blocks (executor_role_trusted is False); name WHY it is not trust, not just POLICY.
    if (isinstance(r.get("automation"), dict) and trust_pack is not None and _tp_pinned is not True
            and r.get("executor_role_trusted") is False and r.get("executor_key_bound") is True):
        _blk_anchor = r["automation"].setdefault("automationBlockers", [])
        if "TRUST_PACK_NOT_ANCHORED" not in _blk_anchor:
            _blk_anchor.append("TRUST_PACK_NOT_ANCHORED")
        r["automation"]["safeForAutomation"] = False
    if isinstance(r.get("automation"), dict) and (r.get("relations_policy_failed") or r.get("policy_ok") is False):
        _blk = r["automation"].setdefault("automationBlockers", [])
        # NB: a distinct name from the `_codes` SET bound earlier in this function (the relations-violation
        # code set) — reusing it would be a list-into-set type conflict (mypy) with no behavioural reason.
        _auto_codes = list(_as_list(r.get("relations_policy_codes")))
        if not _auto_codes:
            _auto_codes = ["LINEAGE_REQUIREMENT_FAILED"] if r.get("relations_policy_failed") else ["POLICY_FAILED"]
        for _code in _auto_codes:
            if _code not in _blk:
                _blk.append(_code)
        r["automation"]["safeForAutomation"] = False
        if r.get("relations_policy_failed"):
            r["automation"]["referencesResolved"] = False
    # safeForAutomation speaks about the present, `ok` about the instant asked. The bound decision was judged at `now`
    # only, and the expiry of a pack anchored by its digest at no time, so an outcome over a decision or a pack that has
    # expired since read safe. Both are judged at one reading of the clock; this only ever blocks.
    if isinstance(r.get("automation"), dict):
        from .decision import _receipt_expired_at  # noqa: PLC0415
        from .trust_pack import _pack_expiry_blocker  # noqa: PLC0415
        _heute = datetime.now(timezone.utc)
        # A decision that did not bind blocks already and is not THE bound decision, so its expiry is not named.
        for _over in ("BOUND_DECISION_EXPIRED" if r.get("bound_decision_ok") is not False
                      and _receipt_expired_at(_entscheidung_p, _heute) else None,
                      _pack_expiry_blocker(trust_pack, _heute) if trust_pack else None):
            if _over is not None:
                r["automation"].setdefault("automationBlockers", []).append(_over)
                r["automation"]["safeForAutomation"] = False
    return r
