"""Decision Receipt predicate `decision-receipt/v0.1` — hand-rolled, fail-closed validation.

Vendored predicate under the b7n0de namespace (ADR 0001, Phase D / 2.1.0). This module validates the
`predicate` object of a Decision Receipt in-toto Statement. Like the rest of proofbundle it does NOT depend on
a runtime jsonschema library; `schemas/decision-receipt-v0.1.schema.json` is the external/docs schema, this
module is the enforced one. Fail-closed: unknown fields, missing required fields, bad enums, non-RFC3339-`Z`
timestamps and malformed digests are errors, never silently accepted.

Field names are lowerCamelCase (ITE-9); only the proofbundle-local trust policy is snake_case.
"""
from __future__ import annotations

import calendar
import hashlib
import time
from datetime import datetime, timezone
from typing import Any, Callable, cast

from ._statement_payload import load_statement_strict, refuse_an_unwritable_subject
from .budget import render_keys_safe, render_safe
from .canonical import (_FEHLT, _abbild_stand, _abschnitt_von, _bytes_von, _ein_stand, _eine_kopie,
                        _pruefkopie, _richtlinie_von, _zeichen_von)
from .errors import BundleFormatError, ProofBundleError, _origin_token
from .subject_binding import nested_closure_violations, nested_type_violations
from ._membership import is_member, require_switch, type_name
# RFC3339 with a mandatory trailing Z (no generic timestamps, no offset forms), 64-hex and 0.1.x, as the
# schema reads them (ECMA-262): one definition in _schema_shapes, not a private copy per module.
from ._schema_shapes import RFC3339_Z as _RFC3339_Z, SEMVER_0_1_X as _SEMVER_0_1_X, SHA256_HEX as _SHA256_HEX
from ._schema_shapes import is_sha256_digest

DECISION_RECEIPT_PREDICATE_TYPE = "https://b7n0de.com/proofbundle/predicates/decision-receipt/v0.1"
DECISION_SCHEMA_VERSION = "0.1.0"
# Nachtrag 48/48b (Z309): domain tag for the decision-receipt verified-snapshot origin token (errors._origin_token).
_DECISION_ORIGIN_DOMAIN = b"decision-receipt-v1"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
INTOTO_STATEMENT_PAYLOAD_TYPE = "application/vnd.in-toto+json"

_DECISION_TYPES = {"preActionAuthorization", "postHocReview", "humanEscalation", "policySimulation"}


def _expiresat_posix(value: Any) -> "float | None":
    """POSIX seconds for a strict RFC3339-`Z` timestamp, or None when ``value`` is not such a string.

    Nachtrag 49 K4-01 (`KRAXO-CLOUD-N49-ZEIT-UND-GUELTIGKEIT-01`, Z309): the single strict reader for
    ``validity.expiresAt`` in the verify verdict. Anything that is not an RFC3339-`Z` string (the only
    time form this module accepts) returns None, which the caller treats as fail-closed."""
    if not (isinstance(value, str) and _RFC3339_Z.match(value)):
        return None
    fmt = "%Y-%m-%dT%H:%M:%S.%fZ" if "." in value else "%Y-%m-%dT%H:%M:%SZ"
    try:
        return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc).timestamp()
    except (ValueError, OverflowError, OSError):
        return None


def _receipt_expired_at(predicate: Any, moment: datetime) -> bool:
    """Whether ``validity.expiresAt`` of a decision predicate is at or before ``moment``.

    A value that is there and cannot be read counts as expired (fail-closed); a receipt that states none is not expired.
    One reading for the automation verdict of the decision and of the outcome bound to it."""
    validity = predicate.get("validity") if isinstance(predicate, dict) else None
    if not isinstance(validity, dict) or "expiresAt" not in validity:
        return False
    ends = _expiresat_posix(validity.get("expiresAt"))
    return ends is None or moment.timestamp() >= ends


_VERDICTS = {"ALLOW", "DENY", "REFUSE", "ESCALATE", "DEFER", "OBSERVE"}
_OUTCOME_STATUS = {"notAttempted", "blocked", "refused", "attempted", "executed", "failed", "unknown"}

# Top-level predicate fields required regardless of mode.
_REQUIRED_ALWAYS = (
    "schemaVersion", "decisionId", "decisionType", "decidedAt", "decisionMaker", "agent", "principal",
    "proposedAction", "inputSnapshot", "policyBoundary", "evidenceRefs", "decision",
)
# Additionally required in strict mode (§5.5: notChecked / decisionChangeConditions / privacy).
_REQUIRED_STRICT = _REQUIRED_ALWAYS + ("notChecked", "decisionChangeConditions", "privacy")
# Everything else that MAY appear (additionalProperties:false is enforced against this union).
# NOTE (Fix 2, proofbundle#7 self-reference resolution): `anchors` is DELIBERATELY NOT a predicate field.
# A decision anchor commits the content root = sha256 over the canonical Statement bytes — which would
# CONTAIN an in-predicate `anchors` field (chicken-and-egg, only resolvable by forbidden subset
# canonicalization). Anchor evidence for the statement's OWN root is carried DETACHED (a sibling of the
# DSSE envelope), verified against the content root. FOREIGN anchors (e.g. an evidence statement's own
# prereg anchor) are referenced indirectly via `evidenceRefs`. An `anchors` field inside the predicate is
# therefore a fail-closed unknown-field error.
_OPTIONAL = ("recordedAt", "delegationRefs", "actionOutcome", "traceContext", "validity",
             "notChecked", "decisionChangeConditions", "privacy", "relationships")
_ALLOWED_TOP = set(_REQUIRED_ALWAYS) | set(_OPTIONAL)

# Time-bearing paths that, if present, MUST be RFC3339-Z.
_TIME_PATHS = ("decidedAt", "recordedAt")

# Nested schema closure (Finding 04 / subject_binding.nested_closure_violations): a top-level
# additionalProperties:false does NOT, by itself, close these nested objects — an undeclared key inside one
# of them (e.g. `decision: {..., "sneaky": 1}`) previously rode along silently. Every path here was verified
# against the golden examples (examples/decision_receipt_{allow,deny,escalate}.json,
# decision_receipt_with_eval_ref.intoto.json) AND the `decision init` CLI template so this closure can never
# reject the repo's own reference material. `decisionMaker.version` is DELIBERATELY left undeclared — it is
# the versioned extensions container the module's own docstring describes as "the ONLY way to add fields".
_NESTED_ALLOWED: dict[str, tuple[str, ...]] = {
    "decisionMaker": ("id", "version"),
    "agent": ("id", "version", "configurationDigest"),
    "principal": ("id", "authnContextRef"),
    "principal.authnContextRef": ("uri", "digest"),
    "proposedAction": ("actionType", "target", "method", "parametersDigest", "parametersRef",
                       "parametersSchemaRef"),
    "proposedAction.target": ("name", "uri", "digest"),
    "proposedAction.parametersSchemaRef": ("uri", "digest"),
    "policyBoundary": ("policyEngine", "policyId", "policyDigest", "decisionPath", "bundleRevision",
                       "validFrom", "validUntil"),
    "evidenceRefs[]": ("relation", "digest", "artifactDigest", "uri", "predicateType", "typedDigest"),
    "evidenceRefs[].typedDigest": ("type", "purpose", "digestAlgorithm", "digest"),
    "decision": ("verdict", "reasonCodes", "humanReadableSummary", "obligations", "allowedScope"),
    "notChecked[]": ("field", "reason", "impact"),
    "decisionChangeConditions[]": ("conditionType", "description", "requiredEvidenceType"),
    "actionOutcome": ("status", "performedAt", "outcomeRef"),
    "actionOutcome.outcomeRef": ("uri", "digest"),
    "privacy": ("rawInputsIncluded", "redactionProfile", "erased", "masked"),
    "validity": ("audience", "nonce", "expiresAt"),
    "inputSnapshot[]": ("name", "uri", "digest", "mediaType"),
}

# Nested schema TYPES (deep gate Z195, L3-Z195-03 and L3-Z195-05): the closure above says which keys may
# appear, not what they hold, and 311 type-confused predicates that schemas/decision-receipt-v0.1.schema.json
# refuses passed this validator (measured on main 10f3466b), a JSON null among them. Every schema path with
# a declared type is either here or checked by its own code above and below; the schema-derived test in
# tests/test_the_decision_validator_refuses_what_its_schema_refuses.py fails when one is neither. Kinds:
# `sha256` is the schema's sha256Digest object, `rfc3339z` its timestamp string. `decisionMaker.version`
# stays untyped, as in the schema: it is the versioned extensions container.
_NESTED_TYPES: dict[str, "str | tuple[str, ...]"] = {
    "agent.version": "string",
    "agent.configurationDigest": "sha256",
    "principal.authnContextRef": "object",
    "principal.authnContextRef.uri": "string",
    "principal.authnContextRef.digest": "sha256",
    "delegationRefs": "array",
    "proposedAction.target": "object",
    "proposedAction.target.name": "string",
    "proposedAction.target.uri": "string",
    "proposedAction.target.digest": "sha256",
    "proposedAction.method": "string",
    "proposedAction.parametersDigest": "sha256",
    "proposedAction.parametersSchemaRef": "object",
    "proposedAction.parametersSchemaRef.uri": "string",
    "proposedAction.parametersSchemaRef.digest": "sha256",
    "inputSnapshot[].name": "string",
    "inputSnapshot[].uri": "string",
    "inputSnapshot[].mediaType": "string",
    "policyBoundary.policyDigest": "sha256",
    "policyBoundary.bundleRevision": "string",
    "policyBoundary.validFrom": "rfc3339z",
    "policyBoundary.validUntil": "rfc3339z",
    "evidenceRefs[].uri": "string",
    "evidenceRefs[].predicateType": "string",
    "decision.humanReadableSummary": "string",
    "decision.obligations": "array",
    "decision.allowedScope": "array",
    "notChecked": "array",
    # A bare string entry is the deprecated legacy form, and the schema says so (owner decision,
    # 2026-09-26): the object form {field, reason, impact} is preferred, a string stays
    # allowed. This validator did not read the type of an entry before, and the vendored third-party
    # receipt in conformance/decision/crossimpl/schema-conformant writes strings.
    "notChecked[]": ("object", "string"),
    "notChecked[].field": "string",
    "notChecked[].reason": "string",
    "notChecked[].impact": "string",
    "decisionChangeConditions": "array",
    "decisionChangeConditions[]": "object",
    "decisionChangeConditions[].conditionType": "string",
    "decisionChangeConditions[].description": "string",
    "decisionChangeConditions[].requiredEvidenceType": "string",
    "actionOutcome.performedAt": ("rfc3339z", "null"),
    "actionOutcome.outcomeRef": ("object", "null"),
    "actionOutcome.outcomeRef.uri": "string",
    "actionOutcome.outcomeRef.digest": "sha256",
    "traceContext": "object",
    "privacy.rawInputsIncluded": "boolean",
    "privacy.redactionProfile": "string",
    "privacy.erased": "array",
    "privacy.masked": "array",
    "validity.audience": "array",
    "validity.nonce": "string",
    "validity.expiresAt": "rfc3339z",
}


def _typed_digest_error(td: Any) -> str | None:
    """The typed-digest-reference invariant — ONE definition, mirrored by schemas/decision-receipt.

    An ADDITIONAL shape beside `digest`/`artifactDigest`, never a replacement: it carries what the
    referenced thing IS and what role the digest plays, next to an EXPLICIT algorithm. `digestAlgorithm`
    is required and never defaulted for the same reason `relationDigest` gives — a missing value is
    exactly where algorithm confusion hides. See docs/SCITT_CPB_MAPPING.md (G3).

    Returns an error string, or None when the reference is sound.
    """
    if not isinstance(td, dict):
        return "must be an object"
    # Own key-set check, not only the nested closure: this helper is called directly (and tested
    # directly), so it must be sound STANDING ALONE. Relying on a caller's closure would make the
    # docstring's "ONE definition" true only in one code path.
    unknown = render_keys_safe(set(td) - {"type", "purpose", "digestAlgorithm", "digest"})
    if unknown:
        return f"undeclared field(s) {unknown}"
    missing = [k for k in ("type", "digestAlgorithm", "digest") if k not in td]
    if missing:
        return f"missing required field(s) {missing}"
    if td.get("digestAlgorithm") != "jcs-sha256-v1":
        return "digestAlgorithm must be 'jcs-sha256-v1' (explicit, never defaulted)"
    for k in ("type", "purpose"):
        if k in td and not (isinstance(td[k], str) and td[k]):
            return f"{k}, when present, must be a non-empty string"
    dg = td.get("digest")
    if not (isinstance(dg, str) and _SHA256_HEX.match(dg)):
        return "digest must be a 64-character lowercase sha256 hex string"
    return None


def _as_dict(v):
    """adversarial re-audit r5/r6 class-fix: Config-Sub-Feld als dict, sonst {} (das ``_as_dict(x.get(k))``-Idiom ersetzte nur FALSY)."""
    return v if isinstance(v, dict) else {}


def _as_list(v):
    return v if isinstance(v, (list, tuple)) else []


class DecisionReceiptError(ProofBundleError):
    """A Decision Receipt predicate is malformed (fail-closed)."""


def _is_digest(obj: Any) -> bool:
    return is_sha256_digest(obj)   # key-closed like `sha256Digest` (gate on 3562dc71, lens A, 228bcA-01)


@_ein_stand
def validate_decision_predicate(predicate: Any, *, strict: bool = False) -> list[str]:
    """Return a list of human-readable errors; **empty list == valid**. Fail-closed.

    This function RETURNS its findings, it does NOT raise. Do NOT wrap it in
    ``try/except`` — a caller that treats "no exception" as "valid" will report a
    malformed predicate as valid (an empty ``except`` clause never fires because
    nothing is raised). Check the returned list instead::

        errors = validate_decision_predicate(pred)
        if errors:            # non-empty == invalid
            ...

    If you want an exception on the first invalid predicate, use
    :func:`require_valid_decision_predicate`, which raises ``DecisionReceiptError``.

    strict=True enforces the strict-v0.1 requirements (notChecked / decisionChangeConditions / privacy present,
    policyBoundary.policyDigest present, and — when `validity` is present — audience+nonce).
    """
    try:
        predicate = _pruefkopie(predicate)   # one reading, by what it stores (round 12)
    except ValueError as exc:
        return [f"predicate is not a JSON value: {exc}"]
    errors: list[str] = []
    if not isinstance(predicate, dict):
        return ["predicate must be a JSON object"]

    # additionalProperties: false — unknown top-level fields are rejected, never ignored.
    # deep gate 2026-09-05 (L3-600-03 class): rendered-then-sorted — a mixed-type key set on the direct-dict
    # path must name its keys typed, never raise a raw TypeError from sorting the raw keys.
    unknown = render_keys_safe(set(predicate) - _ALLOWED_TOP)
    if unknown:
        errors.append(f"unknown top-level field(s) {unknown} (decision receipt is fail-closed)")
    if "timestamp" in predicate:
        errors.append("generic 'timestamp' field is forbidden; use decidedAt/recordedAt/performedAt")

    required = _REQUIRED_STRICT if strict else _REQUIRED_ALWAYS
    for field in required:
        if field not in predicate:
            errors.append(f"missing required field '{field}'" + (" (strict)" if field not in _REQUIRED_ALWAYS else ""))

    # schemaVersion. PRESENT, not "not None" (deep gate Z195, L3-Z195-03): the required-field loop above
    # checks presence only, so a check that skipped None let a JSON null satisfy a required field, and
    # decision verify --strict reported safeForAutomation=true for it. outcome.py always read presence.
    sv = predicate.get("schemaVersion")
    if "schemaVersion" in predicate and (not isinstance(sv, str) or not _SEMVER_0_1_X.match(sv)):
        errors.append(f"schemaVersion must be a 0.1.x string, got {render_safe(sv)}")

    # decisionId (Finding 04, analogous to trustPackId in trust_pack.py): the required-field loop above only
    # checks PRESENCE — an int, a bool or an empty string previously satisfied "decisionId in predicate" and
    # passed silently.
    did = predicate.get("decisionId")
    if "decisionId" in predicate and not (isinstance(did, str) and did):
        errors.append(f"decisionId must be a non-empty string, got {render_safe(did)}")

    # decisionType enum
    dt = predicate.get("decisionType")
    if "decisionType" in predicate and (not isinstance(dt, str) or not is_member(dt, _DECISION_TYPES)):
        errors.append(f"decisionType must be one of {sorted(_DECISION_TYPES)}, got {render_safe(dt)}")

    # RFC3339-Z time fields
    for path in _TIME_PATHS:
        v = predicate.get(path)
        if path in predicate and (not isinstance(v, str) or not _RFC3339_Z.match(v)):
            errors.append(f"{path} must be RFC3339 with trailing Z, got {render_safe(v)}")

    # decision.verdict + reasonCodes
    dec = predicate.get("decision")
    if isinstance(dec, dict):
        vd = dec.get("verdict")
        if not isinstance(vd, str) or not is_member(vd, _VERDICTS):
            errors.append(f"decision.verdict must be one of {sorted(_VERDICTS)}, got {render_safe(vd)}")
        rc = dec.get("reasonCodes")
        if not isinstance(rc, list) or not rc or not all(isinstance(x, str) for x in rc):
            errors.append("decision.reasonCodes must be a non-empty list of strings")
    elif "decision" in predicate:
        errors.append("decision must be a JSON object")

    # policyBoundary + strict policyDigest
    pb = predicate.get("policyBoundary")
    if isinstance(pb, dict):
        for k in ("policyEngine", "policyId", "decisionPath"):
            if not isinstance(pb.get(k), str) or not pb.get(k):
                errors.append(f"policyBoundary.{k} must be a non-empty string")
        # Presence here, the value in _NESTED_TYPES: one message per fact, whichever mode asked.
        if strict and "policyDigest" not in pb:
            errors.append("policyBoundary.policyDigest with a sha256 is required in strict mode")
    elif "policyBoundary" in predicate:
        errors.append("policyBoundary must be a JSON object")

    # proposedAction inner shape (§6.2): actionType required + a digest OR a non-empty ref for the
    # parameters. Finding 04: a bare `{}` parametersRef previously satisfied `isinstance(..., dict)`
    # vacuously — `{}` is a dict but carries no actual reference.
    pa = predicate.get("proposedAction")
    if isinstance(pa, dict):
        if not isinstance(pa.get("actionType"), str) or not pa.get("actionType"):
            errors.append("proposedAction.actionType must be a non-empty string")
        pref = pa.get("parametersRef")
        pref_ok = isinstance(pref, dict) and bool(pref)
        if "parametersRef" in pa and not pref_ok:
            errors.append("proposedAction.parametersRef, when present, must be a non-empty object")
        if not (_is_digest(pa.get("parametersDigest")) or pref_ok):
            errors.append("proposedAction needs a sha256 parametersDigest or a non-empty parametersRef")
    elif "proposedAction" in predicate:
        errors.append("proposedAction must be a JSON object")

    # identity fields carry an id string each (matched to the DSSE signer via Trust Policy, never trusted
    # on the JSON claim alone — see policy.evaluate_decision_policy).
    for fld in ("decisionMaker", "agent", "principal"):
        obj = predicate.get(fld)
        if isinstance(obj, dict):
            if not isinstance(obj.get("id"), str) or not obj.get("id"):
                errors.append(f"{fld}.id must be a non-empty string")
        elif fld in predicate:
            errors.append(f"{fld} must be a JSON object")

    # inputSnapshot: a list of descriptors, each digest-bound (may also carry a uri/name/mediaType).
    isnap = predicate.get("inputSnapshot")
    if isinstance(isnap, list):
        for i, item in enumerate(isnap):
            if not isinstance(item, dict) or not _is_digest(item.get("digest")):
                errors.append(f"inputSnapshot[{i}] needs a sha256 'digest'")
    elif "inputSnapshot" in predicate:
        errors.append("inputSnapshot must be a list")

    # evidenceRefs (may be empty). Each ref is CONTENT-bound: `digest` is the content root of the referenced
    # evidence STATEMENT — sha256 over its RFC-8785 canonical statement bytes (the same rule as an anchor
    # root), NOT the enclosing envelope/file hash and NOT the bare predicate hash. Binding the content root
    # binds the claim's identity (incl. its subject + predicateType) and survives counter-signing / key
    # rotation of the evidence; WHO signed the evidence is a separate Trust-Policy question. Optional
    # `artifactDigest` pins an exact stored blob/envelope for retrieval. (proofbundle#7 consensus 2026-07-10.)
    ev = predicate.get("evidenceRefs")
    if isinstance(ev, list):
        for i, ref in enumerate(ev):
            if not isinstance(ref, dict) or not isinstance(ref.get("relation"), str) or not _is_digest(ref.get("digest")):
                errors.append(f"evidenceRefs[{i}] needs a string 'relation' and a sha256 content-root 'digest'")
            elif "artifactDigest" in ref and not _is_digest(ref.get("artifactDigest")):
                errors.append(f"evidenceRefs[{i}].artifactDigest, when present, must be a sha256 digest")
            elif "typedDigest" in ref and _typed_digest_error(ref.get("typedDigest")) is not None:
                errors.append(f"evidenceRefs[{i}].typedDigest: {_typed_digest_error(ref.get('typedDigest'))}")
    elif "evidenceRefs" in predicate:
        errors.append("evidenceRefs must be a list")

    # actionOutcome (optional) — must be an object; status enum. Finding 04: a scalar (e.g. the bare
    # string "executed") previously skipped every check silently (the `isinstance(ao, dict)` guard simply
    # never entered the block, and nothing else objected to the wrong shape).
    ao = predicate.get("actionOutcome")
    if isinstance(ao, dict):
        st = ao.get("status")
        if not isinstance(st, str) or not is_member(st, _OUTCOME_STATUS):
            errors.append(f"actionOutcome.status must be one of {sorted(_OUTCOME_STATUS)}, got {render_safe(st)}")
    elif "actionOutcome" in predicate:
        errors.append("actionOutcome must be a JSON object")

    # validity — must be an object; strict interactive mode additionally requires audience + nonce when
    # present. Finding 04: a scalar validity previously passed the same way actionOutcome did.
    val = predicate.get("validity")
    if isinstance(val, dict):
        if strict:
            # Presence and non-emptiness here, the type in _NESTED_TYPES (one message per fact).
            if "audience" not in val or val.get("audience") == []:
                errors.append("validity.audience (non-empty list) is required in strict mode when validity is present")
            if "nonce" not in val or val.get("nonce") == "":
                errors.append("validity.nonce is required in strict mode when validity is present")
    elif "validity" in predicate:
        errors.append("validity must be a JSON object")

    # privacy inner shape: a bare {} must not pass strict — rawInputsIncluded is the field the policy's
    # allow_raw_inputs gate reads, so it MUST be an explicit boolean (§5.5 privacy).
    priv = predicate.get("privacy")
    if "privacy" in predicate and not isinstance(priv, dict):
        errors.append("privacy must be a JSON object")
    elif strict and isinstance(priv, dict) and "rawInputsIncluded" not in priv:
        errors.append("privacy.rawInputsIncluded (boolean) is required in strict mode")

    # relationships (optional, relation/v0.1 EXPERIMENTAL): typed, SIGNED lineage edges to earlier
    # receipts — inside the predicate so the existing DSSE signature covers them (unlike detached
    # `anchors`). Edge closure/enums/digest shape are enforced by relation.validate_relationships
    # (fail-closed, incl. per-edge additionalProperties:false), so the block is NOT walked by the
    # generic nested-closure below.
    if "relationships" in predicate:
        from .relation import validate_relationships
        errors.extend(f"relationships: {e}" if not e.startswith("relationships") else e
                      for e in validate_relationships(predicate.get("relationships")))

    # Nested schema closure (Finding 04): additionalProperties:false at the TOP level does not, by itself,
    # close these nested objects — an undeclared key inside decision/policyBoundary/proposedAction/
    # decisionMaker/evidenceRefs[] (and their sub-objects) previously rode along silently.
    errors.extend(nested_closure_violations(predicate, _NESTED_ALLOWED))
    errors.extend(nested_type_violations(predicate, _NESTED_TYPES))

    return errors


@_ein_stand
def require_valid_decision_predicate(predicate: Any, *, strict: bool = False) -> None:
    """Raise ``DecisionReceiptError`` if the predicate is invalid; return ``None`` if valid.

    A raising counterpart to :func:`validate_decision_predicate` for callers that prefer
    exception control flow. This exists because the list-returning validator is easy to
    misuse (``try: validate(...) ; except: ...`` silently passes every predicate, valid or
    not); use this wrapper when you want a real exception, or check the returned list
    directly — never wrap the list-returning form in ``try/except``.
    """
    errors = validate_decision_predicate(predicate, strict=strict)
    if errors:
        raise DecisionReceiptError(
            f"decision predicate has {len(errors)} finding(s): " + "; ".join(errors)
        )


@_ein_stand
def action_outcome_proven(predicate: Any) -> bool | None:
    """DEPRECATED (PB-2026-0717-08) — a digest-PRESENCE boolean whose name OVERSTATES. It reads True on a
    mere well-formed sha256 outcomeRef (evidence_levels REFERENCE_WELL_FORMED, attacker-choosable content),
    NOT a proof that the outcome content was resolved. Use ``evidence_levels`` (only CONTENT_RESOLVED, via
    an ``evidence_resolver``, is a real binding); this field stays for backward compat and will be removed
    in the next breaking format version.

    Returns None when there is no actionOutcome or the status is not 'executed' (not applicable), True when an
    executed outcome carries a sha256 outcomeRef, False when executed is self-asserted (the honesty limit)."""
    ao = predicate.get("actionOutcome") if isinstance(predicate, dict) else None
    if not isinstance(ao, dict) or ao.get("status") != "executed":
        return None
    ref = ao.get("outcomeRef")
    return isinstance(ref, dict) and _is_digest(ref.get("digest"))


@_ein_stand
def resolve_evidence_ref(ref: dict, *, evidence_payload: bytes | None = None,
                         artifact_bytes: bytes | None = None) -> dict:
    """Offline check of one ``evidenceRefs[]`` entry against resolved evidence (no network).

    ``evidence_payload`` is the EXACT DSSE payload bytes of the referenced evidence Statement — its content
    root is ``sha256`` over exactly these bytes, so the check is invariant under counter-signing / key
    rotation of the evidence (the payload does not change) and fails only when the evidence CONTENT changes.
    ``artifact_bytes`` is a fetched blob checked against the optional ``artifactDigest`` (exact retrieval
    pinning, a DIFFERENT question from claim identity). Returns ``{content_root_ok, artifact_ok, detail}``;
    a check that was not requested is ``None``. WHO signed the evidence is a Trust-Policy question, not this."""
    from . import anchors as _anchors_mod  # noqa: PLC0415
    from .canonical import _bytes_von  # noqa: PLC0415
    out: dict[str, Any] = {"content_root_ok": None, "artifact_ok": None, "detail": ""}
    # One reading of each input, by what it holds (round 12): the reference as its plain copy, the
    # fetched blob as the bytes it stores.
    gelesen: Any
    try:
        gelesen = _pruefkopie(ref)
    except ValueError:
        gelesen = None
    ref = gelesen
    if artifact_bytes is not None and _bytes_von(artifact_bytes) is not None:
        artifact_bytes = _bytes_von(artifact_bytes)
    want = _as_dict(ref.get("digest")).get("sha256") if isinstance(ref, dict) else None
    if evidence_payload is not None:
        got = _anchors_mod.statement_content_root(evidence_payload).hex()
        out["content_root_ok"] = (got == want)
        if out["content_root_ok"] is False:
            out["detail"] = "evidence content root != evidenceRefs[].digest (evidence content changed?)"
    if artifact_bytes is not None and isinstance(ref, dict) and "artifactDigest" in ref:
        got_a = hashlib.sha256(artifact_bytes).hexdigest()
        out["artifact_ok"] = (got_a == _as_dict(ref.get("artifactDigest")).get("sha256"))
        if out["artifact_ok"] is False:
            out["detail"] = (out["detail"] + "; " if out["detail"] else "") + "artifactDigest != fetched blob"
    return out


# ── Emit / verify (DSSE in-toto Statement) ──────────────────────────────────
def _rfc8785_bytes(obj: Any) -> bytes:
    """RFC-8785 (JCS) canonical bytes of an in-toto Statement / predicate.

    Delegates to the shared ``canonical.canonicalize_statement`` primitive (ADR 0002) so decision.py,
    anchors.py and canonical.py compute the content root from ONE definition. A decision receipt's *content
    root* is defined over the RFC-8785 (JCS) canonical form (Fix 3 / proofbundle#7 consensus), so both emit
    and the hash_binding check use a REAL JCS canonicalizer rather than the bundle path's
    ``json.dumps(sort_keys=True)`` — which is not full JCS (it does not normalize number formatting or string
    escaping) and so cannot carry a stable content root. The canonicalizer (``rfc8785``) is a dependency of the
    core install since 3.6.1 and is imported lazily inside the shared primitive; an install that lacks it surfaces
    there as ``CanonicalizerUnavailable``, which we re-raise as the predicate-local ``DecisionReceiptError`` with
    the SAME message (never a raw ImportError). Until deep gate run 6 at fda55f98 this said the base install
    stays dependency-free."""
    from . import canonical  # noqa: PLC0415 — lazy: only the canonical/emit path pulls the JCS dependency
    try:
        return canonical.canonicalize_statement(obj)
    except canonical.CanonicalizerUnavailable as exc:
        raise DecisionReceiptError(
            "decision receipts need the RFC 8785 (JCS) canonicalizer — install proofbundle[eval]") from exc
    except canonical.NOT_CANONICALIZABLE as exc:
        # Everything the shared path refuses leaves as this module's typed error: the canonicalizer's
        # own refusal (IntegerDomainError, FloatDomainError: a value the strict parser admits and RFC
        # 8785 cannot represent) and the structural budget's, which runs first (a lone surrogate, a
        # nesting too deep, an integer past its bit budget). On d5747000 only the first did, and
        # emit_decision_receipt raised a bare BundleFormatError for a decisionId that is a lone
        # surrogate.
        raise DecisionReceiptError(
            f"a decision receipt value is not RFC 8785 (JCS) canonicalizable: {exc}") from exc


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
    return plain_json(predicate, what="the decision predicate",
                      error=lambda m: DecisionReceiptError(f"invalid decision predicate: {m}"))


@_ein_stand
def build_decision_statement(predicate: dict, *, subject_name: str | None = None,
                             subject_sha256: str | None = None) -> dict:
    """Build a STANDARD in-toto Statement v1 whose predicate is the Decision Receipt. The subject is a
    commitment to the decision: by DEFAULT sha256 over the RFC-8785 canonical predicate.

    **Caller-attested override (No-Overclaim, 6-lens review):** a caller-supplied `subject_sha256` /
    `subject_name` is placed into `subject` verbatim and is NOT cross-checked against the predicate
    here; `verify_decision_receipt` classifies it (`subject_binding`) once the signature verifies
    and the RFC-8785 canonicalizer is available: a single subject that is not the digest of the
    predicate is EXTERNAL_ATTESTED and warned, more than one subject is AMBIGUOUS and warned, and
    only `require_derived_subject` turns a subject that is not derived, or one that cannot be
    classified, into a failed subject binding. So a caller that overrides `subject_sha256` is
    self-attesting what the statement applies to — a generic in-toto consumer that matches by
    `subject.digest` (rather than re-hashing the predicate) trusts that value. Omit the override to
    keep the subject a true commitment to the signed predicate. Its form is checked: an override the
    verifier would refuse (a sha256 that is not 64 lowercase hex characters) raises here instead of
    being signed."""
    predicate = _predicate_once(predicate)  # lens run 8, finding B: one read, checked and signed
    predicate = _eine_kopie(predicate, DecisionReceiptError, "decision predicate")   # one reading (round 12)
    errs = validate_decision_predicate(predicate, strict=False)
    if errs:
        raise DecisionReceiptError("invalid decision predicate: " + "; ".join(errs))
    name = subject_name or f"decision:{predicate.get('decisionId', '')}"
    sha = subject_sha256 or hashlib.sha256(_rfc8785_bytes(predicate)).hexdigest()
    return refuse_an_unwritable_subject({
        "_type": STATEMENT_TYPE,
        "subject": [{"name": name, "digest": {"sha256": sha}}],
        "predicateType": DECISION_RECEIPT_PREDICATE_TYPE,
        "predicate": predicate,
    }, DecisionReceiptError)


@_ein_stand(aussen={"signer": "signierer"})
def emit_decision_receipt(predicate: dict, signer, *, subject_name: str | None = None,
                          subject_sha256: str | None = None, keyid: str | None = None,
                          strict: bool = True) -> dict:
    """Sign a Decision Receipt as a DSSE-signed in-toto Statement. EMISSION is RFC-8785 canonical (Addendum
    §2.2). Fail-closed: an invalid predicate raises before signing.

    ``strict`` (default True) must be a bool; anything else raises
    :class:`~proofbundle.errors.SwitchTypeError` before the predicate is validated or signed. It was read
    by its truth, so ``strict=None``, ``0`` or ``""`` validated the predicate under the lenient rules
    before signing it, where only ``strict=False`` asks for that (measured at 3a8074fc)."""
    from . import dsse  # noqa: PLC0415
    require_switch(strict, "strict")
    predicate = _predicate_once(predicate)  # lens run 8, finding B: one read, checked and signed
    predicate = _eine_kopie(predicate, DecisionReceiptError, "decision predicate")   # one reading (round 12)
    errs = validate_decision_predicate(predicate, strict=strict)
    if errs:
        raise DecisionReceiptError("invalid decision predicate: " + "; ".join(errs))
    statement = build_decision_statement(predicate, subject_name=subject_name, subject_sha256=subject_sha256)
    body = _rfc8785_bytes(statement)  # RFC-8785 emission
    return dsse.sign_envelope(body, signer, payload_type=INTOTO_STATEMENT_PAYLOAD_TYPE, keyid=keyid)


def _mikrosekunden(value: Any) -> "int | None":
    """A timestamp of the form of step 7 of Section 3.2 of draft-gruszka-audit-decision-receipts-05 (RFC 3339, UTC
    with a trailing "Z"), here with a fraction of one to six digits, as microseconds since the epoch, the fraction
    padded with zeros to six digits. The fraction limit and the comparison "as if each fraction of a second were
    padded with zeros to six digits" stand in a coming revision of draft-gruszka-audit-decision-receipts, not in a
    published one. None for any other value, a fraction of seven or more digits included. The one reader of these
    times for the case checks here and the outcome's time window (outcome._gebundene_entscheidung)."""
    if not (isinstance(value, str) and _RFC3339_Z.match(value)):
        return None
    haupt, _, bruch = value[:-1].partition(".")
    if len(bruch) > 6:
        return None
    try:
        zeit = datetime.strptime(haupt, "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None
    return calendar.timegm(zeit.timetuple()) * 1_000_000 + int(bruch.ljust(6, "0") or "0")


#: The cases of Section 3.3 a decision receipt can be checked under; the relying party chooses, never the receipt.
_FAELLE = ("approval", "declined")


def _fall_freigabe(p: dict, a_bytes: "bytes | None", t_mikro: "int | None") -> "list[str]":
    """Case 1 of Section 3.3, approval (finding B3, vectors F9, F14, F40 to F50, F74, F76, F89). The reasons it fails;
    an empty list when it holds."""
    gruende: list[str] = []
    dec = _as_dict(p.get("decision"))
    if dec.get("verdict") != "ALLOW":
        gruende.append("decision.verdict is not ALLOW")
    rc = dec.get("reasonCodes")
    if not (isinstance(rc, list) and "user_approval" in rc):
        gruende.append("decision.reasonCodes lack user_approval")
    eintraege = [x for x in _as_list(p.get("inputSnapshot")) if isinstance(x, dict) and x.get("name") == "approval record"]
    if len(eintraege) != 1:
        return gruende + [f"inputSnapshot names {len(eintraege)} approval records, exactly one is required"]
    if a_bytes is None:
        return gruende + ["the approval record bytes must be supplied"]
    if hashlib.sha256(a_bytes).hexdigest() != _as_dict(eintraege[0].get("digest")).get("sha256"):
        return gruende + ["the approval record does not hash to its inputSnapshot digest"]
    # The record is no in-toto Statement: it is read in its own module, not through a raw JSON reader here, where
    # every Statement goes through the statement oracle (tests/test_a_statement_says_it_is_an_in_toto_statement.py).
    from ._approval_record import read_approval_record  # noqa: PLC0415
    a, grund = read_approval_record(a_bytes)
    if grund is not None:
        return gruende + [grund]
    if not isinstance(a, dict):
        return gruende + ["the approval record is not a JSON object"]
    fehlt = [k for k in ("approvalId", "approver", "session", "actionDigest", "approvedAt", "validUntil") if k not in a]
    if fehlt:
        return gruende + [f"the approval record lacks {', '.join(fehlt)}"]
    for k in ("approvalId", "approver", "session"):
        if not (isinstance(a[k], str) and a[k]):
            gruende.append(f"approval record {k} is not a non-empty string")
    if not _is_digest(a["actionDigest"]):
        gruende.append("approval record actionDigest is not a digest")
    elif a["actionDigest"] != _as_dict(p.get("proposedAction")).get("parametersDigest"):
        gruende.append("the approval names other action bytes than proposedAction.parametersDigest")
    if a.get("approver") != _as_dict(p.get("principal")).get("id"):
        gruende.append("the approver is not principal.id")
    angenommen, gueltig_bis = _mikrosekunden(a["approvedAt"]), _mikrosekunden(a["validUntil"])
    if angenommen is None or gueltig_bis is None:
        gruende.append("approvedAt or validUntil is not an RFC 3339 UTC timestamp of the draft's form")
    entschieden = _mikrosekunden(p.get("decidedAt"))
    ablauf = _mikrosekunden(_as_dict(p.get("validity")).get("expiresAt"))
    if None in (angenommen, gueltig_bis, entschieden, ablauf, t_mikro):
        if angenommen is not None and gueltig_bis is not None:
            gruende.append("decidedAt, validity.expiresAt or the evaluation time is not readable for the bounds")
    elif not (angenommen <= entschieden <= t_mikro < ablauf <= gueltig_bis):   # type: ignore[operator]
        gruende.append("approvedAt <= decidedAt <= T < validity.expiresAt <= validUntil does not hold")
    return gruende


def _fall_abgelehnt(p: dict) -> "list[str]":
    """Case 2 of Section 3.3, declined (vectors F51 to F53). The reasons it fails; an empty list when it holds."""
    gruende: list[str] = []
    if _as_dict(p.get("decision")).get("verdict") not in ("DENY", "REFUSE"):
        gruende.append("decision.verdict is neither DENY nor REFUSE")
    if "actionOutcome" in p:
        ao = _as_dict(p.get("actionOutcome"))
        if ao.get("status") not in ("notAttempted", "blocked", "refused"):
            gruende.append("actionOutcome.status is not notAttempted, blocked or refused")
        if ao.get("performedAt") is not None or ao.get("outcomeRef") is not None:
            gruende.append("actionOutcome names a performance or an outcome")
    return gruende


def _empty_result() -> dict:
    return {
        "ok": None, "structure_ok": None, "crypto_ok": None, "signer_trusted": None,
        "predicate_type_ok": None, "policy_ok": None, "evidence_bound": None, "audience_ok": None,
        "nonce_ok": None, "freshness_ok": None, "anchors_ok": None, "action_outcome_proven": None,
        "subject_binding": None, "subject_derived_ok": None,
        # Step 10 of Section 3.2 of draft-gruszka-audit-decision-receipts-05 (finding B1, vector F5): whether the
        # action bytes the relying party supplied hash to proposedAction.parametersDigest. None when none were given.
        "action_bytes_ok": None,
        # Section 3.3 (finding B3): whether the receipt holds under the case the relying party chose (approval or
        # declined). None when no case was chosen.
        "case_ok": None,
        # Section 4 (finding B4, Owner choice A on OA-616feb8f26): whether the approval identity is free in the
        # consumption state the relying party supplied. None when no state was given or Case 1 did not hold.
        "consumption_ok": None,
        # Finding 01 / Finding 03 (2026-07 verify-layer hardening, additive): a uniform automation-safety
        # verdict (automation_verdict.automation_summary) and a per-digest EvidenceLevel classification
        # (assurance.classify_digest_evidence) computed at the end of verify — never gate anything on
        # these two here, the old ok/*_proven/evidence_bound fields above are UNCHANGED for compat.
        "automation": None, "evidence_levels": None,
        # relation/v0.1 (EXPERIMENTAL, additive): lineage verdict over the predicate's OPTIONAL
        # relationships edges — None until computed over AUTHENTICATED bytes; never gates `ok`.
        "lineage": None, "lineage_requirement_failed": None, "lineage_ok": None,
        # relation/v0.1 3.4.0 (WP-A/WP-A2): the relations trust-policy verdict — None until a
        # relations policy is evaluated; the stable violation codes (LINEAGE_REQUIREMENT_FAILED /
        # RELATION_SIGNER_UNAUTHORIZED / RELATION_TARGET_MISMATCH) drive the automation blockers + F5.
        "relations_policy_failed": None, "relations_policy_codes": None,
        # Nachtrag 48/48b (`KRAXO-CLOUD-N46B-N48B-BINDUNG-NACH-REVIEW-01`, Z309): what this verification
        # actually verified, captured ONLY on a passing DSSE signature (crypto_ok True). verified_signer_pub_b64
        # is the base64 key the signature verified under; verified_payload_digest is sha256 of the EXACT signed
        # statement bytes (hex). verified_origin is the per-process origin token over these. evaluate_decision_policy
        # binds the result it is handed to the statement + signer it judges with these, so a result that was not
        # produced by this process's verifier for exactly this statement confers no positive verdict. None until set.
        "verified_signer_pub_b64": None, "verified_payload_digest": None, "verified_origin": None,
        "warnings": [], "errors": [],
    }


def _finalize_failclosed(r: dict) -> dict:
    """Finalize a never-raise fail-closed verify result (a parse/structure failure over untrusted input):
    ``ok=False`` plus a consistent automation verdict, so a never-raise verify returns the SAME shape as a
    full run (a consumer reading ``automation.safeForAutomation`` gets False, never None). PB-2026-0717-07."""
    from .automation_verdict import automation_summary  # noqa: PLC0415
    r["ok"] = False
    r["automation"] = automation_summary(r, required_checks={
        "crypto": "crypto_ok", "structure": "structure_ok", "policy": "policy_ok",
        "references": ["evidence_bound", "audience_ok", "nonce_ok", "anchors_ok", "subject_derived_ok",
                       "lineage_ok", "action_bytes_ok", "case_ok", "consumption_ok"],
    })
    return r


@_ein_stand(aussen={"evidence_resolver": "rueckruf"}, rp_trust=_abbild_stand)
def verify_decision_receipt_or_raise(envelope: dict, public_key: bytes, *, strict: bool = False,
                                     expected_audience: str | None = None,
                                     expected_nonce: str | None = None, policy: dict | None = None,
                                     anchors: list | None = None, rp_trust: dict | None = None,
                                     require_derived_subject: bool = False,
                                     evidence_resolver: Callable[[dict], bool] | None = None,
                                     related: dict | None = None, now: int | None = None,
                                     action_bytes: bytes | None = None, case: str | None = None,
                                     approval_record: bytes | None = None,
                                     consumed_state: bytes | None = None,
                                     received_copies: bytes | None = None) -> dict:
    """Explicit-exception variant of :func:`verify_decision_receipt`: raises :class:`BundleFormatError`
    when the payload is not a well-formed in-toto Statement (malformed JSON, duplicate key, bad UTF-8),
    instead of returning a fail-closed verdict. Use :func:`verify_decision_receipt` (never-raise) for
    untrusted input; use this when a malformed payload SHOULD raise (PB-2026-0717-07). The explicit
    signature (not ``*args``) keeps it a first-class, fuzz-soakable/parity-discoverable verify surface."""
    return verify_decision_receipt(
        envelope, public_key, strict=strict, expected_audience=expected_audience,
        expected_nonce=expected_nonce, policy=policy, anchors=anchors, rp_trust=rp_trust,
        require_derived_subject=require_derived_subject, evidence_resolver=evidence_resolver,
        related=related, now=now, action_bytes=action_bytes, case=case,
        approval_record=approval_record, consumed_state=consumed_state, received_copies=received_copies,
        _raise_on_malformed=True)


@_ein_stand(aussen={"evidence_resolver": "rueckruf"}, rp_trust=_abbild_stand)
def verify_decision_receipt(envelope: dict, public_key: bytes, *, strict: bool = False,
                            expected_audience: str | None = None, expected_nonce: str | None = None,
                            policy: dict | None = None, anchors: list | None = None,
                            rp_trust: dict | None = None, require_derived_subject: bool = False,
                            evidence_resolver: Callable[[dict], bool] | None = None,
                            related: dict | None = None, now: int | None = None,
                            action_bytes: bytes | None = None, case: str | None = None,
                            approval_record: bytes | None = None, consumed_state: bytes | None = None,
                            received_copies: bytes | None = None,
                            _raise_on_malformed: bool = False) -> dict:
    """Verify a DSSE-signed Decision Receipt. Crypto first, then structure over the EXACT signed bytes (never
    re-serialized). Returns the snake_case structured result; each check independent, non-applicable = None.

    **Read `ok` (or `crypto_ok`) — never an individual `*_ok` field alone.** `ok` is the aggregate
    verdict (crypto AND structure AND predicate-type AND every applicable trust check). The individual
    fields describe the payload only AFTER authentication: when `crypto_ok` is False the bytes are
    unauthenticated, so the trust-derived fields (`audience_ok`, `nonce_ok`, `evidence_bound`,
    `signer_trusted`, `policy_ok`, `action_outcome_proven`, `subject_derived_ok`) stay None — and
    `anchors_ok` is None, or False when anchors were supplied — and an error is recorded, so a consumer
    that reads e.g. `audience_ok` without checking `crypto_ok`/`ok` cannot read a claim about bytes nobody
    signed. The CLI gates its exit code on `crypto_ok` first (and reports `ok`).

    hash_binding (§7.1): the received payload MUST equal its own RFC-8785 canonicalization; a deviation is a
    fail-closed error. ``rfc8785`` is a dependency of the core install since 3.6.1, and an install that lacks it
    refuses every receipt (``canonical.CanonicalizerUnavailable``); until deep gate run 6 at fda55f98 this said the
    check runs only when rfc8785 is importable.

    Subject binding (Finding 05, mirrors outcome.py): `build_decision_statement` allows a caller to
    OVERRIDE `subject_sha256`, self-attested and NOT cross-checked there. This verify path now classifies
    the binding via `subject_binding.classify_subject` so a subject-rehang is never a ZERO-signal event: an
    `EXTERNAL_ATTESTED` subject is ALWAYS warned (`subject_binding`/`warnings`); `require_derived_subject`
    (opt-in, default False, preserving the documented override use) makes it a hard fail-closed error via
    `subject_derived_ok`.

    Detached anchors (Fix 2 / proofbundle#7): `anchors` is the DETACHED anchor evidence for the decision
    statement's OWN content root (sha256 over the exact signed payload bytes). It is NOT part of the signed
    predicate — an anchor cannot live inside the bytes whose hash it commits. It is verified against the
    content root via the shared anchors layer; `anchors_ok` is True (a full verifying anchor), False (a
    broken / root-mismatched / unknown-type anchor), or None (none supplied, pending-only, or crypto not
    established). Policy evaluation itself is `policy.evaluate_decision_policy` (WP5).

    `evidence_resolver` (Finding 03, additive, default None): an optional callable `f(digest_obj) -> bool`
    that checks a digest-bound field (`actionOutcome.outcomeRef`, each `evidenceRefs[]` entry) against
    ACTUALLY RESOLVED content — the missing wiring for `resolve_evidence_ref`, which existed but was never
    called from verify. When supplied, the corresponding `evidence_levels` entries reach
    `assurance.EvidenceLevel.CONTENT_RESOLVED` instead of stopping at `REFERENCE_WELL_FORMED` (a
    syntactically valid digest, attacker-choosable content) only when it answers the exact `True`; any
    other answer, a truthy one included (`1`, `"true"`, `"false"`, a non-empty list, an object whose
    `__bool__` says True), does not promote. Never changes `action_outcome_proven` /
    `evidence_bound` (unchanged, additive) or the aggregate `ok`.

    `action_bytes` (finding B1 of 2 November 2026, additive, default None): the bytes of the action the relying
    party holds. Step 10 of Section 3.2 of draft-gruszka-audit-decision-receipts-05: where they are given, their
    SHA-256 MUST equal ``proposedAction.parametersDigest.sha256``. `action_bytes_ok` is True when it does, False when
    it does not, when the receipt carries no such digest, or when the value is no bytes, and None when no action
    bytes were given. Judged over authenticated bytes only; a False fails `ok`. Before, a good receipt checked
    against the bytes of another action (vector F5 of the draft) verified with ok True.

    `automation` (Finding 01, additive): a uniform `automationVerdict.automation_summary` verdict —
    `automation["safeForAutomation"]` requires `policy_ok IS True` (never merely `is not False`, unlike the
    permissive `ok` aggregate above) — see `automation_verdict.py`."""
    from . import dsse  # noqa: PLC0415
    from .budget import DEFAULT_BUDGET  # noqa: PLC0415
    r = _empty_result()
    # ONE READING OF THE KEY AND THE POLICY (deep gate 6.2.0 at 2348f0a7, L1-620-T3-01 and L4-620-01).
    # The signature was checked over a plain copy of `public_key`, and the trust pin and the relation-signer
    # pin read the caller's object a second time with `base64.b64encode`, after the caller's evidence
    # resolver and registered anchor verifiers had run: a `bytearray` key a callback rewrote from the signer
    # to a trusted key gave signer_trusted and ok True for a receipt the trusted key never signed. The
    # policy was read through its own `get` and `__getitem__` at the anchor obligation and the relations
    # gate, while `evaluate_decision_policy` read what it stores. Both are read here once, before any
    # caller code runs, and every check below uses these copies. A key that is no bytes-like value is
    # handed on unchanged, so the signature check refuses it as before.
    schluessel = _bytes_von(public_key)
    if schluessel is None:
        schluessel = public_key
    # The action bytes are read here as well, once, by what they store (`_bytes_von`): a value that is no bytes
    # stays None here and is refused at step 10 below, so it never counts as "no action bytes given".
    _aktion = _bytes_von(action_bytes) if action_bytes is not None else None
    # The case and the approval record of Section 3.3 (finding B3), read once as well: the case by its characters,
    # the record as plain bytes. A case that is no known text and a record that is no bytes are refused below.
    _fall = _zeichen_von(case) if case is not None else None
    _freigabe = _bytes_von(approval_record) if approval_record is not None else None
    # Section 4 (finding B4): the consumption state and the received copies, read once as plain bytes.
    _verbrauch = _bytes_von(consumed_state) if consumed_state is not None else None
    _kopien = _bytes_von(received_copies) if received_copies is not None else None
    richtlinie = _richtlinie_von(policy)
    # A dict holding a value that is no JSON value has no plain copy. Its refusal, with the loader's own
    # message, is taken HERE, before any caller code runs (verify lane on pull request 312): handing the
    # live dict to evaluate_decision_policy after the evidence resolver or a registered anchor verifier had
    # run let a callback rewrite it into a policy that trusts the signer, and ok came out True.
    _ablehnung = None
    if richtlinie is None and issubclass(type(policy), dict):
        from .policy import evaluate_decision_policy as _pruefe_richtlinie  # noqa: PLC0415
        _ablehnung = _pruefe_richtlinie({}, {}, policy if policy is not None else {}, signer_public_key_b64="")
        if _ablehnung.get("policy_ok") is not False:
            _ablehnung = {"policy_ok": False, "signer_trusted": False, "errors": [
                "trust policy holds a value that is no JSON value — not evaluated (fail-closed)"]}
    # THE ANCHORS AND THE RELYING PARTY'S TRUST MATERIAL ARE READ HERE AS WELL (deep gate at 7409b123,
    # L1-620v2-T3-01). They were read at the anchor step, after the evidence resolver had run: a resolver that
    # cleared the caller's anchor list hid a failing anchor, and one that wrote a header into `rp_trust`
    # confirmed a pending one, so ok and safeForAutomation came out True. Every entry and `rp_trust` are copied
    # now, before any caller code runs (`anchors._anker_lesen`). What reading them raises is kept and reported at
    # the anchor step, where a refusal of `verify_anchors` was reported before.
    from . import anchors as _anchors_mod  # noqa: PLC0415
    _dr_section = richtlinie.get("decision_receipt") if richtlinie is not None else None
    _wants_anchor = isinstance(_dr_section, dict) and bool(_dr_section.get("require_external_anchor"))
    _anker_gelesen: Any = None
    _anker_fehler: Exception | None = None
    if anchors is not None or _wants_anchor:
        try:
            _anker_gelesen = _anchors_mod._anker_lesen(anchors, rp_trust)
        except Exception as exc:  # noqa: BLE001 - reported fail-closed at the anchor step
            _anker_fehler = exc

    try:
        # PB-2026-0718-11 RE-GATE never-raise: dsse.verify_envelope / load_payload budget-check the payload
        # (_payload_bytes raises BudgetExceeded on an OVERSIZED envelope) BEFORE the parse, and loads_strict's
        # own node/byte caps raise BudgetExceeded on a WIDE payload — all ProofBundleError SIBLINGS of
        # BundleFormatError. So the crypto verify + body load + budget + parse ALL live inside the never-raise
        # try and the except catches ProofBundleError, else an oversized/over-wide untrusted envelope raised a
        # raw uncaught BudgetExceeded DoS out of verify() (breaking never-raise + API/CLI parity — the CLI
        # already caught it via its ProofBundleError handler, the API did not).
        # ONE READING (round 11, class A, owner decision option A): `body` is the payload the signature was
        # checked over, read once from the plain copy of the envelope (`dsse._verify_and_load`). At fa555f13
        # verify_envelope and load_payload read the caller's envelope twice, and a dict subclass answering
        # the second read with another statement got ok=True for a statement the key never signed.
        crypto_ok, body = dsse._verify_and_load(envelope, schluessel, payload_type=INTOTO_STATEMENT_PAYLOAD_TYPE)
        r["crypto_ok"] = bool(crypto_ok)
        if not r["crypto_ok"]:
            # errors[] must never be empty on a forged envelope — a consumer scanning errors[] for problems
            # would otherwise see none. The trust-derived fields below are also left None when crypto failed.
            r["errors"].append(dsse._unverified_sentence(envelope, INTOTO_STATEMENT_PAYLOAD_TYPE))
        # Finding 15b: refuse an absurdly oversized payload before any JSON parsing/canonicalization work.
        # WP-C1: strict parse — a duplicated key (e.g. two `decision` objects) is rejected with a
        # clear fail-closed error instead of last-wins; the canonicality check would also catch it,
        # but only when the rfc8785 extra is installed. Deep gate Z195 (L3-Z195-01): through the ONE
        # Statement oracle, which also refuses a `_type` that is not in-toto Statement v1 — before, a
        # receipt with `_type` absent, null or v0.1 reached structure_ok=true and safeForAutomation=true.
        # The oracle checks input_bytes too; this line keeps the site in the budget call-site registry
        # (tests/test_budget_aufrufpunkte_sind_vollstaendig_erfasst.py), which cannot see inside it.
        DEFAULT_BUDGET.check("input_bytes", len(body))
        statement = load_statement_strict(body, budget=DEFAULT_BUDGET)
        # Nachtrag 48/48b (`KRAXO-CLOUD-N46B-N48B-BINDUNG-NACH-REVIEW-01`, Z309): capture what this verification
        # verified — the signer key and the digest of the EXACT signed statement bytes — and stamp the origin
        # token, ONLY on a passing DSSE signature. evaluate_decision_policy binds the result it is handed to the
        # statement + signer it judges through these; a result not produced by this process's verifier for exactly
        # this statement (a hand-built dict, or one of another receipt) then confers no positive verdict.
        if r["crypto_ok"]:
            import base64 as _b64_cap  # noqa: PLC0415
            _signer_b64 = _b64_cap.b64encode(bytes(schluessel)).decode("ascii")
            _payload_digest = hashlib.sha256(body).hexdigest()
            r["verified_signer_pub_b64"] = _signer_b64
            r["verified_payload_digest"] = _payload_digest
            r["verified_origin"] = _origin_token(_DECISION_ORIGIN_DOMAIN, (_signer_b64, _payload_digest))
    except (ProofBundleError, ValueError, UnicodeDecodeError) as exc:
        # PB-2026-0717-07 / -0718-11 never-raise: untrusted unparseable/oversized/over-wide input yields a
        # STABLE fail-closed verdict (structure_ok=False, ok=False, safeForAutomation=False), never a raw
        # exception — a consumer of verify() can always read a verdict. The specific reason (duplicate key /
        # too deep / budget exceeded) is preserved in errors[]. *_or_raise() is the explicit exception variant.
        r["structure_ok"] = False
        r["errors"].append(f"DSSE payload is not a well-formed in-toto Statement: {exc}")
        if _raise_on_malformed:
            raise BundleFormatError(f"DSSE payload is not a well-formed in-toto Statement: {exc}") from exc
        return _finalize_failclosed(r)

    ptype = statement.get("predicateType") if isinstance(statement, dict) else None
    r["predicate_type_ok"] = ptype == DECISION_RECEIPT_PREDICATE_TYPE
    if not r["predicate_type_ok"]:
        r["errors"].append(f"predicateType is {render_safe(ptype)}, expected decision-receipt/v0.1 (confusion attack?)")

    predicate = statement.get("predicate") if isinstance(statement, dict) else None
    struct_errs = validate_decision_predicate(predicate, strict=strict)
    r["errors"].extend(struct_errs)

    # hash_binding: received bytes must BE their own RFC-8785 canonicalization (verify never re-canonicalizes).
    # Canonicality IS the core guarantee behind the content root. PB-2026-0717-06 (Owner-GO 3.6.1): rfc8785 is
    # now a HARD core dependency, so an absent canonicalizer is a broken install, NOT a lenient mode — the
    # security-verify path fails closed REGARDLESS of `strict` (never a silent pass over possibly non-canonical
    # bytes with ok=true, which was the strict=False False Accept). Only a PRESENT, EQUAL canonicalization passes.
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

    # The predicate-derived fields describe AUTHENTICATED bytes only — never compute them over a payload
    # whose signature failed (mirrors the anchors/policy gates below). On a forged envelope they all stay
    # None, so a consumer can never read e.g. audience_ok=True or action_outcome_proven=True on bytes
    # nobody signed (fix-review: action_outcome_proven was computed pre-auth before).
    # Nachtrag 46c: the single reading of supersededByAttached, reused by the relation origin stamp below. Bound
    # here, before the block that reads the predicate: a signed statement whose predicate is no object skips that
    # block, and the relations gate below raised UnboundLocalError for it (second reading of 4be8f120, F2).
    _sw = None
    # The earliest validUntil of the approval and its received copies (Section 4), read again by the automation verdict.
    _frist: "int | None" = None
    if isinstance(predicate, dict) and r["crypto_ok"]:
        # `related` IS READ BEFORE ANY CALLER CODE RUNS (verify lane on pull request 312): the lineage below
        # read the caller's map after the evidence resolver had run, and a resolver that cleared the map
        # hid an attached retraction, so ok went from False to True. The map is read here ONCE
        # (`relation._related_lesen`), and whether there are targets, the edges and `supersededByAttached` are all
        # judged over that one reading (deep gate run 5 at d388ed3d, L4-620v5-T5-SECOND-READING-01, two of three jurors P1): the
        # question, `verify_relationship_edges` and `successor_warning` were three readings, and a gc callback of
        # the caller that emptied its map between the last two hid the retraction while the edge to the parent
        # stayed VERIFIED, so ok came out True under a policy that refuses the full map and the empty one alike.
        from .relation import _kanten_urteil, _related_lesen, _related_traegt_eintraege  # noqa: PLC0415
        _linie = None
        _related_gelesen = _related_lesen(related)
        if "relationships" in predicate or _related_traegt_eintraege(_related_gelesen):
            from . import anchors as _anchors_for_rel  # noqa: PLC0415
            try:
                _subject_hex = _anchors_for_rel.statement_content_root(body).hex()
            except Exception:
                _subject_hex = None
            _linie = _kanten_urteil(predicate.get("relationships"), _related_gelesen, subject_hex=_subject_hex)
        r["action_outcome_proven"] = action_outcome_proven(predicate)
        if r["action_outcome_proven"] is False:
            r["warnings"].append("actionOutcome.status=executed is self-asserted (no signed outcomeRef)")
        ev = predicate.get("evidenceRefs")
        # None (not vacuous True) when there is nothing to bind — `all([])` is True, but "there are no
        # evidence refs" is not "the evidence is bound". Only digest-SHAPE is checked here; content
        # confirmation is a separate step (resolve_evidence_ref), never implied by evidence_bound.
        if isinstance(ev, list) and ev:
            r["evidence_bound"] = all(isinstance(x, dict) and _is_digest(x.get("digest")) for x in ev)

        # Finding 03 (additive): classify the SAME two digest-bound surfaces onto the EvidenceLevel ladder.
        # Never changes action_outcome_proven / evidence_bound above (those stay pure digest-presence
        # booleans for compat) — this is a STRICTER, more precise parallel view.
        from . import assurance as _assurance  # noqa: PLC0415
        ao = predicate.get("actionOutcome") if isinstance(predicate.get("actionOutcome"), dict) else None
        _ao_applicable = isinstance(ao, dict) and ao.get("status") == "executed"
        # THE DIGEST, NOT ITS WRAPPER (L1-SEM-03 of the self-gate of 2026-07-31, measured again on main
        # 570dd164). `outcomeRef` is {uri, digest}; the classifier and the resolver take the digest object, as
        # each evidenceRefs entry hands them `x.get("digest")`. Handed the wrapper, every executed outcome read
        # CLAIMED with "no well-formed sha256 digest object present", the golden example
        # examples/decision_receipt_allow.json included, and no evidence_resolver could ever promote it.
        _ao_ref = (ao or {}).get("outcomeRef")
        _outcome_level = _assurance.classify_digest_evidence(
            _ao_ref.get("digest") if isinstance(_ao_ref, dict) else None,
            applicable=_ao_applicable, evidence_resolver=evidence_resolver)
        _evref_levels = None
        if isinstance(ev, list) and ev:
            _evref_levels = _assurance.evidence_ladder_summary(*[
                _assurance.classify_digest_evidence(x.get("digest") if isinstance(x, dict) else None,
                                                    evidence_resolver=evidence_resolver)
                for x in ev
            ])
        r["evidence_levels"] = {
            "actionOutcome.outcomeRef": _outcome_level,
            "evidenceRefs": _evref_levels,
        }

        # PB-2026-0717-08: the legacy digest-presence booleans (action_outcome_proven, evidence_bound)
        # OVERSTATE — they read True on a mere well-formed digest (REFERENCE_WELL_FORMED, attacker-choosable
        # content), a STRONGER name than the additive evidence_levels ladder they parallel. They STAY for
        # backward compat (no field removal — the 3.x format is frozen, §0.8), but are DEPRECATED: the ladder
        # is the sole normative assurance semantic. Warn whenever a proven/bound True is not actually backed by
        # a CONTENT_RESOLVED ladder level, so a consumer is never silently misled by the stronger legacy name.
        _EL = _assurance.EvidenceLevel
        _proven_overstated = r["action_outcome_proven"] is True and not (
            isinstance(_outcome_level, dict) and _outcome_level.get("level") == _EL.CONTENT_RESOLVED)
        _bound_overstated = r["evidence_bound"] is True and not (
            isinstance(_evref_levels, dict) and _evref_levels.get("level") == _EL.CONTENT_RESOLVED)
        if _proven_overstated or _bound_overstated:
            r["warnings"].append(
                "DEPRECATED: action_outcome_proven / evidence_bound are digest-presence booleans "
                "(evidence_levels REFERENCE_WELL_FORMED — attacker-choosable content), NOT a content proof. "
                "Use evidence_levels; only CONTENT_RESOLVED (an evidence_resolver confirmed the bytes) is a "
                "real binding. These legacy fields will be removed in the next breaking format version.")

        # relation/v0.1 (EXPERIMENTAL, additive): evaluate the OPTIONAL relationships edges against
        # caller-attached targets (`related`, offline — the CLI's --with-related). Computed ONLY over
        # authenticated bytes (this block), NEVER feeds `ok`/crypto (lattice monotonicity); a lineage
        # FAIL surfaces via errors[] and the policy layer, not by flipping the crypto verdict.
        # Whether targets are attached is read from what the map stores, never through the caller's own
        # `__bool__` or `__len__` (`_related_traegt_eintraege` of the one reading): a map that said it was empty skipped this
        # block and hid an attached retraction from `reject_superseded`, and `ok` came out True.
        # The lineage was computed above, before the evidence resolver ran (`_linie`); it is recorded here,
        # where it always stood, so the order of the warnings is unchanged.
        if _linie is not None:
            r["lineage"] = _linie
            # Advisory by default; the policy's reject_superseded turns it into a blocker below. Set by the engine
            # over the one reading of the map, and only read here (and passed to the origin stamp, not re-read).
            _sw = r["lineage"].get("supersededByAttached")
            if _sw:
                r["warnings"].append(f"lineage: {_sw}")
            if r["lineage"]["lineage"] == "FAIL":
                r["errors"].extend(r["lineage"]["errors"] or ["relation: lineage verification FAILED"])
            # No-Fake (6-Linsen-Audit L2, 2026-07-16): a REQUESTED lineage check that FAILs must be
            # visible in the aggregate `ok` and `automation` — like every other error category in this
            # result — not only at the CLI exit code. lineage_ok is False on FAIL, and since B22 also when an
            # attached target did not verify (below), whatever the label; otherwise DECLARED_UNRESOLVED and
            # NOT_EVALUATED are honest non-fails and stay None. This tightens the verdict downward; it NEVER
            # lifts it (crypto_ok is untouched, lattice monotonicity preserved).
            r["lineage_ok"] = False if r["lineage"]["lineage"] == "FAIL" else None
            # B22 (2026-11-09, measured on main 6b63cda8): an attached target that does not verify under its key
            # was judged only where an edge names it, so a target no edge names was ignored and `ok` stayed
            # True, although the caller asked for it to be verified. Every attached target that is not a
            # verified dict fails the requested lineage check; the lineage label is left as the engine set it.
            _unbelegt = [lbl for lbl, ziel, _grund in _related_gelesen[1]
                         if not (type(ziel) is dict and ziel.get("verified") is True)]
            if _unbelegt and r["lineage"]["lineage"] != "FAIL":
                r["lineage_ok"] = False
                r["errors"].append(f"relation:target_verification_failed: {len(_unbelegt)} attached related "
                                   "target(s) did not verify under their key (fail-closed)")
        # 3.1.2 fail-closed fix (audit 2026-07-13, sibling of the eval-path F4 hardening and the decision
        # template/expiry gates): a relying party who supplies expected_audience/expected_nonce is ASKING for
        # RFC-9901-§7.3-style replay/audience binding. If the receipt carries NO validity object (or a
        # non-dict one), the previous `if isinstance(val, dict):` guard SKIPPED the checks entirely →
        # audience_ok/nonce_ok stayed None → the CLI exit gate (None is not False) let it pass exit 0: a
        # requested binding silently unenforced (fail-OPEN downgrade). Evaluate against {} instead, so an
        # absent validity/audience/nonce is a FAIL (fail-closed), never a silent pass.
        _val = predicate.get("validity")
        _validity = _val if isinstance(_val, dict) else {}
        if expected_audience is not None:
            # audience MUST be a real JSON array: with a STRING value Python's `in` degrades to
            # SUBSTRING matching ("rp.example" in "rp.example" is True) — a wrong-TYPE audience
            # would satisfy the binding (found by the 3.1.3 regression corpus, fail-closed now).
            # The expectation is compared by its CHARACTERS (round 12, lens run 11 O1's siblings):
            # at cd5d39f4 `in` asked a `str` subclass's own `__eq__` for every element, and it answered
            # True for another audience. An expectation that is no string never matches.
            _aud = _validity.get("audience")
            _erwartet = _zeichen_von(expected_audience)
            r["audience_ok"] = isinstance(_aud, list) and _erwartet is not None and _erwartet in _aud
            if not r["audience_ok"]:
                r["errors"].append(
                    "audience mismatch or absent validity.audience — requested audience binding cannot be "
                    "enforced (cross-audience replay?, fail-closed)")
        if expected_nonce is not None:
            # By its characters as well (round 12): a `str` subclass's own `__eq__` answered True for
            # another nonce at cd5d39f4.
            _erwartet = _zeichen_von(expected_nonce)
            r["nonce_ok"] = _erwartet is not None and _validity.get("nonce") == _erwartet
            if not r["nonce_ok"]:
                r["errors"].append(
                    "nonce mismatch or absent validity.nonce — requested replay binding cannot be enforced "
                    "(replay?, fail-closed)")
        # Step 10 of Section 3.2 of draft-gruszka-audit-decision-receipts-05 (finding B1, vector F5): where the
        # relying party supplies the action bytes, their SHA-256 MUST equal proposedAction.parametersDigest.sha256.
        # A receipt that names its parameters by reference only carries no digest the bytes could match, so given
        # bytes fail it; supplied bytes are a requested binding, never a silent pass (as with --aud/--nonce).
        if action_bytes is not None:
            _pd = _as_dict(_as_dict(predicate.get("proposedAction")).get("parametersDigest")).get("sha256")
            if _aktion is None:
                r["action_bytes_ok"] = False
                r["errors"].append("action bytes must be bytes — the requested action binding cannot be "
                                   "checked (fail-closed)")
            elif not (isinstance(_pd, str) and _SHA256_HEX.match(_pd)):
                r["action_bytes_ok"] = False
                r["errors"].append("action bytes supplied but the receipt carries no proposedAction.parametersDigest "
                                   "— nothing binds them (step 10, fail-closed)")
            else:
                r["action_bytes_ok"] = hashlib.sha256(_aktion).hexdigest() == _pd
                if not r["action_bytes_ok"]:
                    r["errors"].append("action bytes do not match proposedAction.parametersDigest (step 10, "
                                       "fail-closed)")
        # Nachtrag 49 K4-01 (`KRAXO-CLOUD-N49-ZEIT-UND-GUELTIGKEIT-01`, Z309): a declared validity.expiresAt is
        # part of the verdict, judged against ONE evaluation time — the `now` POSIX-seconds parameter when the
        # relying party supplies it, else the wall clock read once here (never an artifact time). An expired or
        # unreadable expiry fails closed via `freshness_ok`; an ABSENT expiresAt leaves freshness_ok None (not
        # applicable). Judged only here, over authenticated bytes.
        # Nachtrag 49b CX-01 (`KRAXO-CLOUD-N49B-ZEIT-AN-JEDEM-RAND-01`, Z309): the gate is KEY presence, not VALUE
        # presence. A declared expiresAt whose value is unreadable — a JSON null included — is a present-but-
        # unreadable expiry and fails closed (via `_expiresat_posix(None) -> None` below), never silently
        # not-applicable. Only a MISSING key is not-applicable. (At N49 a null value read as a missing key.)
        # Addendum R6a-5 / R6a-6 (`KRAXO-CLOUD-R6A-SIEBEN-P1-VOR-CRIT-JSON-01`, Z309): establish the ONE
        # evaluation instant for this verify at a single edge, so the receipt freshness and the policy
        # lifecycle (judged below) are read at exactly the same time. An explicit `now` is validated ONCE here
        # (the one rule for a caller's number, _plain_value.plain_int — an int subclass runs no method): a value
        # that is not an exact POSIX-seconds int, or one outside datetime's range (e.g. year 10000), is a
        # malformed relying-party clock and fails the verdict closed REGARDLESS of whether validity.expiresAt is
        # present (R6a-5) — never silently re-read from the wall clock. When `now` is omitted the wall clock is
        # read EXACTLY ONCE here (R6a-6); the SAME instant threads the freshness check below and the policy
        # clock, so two independent readings can never straddle a validity boundary.
        from ._plain_value import plain_int  # noqa: PLC0415
        _now_invalid = False
        _eval_now_posix: "int | float | None"
        if now is None:
            _eval_now_posix = time.time()   # the single wall-clock reading for this whole verify
        else:
            _np0 = plain_int(now)
            if _np0 is None:
                _now_invalid, _eval_now_posix = True, None
            else:
                try:
                    datetime.fromtimestamp(_np0, tz=timezone.utc)   # reject an out-of-range instant (year 10000)
                except (OverflowError, OSError, ValueError):
                    _now_invalid, _eval_now_posix = True, None
                else:
                    _eval_now_posix = _np0
        if _now_invalid:
            # R6a-5: a malformed explicit evaluation time fails every time-dependent axis closed, with NO
            # wall-clock fallback — whether or not the receipt declares an expiresAt.
            r["freshness_ok"] = False
            r["errors"].append("decision receipt now (evaluation time) must be a POSIX-seconds integer in "
                               "range (fail-closed; a malformed evaluation time is never re-read from the "
                               "wall clock)")
        elif "expiresAt" in _validity:
            _exp = _validity.get("expiresAt")
            _exp_posix = _expiresat_posix(_exp)
            _en = cast("int | float", _eval_now_posix)   # not None in this branch (not _now_invalid)
            if _exp_posix is None:
                r["freshness_ok"] = False
                r["errors"].append("validity.expiresAt is not a readable RFC3339 'Z' timestamp (fail-closed)")
            elif _en >= _exp_posix:
                r["freshness_ok"] = False
                r["errors"].append("decision receipt is expired: validity.expiresAt is at or before the "
                                   "evaluation time (fail-closed)")
            else:
                r["freshness_ok"] = True
        # Section 3.3 of draft-gruszka-audit-decision-receipts-05 (finding B3): the checks of the case the relying party
        # chose, over authenticated bytes, at the one evaluation time T of this verify. An unknown case, a record that
        # is no bytes, and a record given without the approval case fail closed.
        if case is not None or approval_record is not None:
            _t_mikro = (None if _eval_now_posix is None else round(_eval_now_posix * 1_000_000))
            if _fall not in _FAELLE:
                _gruende = [f"the case must be one of {list(_FAELLE)} (Section 3.3)"]
            elif approval_record is not None and (_fall != "approval" or _freigabe is None):
                _gruende = ["an approval record is checked under the approval case only, and as bytes"]
            elif _fall == "approval":
                _gruende = _fall_freigabe(predicate, _freigabe, _t_mikro)
            else:
                _gruende = _fall_abgelehnt(predicate)
            r["case_ok"] = not _gruende
            r["errors"].extend(f"case {_fall or '?'}: {g} (Section 3.3, fail-closed)" for g in _gruende)
        # Section 4 of the draft (finding B4, Owner choice A on OA-616feb8f26): approvals are honoured at most once. The
        # relying party supplies its consumption state (and, optionally, the copies of the approval it received); this
        # verifier reads them, never writes them and never marks anything consumed. Judged only after Case 1 holds.
        if consumed_state is not None or received_copies is not None:
            from ._approval_record import (approval_identity, read_approval_record,  # noqa: PLC0415
                                           read_consumption_state, read_received_copies)
            _vgruende: list[str] = []
            _beurteilt = True   # False: Case 1 does not hold, Section 4 applies after a pass only
            if _fall != "approval" or approval_record is None:
                _vgruende.append("a consumption state is checked under the approval case with its record only")
            elif r["case_ok"] is not True:
                _beurteilt = False
            elif _verbrauch is None:
                _vgruende.append("received copies or a state that is no bytes cannot be checked without the "
                                 "consumption state (item 5)")
            else:
                _stand_gelesen, _grund = read_consumption_state(_verbrauch)
                _a, _ = read_approval_record(_freigabe) if _freigabe is not None else (None, None)
                _kennung = approval_identity(_a)
                if _grund is not None:
                    _vgruende.append(_grund)
                elif _kennung is None:
                    _vgruende.append("the approval record carries no approval identity (item 2)")
                else:
                    for _gen, _menge in (_stand_gelesen or {}).items():
                        if _kennung in _menge:
                            _vgruende.append(f"approval identity {_kennung} is already consumed in generation {_gen!r} "
                                             "(items 1 and 4)")
                    _a_d = _a if isinstance(_a, dict) else {}
                    _bis = [_mikrosekunden(_a_d.get("validUntil"))]
                    if received_copies is not None:
                        _gelesen, _kgrund = read_received_copies(_kopien) if _kopien is not None else (
                            None, "the received copies are no bytes (item 2)")
                        if _kgrund is not None:
                            _vgruende.append(_kgrund)
                        else:
                            # Every copy is read whole before it is matched (review 1 of the B1 to B4 series, finding
                            # 4): a copy of any identity whose validUntil is not readable refuses, never disappears.
                            for _i, _k in enumerate(_gelesen or []):
                                _k_bis = _mikrosekunden(_k.get("validUntil"))
                                if _k_bis is None:
                                    _vgruende.append(f"received copy {_i} carries no validUntil of the draft's form "
                                                     "(item 2)")
                                elif approval_identity(_k) == _kennung:
                                    _bis.append(_k_bis)
                    _grenzen = [b for b in _bis if b is not None]
                    if len(_grenzen) != len(_bis) or _t_mikro is None:
                        _vgruende.append("a validUntil of the approval or its copies, or T, is not readable (item 2)")
                    elif not _t_mikro < (_frist := min(_grenzen)):
                        _vgruende.append("T is not earlier than the earliest validUntil of the approval identity "
                                         "among the copies received (item 2)")
            if _beurteilt:
                r["consumption_ok"] = not _vgruende
                r["errors"].extend(f"relying party, Section 4: REFUSE — {g}" for g in _vgruende)

    # Subject binding (Finding 05, release-review #4 parity with outcome.py): classify whether the subject
    # genuinely commits to the predicate so a consumer never gets ZERO signal on a subject-rehang override.
    # An EXTERNAL_ATTESTED subject is ALWAYS warned; require_derived_subject makes it a hard fail-closed
    # error (opt-in, preserves the documented build_decision_statement override use).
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
                    # Deep gate 2026-09-05, L4-02: a multi-subject statement never binds silently to
                    # subject[0] on THIS side of the invariant either. It is not "external" — it is
                    # undecided which object the receipt speaks about, and that is its own state.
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
                # classify_subject raised (e.g. a predicate the JCS canonicalizer rejects). Do NOT silently
                # pass the gate on a coincidence elsewhere — make the fail-closed explicit.
                r["subject_derived_ok"] = False
                r["errors"].append(
                    "require_derived_subject: could not classify the subject binding (canonicalization raised) "
                    "— fail-closed")
        elif require_derived_subject:
            r["subject_derived_ok"] = False
            r["errors"].append(
                "require_derived_subject but RFC-8785 canonicalizer unavailable — cannot verify subject "
                "derivation (install proofbundle[eval]), fail-closed")

    # Detached anchors (Fix 2): verify anchor evidence for the statement's OWN content root — sha256 over the
    # EXACT signed payload bytes (never re-canonicalized), computed only once the bytes are authentic+canonical.
    # The anchors and `rp_trust` were read at entry (`_anker_gelesen`, `_anker_fehler`).
    anchor_status = None
    if anchors is not None or _wants_anchor:
        if not (r["crypto_ok"] and canonical_ok is not False):
            anchor_status = "FAIL"
            r["anchors_ok"] = False
            r["errors"].append(
                "cannot verify anchors: payload is not authentic + RFC-8785 canonical (fail-closed)")
        else:
            content_root = _anchors_mod.statement_content_root(body)
            # WP-A1: thread the relying-party trust material so a real OTS/rfc3161 statement anchor can
            # confirm here (the bundle's frozen material is never trust). Without it a time anchor is
            # needs_rp_trust — fail-closed, not a silent frozen pass.
            # RE-GATE never-raise (REGATE-CRYPTO-01 / F3): a caller-supplied malformed anchor (a non-dict
            # entry, an unknown field, invalid base64, or a non-list `anchors`) makes verify_anchor(s) raise
            # BundleFormatError. On this never-raise surface that must be a fail-closed anchors verdict, not a
            # raw traceback out of verify() — verify_anchor already returns fail-closed dicts for bad
            # target/type/root, so a malformed entry is the SAME class of outcome (deny), just surfaced here.
            # The list was read at entry by what it stores (`anchors._anker_lesen` reads it through the base
            # type's iteration). `anchors or []` asked the caller's list whether it is empty, and one that stored
            # an anchor over another root and said it was empty hid it (deep gate 6.2.0 at 2348f0a7, L3-620-02).
            # A value that is not None and no list is refused, a falsy one included (L4-620b-01).
            try:
                if _anker_fehler is not None:
                    raise _anker_fehler
                ar = _anchors_mod._anker_urteil(_anker_gelesen, target_roots={"statement": content_root})
            except (ProofBundleError, ValueError, TypeError, OverflowError, RecursionError) as exc:
                # deep gate 2026-09-05 (L2-BDOS-RENDER-NEIGHBOURS-01): this guard caught ProofBundleError
                # only, so a render-class escape from the anchor layer (a huge int in `type`, a mixed-type
                # key set) left this documented never-raise surface as a raw ValueError/TypeError. The anchor
                # sites are rendered bounded now; this guard closes the family at the consumer as well, so a
                # future render escape one layer down is still a fail-closed anchors verdict here.
                anchor_status = "FAIL"
                r["anchors_ok"] = False
                r["errors"].append("anchor verification refused malformed anchor input (fail-closed): "
                                   f"{render_safe(exc, quote=False)}")
                ar = None
            except Exception as exc:  # noqa: BLE001 - never-raise: anything else from the anchor layer fails closed
                # Round 5 (review of c8865652, F1): the anchor layer runs caller code (a registered verifier,
                # the objects of a caller-built anchor list), and a RuntimeError from it escaped this guard,
                # which took only the typed errors above, out of this never-raise surface (measured on
                # 3d5b992a). verify_anchors now refuses such input with BundleFormatError itself; this arm keeps
                # the guard whole for anything else. Only the type is named: rendering the exception could run
                # the caller's code again.
                anchor_status = "FAIL"
                r["anchors_ok"] = False
                r["errors"].append("anchor verification failed on an error of type "
                                   f"{type_name(exc)} (fail-closed)")
                ar = None
            if ar is not None:
                # Per-anchor, not the aggregate: a broken/unknown anchor is fail-closed (a tamper signal), but
                # a FULL verifying anchor satisfies the obligation even when bundled with a pending one — the
                # aggregate WARN would otherwise wrongly reject a receipt that DOES carry a full time anchor.
                _results = _as_list(ar.get("results"))
                _has_fail = any(not x["ok"] and not x["warn"] for x in _results)
                _has_full = any(x["ok"] and not x["warn"] for x in _results)
                _has_pending = any(x["warn"] for x in _results)
                anchor_status = ("FAIL" if _has_fail else "PASS" if _has_full
                                 else "WARN" if _has_pending else ar["status"])
                r["anchors_ok"] = (True if anchor_status == "PASS"
                                   else False if anchor_status == "FAIL" else None)
                if anchor_status == "WARN":
                    r["warnings"].append(
                        f"anchor(s) pending / inclusion-only — not a full time anchor: {ar['detail']}")
                elif anchor_status == "FAIL":
                    r["errors"].append(f"anchor verification failed: {ar['detail']}")

    # Trust policy (v0.2 decision_receipt section) over the CRYPTO-VERIFIED statement. WP5. A policy is NEVER
    # evaluated on unverified bytes (fail-open fix, mirrors the eval path): if crypto did not pass, policy_ok
    # and signer_trusted stay None — a policy is never a reason to trust bytes whose signature failed.
    # The argument's own type decides (`issubclass`), not `isinstance`, which believes a `__class__` claim:
    # an object that claims to be a dict is no policy, and it is refused like any other non-dict.
    if policy is not None and not issubclass(type(policy), dict):
        # RE-GATE never-raise (F2 / REGATE-CRYPTO-02): a caller-supplied non-dict `policy` (a JSON scalar
        # or list) must be a fail-closed policy verdict, not a raw AttributeError out of policy.get(...) —
        # evaluate_decision_policy is defended too (layer a), this is the call-site layer (b). A
        # requested-but-malformed policy is NEVER a silent pass (fail-open): it fails policy_ok.
        r["policy_ok"] = False
        r["errors"].append("trust policy must be a JSON object — malformed policy argument (fail-closed)")
    elif issubclass(type(policy), dict) and isinstance(predicate, dict):
        if not r["crypto_ok"]:
            r["warnings"].append("crypto verification did not pass — trust policy not evaluated")
        else:
            import base64  # noqa: PLC0415
            from .policy import _regelfehler, evaluate_decision_policy  # noqa: PLC0415
            # Every rule the policy sets is one this verifier applies (T16, `policy._regelfehler`): the decision
            # section, the relations rules (the gate below) and the shared fields. Any other rule, an eval, anchors or
            # `reject_retracted` rule, refuses the policy. The decision section and the shared fields are judged by
            # `evaluate_decision_policy`, which gets the policy without the relations section judged below.
            _regel = _regelfehler(richtlinie, "verify_decision_receipt") if richtlinie is not None else None
            if _ablehnung is not None:   # the plain copy is missing: the refusal taken at entry
                pe = _ablehnung
            elif _regel is not None:
                pe = {"policy_ok": False, "signer_trusted": None, "errors": [_regel]}
            else:
                # Nachtrag 49b CX-03 / Addendum R6a-6: the policy lifecycle is judged at the SAME single
                # instant established at the edge above — the receipt's POSIX `now`, or, when `now` was omitted,
                # the ONE wall-clock reading taken there (never a fresh, second wall-clock read, which could
                # straddle a validity boundary). A malformed explicit `now` already failed the verdict closed
                # above (R6a-5); here it refuses the policy rather than silently falling back to the wall clock.
                if _now_invalid:
                    pe = {"policy_ok": False, "signer_trusted": None,
                          "errors": ["policy not evaluated: the evaluation time (now) is malformed "
                                     "(fail-closed)"]}
                else:
                    # 6.2.1 R6b-4 (Z309): the same instant, not truncated. `int(...)` cut the wall-clock reading
                    # to the whole second, so at 00.75 a policy that ended at 00.5 was still valid and one that
                    # began at 00.5 was not yet valid, while the receipt was judged at 00.75.
                    _pol_now = datetime.fromtimestamp(cast("int | float", _eval_now_posix), tz=timezone.utc)
                    pe = evaluate_decision_policy(
                        statement, r, {k: v for k, v in richtlinie.items() if k != "relations"},
                        signer_public_key_b64=base64.b64encode(schluessel).decode(), anchor_status=anchor_status,
                        now=_pol_now)
            r["policy_ok"] = pe["policy_ok"]
            r["signer_trusted"] = pe["signer_trusted"]
            r["errors"].extend(pe["errors"])
            # Honesty warning — a decision policy that constrains the verdict/type but pins NO
            # trusted_decision_makers means POLICY: OK proves integrity by an UNKNOWN signer.
            # DECISION-SPECIFIC (fix-review): the shared policy_warnings()/_attributes_to_nobody also
            # counts allowed_issuers / signature.require_expected_signer as "pins a signer" — but those
            # are EVAL-bundle concepts that evaluate_decision_policy never reads, so an orthogonal
            # allowed_issuers block in a v0.2 policy would wrongly suppress this warning for a decision
            # receipt signed by anyone. Gate solely on decision_receipt.trusted_decision_makers here.
            _dr = richtlinie.get("decision_receipt") if richtlinie is not None else None
            if isinstance(_dr, dict) and not _dr.get("trusted_decision_makers"):
                r["warnings"].append(
                    "attributes to nobody: the policy pins no decision maker (no "
                    "decision_receipt.trusted_decision_makers) — POLICY: OK then proves integrity by an "
                    "UNKNOWN signer. Pin the expected decision-maker key(s).")

    # relation/v0.1 policy gate (relations section, LIVE): a violation fails policy_ok (exit-3 class)
    # and raises the dedicated automation blocker LINEAGE_REQUIREMENT_FAILED below — it NEVER touches
    # the crypto verdict (lattice monotonicity). require_relation_resolution is conditional on
    # presence: a named relation that appears as an edge MUST be VERIFIED (attached + standalone-
    # verified); an absent relation is no violation.
    # The section by what the policy stores (`_abschnitt_von`, deep gate 6.2.0, L4-620-01): from the one
    # copy, or as stored when the policy holds a value that is no JSON value, so the gate still refuses an
    # unreadable section with its own code.
    _rel = _abschnitt_von(policy, richtlinie, "relations", _FEHLT) if issubclass(type(policy), dict) else _FEHLT
    # Every present section goes to the gate, which refuses one that is no dict with its own code (deep gate at
    # 7409b123, the sweep of L4-620b-01), JSON null included (the cross-check of 2026-09-29); only an absent
    # section is no relations rule.
    if _rel is not _FEHLT and r["crypto_ok"]:
        import base64 as _b64_rel  # noqa: PLC0415
        from .relation import _abschnitt_urteil, _stamp_lineage_origin  # noqa: PLC0415
        # Nachtrag 48/48b (Z309, F2): stamp the lineage result with the key this receipt verified under, so
        # relation_signer is bound to the verified successor receipt (only on a passing signature, which this
        # branch already requires). A relation_signer rule confers trust only on a lineage result so stamped.
        _successor_b64 = _b64_rel.b64encode(schluessel).decode()
        _stamp_lineage_origin(r.get("lineage"), _successor_b64, _sw)
        _viol = _abschnitt_urteil(
            _rel, _as_dict(r.get("lineage")),
            successor_key_b64=_successor_b64)
        if _viol:
            r["policy_ok"] = False
            # WP-A3 / F5 driver: any relations violation means a REQUESTED relation surface did not
            # cleanly resolve — reflected in referencesResolved below.
            r["relations_policy_failed"] = True
            _codes = {v["code"] for v in _viol}
            if "LINEAGE_REQUIREMENT_FAILED" in _codes:
                r["lineage_requirement_failed"] = True
            for v in _viol:
                r["errors"].append(f"{v['code']}: {v['message']}")
            r["relations_policy_codes"] = sorted(_codes)

    # Aggregate verdict: authenticated AND well-structured AND no applicable trust check FAILED.
    # None means not-applicable (passes); only an explicit False fails the aggregate.
    r["ok"] = bool(
        r["crypto_ok"] and r["structure_ok"] and r["predicate_type_ok"]
        and r["policy_ok"] is not False and r["signer_trusted"] is not False
        and r["audience_ok"] is not False and r["nonce_ok"] is not False
        and r["freshness_ok"] is not False
        and r["evidence_bound"] is not False and r["anchors_ok"] is not False
        and r["subject_derived_ok"] is not False and r["lineage_ok"] is not False
        and r["action_bytes_ok"] is not False and r["case_ok"] is not False
        and r["consumption_ok"] is not False)

    # Finding 01 (additive): the STRICTER automation-safety verdict — policy_ok must be True, never merely
    # "not False" — never changes `ok` above.
    from .automation_verdict import automation_summary  # noqa: PLC0415
    r["automation"] = automation_summary(r, required_checks={
        "crypto": "crypto_ok", "structure": "structure_ok", "policy": "policy_ok",
        "references": ["evidence_bound", "audience_ok", "nonce_ok", "anchors_ok", "subject_derived_ok",
                       "lineage_ok", "action_bytes_ok", "case_ok", "consumption_ok"],
    })
    # Bug-hunt follow-up (3.6.2, P1): mirror the eval-path SIGNER_NOT_PINNED bar (bundle.py:617-619) onto
    # the decision automation surface. automation_summary carries NO signer dimension, so a crypto-valid
    # decision receipt whose policy makes policy_ok=True but pins NO decision-maker (signer_trusted is None
    # — the 'attributes to nobody' case that only emitted a stderr warning above) wrongly stayed
    # safeForAutomation=True. A receipt that attributes to nobody is never automation-safe; block it, and
    # name SIGNER_NOT_PINNED so a consumer sees the reason. Only ADDS a blocker (never turns it true); the
    # pinned-and-matched safe case (signer_trusted is True) is untouched, and an explicit rejection
    # (signer_trusted is False) already fires POLICY_FAILED via policy_ok=False.
    if (r.get("crypto_ok") and r.get("signer_trusted") is not True
            and isinstance(r.get("automation"), dict)):
        _blk = r["automation"].setdefault("automationBlockers", [])
        if r.get("signer_trusted") is None and "SIGNER_NOT_PINNED" not in _blk:
            _blk.append("SIGNER_NOT_PINNED")
        r["automation"]["safeForAutomation"] = False
    # relation/v0.1: the dedicated blocker name (LIVE, not dormant) — POLICY_FAILED already fires via
    # policy_ok=False above; this names the REASON so a consumer can distinguish a lineage gate from
    # any other policy failure. Only ever ADDS a blocker (never turns safeForAutomation true).
    if r.get("relations_policy_failed") and isinstance(r.get("automation"), dict):
        blockers = r["automation"].setdefault("automationBlockers", [])
        for _code in (r.get("relations_policy_codes") or ["LINEAGE_REQUIREMENT_FAILED"]):
            if _code not in blockers:
                blockers.append(_code)
        r["automation"]["safeForAutomation"] = False
        # WP-A3 / F5: a REQUESTED relation that did not cleanly resolve must not read as
        # referencesResolved=true. Only touched on a real relations violation (bidirectional: a
        # non-lineage receipt / a satisfied policy leaves the field exactly as automation_summary set it).
        r["automation"]["referencesResolved"] = False
    # Addendum R6a-4 (`KRAXO-CLOUD-R6A-SIEBEN-P1-VOR-CRIT-JSON-01`, SPEC 403-410): safeForAutomation is a
    # PRESENT-tense verdict. Its policy-lifecycle AND receipt-freshness inputs are evaluated at the REAL
    # current time, NOT the (possibly historical) `now` that drove policy_ok, freshness_ok and the CLI exit
    # code — so a policy that is expired OR not-yet-valid TODAY keeps safeForAutomation False even when an
    # explicit historical evaluation time made the POLICY verdict pass (POLICY_EXPIRED / POLICY_NOT_YET_VALID,
    # mirroring the eval path). This fires only in historical mode (an explicit `now`): in present mode the
    # policy_ok evaluation already used today, so an expired policy already blocks via POLICY_FAILED. It only
    # ever ADDS a blocker and sets safeForAutomation False — never lifts it.
    if (now is not None and richtlinie is not None and r.get("crypto_ok")
            and isinstance(r.get("automation"), dict)):
        from .policy import policy_expired as _pexp, policy_not_yet_valid as _pnyv  # noqa: PLC0415
        _present = datetime.now(timezone.utc)   # the single present-time reading for the automation gate
        _today_expired = _pexp(richtlinie, now=_present) is True
        _today_nyv = _pnyv(richtlinie, now=_present) is True
        if _today_expired or _today_nyv:
            _lifeblk = r["automation"].setdefault("automationBlockers", [])
            if _today_expired and "POLICY_EXPIRED" not in _lifeblk:
                _lifeblk.append("POLICY_EXPIRED")
            if _today_nyv and "POLICY_NOT_YET_VALID" not in _lifeblk:
                _lifeblk.append("POLICY_NOT_YET_VALID")
            r["automation"]["safeForAutomation"] = False
        # Addendum R6b-6 (`KRAXO-CLOUD-621-KERN-R6B-UND-ZT-01`, = F4 group 3): the receipt's OWN freshness is a
        # present-tense automation input too — the remaining neighbour path of R6a-4. `freshness_ok` above was
        # judged at the (possibly historical) evaluation instant and may stay historically True (the receipt
        # WAS fresh THEN — kept, that is the honest historical reading, and the exit code / POLICY status are
        # untouched). But a receipt whose validity.expiresAt is at or before the REAL present time is not fresh
        # TODAY, so it must not earn a present automation release even under a policy valid today. Judged at the
        # SAME present instant as the policy lifecycle just above. Fail-closed: an expired (or, defensively, a
        # present-but-unreadable) expiry blocks with RECEIPT_EXPIRED; an ABSENT expiresAt is not-applicable and
        # never blocks. In present mode the SAME expiry already fails freshness_ok -> ok -> RECEIPT_NOT_OK, so
        # this changes nothing there; it only ADDS a blocker and sets safeForAutomation False — never lifts it.
        if _receipt_expired_at(predicate, _present):
            _freshblk = r["automation"].setdefault("automationBlockers", [])
            if "RECEIPT_EXPIRED" not in _freshblk:
                _freshblk.append("RECEIPT_EXPIRED")
            r["automation"]["safeForAutomation"] = False
        # The approval of Case 1 and the earliest validUntil of its received copies (Section 4) are present-tense
        # inputs for the same reason, judged at the same present instant. Case 1 held at the instant asked, so
        # approvedAt <= decidedAt < validUntil; what is left to ask is whether today lies between the last two. The
        # expiry of the receipt itself is named above. `case_ok` and `consumption_ok` stay the answer at the instant
        # asked; this only ever blocks.
        if r["case_ok"] is True and _fall == "approval" and isinstance(predicate, dict):
            from ._approval_record import read_approval_record  # noqa: PLC0415
            _heute = round(_present.timestamp() * 1_000_000)
            _ab = _mikrosekunden(predicate.get("decidedAt"))
            _record = _as_dict(read_approval_record(_freigabe or b"")[0])
            _ende = _frist if _frist is not None else _mikrosekunden(_record.get("validUntil"))
            if _ab is None or _ende is None or not _ab <= _heute < _ende:
                r["automation"].setdefault("automationBlockers", []).append("APPROVAL_NOT_CURRENT")
                r["automation"]["safeForAutomation"] = False
    return r
