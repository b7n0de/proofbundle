#!/usr/bin/env python3
"""The pilot profile `github-write/1`: an approved agent write, and what GitHub shows of it.

A profile over the two predicates as they ship, not a new predicate and no new field. The outbound
gate's verdict is a `decision-receipt/v0.1`; what an observer reads from the GitHub API after the write
is an `action-outcome/v0.1` bound to it. This module builds both for the pilot's vectors and decides,
for one decision and at most one outcome, whether the approved action arrived as approved.

Where each aspect lives (docs/pilot/pilot_profile.md has the full table):

  byte identity   proposedAction.parametersDigest = SHA-256 of the approved bytes;
                  outcome requestedActionDigest must equal it, outcome effectDigest = SHA-256 of the bytes
                  GitHub stores
  subject         the decision Statement's subject is derived from its predicate (checked); the outcome
                  is bound to the decision's content root (decisionRef)
  issuer role     the decision is signed by the pinned gate key and names the gate as decisionMaker; the
                  outcome is signed by the pinned observer key; executor.id is the account GitHub reports
  policy digest   policyBoundary.policyDigest (required in strict mode)
  action id,      decisionId = "<action id>#<attempt>"; validity.nonce of both receipts is that decisionId
  attempt         receipts
  kind            decisionType = preActionAuthorization and proposedAction.method = write; any other kind or
                  method is no approved write
  freshness       validity.expiresAt of the decision; the effect's performedAt (GitHub's time) must lie in
                  [decidedAt, expiresAt], each read as an instant (fractions of a second included), and the
                  decision is verified at its own decidedAt, not at the reader's clock
  outcome scope   actualActionDigest = SHA-256 of the RFC 8785 form of the observed scope descriptor
                  {surface, target, objectId}, exactly these three keys, each a non-empty string; it travels
                  beside the outcome and must match it
  version signal  policyBoundary.policyEngine = PROFILE_ENGINE and bundleRevision = PROFILE_REVISION; a
                  receipt without them is not read under this profile

The answer is one of three: `accepted` (approved, arrived with the approved bytes, on the approved
surface and target, in time), `not accepted` (a check failed, or the gate refused), `unknown`
(something the answer needs is missing). Missing and unknown never become `accepted`, and a check that is
known to fail is never hidden behind something missing: `not accepted` wins over `unknown`.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from proofbundle._plain_value import plain_json
from proofbundle._strict_json import loads_strict
from proofbundle._wire_b64 import decode_b64_either
from proofbundle.canonical import canonicalize_statement
from proofbundle.decision import (DECISION_RECEIPT_PREDICATE_TYPE, INTOTO_STATEMENT_PAYLOAD_TYPE, STATEMENT_TYPE,
                                  emit_decision_receipt, validate_decision_predicate, verify_decision_receipt)
from proofbundle.outcome import emit_outcome_receipt, verify_outcome_receipt

PROFILE_ENGINE = "proofbundle-pilot/github-write"
PROFILE_REVISION = "1"
SURFACES = ("github.conversationComment", "github.reviewThreadReply", "github.pullRequestBody", "git.push",
            "github.merge")
ACCEPTED, NOT_ACCEPTED, UNKNOWN = "accepted", "not accepted", "unknown"
_DECISION_ID = re.compile(r"^(?P<action>[A-Za-z0-9:._-]+)#(?P<attempt>[1-9][0-9]*)$")
#: An RFC 3339 instant in UTC as the receipts write it, ASCII digits only, fraction optional.
# Any number of fraction digits, as action-outcome/v0.1 accepts (Codex thread 4217993700 on pull request 303: a cap at
# nine turned a valid ten-digit fraction into unknown). The profile reads decidedAt and performedAt so; expiresAt is
# read first by decision-receipt/v0.1's verifier, which reads at most six (thread 4218663063), see `reconcile`.
_INSTANT = re.compile(r"\A(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?Z\Z", re.ASCII)
DECISION_TYPE, METHOD = "preActionAuthorization", "write"
SCOPE_KEYS = ("surface", "target", "objectId")
_SHA256_HEX = re.compile(r"\A[0-9a-f]{64}\Z")
#: The earliest instant the decision's verifier takes, 0001-01-01T00:00:00Z. Without a readable decidedAt the
#: decision is verified there, before any decidedAt it could name (Codex thread 4222120426 on pull request 303).
_EARLIEST = int(datetime(1, 1, 1, tzinfo=timezone.utc).timestamp())


def instant(text) -> "tuple[int, str] | None":
    """The instant `text` names, as (POSIX seconds, the digits of the fraction without trailing zeros), or None
    for anything else.

    Codex thread 4121766408 on pull request 303: the window compared the strings, and "." sorts before "Z", so
    an effect at 00:45:00.9Z read as before an expiry at 00:45:00Z. Instants are compared as numbers now, the
    fraction exactly: decimal digits without trailing zeros order as the fractions they name, at any length.
    Codex thread 4217993700: a cap at nine digits made a valid instant unknown, and `int()` of a digit string
    has a cap of its own (4300 digits), so the fraction is never turned into a number."""
    m = _INSTANT.match(text) if isinstance(text, str) else None
    if m is None:
        return None
    try:
        sekunden = int(datetime(*(int(m.group(i)) for i in range(1, 7)), tzinfo=timezone.utc).timestamp())
    except (ValueError, OverflowError):
        return None
    return sekunden, (m.group(7) or "").rstrip("0")


def scope_problem(descriptor) -> str:
    """'' for a scope descriptor of exactly {surface, target, objectId}, each a non-empty string, else what is
    wrong (Codex thread 4121766415 on pull request 303: a descriptor without objectId was accepted)."""
    if not isinstance(descriptor, dict):
        return f"the observed scope is not an object ({type(descriptor).__name__})"
    if sorted(descriptor) != sorted(SCOPE_KEYS):
        return f"the observed scope has the keys {sorted(descriptor)}, not exactly {sorted(SCOPE_KEYS)}"
    leer = [k for k in SCOPE_KEYS if not (type(descriptor[k]) is str and descriptor[k])]
    return f"the observed scope's {', '.join(leer)} is not a non-empty string" if leer else ""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_of(digest) -> "str | None":
    """The sha256 a digest object names, or None when it names none the profile reads."""
    wert = digest.get("sha256") if isinstance(digest, dict) else None
    return wert if type(wert) is str and _SHA256_HEX.match(wert) else None


def scope_descriptor(surface: str, target: str, object_id: str) -> dict:
    """What the observer saw: the surface, the target URI and GitHub's id of the object."""
    return {"surface": surface, "target": target, "objectId": object_id}


def scope_digest(descriptor: dict) -> str:
    return sha256_hex(canonicalize_statement(descriptor))


def content_root(envelope: dict) -> str:
    """SHA-256 over the exact signed payload bytes: the content root a decisionRef names. The payload is
    decoded by the house's one strict DSSE decoder (either alphabet, canonical, padded), so one signed
    decision has one content root."""
    return sha256_hex(decode_b64_either(envelope["payload"]))


def _statement(envelope: dict) -> dict:
    """The statement the signed payload carries, read with the house's strict JSON reader.

    `json.loads` kept the last of two members with one name, so the profile could read another predicate than a
    strict verifier of the same bytes (the strict decoding rule stated in tests/test_strict_decoding_guard.py). A payload that is not
    strict JSON raises, and the never-raise boundary of `reconcile` answers unknown and names the type."""
    return loads_strict(decode_b64_either(envelope["payload"]))


def decision_predicate(*, action_id: str, attempt: int, decided_at: str, expires_at: str | None, surface: str,
                       target: str, approved: bytes, verdict: str, reasons: list, gate_id: str, agent_id: str,
                       principal_id: str, policy_digest: str, nonce: str, audience: str,
                       engine: str = PROFILE_ENGINE, revision: str = PROFILE_REVISION,
                       decision_type: str = DECISION_TYPE, method: str = METHOD) -> dict:
    validity = {"audience": [audience], "nonce": nonce}
    if expires_at is not None:
        validity["expiresAt"] = expires_at
    return {
        "schemaVersion": "0.1.0", "decisionId": f"{action_id}#{attempt}", "decisionType": decision_type,
        "decidedAt": decided_at, "decisionMaker": {"id": gate_id}, "agent": {"id": agent_id},
        "principal": {"id": principal_id},
        "proposedAction": {"actionType": surface, "target": {"name": target, "uri": target}, "method": method,
                           "parametersDigest": {"sha256": sha256_hex(approved)}},
        "inputSnapshot": [{"name": "approved bytes", "digest": {"sha256": sha256_hex(approved)},
                           "mediaType": "text/markdown"}],
        "policyBoundary": {"policyEngine": engine, "policyId": "outbound-gate-rules",
                           "decisionPath": "outbound-gate/allow-write", "policyDigest": {"sha256": policy_digest},
                           **({"bundleRevision": revision} if revision is not None else {})},
        "evidenceRefs": [],
        "decision": {"verdict": verdict, "reasonCodes": reasons},
        "notChecked": [{"field": "content", "reason": "the gate does not judge whether the text is true",
                        "impact": "an approved text can be wrong"}],
        "decisionChangeConditions": [{"conditionType": "ruleChange",
                                      "description": "a changed closing rule for the surface"}],
        "privacy": {"rawInputsIncluded": False},
        "validity": validity,
    }


def outcome_predicate(*, outcome_id: str, decision_root: str, executor_id: str, approved: bytes,
                      performed_at: str, recorded_at: str, stored: bytes | None, scope: dict | None, nonce: str,
                      audience: str, status: str = "executed") -> dict:
    pred = {
        "schemaVersion": "0.1.0", "outcomeId": outcome_id, "decisionRef": {"sha256": decision_root},
        "executor": {"id": executor_id}, "requestedActionDigest": {"sha256": sha256_hex(approved)},
        "status": status, "performedAt": performed_at, "recordedAt": recorded_at,
        "limitations": ["read from the GitHub API at recordedAt; a later edit or deletion is not covered",
                        "the signer is the observer; executor.id is the account GitHub reports, not a key"],
        "validity": {"audience": [audience], "nonce": nonce},
    }
    if stored is not None:
        pred["effectDigest"] = {"sha256": sha256_hex(stored)}
    if scope is not None:
        pred["actualActionDigest"] = {"sha256": scope_digest(scope)}
    return pred


def keyid_of(key: Ed25519PrivateKey) -> str:
    """OpenSSH's SHA256 fingerprint of the key's public half: `SHA256:` and the unpadded base64 of SHA-256 over its SSH
    wire form (string "ssh-ed25519", string key; RFC 8709 section 4), as `ssh-keygen -l` prints it.

    Every envelope of the profile carries it, passed explicitly at each signing call. Pull request 287 makes
    dsse.sign_envelope write this fingerprint when no keyid is passed, and before it no keyid is written; passed
    explicitly, the envelopes and the committed vectors are the same bytes on a tree with that default and on one
    without it (the combined tree of the second 6.3.0 batch run, 342, measured the vectors red with 287 merged
    first)."""
    def string(b: bytes) -> bytes:
        return len(b).to_bytes(4, "big") + b
    digest = hashlib.sha256(string(b"ssh-ed25519") + string(_pub(key))).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def sign_decision(predicate: dict, key: Ed25519PrivateKey) -> dict:
    return emit_decision_receipt(predicate, key, keyid=keyid_of(key), strict=True)


def sign_outcome(predicate: dict, key: Ed25519PrivateKey) -> dict:
    return emit_outcome_receipt(predicate, key, keyid=keyid_of(key), strict=True)


def _answer(verdict: str, reasons: list, checks: dict) -> dict:
    return {"verdict": verdict, "reasons": reasons, "checks": checks}


def reconcile(decision_env: dict, outcome_env: dict | None, observed_scope: dict | None, *, gate_key: bytes,
              gate_id: str, observer_key: bytes, observer_id: str) -> dict:
    """One decision and at most one outcome, read under github-write/1. Never raises on bad input."""
    checks: dict = {}
    try:
        # ONE READING OF EACH INPUT (CODEX-630-K3, measured at 98b168b9). The core verification copies what a dict
        # subclass stores, and this profile then read `payload`, the decision and the scope again through the
        # subclass's own `__getitem__`: a signed outcome whose bytes differ was accepted behind a view that showed
        # the approved digest, a signed REFUSE behind a view that showed an approval, a wrong target behind a
        # matching scope. Each input is now read once, from its own storage, and everything below, verification
        # and judgement, reads only this copy.
        decision_env = plain_json(decision_env, what="the decision envelope", error=ValueError)
        if outcome_env is not None:
            outcome_env = plain_json(outcome_env, what="the outcome envelope", error=ValueError)
        if isinstance(observed_scope, dict):
            # The scope is copied from its storage with its values as stored, not converted: its shape is judged
            # below by the exact type of each value (Codex thread 4219220651), and a str subclass stays refused.
            observed_scope = dict(dict.items(observed_scope))
        return _reconcile(decision_env, outcome_env, observed_scope, gate_key, gate_id, observer_key,
                          observer_id, checks)
    # Any exception of a reader is an answer here, not only the ones named so far. The list grew one type per
    # finding (RecursionError in thread 4121766439), and the canonicalizer's own refusal, which is no ValueError,
    # still escaped (thread 4219220651 on pull request 303). A tuple of types is the class this boundary had.
    except Exception as exc:  # noqa: BLE001 - the never-raise boundary of the profile
        return _answer(UNKNOWN, [f"the input is not in the profile's shape ({type(exc).__name__})"], checks)


def _reconcile(decision_env, outcome_env, observed_scope, gate_key, gate_id, observer_key, observer_id,
               checks) -> dict:
    # The pinned gate key first, before anything the decision says is read: a check that can be made is made before a
    # gap is reported, so a decision another key signed is not accepted, never unknown (Codex thread 4220771559 on
    # pull request 303: an unreadable decidedAt returned unknown before the signature was looked at).
    # crypto_ok is True when a signature verifies under the pinned key, None when the envelope was refused before any
    # signature is read, which is input not in the profile's shape and stays a gap below, and False otherwise. False
    # also covers an otherwise readable envelope whose one `sig` the verifier cannot decode, and another
    # payloadType; for both no signature is checked.
    vorab = verify_decision_receipt(decision_env, gate_key)
    checks["decision_signed_by_gate_key"] = vorab["crypto_ok"]
    if vorab["crypto_ok"] is False:
        return _answer(NOT_ACCEPTED, ["the decision is not signed by the pinned gate key"], checks)
    stmt = _statement(decision_env)
    # The signal is read without assuming a shape: a predicate or a policyBoundary that is no object carries no
    # signal, and the receipt is not read under this profile (Codex thread 4222120435 on pull request 303).
    pred = stmt.get("predicate") if isinstance(stmt, dict) else None
    boundary = pred.get("policyBoundary") if isinstance(pred, dict) else None
    signal = (boundary.get("policyEngine"), boundary.get("bundleRevision")) if isinstance(boundary, dict) else None
    checks["version_signal"] = signal == (PROFILE_ENGINE, PROFILE_REVISION)
    if not checks["version_signal"]:
        return _answer(UNKNOWN, ["the decision carries no version signal of github-write/1; it is not read "
                                 "under this profile"], checks)
    # Then the shape decision-receipt/v0.1 requires in strict mode, before the profile reads any field of the
    # decision. Thread 4222120435: a decisionMaker, proposedAction, decision or validity that is no object raised at
    # the profile's own read, and the boundary made that unknown, while the strict verification refuses it. The
    # strict verification below runs this check again and adds the ones that need the signed Statement or a time.
    formfehler = validate_decision_predicate(pred, strict=True)
    checks["decision_shape_ok"] = not formfehler
    if formfehler:
        return _answer(NOT_ACCEPTED, ["the decision does not verify: " + "; ".join(formfehler)], checks)
    # What the decision settles without reading a time comes first, so a known failure is never reported as a gap
    # (Codex thread 4221181583 on pull request 303: a refusal on a surface the profile does not know was unknown).
    # decisionMaker, proposedAction and decision are objects here, and validity is one or absent.
    vorschlag = pred["proposedAction"]
    verdict = pred["decision"].get("verdict")
    checks["gate_verdict"] = verdict
    checks["decision_maker_is_gate"] = pred["decisionMaker"].get("id") == gate_id
    if not checks["decision_maker_is_gate"]:
        return _answer(NOT_ACCEPTED, ["the decision names another decision maker than the pinned gate"], checks)
    # The kind the profile fixes: an approval before a write. Codex thread 4121766394 on pull request 303: a
    # post-hoc review or a read decision with the signal was read as an approved write.
    checks["pre_action_write"] = (pred.get("decisionType"), vorschlag.get("method")) == (DECISION_TYPE, METHOD)
    if not checks["pre_action_write"]:
        return _answer(NOT_ACCEPTED, [f"the decision is a {pred.get('decisionType')!r} of method "
                                      f"{vorschlag.get('method')!r}, not an approval before a write"], checks)
    if verdict != "ALLOW":
        return _answer(NOT_ACCEPTED, [f"the gate's verdict is {verdict}, and "
                                      + ("no effect was observed" if outcome_env is None else "an outcome was given")],
                       checks)
    # The nonce is the decisionId, so it names this attempt; the verifiers only compare the receipts' nonces with each
    # other (Codex thread 4220771548 on pull request 303: a nonce of another attempt was accepted).
    gueltig = pred.get("validity") or {}
    checks["nonce_names_the_attempt"] = gueltig.get("nonce") == pred.get("decisionId")
    if not checks["nonce_names_the_attempt"]:
        return _answer(NOT_ACCEPTED, ["validity.nonce is not the decisionId, so it does not name this attempt"], checks)
    # The audience the strict verifier checks below, read here as well, so that a decision addressed to someone else
    # is not accepted before any gap is reported (Codex thread 4221631977).
    zielgruppe = gueltig.get("audience")
    checks["audience_is_observer"] = isinstance(zielgruppe, list) and observer_id in zielgruppe
    if not checks["audience_is_observer"]:
        return _answer(NOT_ACCEPTED, ["the decision is addressed to another audience than the pinned observer"], checks)
    # Then the gaps of the decision. Each is collected, none returns: every check that can be made is made, of the
    # decision and of the outcome, and only then is a gap reported (Codex thread 4222120426 on pull request 303: a
    # missing scope digest suppressed the comparison of surface and target; the sweep found the same at the
    # decision's own gaps, at an absent outcome and at an unreadable decidedAt).
    luecken = []
    entschieden = instant(pred.get("decidedAt"))
    checks["decided_at_readable"] = entschieden is not None
    if entschieden is None:
        luecken.append("decidedAt is not an RFC 3339 instant in UTC")
    kennung = _DECISION_ID.match(pred["decisionId"])
    checks["action_id"] = kennung.group("action") if kennung else None
    checks["attempt"] = int(kennung.group("attempt")) if kennung else None
    if not kennung:
        luecken.append("decisionId is not <action id>#<attempt>")
    if vorschlag["actionType"] not in SURFACES:
        luecken.append("the approved surface is not one this profile knows")
    # decision-receipt/v0.1 does not require these two in the profile's form: the target may be any value, and the
    # parameters may be named by a parametersRef instead of a digest. Without them the answer has a gap.
    ziel = vorschlag.get("target")
    ziel_uri = ziel.get("uri") if isinstance(ziel, dict) else None
    if not (type(ziel_uri) is str and ziel_uri):
        ziel_uri = None
        luecken.append("the decision names no target.uri the profile reads")
    approved = _sha256_of(vorschlag.get("parametersDigest"))
    if approved is None:
        luecken.append("the decision carries no sha256 parametersDigest of the approved bytes")
    # Verified one second before its own decidedAt: the profile judges the window against GitHub's performedAt
    # below, so the reader's clock would turn every past approval into an expired one (main since 6.2.0 fails
    # expiry closed), and the verifier's own rule, expired AT expiresAt, would refuse the inclusive boundary the
    # profile states when expiresAt equals decidedAt (Codex thread 4217993712 on pull request 303). The verifier reads
    # expiresAt with at most six fraction digits, although its validator takes any number: an expiry with more does
    # not verify, and the answer is not accepted. The profile promises no more than the verifier it reuses reads
    # (thread 4218663063); the vectors hold that boundary. strict=True makes notChecked, decisionChangeConditions,
    # privacy and the policy digest required; the profile states them as its constraints (thread 4219676762).
    # Without a readable decidedAt the verification runs at the earliest instant the verifier takes, before any
    # decidedAt, so each of its checks is still made; the order of the approval and the effect is then a gap.
    d = verify_decision_receipt(decision_env, gate_key, strict=True, expected_audience=observer_id,
                                expected_nonce=gueltig.get("nonce"), require_derived_subject=True,
                                now=entschieden[0] - 1 if entschieden is not None else _EARLIEST)
    checks["decision_signed_by_gate_key"] = d["crypto_ok"]
    if not d["crypto_ok"]:
        return _answer(NOT_ACCEPTED, ["the decision is not signed by the pinned gate key"], checks)
    checks["decision_ok"] = d["ok"]
    if not d["ok"]:
        return _answer(NOT_ACCEPTED, ["the decision does not verify: " + "; ".join(d["errors"])], checks)
    expires = gueltig.get("expiresAt")
    gruende, fehlt = [], list(luecken)
    opred = None
    if outcome_env is None:
        fehlt.append("approved, and no effect was observed")
    else:
        o = verify_outcome_receipt(outcome_env, observer_key, strict=True,
                                   expected_decision_ref=content_root(decision_env), expected_audience=observer_id,
                                   expected_nonce=gueltig["nonce"], require_derived_subject=True)
        checks["outcome_signed_by_observer_key"] = o["crypto_ok"]
        if not o["crypto_ok"]:
            return _answer(NOT_ACCEPTED, ["the outcome is not signed by the pinned observer key"], checks)
        checks["outcome_bound_to_this_decision"] = o["decision_bound"]
        if o["decision_bound"] is not True:
            return _answer(NOT_ACCEPTED, ["the outcome is bound to another decision"], checks)
        checks["outcome_ok"] = o["ok"]
        if not o["ok"]:
            return _answer(NOT_ACCEPTED, ["the outcome does not verify: " + "; ".join(o["errors"])], checks)
        # The strict verification found requestedActionDigest, and effectDigest and actualActionDigest where present,
        # to be sha256 digest objects, status in its enumeration and performedAt an RFC 3339 'Z' string.
        opred = _statement(outcome_env)["predicate"]
        if approved is not None:
            checks["requested_is_approved"] = opred["requestedActionDigest"]["sha256"] == approved
            if not checks["requested_is_approved"]:
                gruende.append("the outcome names other requested bytes than the approved ones")
        # The observer's signed status is a known answer: only `executed` is an effect that arrived (Codex thread
        # 4217993684 on pull request 303: failed, refused or partial read as a missing record, unknown).
        checks["status_executed"] = opred["status"] == "executed"
        if not checks["status_executed"]:
            gruende.append(f"the observer signed the status {opred['status']!r}, not executed")
        # Every check that can be made is made, and only then is a gap reported. Codex thread 4121766426 on pull
        # request 303: stored bytes known to differ were reported as unknown when the scope was absent. The bytes
        # are compared whenever the outcome carries their digest, whatever its status.
        checks["execution_proven"] = o["execution_proven"]
        if "effectDigest" not in opred:
            fehlt.append("the outcome carries no digest of the stored bytes")
        elif approved is not None:
            checks["bytes_identical"] = opred["effectDigest"]["sha256"] == approved
            if not checks["bytes_identical"]:
                gruende.append("the stored bytes are not the approved bytes")
    if observed_scope is None:
        if opred is not None:
            fehlt.append("no observed scope")
    else:
        # The shape first, then the digest: a value the profile's descriptor does not allow never reaches the
        # canonicalizer (Codex thread 4219220651 on pull request 303: an objectId of another type raised there). A
        # supplied scope is judged by its shape even when the outcome signs no scope digest (thread 4221631986).
        problem = scope_problem(observed_scope)
        checks["scope_is_the_profiles_descriptor"] = not problem
        if problem:
            gruende.append(problem)
        else:
            signiert = opred.get("actualActionDigest") if opred is not None else None
            if signiert is not None:
                checks["scope_matches_signed_digest"] = scope_digest(observed_scope) == signiert["sha256"]
                if not checks["scope_matches_signed_digest"]:
                    gruende.append("the observed scope descriptor is not the one the observer signed")
            elif opred is not None:
                fehlt.append("the outcome signs no digest of the scope")
            # Surface and target are compared unless the descriptor is known not to be the one the observer saw: a
            # missing digest is a gap beside the comparison, never in its place (Codex thread 4222120426).
            if checks.get("scope_matches_signed_digest") is not False:
                checks["surface_is_approved"] = observed_scope["surface"] == vorschlag["actionType"]
                if not checks["surface_is_approved"]:
                    gruende.append("the effect arrived on another surface")
                if ziel_uri is not None:
                    checks["target_is_approved"] = observed_scope["target"] == ziel_uri
                    if not checks["target_is_approved"]:
                        gruende.append("the effect arrived on another target")
    if opred is not None:
        bewirkt = instant(opred["performedAt"])
        if bewirkt is None:
            fehlt.append("performedAt is not an RFC 3339 instant in UTC")
        else:
            # The two ends of the window are separate checks: each needs only its own instant and performedAt.
            if entschieden is not None:
                checks["effect_after_approval"] = bewirkt >= entschieden
                if not checks["effect_after_approval"]:
                    gruende.append("the effect precedes the approval")
            if expires is None:
                fehlt.append("the approval states no expiry")
            else:
                ablauf = instant(expires)
                if ablauf is None:
                    fehlt.append("validity.expiresAt is not an RFC 3339 instant in UTC")
                else:
                    checks["effect_before_expiry"] = bewirkt <= ablauf
                    if not checks["effect_before_expiry"]:
                        gruende.append("the approval had expired when the effect happened")
    if gruende:
        return _answer(NOT_ACCEPTED, gruende, checks)
    if fehlt:
        return _answer(UNKNOWN, fehlt, checks)
    return _answer(ACCEPTED, [], checks)


# ---- the vectors ---------------------------------------------------------------------------------------

def test_key(label: str) -> Ed25519PrivateKey:
    """A key for the vectors, derived from a public label: not a secret, never a key of the pilot."""
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"github-write/1 vector key: " + label.encode()).digest())


def _pub(key: Ed25519PrivateKey) -> bytes:
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _gate_signed_as_is(predicate: dict, key: Ed25519PrivateKey) -> dict:
    """A decision signed as it stands, though the emitter would refuse it before signing: the Statement is built
    here, its subject derived from the predicate as the emitter derives it. For the vectors of a predicate whose
    shape decision-receipt/v0.1 does not allow."""
    from proofbundle import dsse  # noqa: PLC0415
    statement = {"_type": STATEMENT_TYPE,
                 "subject": [{"name": f"decision:{predicate.get('decisionId', '')}",
                              "digest": {"sha256": sha256_hex(canonicalize_statement(predicate))}}],
                 "predicateType": DECISION_RECEIPT_PREDICATE_TYPE, "predicate": predicate}
    return dsse.sign_envelope(canonicalize_statement(statement), key, payload_type=INTOTO_STATEMENT_PAYLOAD_TYPE,
                              keyid=keyid_of(key))


GATE_ID, OBSERVER_ID = "operator:outbound-gate", "operator:github-observer"
_TARGET = "https://github.com/b7n0de/proofbundle/pull/279"
_TEXT = b"Round four of five, at head 57184964.\n\nWritten by an AI session under owner review.\n"


def build_vectors() -> dict:
    gate, observer, other = test_key("gate"), test_key("observer"), test_key("someone else")
    policy = sha256_hex(b"outbound gate rules, revision 1")

    def praedikat(**over):
        args = dict(action_id="action-0001", attempt=1, decided_at="2026-09-27T00:40:00Z",
                    expires_at="2026-09-27T00:45:00Z", surface="github.conversationComment", target=_TARGET,
                    approved=_TEXT, verdict="ALLOW", reasons=["rules.satisfied"], gate_id=GATE_ID,
                    agent_id="agent:session-a", principal_id="operator", policy_digest=policy,
                    audience=OBSERVER_ID)
        args.update(over)
        args.setdefault("nonce", f"{args['action_id']}#{args['attempt']}")
        return decision_predicate(**args)

    def decision(**over):
        key = over.pop("key", gate)
        return sign_decision(praedikat(**over), key)

    def outcome(dec, *, key=observer, stored=_TEXT, scope=None, performed_at="2026-09-27T00:40:09Z", **over):
        scope = scope if scope is not None else scope_descriptor("github.conversationComment", _TARGET,
                                                                  "issuecomment-5851339484")
        args = dict(outcome_id="observation-0001", decision_root=content_root(dec), executor_id="github:b7n0de",
                    approved=_TEXT, performed_at=performed_at, recorded_at="2026-09-27T00:41:00Z", stored=stored,
                    scope=scope, nonce="action-0001#1", audience=OBSERVER_ID)
        args.update(over)
        return sign_outcome(outcome_predicate(**args), key), scope

    faelle = []

    def fall(name, erwartet, dec, out=None, scope=None, why=""):
        faelle.append({"case": name, "expected": erwartet, "why": why, "decision": dec, "outcome": out,
                       "observed_scope": scope})

    d0 = decision()
    o0, s0 = outcome(d0)
    fall("approved and arrived as approved", ACCEPTED, d0, o0, s0)
    fall("wrong issuer: decision signed by another key", NOT_ACCEPTED, decision(key=other), o0, s0,
         "a valid signature by a key that is not the gate's")
    fall("wrong issuer: another decision maker named", NOT_ACCEPTED, decision(gate_id="operator:someone-else"),
         None, None, "signed by the gate key, but naming another decision maker")
    o_fremd, s_fremd = outcome(d0, key=other)
    fall("wrong issuer: outcome signed by another key", NOT_ACCEPTED, d0, o_fremd, s_fremd)
    d_anders = decision(action_id="action-0002", nonce="action-0001#1")
    o_anders, s_anders = outcome(d_anders)
    fall("wrong subject: outcome bound to another decision", NOT_ACCEPTED, d0, o_anders, s_anders)
    o_ziel, s_ziel = outcome(d0, scope=scope_descriptor("github.conversationComment",
                                                        "https://github.com/b7n0de/proofbundle/pull/278",
                                                        "issuecomment-1"))
    fall("wrong subject: arrived on another target", NOT_ACCEPTED, d0, o_ziel, s_ziel)
    o_flaeche, s_flaeche = outcome(d0, scope=scope_descriptor("github.reviewThreadReply", _TARGET, "discussion_r1"))
    fall("arrived on another surface", NOT_ACCEPTED, d0, o_flaeche, s_flaeche,
         "the first reconciliation example of the pilot contract: bytes can match on the wrong surface")
    o_spaet, s_spaet = outcome(d0, performed_at="2026-09-27T00:50:00Z")
    fall("expired approval", NOT_ACCEPTED, d0, o_spaet, s_spaet, "the effect happened after validity.expiresAt")
    o_frueh, s_frueh = outcome(d0, performed_at="2026-09-27T00:39:00Z")
    fall("effect before the approval", NOT_ACCEPTED, d0, o_frueh, s_frueh)
    fall("missing effect: approved, nothing observed", UNKNOWN, d0, None, None)
    o_ohne, _ = outcome(d0, stored=None)
    fall("missing effect: outcome without a digest of the stored bytes", UNKNOWN, d0, o_ohne, s0)
    o_bytes, s_bytes = outcome(d0, stored=_TEXT + b"\n---\nan appended footer\n")
    fall("stored bytes differ from the approved bytes", NOT_ACCEPTED, d0, o_bytes, s_bytes)
    d_ref = decision(verdict="REFUSE", reasons=["rules.closingLine"])
    o_ref, s_ref = outcome(d_ref)
    fall("refused, and an effect arrived", NOT_ACCEPTED, d_ref, o_ref, s_ref)
    fall("refused, and nothing arrived", NOT_ACCEPTED, d_ref, None, None, "consistent, and still not an acceptance")
    d_defer = decision(verdict="DEFER", reasons=["rules.undecided"])
    o_defer, s_defer = outcome(d_defer)
    fall("deferred, and an effect arrived", NOT_ACCEPTED, d_defer, o_defer, s_defer)
    fall("no expiry stated", UNKNOWN, decision(expires_at=None), *outcome(decision(expires_at=None)))
    fall("no scope observed", UNKNOWN, d0, o0, None)
    fall("scope descriptor other than the signed one", NOT_ACCEPTED, d0, o0,
         scope_descriptor("github.conversationComment", _TARGET, "issuecomment-9"))
    d_alt = decision(engine="opa", revision=None)
    fall("no version signal: a decision receipt of another use", UNKNOWN, d_alt, *outcome(d_alt),
         why="the old format is not read under this profile")
    d_rev = decision(revision="2")
    fall("another revision of the profile", UNKNOWN, d_rev, *outcome(d_rev))
    # Codex round of 2026-09-28 on pull request 303, one vector per finding:
    d_spaeter = decision(decision_type="postHocReview")
    fall("a post-hoc review, not an approval before the write", NOT_ACCEPTED, d_spaeter, *outcome(d_spaeter),
         why="thread 4121766394: the kind of decision is fixed by the profile")
    d_lesen = decision(method="read")
    fall("an approved read, not a write", NOT_ACCEPTED, d_lesen, *outcome(d_lesen), why="thread 4121766394")
    o_bruch, s_bruch = outcome(d0, performed_at="2026-09-27T00:45:00.9Z")
    fall("expired approval, by a fraction of a second", NOT_ACCEPTED, d0, o_bruch, s_bruch,
         "thread 4121766408: 00:45:00.9Z is after 00:45:00Z, though '.' sorts before 'Z'")
    o_knapp, s_knapp = outcome(d0, performed_at="2026-09-27T00:40:00.9Z")
    fall("approved and arrived a fraction of a second after the approval", ACCEPTED, d0, o_knapp, s_knapp,
         "thread 4121766408, the lower bound: 00:40:00.9Z is after 00:40:00Z")
    ohne_id = {"surface": "github.conversationComment", "target": _TARGET}
    o_ohne_id, _ = outcome(d0, scope=ohne_id)
    fall("scope descriptor without objectId, signed so", NOT_ACCEPTED, d0, o_ohne_id, ohne_id,
         "thread 4121766415: the descriptor is exactly {surface, target, objectId}")
    mit_mehr = dict(scope_descriptor("github.conversationComment", _TARGET, "issuecomment-5851339484"), extra="x")
    o_mehr, _ = outcome(d0, scope=mit_mehr)
    fall("scope descriptor with a key more, signed so", NOT_ACCEPTED, d0, o_mehr, mit_mehr, "thread 4121766415")
    fall("stored bytes differ, and no scope observed", NOT_ACCEPTED, d0, o_bytes, None,
         "thread 4121766426: a known failure is not hidden behind a missing record")
    d_ohne_ablauf = decision(expires_at=None)
    o_ohne_ablauf, s_ohne_ablauf = outcome(d_ohne_ablauf, stored=_TEXT + b"x")
    fall("stored bytes differ, and no expiry stated", NOT_ACCEPTED, d_ohne_ablauf, o_ohne_ablauf, s_ohne_ablauf,
         "thread 4121766426, the sibling at the expiry")
    # Codex round of 2026-10-08 on pull request 303:
    for status in ("failed", "refused", "partial"):
        o_status, s_status = outcome(d0, status=status)
        fall(f"the observer signed status {status}", NOT_ACCEPTED, d0, o_status, s_status,
             "thread 4217993684: only executed is an effect that arrived")
    o_zehn, s_zehn = outcome(d0, performed_at="2026-09-27T00:40:00.0000000001Z")
    fall("approved and arrived, the time with ten fraction digits", ACCEPTED, d0, o_zehn, s_zehn,
         "thread 4217993700: the outcome predicate accepts any number of fraction digits")
    d_gleich = decision(expires_at="2026-09-27T00:40:00Z")
    o_gleich, s_gleich = outcome(d_gleich, performed_at="2026-09-27T00:40:00Z")
    fall("approved and arrived at the second the approval was made and expires", ACCEPTED, d_gleich, o_gleich, s_gleich,
         "thread 4217993712: decidedAt <= performedAt <= expiresAt is inclusive at both ends")
    d_sieben = decision(expires_at="2026-09-27T00:45:00.0000001Z")
    o_sieben, s_sieben = outcome(d_sieben)
    fall("approved and arrived, the expiry with seven fraction digits", NOT_ACCEPTED, d_sieben, o_sieben, s_sieben,
         "thread 4218663063: the decision's verifier reads expiresAt with at most six fraction digits")
    o_gate, s_gate = outcome(d0, executor_id=GATE_ID)
    fall("approved and arrived, GitHub reporting the gate's id as the author", ACCEPTED, d0, o_gate, s_gate,
         "thread 4219220640: executor.id is observed data, not compared with the gate's id")
    d_sechs = decision(expires_at="2026-09-27T00:45:00.000001Z")
    o_sechs, s_sechs = outcome(d_sechs)
    fall("approved and arrived, the expiry with six fraction digits", ACCEPTED, d_sechs, o_sechs, s_sechs,
         "thread 4218663063, the control: six digits are read")
    manipuliert = dict(d0)
    roh = bytearray(decode_b64_either(d0["payload"]))
    roh[roh.index(b"ALLOW")] = ord("B")
    manipuliert["payload"] = base64.b64encode(bytes(roh)).decode("ascii")
    fall("tampered decision payload", NOT_ACCEPTED, manipuliert, o0, s0)
    d_versuch = decision(attempt=2, nonce="action-0001#1")
    o_versuch, s_versuch = outcome(d_versuch)
    fall("the nonce names another attempt", NOT_ACCEPTED, d_versuch, o_versuch, s_versuch,
         "thread 4220771548: decisionId names attempt 2 and both nonces name attempt 1")

    def gebrochen(dec, alt, neu):
        kopie = dict(dec)
        roh = decode_b64_either(dec["payload"])
        assert roh.count(alt) == 1
        kopie["payload"] = base64.b64encode(roh.replace(alt, neu)).decode("ascii")
        return kopie
    fall("unreadable decidedAt under a broken signature", NOT_ACCEPTED,
         gebrochen(d0, b'"decidedAt":"2026-09-27T00:40:00Z"', b'"decidedAt":"yesterday"'), o0, s0,
         "thread 4220771559: the signature is checked before decidedAt is read")
    fall("refused, on a surface the profile does not know", NOT_ACCEPTED,
         decision(verdict="REFUSE", reasons=["rules.violated"], surface="github.issueTitle"), None, None,
         "thread 4221181583: a refusal is a known failure, and the unknown surface is only a gap")
    fall("addressed to another audience, on a surface the profile does not know", NOT_ACCEPTED,
         decision(audience="another-observer", surface="github.issueTitle"), None, None,
         "thread 4221631977: the audience is checked before the unknown surface is reported")
    o_ohne = sign_outcome(outcome_predicate(outcome_id="observation-0001", decision_root=content_root(d0),
                                            executor_id="github:b7n0de", approved=_TEXT,
                                            performed_at="2026-09-27T00:40:09Z", recorded_at="2026-09-27T00:41:00Z",
                                            stored=_TEXT, scope=None, nonce="action-0001#1", audience=OBSERVER_ID),
                          observer)
    fall("a scope of another shape, and no signed scope digest", NOT_ACCEPTED, d0, o_ohne,
         {"surface": "github.conversationComment", "target": _TARGET},
         "thread 4221631986: a supplied scope is judged by its shape even without a signed digest")
    fall("no version signal under a broken signature", NOT_ACCEPTED,
         gebrochen(d_alt, b'"policyEngine":"opa"', b'"policyEngine":"opb"'), *outcome(d_alt),
         "thread 4220771559: the signature is checked before the version signal is read")
    # Codex round ten of 2026-10-08 on pull request 303, and the neighbours its two classes have in the reader:
    fall("arrived on another surface, and no signed scope digest", NOT_ACCEPTED, d0, o_ohne,
         scope_descriptor("github.reviewThreadReply", _TARGET, "discussion_r1"),
         "thread 4222120426: surface and target are compared even where the outcome signs no scope digest")
    fall("arrived on another target, and no signed scope digest", NOT_ACCEPTED, d0, o_ohne,
         scope_descriptor("github.conversationComment", "https://github.com/b7n0de/proofbundle/pull/278",
                          "issuecomment-1"), "thread 4222120426, the sibling at the target")
    for feld, wert in (("decisionMaker", [GATE_ID]), ("proposedAction", "github.conversationComment"),
                       ("decision", ["ALLOW"]), ("validity", "action-0001#1")):
        d_form = _gate_signed_as_is(dict(praedikat(), **{feld: wert}), gate)
        fall(f"a {feld} that is no object, signed by the gate", NOT_ACCEPTED, d_form, *outcome(d_form),
             why="thread 4222120435: the shape v0.1 requires is checked before the profile reads a field")
    d_form_id = decision(action_id="action 0001")
    fall("a decisionId of another form, and the observer signed status failed", NOT_ACCEPTED, d_form_id,
         *outcome(d_form_id, status="failed", nonce="action 0001#1"),
         why="the sweep of thread 4222120426: a gap of the decision does not stop the reading of the outcome")
    d_schalt = decision(decided_at="2026-09-27T00:40:60Z")
    fall("a leap second as decidedAt, and the effect after the expiry", NOT_ACCEPTED, d_schalt,
         *outcome(d_schalt, performed_at="2026-09-27T00:50:00Z"),
         why="the sweep of thread 4222120426: the expiry needs no decidedAt, and the decision is still verified")
    fall("a leap second as decidedAt, and the effect in time", UNKNOWN, d_schalt, *outcome(d_schalt),
         why="the control: the order of the approval and the effect cannot be read")
    p_ohne_uri = praedikat()
    p_ohne_uri["proposedAction"]["target"] = {"name": _TARGET}
    d_ohne_uri = sign_decision(p_ohne_uri, gate)
    fall("a target without uri", UNKNOWN, d_ohne_uri, *outcome(d_ohne_uri),
         why="v0.1 lets the target carry no uri, and the profile reads the approved target there")
    p_verweis = praedikat()
    del p_verweis["proposedAction"]["parametersDigest"]
    p_verweis["proposedAction"]["parametersRef"] = {"uri": "https://example.invalid/approved-bytes"}
    d_verweis = sign_decision(p_verweis, gate)
    fall("the parameters named by a reference instead of a digest", UNKNOWN, d_verweis, *outcome(d_verweis),
         why="v0.1 takes a parametersRef in place of the digest, and the profile reads the approved bytes there")
    return {"profile": f"{PROFILE_ENGINE}/{PROFILE_REVISION}", "gate_id": GATE_ID, "observer_id": OBSERVER_ID,
            "gate_public_key": _pub(gate).hex(), "observer_public_key": _pub(observer).hex(),
            "keys": "derived from public labels by test_key(); vectors only, never keys of the pilot",
            "cases": faelle}


def check_vectors(daten: dict) -> list:
    """(case, expected, got, reasons) for every vector."""
    ergebnis = []
    for fall in daten["cases"]:
        antwort = reconcile(fall["decision"], fall["outcome"], fall["observed_scope"],
                            gate_key=bytes.fromhex(daten["gate_public_key"]), gate_id=daten["gate_id"],
                            observer_key=bytes.fromhex(daten["observer_public_key"]), observer_id=daten["observer_id"])
        ergebnis.append((fall["case"], fall["expected"], antwort["verdict"], antwort["reasons"]))
    return ergebnis


def main(argv=None) -> int:
    ziel = Path(argv[0]) if argv else Path(__file__).with_name("vectors.json")
    daten = build_vectors()
    ziel.write_text(json.dumps(daten, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    fehler = 0
    for name, erwartet, bekommen, gruende in check_vectors(daten):
        fehler += erwartet != bekommen
        print(f"{'OK  ' if erwartet == bekommen else 'FAIL'} {name}: {bekommen} (expected {erwartet})"
              + (f": {gruende[0]}" if gruende else ""))
    return 1 if fehler else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
