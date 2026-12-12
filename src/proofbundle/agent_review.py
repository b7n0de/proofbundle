"""Agent Review predicate `agent-review/v0.1` — a signed SELF-DECLARATION, and it says so.

WHAT THIS IS FOR. A pull request or issue often says "an AI agent helped here, and it was reviewed".
Today a reader has to believe that sentence. This predicate lets a reader check, offline, that the
stated key signed exactly these bytes and that they have not changed since.

WHAT IT IS EMPHATICALLY NOT. It does not prove the named agent was really involved, that every review
run was captured, that a model was fresh or independent, or that the stated time is externally
witnessed. An external adversarial read of this design (31.08.2026) put the danger in one sentence:
a strong signature must not optically harden a weak self-report. Every design choice below follows
from that.

THREE LAYERS, KEPT APART (F01, F12, PBF01):

  declaration  — what the author or agent CLAIMS about the work
  observations — what a runner, platform or independent witness actually SAW
  policy       — what the relying party requires; NOT decided here

Collapsing them into one green status produces exactly the wrong effect. So every declared field
carries its own ``assurance``, and in v0.1 the only honest value is ``selfDeclared`` — the module
REFUSES the stronger values rather than letting a producer paint them on. Tier 2 (runner-observed)
and Tier 3 (independently witnessed) need a witness outside the agent's own workspace; that is a
separate product step and is deliberately NOT half-built here.

WHAT THAT REFUSAL IS AND IS NOT (external review, 31.08.2026). It is a SEMANTIC validator, not an
anti-forgery mechanism. Whoever controls the emitter bypasses it in a minute by building a DSSE
envelope by hand. It stops a careless producer from claiming a rung this version cannot support; it
does not stop a dishonest one from lying about the facts. The verifier re-checks the same condition,
so a receipt that reached a reader through some other path is still caught — but nothing here
authenticates the claim itself.

SUBJECT BINDING IS EXACT (F02, F03, F14). A PR number, a branch name or a URL points at something
that can still change. The subject therefore carries repository id, PR node id, headSha, baseSha, a
digest of the reviewed diff, and ``bodyCoreDigest`` — the digest of the human-visible body AFTER the
machine-managed disclosure block has been replaced by a fixed token. Without that replacement the
digest would have to cover bytes that contain its own value, which cannot be defined. Issues get
their own profile because they have no head sha, no merge base and no diff.

VALIDITY IS NOT CURRENCY (F04, F06). A receipt stays cryptographically valid after a force-push. It
then describes a state that is no longer the current one. Currency is a SEPARATE axis with its own
states, and this offline module can only ever reach ``CURRENTNESS_UNKNOWN`` — saying so is the point.
Time is likewise four different questions (declared, observed, signed, anchored), never one field.

Field names are lowerCamelCase (ITE-9). Like the rest of proofbundle this module is the enforced
validator; the JSON schema is docs.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any, TypeGuard

from ._membership import as_dict, as_list, is_member, require_switch
# The one renderer for a value from outside in a message: an integer past the magnitude budget (`int_bits`)
# is described, not printed; where one within it cannot be written in decimal (CVE-2020-10735 cap), the value
# of the reading's copy is named by its type in that copy (fourteenth delta reading, L6E14-02), the outermost container when the int is held in one; both hold for an int the
# bounded walk reaches, at most 8 items of a container and 4 levels deep, and one beyond those bounds is left out
# unshown (ninth delta reading, finding L6E9-01); a plain value within the
# bounds of the contract in the docstring of
# budget.render_safe renders as repr() did; any other value is written in a bounded form that contract does
# not fix (third delta reading of deep gate E for 7.0.0, finding C700ED3-L1-10; seventh, finding L6E7-01; eighth,
# finding L6E8-03).
from .budget import render_key_list, render_safe
from .canonical import (_ein_stand, _eine_kopie, _feld_von, _folge_von, _pruefkopie,
                        _richtlinie_von, _zeichen_von)
from .errors import ProofBundleError
from ._wire_b64 import decode_b64, decode_b64_either

#: House convention is `b7n0de.com/proofbundle/predicates/<name>/v<major.minor>`. The external read
#: proposed a shorter path, but the sibling predicates of this family (decision-receipt, action-outcome,
#: trust-pack, verification-summary, run-ledger, relation-statement) use this one, and an inconsistent
#: id is a worse defect than a longer string. eval-result and eval-receipt keep their own paths, see
#: docs/predicates/README.md. R2 of the envelope profile means this id is READ, not decoration.
AGENT_REVIEW_PREDICATE_TYPE = "https://b7n0de.com/proofbundle/predicates/agent-review/v0.1"
AGENT_REVIEW_SCHEMA_VERSION = "0.1.0"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
INTOTO_STATEMENT_PAYLOAD_TYPE = "application/vnd.in-toto+json"

#: The token that replaces the machine-managed disclosure block before `bodyCoreDigest` is taken.
#: It is part of the wire format: two implementations that pick different tokens compute different
#: digests over the same body, and the mismatch would look like tampering.
DISCLOSURE_BLOCK_TOKEN = "<!-- proofbundle:agent-review:disclosure -->"
DISCLOSURE_BEGIN = "<!-- proofbundle:agent-review:begin -->"
DISCLOSURE_END = "<!-- proofbundle:agent-review:end -->"

#: The token that replaces a receipt digest INSIDE the block before `disclosureCoreDigest` is taken.
#:
#: WHY ONLY THE DIGEST AND NOT THE WHOLE LINE. The block states, in prose a human actually reads,
#: how strong the claim is — "assurance selfDeclared, not independently witnessed". `bodyCoreDigest`
#: replaces the ENTIRE block by one token, which is exactly right for its job (an edit to the block
#: must not invalidate a receipt that was signed before the block existed) and exactly wrong as a
#: guarantee about the block's own content: a hand-edit from `selfDeclared` to
#: `independentlyWitnessed` moves nothing, and verification stays green while the visible text now
#: claims more than the signed object supports. `disclosureCoreDigest` closes that, and it can cover
#: everything EXCEPT the receipt digest itself, which cannot be inside its own preimage.
DISCLOSURE_SELFREF_TOKEN = "<selfref>"

#: The two self-referential shapes a rendered block can carry: the full digest, and the short link
#: label. Both are substituted; everything else in the block is hashed.
_SELFREF_FULL = re.compile(r"sha256:[0-9a-f]{64}")
_SELFREF_SHORT = re.compile(r"\[[0-9a-f]{12}\]\(")

#: ASCII DIGITS, NOT `\d` (owner decision, 2026-09-26). Python's `\d` takes every
#: decimal digit that the Unicode database of the interpreter knows, so "２０２６-01-01T00:00:00Z" (fullwidth) and "0.1.٣" (Arabic-Indic) passed
#: both checks; RFC 3339 and the schemas' ECMA-262 `\d` mean 0-9 only. A bug fix in v0.1, v0.2 and
#: v0.3 alike, all three read these two constants; the exception to the version rule is in the
#: CHANGELOG, with the measurement that no receipt or vector in this repository is affected.
#:
#: A REAL CALENDAR INSTANT TOO (owner choice A on card OA-7eda3d6d7b, 2026-11-03): the time check reads
#: `_schema_shapes.RFC3339_Z`, the FORM plus month, day, hour, minute and second ranges, like every other
#: predicate, instead of a private copy of the form. The same kind of bug fix in v0.1, v0.2 and v0.3, with
#: the same measurement: no receipt or vector in this repository holds a time value of the form that is not
#: a real instant (the 36 such values in the tree are test inputs and script examples).
from ._schema_shapes import RFC3339_Z as _RFC3339_Z  # noqa: E402
_SHA256_HEX = re.compile(r"\A[0-9a-f]{64}\Z")
_GIT_SHA = re.compile(r"\A[0-9a-f]{40}\Z")
_SEMVER_0_1_X = re.compile(r"\A0\.1\.[0-9]+\Z")

#: The assurance ladder. v0.1 ACCEPTS only the weakest rung — see `_ASSURANCE_ALLOWED_V0_1`.
_ASSURANCE_ALL = {"selfDeclared", "runnerObserved", "platformAttested", "independentlyWitnessed"}
_ASSURANCE_ALLOWED_V0_1 = {"selfDeclared"}

_SUBJECT_KINDS = {"githubPullRequest", "githubIssue"}
_COVERAGE_STATUS = {"COMPLETE", "PARTIAL", "UNKNOWN"}
_DISPOSITION = {"fixed", "dismissed", "deferred", "open"}
_SEVERITY = {"critical", "high", "medium", "low", "info"}

_DECLARATION_FIELDS = frozenset(
    ("authoring", "reviewRuns", "findings", "findingsTotal", "findingsRoot", "nonClaims"))
# v0.2 ERWEITERT diese Menge um `timeClaims`, statt sie in v0.1 zu lockern. Eine gemeinsame
# Konstante mit einem Zusatz-Parameter ist EINE Wahrheit mit einer Ausnahme; zwei kopierte Listen
# waeren zwei Wahrheiten, die auseinanderlaufen.
_DECLARATION_FIELDS_V02 = frozenset(("timeClaims",))
# v0.2 ERWEITERT auch die Abdeckung, um die drei Felder aus CAP-1 (draft-hillier-coverage-attestation-00,
# Profil cap/1): `strata`, `integrity`, `absenceAssertions`. Dieselbe Bauform wie bei `timeClaims` —
# EINE gemeinsame Pruefung mit einem Zusatz je Fassung, keine zweite Liste. Die Regeln R0-R8 selbst
# leben in `cap1.py` und werden von dort GELIEHEN, nicht nachgebaut.
_COVERAGE_FIELDS_V02 = frozenset(("strata", "integrity", "absenceAssertions"))
_COVERAGE_LEGACY_FIELDS = ("status", "window", "sources", "observedRuns", "expectedRuns",
                           "knownGaps", "collectionMethod")

#: `producer` names WHO produced the receipt (an id, a key id). agent-review/v0.3 (6.1.0)
#: additionally allows `producer.verifier`: the VERIFIER BLOCK, measured by the producing build
#: about itself (build digest, conformance vector set, a reference to a separate test-result
#: statement -- `proofbundle.verifier_block`). Same mechanism as `_DECLARATION_FIELDS_V02`: one
#: closed set with a named exception per version, not a second copied list.
#:
#: WHY A NEW PREDICATE TYPE AND NOT AN IN-PLACE EXTENSION OF v0.2. The first draft of 6.1.0 let
#: v0.2 carry the block. Two reviewers measured the consequence on 2026-09-18 with the tagged
#: 6.0.0 validator: the SAME bytes -- predicateType .../v0.2 with `producer.verifier` -- were
#: REJECTED by 6.0.0 ("producer.verifier is not an allowed field") and ACCEPTED by 6.1.0. The
#: predicate's own version rule (docs/AGENT_REVIEW_PREDICATE.md) says: a change to what a verifier
#: must reject is a new version, because a reader must be able to say from the predicateType alone
#: which validator judged it. So the block is v0.3: v0.2 stays exactly what 6.0.0 shipped, a v0.2
#: predicate carrying the block is refused by EVERY verifier (6.0.0 and 6.1.0 alike), and a v0.1
#: predicate carrying it is refused as it always was. docs/VERIFIER_BLOCK.md carries the contract.
_PRODUCER_FIELDS = ("id", "keyId")
_PRODUCER_FIELDS_V03 = frozenset(("verifier",))


_REQUIRED_ALWAYS = ("schemaVersion", "reviewId", "subjectContext", "declaration",
                    "coverage", "times", "limitations")
_OPTIONAL = ("producer", "observations", "supersession", "planRef", "limitationCodes")
_ALLOWED_TOP = set(_REQUIRED_ALWAYS) | set(_OPTIONAL)

_PR_REQUIRED = ("kind", "forge", "repositoryId", "pullRequestNodeId", "headSha", "baseSha",
                "reviewedDiffDigest", "bodyCoreDigest")
_PR_ALLOWED = set(_PR_REQUIRED) | {"renderedDisclosureDigest", "humanRef", "disclosureCoreDigest"}
_ISSUE_REQUIRED = ("kind", "forge", "repositoryId", "issueNodeId", "bodyCoreDigest", "revisedAt")
_ISSUE_ALLOWED = set(_ISSUE_REQUIRED) | {"commentNodeId", "renderedDisclosureDigest", "humanRef", "disclosureCoreDigest"}

_TIME_FIELDS = ("declaredAt", "observedAt", "signedAt", "anchoredAt")


class AgentReviewError(ProofBundleError):
    """An agent-review predicate is malformed (fail-closed)."""


class _NotCanonicalizable(AgentReviewError):
    """A value RFC 8785 (JCS) cannot represent, or a structure over the canonicalizer's budget:
    either way there is no canonical form.

    `loads_strict` admitted an integer outside +-(2**53 - 1), NaN and Infinity until 2026-10-22 and
    refuses each since, so only a caller's own dict still carries one; the canonicalizer refuses
    each with a ValueError of its own (IntegerDomainError, FloatDomainError). As an
    AgentReviewError it reaches the typed handling every caller already has, and the verifiers
    tell it apart from a payload that has a canonical form and does not match it."""


def _is_digest(obj: Any) -> bool:
    return isinstance(obj, dict) and isinstance(obj.get("sha256"), str) and bool(_SHA256_HEX.match(obj["sha256"]))


# ── bodyCoreDigest ──────────────────────────────────────────────────────────────────────────────
def _text_once(value: Any, refusal: str) -> str:
    """A text the caller hands in, read ONCE from its own storage (`signature.plain_text`), or
    `AgentReviewError(refusal)`. The body helpers counted the markers, sliced and encoded a body
    through the caller's `count`, `index`, `__getitem__` and `encode`, so the checks and the digest
    could read two bodies (lens run 8 at fddc00f4, the sweep of finding B)."""
    from .signature import plain_text  # noqa: PLC0415
    text = plain_text(value)
    if text is None:
        raise AgentReviewError(refusal)
    return text


def _utf8(text: str, was: str) -> bytes:
    """The UTF-8 bytes a digest is taken over, or AgentReviewError when there are none.

    A str that holds a lone surrogate has no UTF-8 form. Measured on d5747000: an `observed_body`
    holding one made `.encode` below raise UnicodeEncodeError, which `_pruefe_sichtbaren_block` does
    not catch, and `verify_agent_review`, `verify_agent_review_v02`, `verify_agent_review_v03` and
    `verify_agent_review_any` answered `internal_error`, "a defect in the verifier". As the module's
    own error it is what a body without a single canonical core already is: NOT_MEASURABLE, which
    blocks. The same mapping as for a statement RFC 8785 cannot write (`_rfc8785_bytes`)."""
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise AgentReviewError(
            f"{was} has no UTF-8 form (a lone surrogate), so no digest can be taken over it: "
            f"{exc}") from exc


@_ein_stand
def body_core_bytes(body: str) -> bytes:
    """The exact UTF-8 bytes the digest is taken over: the body with the disclosure block replaced.

    FAIL-CLOSED ON AMBIGUITY (F03, P0 test 8). Zero blocks is the normal pre-disclosure case and is
    fine — the body is hashed as-is. TWO blocks, or a begin without an end, is NOT a body we can
    reduce to one canonical form, and guessing which block is 'the' one would let an attacker choose
    the digest. That raises instead of picking.
    """
    body = _text_once(body, "body must be a string")
    n_begin, n_end = body.count(DISCLOSURE_BEGIN), body.count(DISCLOSURE_END)
    if n_begin != n_end:
        raise AgentReviewError(
            f"disclosure block markers are unbalanced ({n_begin} begin, {n_end} end) — the body has no "
            "single canonical core, fail-closed")
    if n_begin > 1:
        raise AgentReviewError(
            f"{n_begin} disclosure blocks found — a duplicated block has no single canonical core, "
            "fail-closed (an attacker who may add a second block could otherwise choose the digest)")
    if n_begin == 0:
        return _utf8(body, "the body")
    start = body.index(DISCLOSURE_BEGIN)
    end = body.index(DISCLOSURE_END) + len(DISCLOSURE_END)
    if end <= start:
        raise AgentReviewError("disclosure end marker precedes its begin marker — fail-closed")
    return _utf8(body[:start] + DISCLOSURE_BLOCK_TOKEN + body[end:], "the body")


@_ein_stand
def prepare_body_for_disclosure(body: str, *, anchor: str | None = None) -> str:
    """The body as it will look ONCE it carries a disclosure block — call this BEFORE emitting.

    THE ORDERING DEFECT THIS EXISTS TO PREVENT, found on 2026-08-31 while adding the first real
    disclosure line to a live pull request. `bodyCoreDigest` is stable when a block is CHANGED (the
    token replaces whatever is between the markers, so the content does not matter). It is NOT
    stable when the first block is INTRODUCED: a body without a block and the same body with an
    empty one differ by the token's own bytes. Measured: 8c482139… -> 87c6288a…

    The consequence is not academic. A receipt emitted over the pre-block body binds a body that
    stops existing the moment its own disclosure line is added — the receipt would be provably
    unrelated to the pull request it describes, and a reader recomputing the digest would rightly
    see a mismatch.

    So the order is: prepare the body, take the digest over THAT, emit, then render the real block
    into the prepared position. The last step cannot move the digest, because the block's content is
    replaced by the token either way — that is the whole reason the markers exist.

    `anchor` names a marker line to place the block AFTER (for example a section heading). Absent,
    the block goes at the end. A named anchor that is not found RAISES rather than silently falling
    back to the end: a block that lands somewhere else changes nothing about the digest, but it
    changes what a human reads, and quietly relocating it is how a disclosure ends up where nobody
    looks.
    """
    body = _text_once(body, "body must be a string")
    if anchor is not None:
        anchor = _text_once(anchor, "anchor must be a string")
    if DISCLOSURE_BEGIN in body:
        raise AgentReviewError(
            "the body already carries a disclosure block — preparing it again would create a second "
            "one, and two blocks have no single canonical core (use render_disclosure_block to "
            "replace the existing one instead)")
    platzhalter = f"{DISCLOSURE_BEGIN}\n\n{DISCLOSURE_END}"
    if anchor is None:
        return body.rstrip("\n") + "\n\n" + platzhalter + "\n"
    if anchor not in body:
        raise AgentReviewError(
            f"anchor {anchor!r} not found in the body — refusing to place the disclosure block "
            "somewhere else, because a human reads the position even though the digest does not")
    i = body.index(anchor) + len(anchor)
    return body[:i] + "\n\n" + platzhalter + body[i:]


@_ein_stand
def replace_disclosure_block(body: str, block: str) -> str:
    """Swap the block for a rendered one. The core digest MUST survive this — that is the contract."""
    body = _text_once(body, "body must be a string")
    block = _text_once(block, "block must be a string")
    if body.count(DISCLOSURE_BEGIN) != 1 or body.count(DISCLOSURE_END) != 1:
        raise AgentReviewError("the body must carry exactly one disclosure block to replace")
    vorher = body_core_digest(body)
    start = body.index(DISCLOSURE_BEGIN)
    ende = body.index(DISCLOSURE_END) + len(DISCLOSURE_END)
    neu = body[:start] + block.strip("\n") + body[ende:]
    if body_core_digest(neu) != vorher:
        # Not reachable through the normal path; kept because a silent digest move here would
        # invalidate a receipt that was already signed, and that failure must be loud.
        raise AgentReviewError(
            "replacing the block moved the body core digest — the receipt would no longer bind this "
            "body (this means the replacement escaped the markers)")
    return neu


@_ein_stand
def body_core_digest(body: str) -> str:
    """sha256 hex over :func:`body_core_bytes`. Stable across re-renders of the block (P0 test 7)."""
    return hashlib.sha256(body_core_bytes(body)).hexdigest()


# ── disclosureCoreDigest ────────────────────────────────────────────────────────────────────────
@_ein_stand
def disclosure_core_bytes(body: str) -> bytes:
    """The bytes of the disclosure block itself, with only the receipt digest substituted.

    THE HOLE THIS CLOSES (P0.2 of the round-2 counter-reading, 2026-08-31). `bodyCoreDigest` binds
    everything AROUND the block and deliberately nothing inside it. That is the right contract for
    what it does — a receipt signed before the block existed must survive the block being rendered —
    but on its own it leaves the block unbound in both directions. Measured: changing the visible
    `assurance selfDeclared` to `independentlyWitnessed` leaves `bodyCoreDigest` byte-identical, the
    signature keeps verifying, and a reader is now told something the signed object does not say.

    RAISES when there is no block. A caller asking for the digest of a block that is not there is
    asking the wrong question, and returning the digest of the empty string would answer it with a
    number that looks like a fact.

    THE SUBSTITUTION IS THE NARROWEST ONE THAT TERMINATES. Only `sha256:<64 hex>` and the twelve-hex
    link label are replaced — those are the parts that would have to contain their own hash. The
    assurance rung, the finding counts, the limitations and the witnessed-or-not statement are all
    inside the preimage, which is the entire point.
    """
    body = _text_once(body, "body must be a string")
    n_begin, n_end = body.count(DISCLOSURE_BEGIN), body.count(DISCLOSURE_END)
    if n_begin != n_end:
        raise AgentReviewError(
            f"disclosure block markers are unbalanced ({n_begin} begin, {n_end} end) — fail-closed")
    if n_begin > 1:
        raise AgentReviewError(
            f"{n_begin} disclosure blocks found — no single canonical block, fail-closed")
    if n_begin == 0:
        raise AgentReviewError(
            "the body carries no disclosure block — there is nothing to take a disclosure digest "
            "over, and answering with the digest of an empty string would look like a fact")
    start = body.index(DISCLOSURE_BEGIN) + len(DISCLOSURE_BEGIN)
    end = body.index(DISCLOSURE_END)
    if end < start:
        raise AgentReviewError("disclosure end marker precedes its begin marker — fail-closed")
    innen = body[start:end].strip("\n")
    innen = _SELFREF_FULL.sub(f"sha256:{DISCLOSURE_SELFREF_TOKEN}", innen)
    innen = _SELFREF_SHORT.sub(f"[{DISCLOSURE_SELFREF_TOKEN}](", innen)
    return _utf8(innen, "the disclosure block")


@_ein_stand
def disclosure_core_digest(body: str) -> str:
    """sha256 hex over :func:`disclosure_core_bytes`."""
    return hashlib.sha256(disclosure_core_bytes(body)).hexdigest()


# ── findingsRoot ────────────────────────────────────────────────────────────────────────────────
@_ein_stand
def findings_root(findings: list[dict]) -> str:
    """A digest over the canonical findings list — removing one finding must change it (P0 test 11).

    Order-independent by construction: each finding is canonicalized on its own, the leaf digests are
    SORTED, and the root is taken over their concatenation. Two producers that list the same findings
    in a different order must not disagree, or the root would report tampering where there is none.

    A finding that holds a value RFC 8785 cannot represent (an integer outside +-(2**53 - 1), NaN,
    Infinity) raises AgentReviewError, never the canonicalizer's own ValueError. Measured on
    8ecb6edf: `findings[0] = 2**53` in a correctly signed receipt reached the loop below, and the
    three verifiers, which catch AgentReviewError here, answered `internal_error`. The mapping
    lives in `_rfc8785_bytes`, the one canonicalization of this module.
    """
    leaves = []
    for i, f in enumerate(findings):
        try:
            leaves.append(hashlib.sha256(_rfc8785_bytes(f)).hexdigest())
        except _NotCanonicalizable as exc:
            raise _NotCanonicalizable(f"findingsRoot: findings[{i}] is {exc}") from exc
    return hashlib.sha256("".join(sorted(leaves)).encode("ascii")).hexdigest()


# ── Validation ──────────────────────────────────────────────────────────────────────────────────
def _mit_abschnitt(abschnitt: str, fehler: object, *, code_teil: str | None = None) -> str:
    """Stellt den Abschnittsnamen voran UND behaelt einen vorhandenen Reason Code.

    WARUM NICHT `f"{abschnitt}: {e}"`. Ein f-String auf einer `ShapeError` erzeugt ein nacktes
    `str` — der Code faellt lautlos weg, genau an der Stelle, an der er gebraucht wird. Gemessen
    am 01.09.2026: die Abnahme der Gegenlese nennt `String Declaration` ausdruecklich, und dieser
    Fall lief durch die Praefix-Zeile. Der Code wird dabei mit dem Abschnitt QUALIFIZIERT
    (`DECLARATION_SECTION_NOT_OBJECT`), damit zwei Abschnitte mit derselben Fehlerart
    unterscheidbar bleiben — sonst waere der Code weniger wert als der Satz.
    """
    text = f"{abschnitt}: {fehler}"
    code = getattr(fehler, "code", None)
    if not code:
        return text
    return _shape_err(f"{_code_segment(code_teil or abschnitt)}_{code}", text)


#: Only these characters may reach a reason code. Everything else is dropped rather than
#: transliterated, so a surprising input yields a SHORTER code, never a new one.
_CODE_ERLAUBT = re.compile(r"[^A-Z0-9_]+")


def _code_segment(roh: str) -> str:
    """Turn a caller-supplied section name into a STABLE code segment.

    WHY THIS EXISTS. ``_mit_abschnitt`` lifted its ``abschnitt`` argument straight into the code
    namespace. The obvious next repair — routing ``f"findings[{i}]: {e}"`` through it — would then
    have produced ``FINDINGS[7]_SECTION_NOT_OBJECT``: the ARRAY INDEX travelling into the code, so
    ``findings[0]`` and ``findings[7]`` would carry different codes for the same defect. That
    destroys the one property a reason code has, and it sat exactly on the path of the obvious fix.
    Measured by adversarial review on 2026-09-01 before it was written, not after.
    """
    return _CODE_ERLAUBT.sub("", roh.upper()).strip("_") or "UNBENANNT"


@_ein_stand
def validate_agent_review_predicate(predicate: Any, *, strict: bool = False,
                                    decl_zusatz: frozenset = frozenset(),
                                    cov_zusatz: frozenset = frozenset(),
                                    producer_zusatz: frozenset = frozenset()) -> list[str]:
    """Return fail-closed errors for an ``agent-review/v0.1`` predicate (empty = valid).

    ``decl_zusatz``, ``cov_zusatz`` and ``producer_zusatz`` are the later versions' EXTENSIONS of
    three closed field sets (v0.2: declaration and coverage; v0.3: producer) -- one truth with a
    named exception each, instead of copied lists that drift apart."""
    errors: list[str] = []
    if not isinstance(predicate, dict):
        # A CODE, so that the verdict's top reason names the predicate's shape. Measured on 8ecb6edf:
        # a signed v0.2 receipt whose predicate is `[1]` answered with POLICY_NOT_EVALUABLE as its
        # only code, a sentence about the policy for a defect of the receipt.
        return [_shape_err("PREDICATE_NOT_OBJECT", "predicate must be a JSON object")]

    for k in predicate:
        if not is_member(k, _ALLOWED_TOP):
            errors.append(f"unknown field {render_safe(k)} (additionalProperties:false)")
    for req in _REQUIRED_ALWAYS:
        if req not in predicate:
            errors.append(f"missing required field {req!r}")

    sv = predicate.get("schemaVersion")
    if "schemaVersion" in predicate and not (isinstance(sv, str) and _SEMVER_0_1_X.match(sv)):
        errors.append("schemaVersion must match 0.1.x")

    rid = predicate.get("reviewId")
    if "reviewId" in predicate and not (isinstance(rid, str) and rid):
        errors.append("reviewId must be a non-empty string")

    if "subjectContext" in predicate:
        errors.extend(_mit_abschnitt("subjectContext", e) for e in _validate_subject(predicate.get("subjectContext")))
    if "declaration" in predicate:
        errors.extend(_mit_abschnitt("declaration", e) for e in
                      _validate_declaration(predicate.get("declaration"), zusatz=decl_zusatz))
    if "coverage" in predicate:
        errors.extend(_mit_abschnitt("coverage", e) for e in
                      _validate_coverage(predicate.get("coverage"), zusatz=cov_zusatz))
    if "limitationCodes" in predicate:
        errors.extend(_validate_limitation_codes(predicate.get("limitationCodes")))
    if "times" in predicate:
        errors.extend(_mit_abschnitt("times", e) for e in _validate_times(predicate.get("times")))

    lim = predicate.get("limitations")
    if "limitations" in predicate and not (isinstance(lim, list) and lim
                                           and all(isinstance(x, str) and x for x in lim)):
        errors.append("limitations must be a non-empty array of strings — a receipt that states no "
                      "limit is claiming more than this predicate can carry")

    obs = predicate.get("observations")
    if "observations" in predicate:
        if not isinstance(obs, list):
            errors.append("observations must be an array")
        elif obs:
            # v0.1 CANNOT carry observations: there is no witness outside the agent's workspace yet,
            # so anything here would be the producer vouching for itself at a higher rung.
            errors.append("observations must be empty in v0.1 — a non-empty observation needs a "
                          "witness outside the producing agent, which this version does not have")

    sup = predicate.get("supersession")
    if "supersession" in predicate:
        errors.extend(_mit_abschnitt("supersession", e) for e in _validate_supersession(sup))

    if "planRef" in predicate and not _is_digest(predicate.get("planRef")):
        errors.append("planRef, when present, must be a sha256 digest object")

    # Die Luecke wird zwischen ZWEI Bloecken geprueft, deshalb hier und nicht in _validate_declaration.
    dec_ = predicate.get("declaration")
    cov_ = predicate.get("coverage")
    if isinstance(dec_, dict) and isinstance(cov_, dict):
        tot_, lst_ = dec_.get("findingsTotal"), dec_.get("findings")
        if (isinstance(tot_, int) and not isinstance(tot_, bool) and isinstance(lst_, list)
                and tot_ > len(lst_) and not cov_.get("knownGaps")):
            errors.append(
                f"findingsTotal {render_safe(tot_)} exceeds the {len(lst_)} findings listed, but coverage.knownGaps "
                "is empty — an unlisted finding must be named as a gap, never left as a silent "
                "difference between two numbers")

    pr = predicate.get("producer")
    if "producer" in predicate:
        if not isinstance(pr, dict):
            errors.append("producer must be an object")
        else:
            for k in pr:
                if k == "verifier" and k in producer_zusatz:
                    # THE VERIFIER BLOCK IS VALIDATED BY ITS OWN MODULE, not by a second list
                    # here. Its errors keep the `producer.verifier:` prefix so a reader sees
                    # where in the predicate the defect sits, and they carry ONE reason code
                    # (PRODUCER_VERIFIER_BLOCK_INVALID): the block's own validator speaks in
                    # sentences, this predicate speaks in codes, and the seam is here.
                    from .verifier_block import validate_verifier_block  # noqa: PLC0415
                    errors.extend(_mit_abschnitt("producer.verifier", _shape_err("BLOCK_INVALID", e),
                                                 code_teil="PRODUCER_VERIFIER")
                                  for e in validate_verifier_block(pr[k]))
                elif k not in _PRODUCER_FIELDS:
                    errors.append(f"producer.{render_safe(k, quote=False)} is not an allowed field")
                elif not isinstance(pr[k], str):
                    errors.append(f"producer.{k} must be a string")
    return errors


def _validate_subject(sc: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(sc, dict):
        return [_shape_err("SECTION_NOT_OBJECT", "must be an object")]
    kind = sc.get("kind")
    if not is_member(kind, _SUBJECT_KINDS):
        return [f"kind must be one of {sorted(_SUBJECT_KINDS)}"]
    required, allowed = ((_PR_REQUIRED, _PR_ALLOWED) if kind == "githubPullRequest"
                         else (_ISSUE_REQUIRED, _ISSUE_ALLOWED))
    for k in sc:
        if not is_member(k, allowed):
            errs.append(f"unknown field {render_safe(k)} for kind {kind!r}")
    for req in required:
        if req not in sc:
            errs.append(f"missing {req!r} (required for {kind})")
    if "forge" in sc and not (isinstance(sc["forge"], str) and sc["forge"]):
        errs.append("forge must be a non-empty string")
    for idf in ("repositoryId", "pullRequestNodeId", "issueNodeId", "commentNodeId"):
        if idf in sc and not (isinstance(sc[idf], str) and sc[idf]):
            errs.append(f"{idf} must be a non-empty string")
    for shaf in ("headSha", "baseSha"):
        if shaf in sc and not (isinstance(sc[shaf], str) and _GIT_SHA.match(sc[shaf])):
            errs.append(f"{shaf} must be a full 40-hex commit id (an abbreviated id is ambiguous)")
    for dgf in ("reviewedDiffDigest", "bodyCoreDigest", "renderedDisclosureDigest"):
        if dgf in sc and not (isinstance(sc[dgf], str) and _SHA256_HEX.match(sc[dgf])):
            errs.append(f"{dgf} must be a sha256 hex digest")
    if "revisedAt" in sc and not (isinstance(sc["revisedAt"], str) and _RFC3339_Z.match(sc["revisedAt"])):
        errs.append("revisedAt must be an RFC3339 UTC 'Z' timestamp")
    return errs


def _validate_declaration(dec: Any, *, zusatz: frozenset = frozenset()) -> list[str]:
    errs: list[str] = []
    if not isinstance(dec, dict):
        return [_shape_err("SECTION_NOT_OBJECT", "must be an object")]
    for k in dec:
        if k not in _DECLARATION_FIELDS | zusatz:
            errs.append(f"unknown field {render_safe(k)}")
    for req in ("authoring", "reviewRuns", "findings", "findingsTotal", "nonClaims"):
        if req not in dec:
            errs.append(f"missing {req!r}")

    for listf in ("authoring", "reviewRuns"):
        v = dec.get(listf)
        if listf in dec:
            if not isinstance(v, list):
                errs.append(f"{listf} must be an array")
            else:
                for i, item in enumerate(v):
                    # DER CODE UEBERLEBT (Gegenlesung 01.09.2026, Fund B3): diese Zeile war
                    # die f-String-Form, die `_mit_abschnitt` ausdruecklich als Fehler
                    # beschreibt — zwei Ebenen tiefer und deshalb uebersehen. Der
                    # Code-Teil traegt den Listennamen OHNE Index (`AUTHORING_ENTRY`),
                    # damit Eintrag 0 und Eintrag 7 denselben Defekt gleich benennen.
                    errs.extend(_mit_abschnitt(f"{listf}[{i}]", e,
                                               code_teil=f"{listf}_ENTRY")
                                for e in _validate_assured(item))

    fnd = dec.get("findings")
    if "findings" in dec:
        if not isinstance(fnd, list):
            errs.append("findings must be an array")
        else:
            seen: set[str] = set()
            for i, f in enumerate(fnd):
                errs.extend(_mit_abschnitt(f"findings[{i}]", e,
                                           code_teil="FINDINGS_ENTRY")
                            for e in _validate_finding(f))
                if isinstance(f, dict) and isinstance(f.get("id"), str):
                    if f["id"] in seen:
                        errs.append(f"findings[{i}]: duplicate id {f['id']!r}")
                    seen.add(f["id"])
    if "findingsRoot" in dec and not (isinstance(dec["findingsRoot"], str)
                                      and _SHA256_HEX.match(dec["findingsRoot"])):
        errs.append(_shape_err("FINDINGS_ROOT_MALFORMED",
                               "findingsRoot must be a sha256 hex digest"))
    # A PUBLISHED LIST WITHOUT ITS ROOT CANNOT BE CHECKED AT ALL (P1.2 of round-2 review).
    #
    # ``findingsRoot`` was optional, and the verifier only checks it ``elif isinstance(...,
    # str)`` — so a producer could simply omit it and the strongest binding in this predicate,
    # the one that catches a finding added or removed after signing, silently did not apply.
    # Test 11 passed the whole time: it plants a STALE root, and a stale root is present.
    #
    # MEASURED BEFORE ENFORCING, against every receipt we ourselves published (6 files under
    # ``receipts/agent_review/``): all six carry a root. Nothing already public breaks. The rule
    # is deliberately narrow — an EMPTY findings list needs no root, because there is nothing a
    # root could bind.
    if isinstance(dec.get("findings"), list) and dec["findings"] and "findingsRoot" not in dec:
        errs.append(_shape_err(
            "FINDINGS_ROOT_MISSING",
            "findingsRoot is required once findings are listed — without it nothing binds the "
            "published list, and a finding can be added or dropped after signing"))

    nc = dec.get("nonClaims")
    if "nonClaims" in dec and not (isinstance(nc, list) and nc and all(isinstance(x, str) and x for x in nc)):
        errs.append("nonClaims must be a non-empty array of strings (the No-Overclaim block is mandatory)")

    # LISTED IS NOT RECORDED, and the gap between them must be spoken.
    # Found in the first real use (31.08.2026): the reference pull request states "8 findings, 3
    # fixed, 5 dismissed" but publishes only the five dismissed ones individually. The three fixed
    # are not reconstructible from any published artifact. Listing five while the PR says eight is
    # not a lie, but a receipt that silently reports the smaller number lets an aggregate claim
    # disappear. So the aggregate gets its own field, it may never be SMALLER than the list, and a
    # shortfall without an explanation in coverage.knownGaps is rejected.
    # PFLICHT, nicht optional — und der Grund steht in einer Gegenlesung vom 31.08.2026, die den
    # Angriff ausgefuehrt hat: solange das Feld weggelassen werden durfte, lief die ganze
    # Luecken-Pflicht ins Leere. Ein Produzent listete einen von acht Funden, liess `findingsTotal`
    # weg, setzte `knownGaps` auf leer — und der Validator meldete NULL Fehler. Eine Pflicht, die
    # sich durch Weglassen eines Feldes abschalten laesst, ist keine.
    tot = dec.get("findingsTotal")
    if "findingsTotal" in dec:
        if not isinstance(tot, int) or isinstance(tot, bool) or tot < 0:
            errs.append("findingsTotal must be a non-negative integer")
        elif isinstance(fnd, list) and tot < len(fnd):
            errs.append(f"findingsTotal {tot} is smaller than the {len(fnd)} findings listed — the "
                        "aggregate cannot undercount its own list")
    return errs


def _validate_assured(item: Any) -> list[str]:
    """Every declared item names WHO says it and at WHAT assurance — F01, and v0.1 allows one rung."""
    errs: list[str] = []
    if not isinstance(item, dict):
        return [_shape_err("SECTION_NOT_OBJECT", "must be an object")]
    if "assurance" not in item:
        errs.append("missing 'assurance' — an unlabelled field silently reads as observed fact")
    else:
        a = item["assurance"]
        if not is_member(a, _ASSURANCE_ALL):
            errs.append(f"assurance must be one of {sorted(_ASSURANCE_ALL)}")
        elif not is_member(a, _ASSURANCE_ALLOWED_V0_1):
            errs.append(
                f"assurance {a!r} is not emittable in v0.1 — this version has no witness outside the "
                "producing agent, so only 'selfDeclared' is honest here (P0 test 1)")
    if "assertedBy" not in item:
        errs.append("missing 'assertedBy'")
    elif not (isinstance(item["assertedBy"], str) and item["assertedBy"]):
        errs.append("assertedBy must be a non-empty string")
    if "observedBy" in item and item["observedBy"] is not None and not isinstance(item["observedBy"], str):
        errs.append("observedBy must be a string or null")
    if "evidenceRef" in item and item["evidenceRef"] is not None and not _is_digest(item["evidenceRef"]):
        errs.append("evidenceRef must be a sha256 digest object or null")
    return errs


def _validate_finding(f: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(f, dict):
        return [_shape_err("SECTION_NOT_OBJECT", "must be an object")]
    for k in f:
        if k not in ("id", "severity", "title", "disposition", "fixCommit", "reason", "evidenceRef"):
            errs.append(f"unknown field {render_safe(k)}")
    for req in ("id", "severity", "title", "disposition"):
        if req not in f:
            errs.append(f"missing {req!r}")
    if "id" in f and not (isinstance(f["id"], str) and f["id"]):
        errs.append("id must be a non-empty string")
    if "severity" in f and not is_member(f.get("severity"), _SEVERITY):
        errs.append(f"severity must be one of {sorted(_SEVERITY)}")
    if "title" in f and not (isinstance(f["title"], str) and f["title"]):
        errs.append("title must be a non-empty string")
    if "disposition" in f and not is_member(f.get("disposition"), _DISPOSITION):
        errs.append(f"disposition must be one of {sorted(_DISPOSITION)}")
    # A closed finding owes an account of itself: fixed -> which change, dismissed -> why.
    if f.get("disposition") == "fixed" and not (isinstance(f.get("fixCommit"), str) and f.get("fixCommit")):
        errs.append("a finding marked 'fixed' must name its fixCommit")
    if f.get("disposition") == "dismissed" and not (isinstance(f.get("reason"), str) and f.get("reason")):
        errs.append("a finding marked 'dismissed' must carry a one-sentence reason")
    if "evidenceRef" in f and f["evidenceRef"] is not None and not _is_digest(f["evidenceRef"]):
        errs.append("evidenceRef must be a sha256 digest object or null")
    return errs


#: Die standardisierten Einschraenkungs-Codes (P0.4.6 der Gegenlesung Runde 2).
#:
#: WARUM CODES UND NICHT NUR FREITEXT. `limitations` ist eine Liste von Saetzen. Ein Satz ist fuer
#: einen Leser gut und fuer eine relying party wertlos: sie kann ihn nicht gegen eine Policy halten,
#: ohne ihn zu LESEN, und was sie nicht maschinell auswerten kann, wertet sie in der Praxis gar
#: nicht aus. Der Freitext bleibt — als Erlaeuterung, nicht als einzige Schutzschicht.
LIMITATION_CODES = frozenset((
    "IDENTITY_UNBOUND",          # kein gebundener Urheber
    "TIME_SELF_DECLARED",        # keine Zeit stammt von einem benannten Beobachter
    "CURRENTNESS_UNKNOWN",       # unbekannt, ob das Objekt seither bewegt wurde
    "COVERAGE_PARTIAL",          # die Abdeckung nennt selbst Luecken
    "NOT_QUALITY_ATTESTATION",   # sagt NICHTS ueber die Guete der Arbeit
))


@_ein_stand
def derive_limitation_codes(predicate: dict) -> list[str]:
    """Die Codes aus dem Predicate ABLEITEN statt sie tippen zu lassen.

    Ein von Hand gesetzter Code driftet vom Inhalt weg, ohne dass irgendein Digest sich bewegt —
    dieselbe Klasse wie die handgeschriebene Offenlegungszeile. Deshalb erzeugt diese Funktion sie,
    und ein Emitter, der sie benutzt, kann gar nicht erst etwas Falsches behaupten.

    `NOT_QUALITY_ATTESTATION` steht IMMER drin: kein agent-review-Receipt sagt jemals etwas ueber
    die Guete der geprueften Arbeit, und das ist keine Eigenschaft des Einzelfalls, sondern des
    Belegtyps.
    """
    codes = {"NOT_QUALITY_ATTESTATION"}
    if not isinstance(predicate, dict):
        return sorted(codes)
    dec = predicate.get("declaration")
    dec = dec if isinstance(dec, dict) else {}
    # A RUNG IS A STRING, AND ONLY AN ARRAY HOLDS RUNGS (measured on c3bd89a4). `(x or [])` replaced a
    # falsy value only: `authoring: {"a": []}` reached the `+` as a dict and raised `TypeError`, and
    # `assurance: []` raised one level down, when the set hashed it. `derive_limitation_codes` is a
    # never-raise surface, and `evaluate_limitation_policy` reads through it, so the policy answer
    # became "policy could not be evaluated: unhashable type". A value the validator refuses names no
    # rung here; with none named IDENTITY_UNBOUND stands, which is the direction a reader can rely on.
    # Before, an item without `assurance` put `None` into the set, and `{None} <= {"selfDeclared"}` is
    # false, so a missing rung dropped IDENTITY_UNBOUND.
    rungs = {i.get("assurance") for i in as_list(dec.get("authoring")) + as_list(dec.get("reviewRuns"))
             if isinstance(i, dict) and isinstance(i.get("assurance"), str)}
    if not rungs or rungs <= {"selfDeclared"}:
        codes.add("IDENTITY_UNBOUND")
    beob = predicate.get("observations")
    if not (isinstance(beob, list) and beob):
        codes.add("TIME_SELF_DECLARED")
    cov = predicate.get("coverage")
    cov = cov if isinstance(cov, dict) else {}
    if cov.get("status") in ("PARTIAL", "UNKNOWN"):
        codes.add("COVERAGE_PARTIAL")
    # CURRENTNESS ist keine Eigenschaft des Predicates, sondern des Abrufzeitpunkts — es kann hier
    # nur UNKNOWN heissen, und das ist die ehrliche Angabe, nicht die faule.
    codes.add("CURRENTNESS_UNKNOWN")
    return sorted(codes)


def _validate_limitation_codes(v: Any) -> list[str]:
    if not isinstance(v, list):
        return [f"limitationCodes must be an array, got {type(v).__name__}"]
    errs = []
    for i, c in enumerate(v):
        if not isinstance(c, str):
            errs.append(f"limitationCodes[{i}] must be a string")
        elif not is_member(c, LIMITATION_CODES):
            errs.append(f"limitationCodes[{i}]: unknown code {c!r} — allowed: "
                        f"{sorted(LIMITATION_CODES)}")
    # `set(v)` WIRFT auf einer Liste, die ein dict enthaelt (unhashable). Der Typkonfusions-Fuzzer
    # hat genau diese Zeile getroffen — die harmlos aussehende, nicht den Mitgliedschaftstest
    # daneben, den ich vorher abgesichert hatte. Nur die Zeichenketten zaehlen; alles andere ist
    # oben schon als Befund vermerkt und braucht hier keine zweite Meldung.
    nur_str = [x for x in v if isinstance(x, str)]
    if len(set(nur_str)) != len(nur_str):
        errs.append("limitationCodes contains duplicates")
    return errs


def _cap1_abdeckung(cov: dict) -> list:
    """Die Abdeckung in der Sprache von CAP-1 pruefen — mit den Regeln aus `cap1.py`, nicht mit einer Kopie.

    Der Block unter `coverage` traegt `strata`, `integrity` und `absenceAssertions` in der Form von
    draft-hillier-coverage-attestation-00; nur der oberste Schluessel folgt der camelCase-Konvention
    des Predicates, die Felder IN den Strata bleiben die des Profils (`catalogue_digest`,
    `withheld_digest`, `enumeration_method`), weil ein Leser, der CAP-1 kennt, sie so erwartet.
    Daraus entsteht ein cap/1-Dokument mit einem synthetischen `subject` (der Gegenstand ist der
    `subjectContext` des Predicates), und `cap1.check_cap1_document` urteilt.

    JEDE REGEL BEKOMMT IHREN EIGENEN CODE — ein Code je Lage, wie die Tafel es verlangt — und die
    Zuordnung steht als Kette von Literalen hier, weil der Sammler der Tafel nur Literale liest.
    Eine Regel, die morgen in `cap1.RULES` dazukommt und hier nicht steht, faellt nicht weg: sie
    wird als CAP1_RULE_UNMAPPED gemeldet, und ein Test haelt die Zuordnung vollstaendig.

    STATUS WIRD ABGELEITET, NICHT GEGLAUBT. Mit Strata ist `integrity.complete` die Wahrheit ueber
    die Vollstaendigkeit; ein gesetzter `status`, der ihr widerspricht, ist eine Behauptung, die
    die eigene Buchfuehrung widerlegt. Ein fehlender oder ungueltiger `status` wird von den
    Legacy-Pruefungen weiter gemeldet.
    """
    from . import cap1  # noqa: PLC0415
    doc: dict = {"profile": cap1.CAP1_PROFILE,
                 "subject": {"kind": "agentReviewSubject", "ref": "subjectContext"}}
    for quelle, ziel in (("strata", "strata"), ("integrity", "integrity"),
                         ("absenceAssertions", "absence_assertions")):
        if quelle in cov:
            doc[ziel] = cov[quelle]
    errs: list = []
    for f in cap1.check_cap1_document(doc):
        rule = f.get("rule") if isinstance(f, dict) else None
        text = f"CAP-1 {rule}: {f.get('reason') if isinstance(f, dict) else f}"
        if rule == "R0-shape":
            errs.append(_shape_err("CAP1_SHAPE", text))
        elif rule == "R1-no-silent-remainder":
            errs.append(_shape_err("CAP1_SILENT_REMAINDER", text))
        elif rule == "R2-closed-disposition":
            errs.append(_shape_err("CAP1_DISPOSITION_NOT_CLOSED", text))
        elif rule == "R3-withholding-digest-bound":
            errs.append(_shape_err("CAP1_WITHHELD_WITHOUT_DIGEST", text))
        elif rule == "R4-denominator-basis":
            errs.append(_shape_err("CAP1_BASIS_MISSING", text))
        elif rule == "R5-counts-well-formed":
            errs.append(_shape_err("CAP1_COUNTS_MALFORMED", text))
        elif rule == "R6-absence-is-scoped":
            errs.append(_shape_err("CAP1_ABSENCE_UNSCOPED", text))
        elif rule == "R7-incomplete-not-clean":
            errs.append(_shape_err("CAP1_INCOMPLETE_CLAIMED_CLEAN", text))
        elif rule == "R8-supports-bounds-citation":
            errs.append(_shape_err("CAP1_SUPPORTS_MISSING", text))
        else:
            errs.append(_shape_err("CAP1_RULE_UNMAPPED", text))
    strata, integ = cov.get("strata"), cov.get("integrity")
    if isinstance(strata, list) and strata:
        vollstaendig = isinstance(integ, dict) and integ.get("complete") is True
        abgeleitet = "COMPLETE" if vollstaendig else "PARTIAL"
        st = cov.get("status")
        if is_member(st, _COVERAGE_STATUS) and st != abgeleitet:
            errs.append(_shape_err(
                "CAP1_STATUS_CONTRADICTS_STRATA",
                f"status {st} contradicts the strata: integrity.complete is "
                f"{render_safe(integ.get('complete') if isinstance(integ, dict) else None)}, which derives "
                f"{abgeleitet} — a stated status that disagrees with its own accounting is a claim "
                f"the accounting refutes"))
    return errs


def _widerspruch_in_altfeldern(cov: dict) -> list[str]:
    """Legacy counters and gaps that refute the status stated beside them.

    ONE PLACE, TWO CALLERS. These three checks also live in the v0.1 branch below, where they are
    part of a larger demand ("COMPLETE needs a stated expectation"). Here only the refutation half
    is wanted, because with strata present nothing demands the old fields at all. Writing them a
    second time would be two statements about one property, and those drift; the v0.1 branch calls
    this function for exactly the same three, and keeps its own demands beside it.
    """
    errs: list[str] = []
    if cov.get("status") != "COMPLETE":
        return errs
    obs, exp = cov.get("observedRuns"), cov.get("expectedRuns")
    if _is_zahl(obs) and _is_zahl(exp) and obs < exp:
        errs.append(_shape_err(
            "COMPLETE_UNDER_EXPECTATION",
            f"status COMPLETE but observedRuns {render_safe(obs)} < expectedRuns {render_safe(exp)} — "
            f"the counters beside the status refute it"))
    if _is_zahl(exp) and exp == 0:
        errs.append(_shape_err(
            "COMPLETE_OVER_NOTHING",
            "status COMPLETE with expectedRuns 0 — 'complete' over an empty expectation says "
            "nothing; use UNKNOWN or NONE instead"))
    if cov.get("knownGaps"):
        errs.append(_shape_err(
            "COMPLETE_WITH_GAPS",
            "status COMPLETE cannot list knownGaps — a named gap is the counter-example to the "
            "word beside it"))
    return errs


def _is_zahl(x: object) -> TypeGuard[int]:
    """A genuine integer. `bool` is an int subclass in Python and is not a run count.

    `TypeGuard[int]` AND NOT `bool`, and the sibling module already carries the reason: with a
    plain `bool` return the checker does not see that `_is_zahl(obs)` has narrowed a value read
    from parsed JSON, and `mypy src` reports `Unsupported left operand type for < ("None")` at the
    comparison below. Measured here on the first run of this fix. A `# type: ignore` would silence
    exactly one place and let the next one go red again; the guarantee belongs in the return type,
    where it narrows through every call site including the ones that do not exist yet.
    """
    return isinstance(x, int) and not isinstance(x, bool)


def _validate_coverage(cov: Any, *, zusatz: frozenset = frozenset()) -> list[str]:
    errs: list[str] = []
    if not isinstance(cov, dict):
        return [_shape_err("SECTION_NOT_OBJECT", "must be an object")]
    for k in cov:
        if k not in _COVERAGE_LEGACY_FIELDS and k not in zusatz:
            errs.append(f"unknown field {render_safe(k)}")
    if "status" not in cov:
        errs.append("missing 'status'")
    elif not is_member(cov.get("status"), _COVERAGE_STATUS):
        errs.append(f"status must be one of {sorted(_COVERAGE_STATUS)}")
    for listf in ("sources", "knownGaps"):
        if listf in cov and not (isinstance(cov[listf], list) and all(isinstance(x, str) for x in cov[listf])):
            errs.append(f"{listf} must be an array of strings")
    # EIN BOOLEAN IST IN PYTHON EIN int (P0.4.1). `isinstance(True, int)` ist wahr, also nahm die
    # erste Fassung `observedRuns: true` klaglos an — live gemessen. Der Reviewer hat genau das
    # vorgelegt, und es ist keine Spitzfindigkeit: `true` als Laufzahl wuerde spaeter in jeder
    # Rechnung als 1 auftreten und nie als der Unsinn, der es ist.
    for numf in ("observedRuns", "expectedRuns"):
        if numf in cov and cov[numf] is not None:
            v = cov[numf]
            if isinstance(v, bool) or not isinstance(v, int):
                errs.append(f"{numf} must be an integer or null, not {type(v).__name__} "
                            f"(a boolean is an int in Python and is rejected explicitly)")
            elif v < 0:
                errs.append(f"{numf} must not be negative, got {render_safe(v)} — a negative run count describes "
                            f"nothing that can have happened")
    # MIT STRATA GILT DIE BUCHFUEHRUNG, NICHT DIE ALTEN ZAEHLER (CAP-1 Teil B, v0.2). Sobald einer
    # der drei CAP-1-Blocks da ist, urteilen R0-R8 ueber Vollstaendigkeit und Luecken; die
    # Legacy-Regeln unten (COMPLETE braucht observedRuns/expectedRuns, PARTIAL braucht knownGaps)
    # fragen nach einer Erwartung, die die Strata praeziser tragen. Die Typpruefungen der alten
    # Felder oben laufen trotzdem: ein Alias darf gelesen werden, aber nicht falsch geformt sein.
    # In v0.1 (kein Zusatz) sind die drei Felder oben bereits als unbekannt gemeldet.
    # Als RUECKGABE verbunden, nicht per extend: die Ratsche der codelosen Fehlerstellen liest
    # jedes append/extend, dessen Argument kein _shape_err-Literal ist, als Fehler ohne Code —
    # und jede Meldung aus _cap1_abdeckung TRAEGT einen. Der Ratsche einen Eintrag hinzuzufuegen,
    # nur um eine Form zu decken, die sie nicht meint, waere die falsche Richtung.
    if _COVERAGE_FIELDS_V02 <= zusatz and any(k in cov for k in _COVERAGE_FIELDS_V02):
        # AN ALIAS THAT IS READ MUST NOT CONTRADICT ITSELF. Codex (P1, review of 2026-09-23 on
        # a8b93ca), reproduced before the fix: a valid CAP block together with `status: COMPLETE`,
        # `observedRuns: 0`, `expectedRuns: 100` and a filled `knownGaps` produced NO error at all,
        # while the SAME legacy fields without the CAP block produced two. The early return handed
        # the whole section to CAP-1 and took the old fields out of every check on the way.
        #
        # WHAT STAYS AS IT WAS, because it is the design and not the defect: with strata present,
        # nothing DEMANDS `observedRuns`, `expectedRuns`, `sources`, `window`, `collectionMethod`
        # or a `knownGaps` for PARTIAL. The bookkeeping carries that more precisely, and the
        # paragraph above says so.
        #
        # WHAT IS ADDED is narrower: fields that ARE present must not refute the status stated
        # beside them. The compatibility promise is that these aliases "keep their meaning", and a
        # meaning that no longer holds anyone to anything is not kept, it is dropped. Silence here
        # let a signed, self-contradicting coverage block change the policy verdict.
        return errs + _widerspruch_in_altfeldern(cov) + _cap1_abdeckung(cov)
    # COMPLETE is a strong word. It needs a stated expectation that the observation actually met —
    # otherwise 'complete' means 'I saw everything I happened to see' (F07).
    if cov.get("status") == "COMPLETE":
        obs, exp = cov.get("observedRuns"), cov.get("expectedRuns")
        if not (_is_zahl(obs) and _is_zahl(exp)):
            errs.append("status COMPLETE requires integer observedRuns and expectedRuns — without a "
                        "stated expectation, 'complete' is unfalsifiable")
        # THE THREE REFUTATIONS COME FROM THE SHARED PLACE. They used to stand here as well, and
        # since 2026-09-23 the CAP-1 branch needs exactly them without the demands around them.
        # Two copies of one property drift; the demand that the fields BE there stays here, where
        # it belongs to v0.1 alone. (COMPLETE over an empty expectation, P0.4.2: 0 of 0 satisfies
        # `obs >= exp` and was valid — formally true, worthless as a statement, and misleading as a
        # display.)
        errs += _widerspruch_in_altfeldern(cov)
        # COMPLETE MUSS SAGEN, WORUEBER (P0.4.3). Ohne Quellen, Fenster und Methode ist
        # "vollstaendig" gegen nichts pruefbar — dieselbe Klasse wie die fehlende Erwartung.
        fehlend = [f for f in ("sources", "window", "collectionMethod") if not cov.get(f)]
        if fehlend:
            errs.append(f"status COMPLETE requires {fehlend} — without them 'complete' names no "
                        f"universe it is complete over")
    # NACHBAR DERSELBEN KLASSE, im selben Durchgang geschlossen. COMPLETE musste seine Erwartung
    # nennen; PARTIAL musste gar nichts nennen und war damit genauso unwiderlegbar — "unvollstaendig,
    # aber ich sage nicht worin" ist keine Angabe. Wer eine Luecke behauptet, benennt sie.
    if cov.get("status") == "PARTIAL" and not cov.get("knownGaps"):
        errs.append("status PARTIAL requires a non-empty knownGaps — an incomplete coverage that "
                    "names no gap cannot be checked against anything")
    return errs


def _validate_times(t: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(t, dict):
        return [_shape_err("SECTION_NOT_OBJECT", "must be an object")]
    for k in t:
        if k not in _TIME_FIELDS:
            errs.append(f"unknown field {render_safe(k)}")
    if "declaredAt" not in t:
        errs.append("missing 'declaredAt'")
    for k in _TIME_FIELDS:
        v = t.get(k)
        if k in t and v is not None and not (isinstance(v, str) and _RFC3339_Z.match(v)):
            errs.append(f"{k} must be an RFC3339 UTC 'Z' timestamp or null")
    # anchoredAt asserts EXTERNAL time. This module cannot check an anchor, so it refuses the claim
    # rather than passing it through unmarked (F06, P0 test 17).
    if t.get("anchoredAt") is not None:
        errs.append("anchoredAt must be null in v0.1 — an external time claim needs anchor evidence "
                    "this predicate does not carry; set it only via a witnessed profile")
    return errs


def _validate_supersession(sup: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(sup, dict):
        return [_shape_err("SECTION_NOT_OBJECT", "must be an object")]
    for k in sup:
        if k not in ("supersedes", "corrects", "withdraws"):
            errs.append(f"unknown field {render_safe(k)}")
    for k in ("supersedes", "corrects", "withdraws"):
        v = sup.get(k)
        if k in sup:
            if not isinstance(v, list):
                errs.append(f"{k} must be an array")
            else:
                for i, rel in enumerate(v):
                    if not isinstance(rel, dict):
                        errs.append(f"{k}[{i}] must be an object")
                        continue
                    if not _is_digest(rel.get("priorDigest")):
                        errs.append(f"{k}[{i}].priorDigest must be a sha256 digest object")
                    if not (isinstance(rel.get("reason"), str) and rel.get("reason")):
                        errs.append(f"{k}[{i}].reason must be a non-empty string — a silent "
                                    "replacement is exactly what supersession exists to prevent")
    return errs


def _waere_fuer_dsse_ein_receipt(env: object) -> bool:
    """Wuerde die DSSE-Schicht das ueberhaupt als Receipt annehmen?

    Diese Weiche trennt zwei Dinge, die beide `receipt_digest` werfen lassen und trotzdem nichts
    miteinander zu tun haben:

    * ein ECHTES, kryptografisch gueltiges Receipt, dessen payload im urlsafe-Alphabet steht —
      `dsse` nimmt beide Alphabete (die Spec verlangt es), `receipt_digest` nur das Standard-
      Alphabet. Diese ASYMMETRIE war der am 01.09.2026 gemessene Defekt: so ein Receipt fiel
      lautlos aus der Kette. Das IST ein Verlust und muss gegen die Unversehrtheit zaehlen.
    * beliebiger Muell im Eingang (kein dict, keine payload-Zeichenkette, oder eine, die in KEINEM
      Alphabet dekodiert). Das ist gar kein Receipt. Wuerde es die Kette `integrity_ok=False`
      machen, koennte jeder Aufrufer sie mit einem sinnlosen Objekt als "kaputt" melden lassen —
      und der Resolver soll robust bleiben, nicht empfindlich.

    Die erste Fassung dieses Fixes machte genau diesen Fehler und fasste beides zusammen; gefangen
    hat es `test_ein_kaputter_umschlag_bringt_den_resolver_nicht_um`."""
    roh = _gespeicherte_payload(env)
    if roh is None:
        return False
    # DSSE: standard OR url-safe, each padded and canonical (the one wire-form rule lives in _wire_b64).
    try:
        decode_b64_either(roh)
        return True
    except (ValueError, TypeError):
        return False


def _gespeicherte_payload(envelope: object) -> "str | None":
    """The envelope's stored ``payload`` as its characters, or None (round 12).

    Read from the stored pairs (`canonical._feld_von`: the base type's own ``items``, each key
    compared by its characters) and `canonical._zeichen_von`, so neither a dict subclass's own
    ``get`` or ``__getitem__``, nor a ``str`` subclass key's own ``__eq__``, nor a ``str`` subclass
    value's own ``encode`` decides which payload is hashed or parsed. An envelope with no ``payload``
    field, or with two keys of those characters, has none. Lens run 11 F6 (P1): `resolve_receipt_chain` took the digest
    from one reading of the caller's envelope and the supersession claims from another, and ordered a
    chain by a claim nobody signed."""
    return _zeichen_von(_feld_von(envelope, "payload"))


@_ein_stand
def receipt_digest(envelope: dict) -> str:
    """Der sha256 ueber die kanonischen Bytes des Statements — die Groesse, die supersession bindet.

    ES IST AUSDRUECKLICH NICHT der Digest der DATEI. Eine Datei laesst sich neu einruecken, anders
    sortieren oder mit einem anderen Zeilenende speichern, ohne dass sich am signierten Objekt
    etwas aendert; ein Datei-Digest wuerde dann Faelschung melden, wo keine ist. Gebunden wird das
    Objekt, nicht seine Verpackung.
    """
    roh = _gespeicherte_payload(envelope)   # what the envelope stores, by its characters (round 12)
    if roh is None:
        raise AgentReviewError("envelope carries no base64 payload")
    # validate=True ist hier NICHT kosmetisch: ohne es verwirft CPython stillschweigend jedes
    # Zeichen ausserhalb des Alphabets, und dann haette dasselbe Artefakt viele akzeptierte
    # Drahtformen — ein Angreifer koennte den Digest waehlen, indem er Muell einstreut.
    try:
        bytes_ = decode_b64(roh)
    except (ValueError, TypeError) as exc:
        raise AgentReviewError(f"payload is not strict base64: {exc}") from exc
    return hashlib.sha256(bytes_).hexdigest()


@_ein_stand
def resolve_receipt_chain(envelopes: list[dict], *, verified: set[str] | None) -> dict:
    """Welches Receipt gilt JETZT, welche sind korrigiert, und ist die Kette vollstaendig.

    DREI AUSSAGEN, die oft verwechselt werden und hier getrennt bleiben (Supersessionstests 15
    bis 20):

    * `current` — worauf ein oeffentlicher Verweis zeigen SOLL. Genau eines, oder die Kette ist
      mehrdeutig und das wird gesagt statt geraten.
    * `corrected` — Vorgaenger, die weiterhin KRYPTOGRAFISCH GUELTIG sind und trotzdem nicht mehr
      der aktuelle Stand. Beides gilt gleichzeitig, und der Resolver behauptet nie das Gegenteil:
      ein korrigiertes Receipt wird nicht ungueltig, es wird ueberholt.
    * `integrity_ok` — ob jeder referenzierte Vorgaenger auch VORLIEGT. Verschwindet das alte
      Receipt, ist die Korrektur nicht mehr nachvollziehbar, und dann ist die Kette kaputt, auch
      wenn jedes einzelne Stueck fuer sich gueltig bleibt.

    `verified` IST PFLICHT und nimmt keinen Vorgabewert. Es enthaelt die Digests, die der Aufrufer
    selbst kryptografisch geprueft hat.

    WARUM PFLICHT, gemessen am 01.09.2026 durch eine Jury-Linse des Deep-Gates und mit einem
    gebauten Angriff bestaetigt: die erste Fassung liess JEDEN Umschlag der Menge einen anderen als
    korrigiert markieren. Ein Angreifer mit EIGENEM Schluessel legte einen Umschlag dazu, der den
    Digest unseres echten Belegs nannte — danach zeigte `current` auf SEIN Receipt, unseres stand
    unter `corrected`, und `integrity_ok` war True. Signaturpruefung an anderer Stelle half nicht:
    die Ordnung entstand VOR ihr und war bereits vergiftet.

    Ein Vorgabewert waere hier die falsche Freundlichkeit. Wer die Menge nicht nennt, bekommt kein
    stilles Vertrauen, sondern `None` — und dann darf KEIN Umschlag einen anderen korrigieren, alles
    bleibt Kandidat, und das Ergebnis ist laut mehrdeutig statt leise falsch.

    Der Resolver prueft KEINE Signaturen — das tut `verify_agent_review`. Er ordnet nur, und er
    sagt es hier, damit niemand `integrity_ok` fuer ein Krypto-Urteil haelt. Was er jetzt zusaetzlich
    tut: er ordnet nur nach dem, was der Aufrufer als geprueft BENANNT hat.
    """
    vorhanden: dict[str, str] = {}
    korrigiert: dict[str, list[str]] = {}
    fehlend: list[str] = []
    # WAS DER VERIFIER ANNIMMT, MUSS DIE KETTE HALTEN KOENNEN — und wo sie es nicht kann, sagt sie
    # es, statt das Receipt lautlos fallen zu lassen.
    #
    # GEMESSEN (Tiefen-Gate 5.1.0, 01.09.2026, von zwei unabhaengigen Linsen und danach von Hand):
    # `dsse` akzeptiert BEIDE base64-Alphabete — die DSSE-Spec verlangt das, und der eigene
    # Docstring haelt es fest. `receipt_digest` akzeptiert nur das Standard-Alphabet und WIRFT,
    # und das ist ebenfalls richtig: ohne `validate=True` verwirft CPython stillschweigend jedes
    # fremde Zeichen, und ein Angreifer koennte sich den Digest durch eingestreuten Muell
    # aussuchen. BEIDE Entscheidungen sind fuer sich begruendet. Der Defekt war ihre ASYMMETRIE
    # plus ein stilles `continue`: ein kryptografisch gueltiges Receipt fiel aus der
    # Mitgliedschaftsmenge, und die Kette meldete trotzdem `integrity_ok=True`.
    # Live: url-safe Umschlag -> `crypto_ok=True`, `receipt_digest` wirft,
    # `resolve_receipt_chain([url])` -> `current=None`, `ambiguous=True`, `integrity_ok=True`.
    #
    # NICHT das Digest-Alphabet aufgeweicht (das waere die falsche Stelle und oeffnete genau die
    # Wahlfreiheit, gegen die `validate=True` steht). Stattdessen wird der Verlust BENANNT und
    # zaehlt gegen die Unversehrtheit — nicht messbar ist keine Freigabe.
    nicht_adressierbar: list[str] = []
    # ONE READING PER ENVELOPE (round 12, lens run 11 F6): its stored payload, by its characters, read
    # once here. The digest and the supersession claims below both come from that one text, and the
    # caller's `verified` set is read once into the characters it holds. At cd5d39f4 the digest came
    # from one reading of the caller's envelope and the claims from another (`env["payload"]`), and a
    # dict subclass or a `str` subclass whose own `encode` answered later ordered the chain by a
    # supersession claim the verified digest does not cover.
    if verified is not None:
        verified = {v for v in (_zeichen_von(x) for x in _folge_von(verified)) if v is not None}
    for env in _folge_von(envelopes):
        roh = _gespeicherte_payload(env)
        try:
            d = receipt_digest({"payload": roh})
            if roh is None:   # receipt_digest refused it above; this line only tells mypy
                continue
        except (AgentReviewError, ValueError) as exc:
            # NUR die gemessene Asymmetrie zaehlt als Verlust — nicht jeder Muell im Eingang.
            if _waere_fuer_dsse_ein_receipt(env):
                nicht_adressierbar.append(str(exc))
            continue
        vorhanden[d] = roh

    ungeprueft_mit_anspruch: list[str] = []
    # LAUF 14, LINSE L1, F1 (11.09.2026, P1 am Wheel): hier stand `json.loads`, waehrend JEDER
    # Verifier dieses Moduls denselben Payload mit `loads_strict` liest. Gemessen am Kopf f6c5c8a:
    # eine 3000-fach verschachtelte `supersession` liess einen ROHEN RecursionError aus dieser
    # Funktion fallen (die except-Klausel kannte ihn nicht), ein einsames Surrogat im
    # `priorDigest` ordnete die Kette (`corrected=['\ud800AAAA']`), und ein doppelter Schluessel
    # wurde last-wins gelesen — drei Formen, die der Verifier als malformed abweist und die hier
    # trotzdem entschieden, welches Receipt JETZT gilt. Ein Umschlag, dessen Payload der strikte
    # Leser nicht annimmt, bestimmt die Ordnung nicht, und er ist KEIN Schweigen: er zaehlt wie ein
    # nicht adressierbarer gegen `integrity_ok` (dieselbe Regel wie zwei Absaetze weiter oben).
    from ._strict_json import loads_strict  # noqa: PLC0415
    for d, text in vorhanden.items():
        try:
            st = loads_strict(decode_b64(text))
            if not isinstance(st, dict):
                raise AgentReviewError("payload is not a JSON object")
            sup = (st.get("predicate") or {}).get("supersession") or {}
        except (ProofBundleError, ValueError, KeyError, TypeError, AttributeError) as exc:
            nicht_adressierbar.append(
                f"{d[:12]}…: payload not readable by the strict parser, so its supersession "
                f"claims cannot be evaluated ({exc})")
            continue
        if sup and (verified is None or d not in verified):
            # Ein Umschlag, den der Aufrufer nicht geprueft hat, darf die Ordnung nicht bestimmen.
            # Er wird nicht still ignoriert — sein Anspruch wird GEMELDET, sonst saehe ein
            # abgewehrter Uebernahmeversuch aus wie ein leerer Eingang.
            ungeprueft_mit_anspruch.append(d)
            continue
        # A RELATION THIS RESOLVER CANNOT READ ORDERS NOTHING, as a relation that is no object already
        # did one line down (measured on c3bd89a4, with the envelope's digest named as verified): a
        # `supersession` that is no object raised `AttributeError` here, a relation list that is a
        # number raised `TypeError`, and so did a `priorDigest` that is no object. Read as absent, such
        # a relation corrects nothing, so the envelope stays a candidate: an unreadable claim can
        # only add candidates and make the chain ambiguous, never name a false `current`.
        for feld in ("corrects", "supersedes", "withdraws"):
            for rel in as_list(as_dict(sup).get(feld)):
                if not isinstance(rel, dict):
                    continue
                prior = as_dict(rel.get("priorDigest")).get("sha256")
                if not isinstance(prior, str):
                    continue
                korrigiert.setdefault(prior, []).append(d)
                if prior not in vorhanden:
                    fehlend.append(prior)

    aktuell = [d for d in vorhanden if d not in korrigiert]
    return {"unverified_supersession_claims": sorted(ungeprueft_mit_anspruch),
            "current": aktuell[0] if len(aktuell) == 1 else None,
            "current_candidates": sorted(aktuell),
            "ambiguous": len(aktuell) != 1,
            "corrected": sorted(korrigiert),
            "corrected_by": {k: sorted(v) for k, v in korrigiert.items()},
            "missing_predecessors": sorted(set(fehlend)),
            # NICHT ADRESSIERBARE UMSCHLAEGE ZAEHLEN GEGEN DIE UNVERSEHRTHEIT. Sie sind keine
            # fehlenden Vorgaenger (die kennt `missing_predecessors`), sondern vorgelegte Belege,
            # die diese Kette nicht platzieren konnte — und solange auch nur einer davon
            # existiert, ist "die Kette ist vollstaendig" eine Behauptung ohne Grundlage.
            "unaddressable": sorted(nicht_adressierbar),
            "integrity_ok": not fehlend and not nicht_adressierbar,
            "note": ("this resolver orders receipts; it verifies no signatures — integrity_ok is "
                     "about the chain being complete, never about cryptographic validity")}


@_ein_stand
def require_valid_agent_review_predicate(predicate: Any, *, strict: bool = False) -> None:
    errs = validate_agent_review_predicate(predicate, strict=strict)
    if errs:
        raise AgentReviewError("invalid agent-review predicate: " + "; ".join(errs))


def _traegt_v02_felder(predicate: Any) -> bool:
    """Ob das Predicate ein Feld traegt, das v0.2 VERLANGT oder nur v0.2 kennt — aus dem Predicate.

    Die Renderer bekommen kein Statement und damit keinen predicateType; die Fassung muss aus dem
    Gegenstand selbst kommen, oder der Aufrufer nennt sie (`legacy_v01=`), und dann gilt seine
    Angabe.

    DREI MARKER, NICHT EINER — und der Satz, der hier zuerst stand, war falsch. Er erklaerte
    `limitationCodes` und `disclosureCoreDigest` fuer untauglich, weil v0.1 sie optional erlaubt,
    und berief sich auf eine Messung. Nachgemessen am 05.09.2026 (Linse 1, PR 185): die SECHS
    veroeffentlichten v0.1-Receipts tragen KEINEN der drei Marker, und von den zehn
    v0.2-Predicates des Konformitaetskorpus tragen ZEHN die beiden Pflichtfelder und NULL ein
    `timeClaims`. Der einzige Marker, den die erste Fassung las, war also genau der, der im
    Korpus nie vorkommt: `_traegt_v02_felder` erkannte 0 von 10, und die drei v0.2-Gegenbeweise
    (`limitation-codes-are-required`, `disclosure-core-digest-is-required`,
    `fixcommit-must-be-the-full-sha`) rendern durch beide Flaechen, weil sie unter v0.1-Regeln
    gelesen wurden.

    Ein v0.1-Predicate, das eines der beiden Pflichtfelder traegt, wird damit unter v0.2-Regeln
    geprueft. Das ist gewollt: wer die v0.2-Felder benutzt, bekommt die v0.2-Strenge, und wer
    ausdruecklich v0.1 meint, sagt es dem Renderer mit `legacy_v01=True`.
    """
    if not isinstance(predicate, dict):
        return False
    dec = predicate.get("declaration")
    if isinstance(dec, dict) and any(k in dec for k in _DECLARATION_FIELDS_V02):
        return True
    if "limitationCodes" in predicate:
        return True
    sc = predicate.get("subjectContext")
    return isinstance(sc, dict) and "disclosureCoreDigest" in sc


def _traegt_verifier_block(predicate: Any) -> bool:
    """Whether the predicate carries `producer.verifier`, the marker that separates v0.3 from v0.2.

    ONE marker, not three as in `_traegt_v02_felder`: v0.3 adds exactly ONE field, and a predicate
    that carries it is v0.3 or invalid, never v0.2. The marker does NOT check the block's form;
    `validate_agent_review_v03_predicate` does, and the switch hands over to it.
    """
    if not isinstance(predicate, dict):
        return False
    pr = predicate.get("producer")
    return isinstance(pr, dict) and "verifier" in pr


def _fassung_fuer_renderer(predicate: Any, legacy_v01: bool | None) -> bool:
    """True = v0.2 or newer. An explicit parameter wins; without it the markers decide.

    ``legacy_v01`` is None or an exact bool; anything else raises
    :class:`~proofbundle.errors.SwitchTypeError` before the predicate is read. ``not legacy_v01`` read
    it by its truth, so ``legacy_v01="false"`` checked the predicate under the v0.1 rules, and one that
    the v0.2 rules refuse passed (measured at 3a8074fc)."""
    if require_switch(legacy_v01, "legacy_v01", allow_none=True) is not None:
        return not legacy_v01
    return _traegt_v02_felder(predicate) or _traegt_verifier_block(predicate)


@_ein_stand
def require_valid_agent_review_predicate_any(predicate: Any, *, strict: bool = False,
                                             legacy_v01: bool | None = None) -> None:
    """v0.1 oder v0.2, die Fassung aus dem Predicate gelesen — und die Strenge kommt mit ihr.

    GEMESSEN am 04.09.2026 beim ERSTEN echten v0.2-Receipt (PR 185): `render_disclosure_block`
    rief den v0.1-Pruefer und wies das Predicate mit `unknown field 'timeClaims'` ab. Ein Emitter,
    der v0.2 ausstellt, und ein Renderer, der nur v0.1 kennt, sind dieselbe Kopplung, die Teil A5
    schon viermal gefunden hat — diesmal in der fuenften Schicht, der Darstellung. Ein
    v0.2-Predicate wird hier nicht nachsichtiger geprueft, sondern mit seinen strengeren Regeln;
    der v0.2-Pruefer enthaelt den v0.1.
    """
    if _fassung_fuer_renderer(predicate, legacy_v01):
        # v0.3 IS v0.2 PLUS THE BLOCK. If the predicate carries it, the v0.3 validator applies;
        # without it the v0.2 validator, which refuses the block as an unknown field. A renderer
        # reading v0.3 under v0.2 rules would refuse every receipt with a block, the same coupling
        # as with the first v0.2 receipt, one version later.
        if _traegt_verifier_block(predicate):
            errs = validate_agent_review_v03_predicate(predicate, strict=strict)
            if errs:
                raise AgentReviewError("invalid agent-review/v0.3 predicate: " + "; ".join(errs))
            return
        errs = validate_agent_review_v02_predicate(predicate, strict=strict)
        if errs:
            raise AgentReviewError("invalid agent-review/v0.2 predicate: " + "; ".join(errs))
        return
    require_valid_agent_review_predicate(predicate, strict=strict)


# ── Deterministic disclosure renderer (PBF03, PBF12, P0 tests 7 and 22) ─────────────────────────
#: The five lines a maintainer actually reads. They come from the SAME canonical predicate the
#: receipt is signed over, so the visible text and the signed object cannot drift apart without a
#: digest changing. Fixed order, fixed labels — two machines must produce identical bytes.
_HUMAN_LINE_ORDER = ("Involvement", "Review", "Findings", "Assurance", "Limits")


def _als_zeile(wert: object, feld: str) -> str:
    """A text the renderers write into the disclosure AS IT IS, or AgentReviewError when it is none.

    THE RENDERED BYTES ARE BOUND (`disclosureCoreDigest` covers the block), so a digest, a URL or a
    line is not rendered bounded here the way a message is: a clipped URL is another URL. A value that
    is no string has no place in the line at all, and the renderer refuses it by its own typed error,
    as it refuses an invalid predicate. Measured on d6d89763: `receipt_url=10**5000` and
    `leaf_url=10**5000` raised ValueError from the f-string, `receipt_digest=[10**5000]` from its
    `[:12]` slice, a 3000-deep list RecursionError, and `pruefweg=5` TypeError from the join."""
    if isinstance(wert, str):
        return wert
    raise AgentReviewError(f"{feld} must be a string, not {type(wert).__name__}")


def _listed_of_recorded(fnd: list, total: object) -> str | None:
    """The phrase `<n> listed of <total> recorded` when the recorded total is a count other than the
    listed one, else None. ONE PLACE FOR BOTH RENDERERS: a count is an int and not a bool, and it is
    rendered bounded, so `10**5000` reads `<int, 16610 bits>` instead of raising ValueError."""
    if isinstance(total, int) and not isinstance(total, bool) and total != len(fnd):
        return f"{len(fnd)} listed of {render_safe(total)} recorded"
    return None


@_ein_stand
def render_disclosure_block(predicate: dict, *, receipt_digest: str | None = None,
                            legacy_v01: bool | None = None) -> str:
    """The human-visible block, derived deterministically from the predicate.

    NEVER STRONGER THAN THE MACHINE STATUS (F17, P1 test 28). The `Assurance` line reports the
    weakest rung present, and the `Limits` line reproduces the predicate's own limitations verbatim.
    A reader who only skims the block must not come away with a stronger impression than a verifier
    would report.

    Raises :class:`AgentReviewError` for an invalid predicate and for a ``receipt_digest`` that is set
    and no string (see ``_als_zeile``).
    """
    predicate = _predicate_once(predicate)  # lens run 8, finding B: one read, checked and rendered
    require_valid_agent_review_predicate_any(predicate, legacy_v01=legacy_v01)
    beleg = _als_zeile(receipt_digest, "receipt_digest") if receipt_digest else None
    # The sections are read as the verifiers read them: one that is no object is absent (lens run 7 on
    # 8ecb6edf, with the validator in front removed: a predicate, `declaration` or `coverage` that is
    # no object raised TypeError, KeyError or AttributeError here and in the line renderer).
    praed = as_dict(predicate)
    dec = as_dict(praed.get("declaration"))
    cov = as_dict(praed.get("coverage"))
    # `as_list`, not `(x or [])`: the validator above makes these arrays, and the renderer does not
    # lean on that for the one idiom that let a truthy non-list through in the verifiers.
    runs = as_list(dec.get("reviewRuns"))
    fnd = as_list(dec.get("findings"))
    by_disp: dict[str, int] = {}
    # Entries are read as the verifiers read them, not as the validator promises them: an entry that
    # is no object, or a rung or disposition that is no string, names nothing here (lens run 7 on the
    # branch: `assurance: []` in an entry reached the set below unfiltered; the validator in front
    # refuses it, so no public call raised, and the renderer must not be what depends on that).
    for f in fnd:
        d = f.get("disposition", "open") if isinstance(f, dict) else None
        if isinstance(d, str):
            by_disp[d] = by_disp.get(d, 0) + 1
    rungs = {i.get("assurance") for i in as_list(dec.get("authoring")) + runs
             if isinstance(i, dict) and isinstance(i.get("assurance"), str)}
    weakest = "selfDeclared"
    for rung in ("selfDeclared", "runnerObserved", "platformAttested", "independentlyWitnessed"):
        if rung in rungs:
            weakest = rung
            break
    # A RENDERER DOES NOT RAISE, and a number too long to write in decimal made both of them do so
    # (lens run 8 on d5747000): `findingsTotal = 10**5000` passes the validator, a non-negative integer
    # not below the list, and its f-string raised ValueError ("Exceeds the limit (4300) for integer
    # string conversion"). The count is rendered bounded now (`render_safe`: `<int, 16610 bits>`), the
    # one renderer for a value from outside in a message. With the validator taken away, `assertedBy`
    # and `coverage.status` raised the same way; a value that is no string is unreadable there and read
    # as absent, as an `assurance` that is no string already is. `findingsTotal` of `true` is no count
    # either. A valid predicate renders the bytes it rendered before (`_RENDER_PINS`) where each count is a plain int
    # within the bounds of the contract of `budget.render_safe` (up to 8192 bits, wherever the interpreter can write it
    # in decimal); any other count, valid as well, is written as a bounded text (fourth delta reading of deep gate E for
    # 7.0.0, finding L6E4-06; fifth, finding C700ED5-L1-03, for the condition of the interpreter).
    authoring = ", ".join(sorted({str(a.get("assertedBy")) for a in as_list(dec.get("authoring"))
                                  if isinstance(a, dict) and isinstance(a.get("assertedBy"), str)})
                          ) or "not stated"
    findings_txt = (", ".join(f"{n} {d}" for d, n in sorted(by_disp.items())) or "none recorded")
    listed_txt = _listed_of_recorded(fnd, dec.get("findingsTotal")) or f"{len(fnd)} total"
    status = cov.get("status")
    lines = {
        "Involvement": authoring,
        "Review": f"{len(runs)} run(s), coverage {status if isinstance(status, str) else 'UNKNOWN'}",
        "Findings": f"{listed_txt} ({findings_txt})",
        "Assurance": f"{weakest} — not independently witnessed",
        # The same idiom as two reads above, and it was left here: `limitations: 5` or `true` passed
        # the `or` and `[5]` or `[[1]]` reached the join, each a TypeError (lens run 7 on 8ecb6edf).
        # A list, and of it the strings; a valid predicate holds nothing else, so its line is the same.
        "Limits": "; ".join(x for x in as_list(praed.get("limitations")) if isinstance(x, str)),
    }
    body = "\n".join(f"- **{k}:** {lines[k]}" for k in _HUMAN_LINE_ORDER)
    tail = f"\n- **Receipt:** `sha256:{beleg}`" if beleg else ""
    return f"{DISCLOSURE_BEGIN}\n{body}{tail}\n{DISCLOSURE_END}"


@_ein_stand
def render_disclosure_line(predicate: dict, *, receipt_digest: str, receipt_url: str,
                           leaf_url: str | None = None, leaf_witnessed: bool = False,
                           pruefweg: str | None = None, legacy_v01: bool | None = None) -> str:
    """The COMPACT form: one line, derived from the same predicate the receipt is signed over.

    WHY DERIVED AND NOT HAND-WRITTEN. A hand-written disclosure line drifts from the receipt without
    any cryptographic error — the visible text and the signed object simply stop agreeing, and the
    signature keeps verifying. The five-line block and this one line therefore come from the same
    place; only the density differs.

    NEVER STRONGER THAN THE VERIFIER. The line names the weakest assurance rung present, and when a
    transparency-log leaf is referenced it states whether that leaf is WITNESSED yet. An entry can be
    in the tree, witnessed, and anchored, and those are three different facts — a line that says
    "notarised" while the witness round is still pending claims the second from the first.

    ``leaf_witnessed`` must be a bool, and ``legacy_v01`` None or a bool; anything else raises
    :class:`~proofbundle.errors.SwitchTypeError` (a ``TypeError``). ``leaf_witnessed`` was read by its
    truth, so ``leaf_witnessed="false"`` dropped the "not yet in a witnessed checkpoint" caveat.

    Raises :class:`AgentReviewError` for an invalid predicate, and for a ``receipt_digest`` or
    ``receipt_url`` that is no string, or a ``leaf_url`` or ``pruefweg`` that is set and no string.
    """
    require_switch(leaf_witnessed, "leaf_witnessed")
    predicate = _predicate_once(predicate)  # lens run 8, finding B: one read, checked and rendered
    receipt_digest = _text_once(receipt_digest, "receipt_digest must be a string")
    require_valid_agent_review_predicate_any(predicate, legacy_v01=legacy_v01)
    beleg = _als_zeile(receipt_digest, "receipt_digest")
    beleg_url = _als_zeile(receipt_url, "receipt_url")
    blatt_url = _als_zeile(leaf_url, "leaf_url") if leaf_url else None
    weg = _als_zeile(pruefweg, "pruefweg") if pruefweg else None
    # As in the block renderer: a predicate or `declaration` that is no object is read as absent.
    dec = as_dict(as_dict(predicate).get("declaration"))
    rungs = {i.get("assurance") for i in as_list(dec.get("authoring")) + as_list(dec.get("reviewRuns"))
             if isinstance(i, dict) and isinstance(i.get("assurance"), str)}
    weakest = next((r for r in ("selfDeclared", "runnerObserved", "platformAttested",
                                "independentlyWitnessed") if r in rungs), "selfDeclared")
    fnd = as_list(dec.get("findings"))
    zahl = _listed_of_recorded(fnd, dec.get("findingsTotal")) or f"{len(fnd)}"
    teile = [f"Agent review receipt: [{beleg[:12]}]({beleg_url})",
             f"`sha256:{beleg}`",
             f"{zahl} findings",
             f"assurance {weakest}, not independently witnessed"]
    if blatt_url:
        teile.append(f"[transparency log entry]({blatt_url})"
                     + ("" if leaf_witnessed else ", not yet in a witnessed checkpoint"))
    if weg:
        # DER BEZUGSORT, und warum er nicht "pip install" heisst (Owner-Entscheid 31.08.2026).
        # Eine Zeile, die zum Nachrechnen auffordert, muss sagen WOMIT. Solange das
        # veroeffentlichte Release dieses Predicate nicht traegt, waere `pip install` eine
        # Anleitung, die beim Leser fehlschlaegt — und eine fehlschlagende Anleitung ist schlimmer
        # als keine, weil sie den Beleg als kaputt erscheinen laesst statt als noch nicht
        # ausgeliefert. Der Bezugsort wechselt auf den Paketnamen, sobald ein Release ihn traegt.
        teile.append(weg)
    return "- " + " · ".join(teile)


# ── Emit / verify ───────────────────────────────────────────────────────────────────────────────
def _rfc8785_bytes(obj: Any) -> bytes:
    """The RFC 8785 (JCS) bytes of `obj`, and the ONE place this module maps what the canonicalizer
    refuses to a typed error.

    `canonical.canonicalize_statement` lets the canonicalizer's ValueError family through on
    purpose (IntegerDomainError, FloatDomainError), and the structural budget raises
    BudgetExceeded. The in-toto verifiers and `anchors.receipt_canonical_root` already map both to
    their own typed refusal; this module did not. Measured on 8ecb6edf: a correctly signed v0.1,
    v0.2 or v0.3 receipt with `2**53` in `subjectContext` or in a finding made all four verify
    surfaces answer `internal_error`, and `emit_agent_review` raised a bare IntegerDomainError for
    `subjectContext.humanRef = 2**53` after the validator had passed the predicate."""
    from . import canonical  # noqa: PLC0415
    try:
        return canonical.canonicalize_statement(obj)
    except canonical.CanonicalizerUnavailable as exc:
        raise AgentReviewError(
            "agent-review receipts need the RFC 8785 (JCS) canonicalizer — install proofbundle[eval]") from exc
    except canonical.NOT_CANONICALIZABLE as exc:
        # The one tuple every wrapper names (canonical.NOT_CANONICALIZABLE); it is the list this
        # function carried on its own before, (ProofBundleError, ValueError, RecursionError).
        raise _NotCanonicalizable(f"not RFC 8785 (JCS) canonicalizable: {exc}") from exc


def _canonical_binding(statement: object, body: bytes) -> tuple[bool, str]:
    """Is the signed payload the RFC 8785 form of the statement it parses to? `(ok, error)`.

    ONE HELPER FOR BOTH VERIFIER BODIES, for the reason `_zielbindung` gives for its own. Two
    refusals, not one. A statement that holds a value RFC 8785 cannot represent has no canonical
    form at all: that is STATEMENT_NOT_CANONICALIZABLE, a typed verdict about the receipt, where
    8ecb6edf answered `internal_error`, a verdict about the verifier. Any other payload that differs
    from the canonical form of its statement is not canonical, with the sentence it always had."""
    nicht_kanonisch = "payload is not RFC-8785 canonical (hash_binding fail-closed)"
    try:
        gleich = _rfc8785_bytes(statement) == body
    except _NotCanonicalizable as exc:
        return False, _shape_err(
            "STATEMENT_NOT_CANONICALIZABLE",
            f"the signed statement has no RFC 8785 (JCS) canonical form, so its hash binding cannot "
            f"be checked (hash_binding fail-closed): {exc}")
    except Exception:  # noqa: BLE001 — the answer is a verdict, never a raise
        return False, nicht_kanonisch
    return gleich, "" if gleich else nicht_kanonisch


def _rfc8785_available() -> bool:
    try:
        import rfc8785  # noqa: F401, PLC0415
        return True
    except Exception:
        return False


def _subject_name(predicate: dict) -> str:
    sc = predicate.get("subjectContext") or {}
    ref = sc.get("humanRef")
    if isinstance(ref, str) and ref:
        return ref
    kind = "github-pr" if sc.get("kind") == "githubPullRequest" else "github-issue"
    node = sc.get("pullRequestNodeId") or sc.get("issueNodeId") or ""
    return f"{kind}:{sc.get('repositoryId', '')}:{node}"


def _subject_digest(predicate: dict) -> str:
    """The digest that BINDS the receipt to the reviewed state.

    Not the whole predicate: the subject must identify the state that was reviewed, so that the same
    receipt copied onto another PR fails the subject check (P0 test 9). It is therefore taken over
    the subjectContext alone, which contains exactly the immutable identifiers.
    """
    return hashlib.sha256(_rfc8785_bytes(predicate["subjectContext"])).hexdigest()


def _fassung_waehlen(legacy_v01: bool, v02: bool | None, *, funktion: str) -> bool:
    """EINE Stelle entscheidet, welche Fassung ausgestellt wird — nicht zwei Aufrufer je fuer sich.

    Ab 6.0.0 ist v0.2 die Vorgabe. v0.1 kommt nur noch ueber ``legacy_v01=True``, ausdruecklich
    benannt statt als abgeschaltetes Flag: ``v02=False`` sagt, was NICHT gewaehlt wird, und wer
    das liest, weiss nicht, was stattdessen kommt.

    ``v02`` bleibt als Altweg erhalten und WARNT. Ihn sofort zu entfernen waere ein zweiter Bruch
    in derselben MAJOR fuer Aufrufer, die ihn heute korrekt benutzen; die Entfernung gehoert in
    eine spaetere MAJOR und steht so auch in COMPATIBILITY.md.

    WIDERSPRUCH IST EIN FEHLER, KEINE RANGFOLGE. ``legacy_v01=True, v02=True`` verlangt beide
    Fassungen zugleich. Eine stille Vorfahrt haette hier eine der beiden Absichten verschluckt.

    ONLY EXACT BOOLS CHOOSE A VERSION. ``legacy_v01`` must be a bool and ``v02`` None or a bool;
    anything else raises :class:`~proofbundle.errors.SwitchTypeError` (a ``TypeError``) before
    anything is validated, built or signed. ``return not legacy_v01`` read the switch by its truth,
    so ``legacy_v01="false"`` or ``"no"`` issued a v0.1 predicate under the v0.1 rules, which
    ``False`` refuses under the v0.2 rules (measured at 3a8074fc through ``emit_agent_review``).
    """
    require_switch(legacy_v01, "legacy_v01")
    require_switch(v02, "v02", allow_none=True)
    import warnings  # noqa: PLC0415
    if v02 is not None:
        warnings.warn(
            f"{funktion}(v02=...) ist ab 6.0.0 veraltet und wird in einer spaeteren MAJOR "
            "entfernt. v0.2 ist die Vorgabe; fuer die Altfassung legacy_v01=True benutzen.",
            # 4: this helper, the public function, its reading at the call (`canonical._ein_stand`), the caller. At
            # 3 the warning named canonical.py (verify lane V5 on 8f2fa980).
            DeprecationWarning, stacklevel=4)
        if legacy_v01 and v02:
            raise AgentReviewError(
                "legacy_v01=True und v02=True widersprechen sich — es gibt keine Fassung, die "
                "beides ist")
        if legacy_v01 or v02 is False:
            return False
        return True
    return not legacy_v01


def _predicate_once(predicate):
    """The caller's predicate read ONCE from its storage (`_plain_value.plain_json`), so that the
    version choice, the validator, the subject and the signed statement read one value (lens run 8 at
    fddc00f4, finding B, the sweep). The validator read a dict subclass through its `get` and
    `__getitem__` while the canonicaliser wrote what `dict(obj)` and `float(obj)` return; a subclass
    could have one predicate validated and another signed. A value that cannot be read this way is
    refused."""
    if not issubclass(type(predicate), dict):   # its own type: `isinstance` reads `__class__`
        return predicate          # the validator's own refusal names a predicate that is no object
    from ._plain_value import plain_json  # noqa: PLC0415
    return plain_json(predicate, what="the agent-review predicate",
                      error=lambda m: AgentReviewError(f"invalid agent-review predicate: {m}"))


@_ein_stand
def build_agent_review_statement(predicate: dict, *, subject_name: str | None = None,
                                 subject_sha256: str | None = None,
                                 legacy_v01: bool = False, v02: bool | None = None) -> dict:
    """Das Statement. Ohne Argument v0.2 — der predicateType UND der strengere Validator.

    BEIDES ZUSAMMEN, NIE EINZELN. Ein v0.2-Typ mit v0.1-Validierung waere die schlimmste der drei
    Moeglichkeiten: der Leser sieht die staerkere Version im predicateType und bekommt die
    schwaechere Pruefung. Die Version steht deshalb nicht als freier Parameter da, sondern zieht
    ihren Validator mit.

    ``legacy_v01=True`` stellt die ALTFASSUNG v0.1 aus. Sie bleibt lesbar und pruefbar, aber sie
    ist nicht mehr das, was ohne Nachdenken herauskommt: die Vorgabe ist die Fassung, die die
    strengeren Zusicherungen traegt.

    ``v02`` ist der Altweg, warnt und verschwindet in einer spaeteren MAJOR.
    """
    # EINMAL ENTSCHEIDEN, DANN DURCHREICHEN. Ein zweiter Aufruf derselben Wahl waere ein zweiter
    # Leser derselben Groesse — er wuerde die Verwarnung doppelt ausloesen und koennte im
    # Grenzfall etwas anderes ergeben als der erste.
    predicate = _predicate_once(predicate)  # lens run 8, finding B: one read, checked and signed
    predicate = _eine_kopie(predicate, AgentReviewError, "agent-review predicate")   # one reading (round 12)
    _ist_v02 = _fassung_waehlen(legacy_v01, v02, funktion="build_agent_review_statement")
    # THE BLOCK PULLS v0.3, TYPE AND VALIDATOR TOGETHER. No parameter chooses v0.3: the version
    # follows the object. A predicate with `producer.verifier` is v0.3 or invalid; a v0.2 type
    # over a predicate with a block would be exactly the combination that 6.0.0 refuses and
    # 6.1.0 would accept, two verdicts over the same bytes.
    _ist_v03 = _ist_v02 and _traegt_verifier_block(predicate)
    if _ist_v03:
        errs = validate_agent_review_v03_predicate(predicate, strict=True)
        if errs:
            raise AgentReviewError("invalid agent-review/v0.3 predicate: " + "; ".join(errs))
    elif _ist_v02:
        errs = validate_agent_review_v02_predicate(predicate, strict=True)
        if errs:
            raise AgentReviewError("invalid agent-review/v0.2 predicate: " + "; ".join(errs))
    else:
        require_valid_agent_review_predicate(predicate)
    # THE EMITTER SIDE OF THE VERIFIER'S RULE (second reading of 2026-10-18, a neighbour of the six
    # emitters of `_statement_payload.refuse_an_unwritable_subject`). `verify_agent_review` derives the
    # subject's name and digest from the signed subjectContext and refuses any other; measured on main
    # 570dd164, an override in capitals, of 63 characters, a foreign digest and a foreign name were each
    # signed here and then refused there. An override is accepted only when it IS the derived value; None
    # and the empty string still mean the derived value, as they did, and a value that is no string is
    # refused.
    from .budget import render_safe  # noqa: PLC0415 - the bounded renderer, for a caller's value
    from .canonical import _zeichen_von  # noqa: PLC0415 - its characters, no code of the caller runs
    name, digest = _subject_name(predicate), _subject_digest(predicate)
    for feld, wert, abgeleitet in (("subject_name", subject_name, name), ("subject_sha256", subject_sha256, digest)):
        if wert is None:
            continue
        text = _zeichen_von(wert)
        if text is None:
            raise AgentReviewError(f"{feld} must be a string, got {type(wert).__name__}")
        if text and text != abgeleitet:
            raise AgentReviewError(
                f"{feld} cannot be written: the verifier derives it from the signed subjectContext as "
                f"{abgeleitet!r} and refuses any other value, got {render_safe(text)}")
    return {
        "_type": STATEMENT_TYPE,
        "subject": [{"name": name, "digest": {"sha256": digest}}],
        "predicateType": (AGENT_REVIEW_PREDICATE_TYPE_V03 if _ist_v03
                          else AGENT_REVIEW_PREDICATE_TYPE_V02 if _ist_v02
                          else AGENT_REVIEW_PREDICATE_TYPE),
        "predicate": predicate,
    }


@_ein_stand(aussen={"signer": "signierer"})
def emit_agent_review(predicate: dict, signer, *, subject_name: str | None = None,
                      subject_sha256: str | None = None, keyid: str | None = None,
                      strict: bool = True, legacy_v01: bool = False,
                      v02: bool | None = None) -> dict:
    """Sign an agent-review statement. Uses the existing DSSE path — no new crypto.

    Ohne Argument v0.2, wie beim Statement. ``legacy_v01=True`` stellt die Altfassung aus; ``v02``
    ist der Altweg, warnt und verschwindet in einer spaeteren MAJOR.

    ``legacy_v01`` must be a bool and ``v02`` None or a bool: anything else raises
    :class:`~proofbundle.errors.SwitchTypeError` before the predicate is validated or signed (see
    ``_fassung_waehlen``). ``strict`` (default True) must be a bool; anything else raises
    :class:`~proofbundle.errors.SwitchTypeError` before the predicate is validated or signed. The validator
    reads no ``strict`` today, so nothing relaxed yet; the check keeps a falsy value that is not a bool
    from relaxing it the day the validator does (``emit_decision_receipt`` shows the shape).
    """
    from . import dsse  # noqa: PLC0415
    require_switch(strict, "strict")
    _ist_v02 = _fassung_waehlen(legacy_v01, v02, funktion="emit_agent_review")
    predicate = _predicate_once(predicate)  # lens run 8, finding B: one read, checked and signed
    predicate = _eine_kopie(predicate, AgentReviewError, "agent-review predicate")   # one reading (round 12)
    # Dieselbe Regel wie in `build_agent_review_statement`: der Block zieht v0.3.
    _fassung = ("/v0.3" if _ist_v02 and _traegt_verifier_block(predicate)
                else "/v0.2" if _ist_v02 else "")
    pruefer = {"/v0.3": validate_agent_review_v03_predicate,
               "/v0.2": validate_agent_review_v02_predicate,
               "": validate_agent_review_predicate}[_fassung]
    errs = pruefer(predicate, strict=strict)
    if errs:
        raise AgentReviewError(f"invalid agent-review{_fassung} predicate: " + "; ".join(errs))
    # DIE GETROFFENE WAHL WIRD WEITERGEREICHT, NICHT DIE EINGABE. `v02=v02` haette hier `None`
    # weitergegeben, die Entscheidung ein zweites Mal ausgeloest und ein zweites Mal verwarnt.
    statement = build_agent_review_statement(predicate, subject_name=subject_name,
                                             subject_sha256=subject_sha256,
                                             legacy_v01=not _ist_v02)
    return dsse.sign_envelope(_rfc8785_bytes(statement), signer,
                              payload_type=INTOTO_STATEMENT_PAYLOAD_TYPE, keyid=keyid)


def _pruefe_sichtbaren_block(r: dict, predicate: Any, observed_body: str | None) -> None:
    """Der sichtbare Block gegen das signierte Objekt (P0.2 der Gegenlesung Runde 2).

    DREI ZUSTAENDE, und der haeufigste ist der erste: ohne `observed_body` bleibt hier
    NOT_EVALUATED stehen, nie MATCH. Wer keinen Rumpf uebergibt, hat nicht nachgesehen, und
    "nicht nachgesehen" darf nicht aussehen wie "stimmt". Derselbe Schnitt wie bei
    `subject_expectation`, und aus demselben Grund.

    ABSENT_IN_RECEIPT ist ebenfalls kein Vorwurf: die sechs Receipts, die vor dieser Haertung
    ausgestellt wurden, tragen `disclosureCoreDigest` nicht, zwei davon sind veroeffentlicht und
    eines liegt in einem bezeugten Checkpoint. Das Feld in v0.1 zur Pflicht zu machen wuerde sie
    ungueltig machen — das ist eine Owner-Entscheidung, kein Fix.
    """
    # NOT_MEASURABLE BLOCKT AUF BEIDEN ACHSEN — und der Weg dorthin gehoert hierher, weil meine
    # erste Begruendung falsch war (01.09.2026, beim Nachbau von P0-Test 8).
    #
    # Zuerst blockte nur die BODY-Achse, mit dem Argument: `disclosure_core_digest` sei auch dann
    # nicht messbar, wenn der Rumpf noch gar keinen Block traegt, und das sei der normale Zustand
    # vor dem Rendern. Ein Mutationslauf hat das widerlegt — die Gegenmutation (auch die
    # Disclosure-Achse blocken lassen) machte NICHTS rot, also deckte kein Test das Argument.
    #
    # Nachgesehen: dieser "normale Zustand" landet gar nicht auf NOT_MEASURABLE. Traegt das
    # Receipt kein `disclosureCoreDigest`, ist das Ergebnis ABSENT_IN_RECEIPT und blockt zu Recht
    # nicht. NOT_MEASURABLE entsteht dort AUSSCHLIESSLICH, wenn das Receipt einen Disclosure-Digest
    # BEHAUPTET und der vorgelegte Rumpf keinen Block hat — und das ist kein Normalzustand, sondern
    # ein Widerspruch zwischen Beleg und Gegenstand. Beide Achsen blocken deshalb gleich.
    if observed_body is None:
        return
    ziel = (predicate or {}).get("subjectContext") if isinstance(predicate, dict) else None
    if not isinstance(ziel, dict):
        r["body_core_digest_match"] = "NOT_MEASURABLE"
        r["disclosure_core_digest_match"] = "NOT_MEASURABLE"
        return
    for feld, fn, key in (("bodyCoreDigest", body_core_digest, "body_core_digest_match"),
                          ("disclosureCoreDigest", disclosure_core_digest,
                           "disclosure_core_digest_match")):
        behauptet = ziel.get(feld)
        if not isinstance(behauptet, str):
            r[key] = "ABSENT_IN_RECEIPT"
            continue
        try:
            gemessen = fn(observed_body)
        except AgentReviewError as exc:
            r[key] = "NOT_MEASURABLE"
            r["warnings"].append(f"{feld}: not measurable over the supplied body ({exc})")
            continue
        if gemessen == behauptet:
            r[key] = "MATCH"
        else:
            r[key] = "MISMATCH"
            r["errors"].append(
                f"{feld} mismatch: the receipt binds {behauptet[:16]}... but the body in front of "
                f"you hashes to {gemessen[:16]}... — the visible text is not the text that was "
                f"signed")


def _zielbindung(r: dict, predicate: dict, statement: dict,
                 expected_subject_digest: str | None) -> None:
    """Setzt die ZWEI Achsen der Zielbindung — sie beantworten verschiedene Fragen.

    DER FUND (Gegenlese Runde 2, N04/P0.3, 31.08.2026): `subject_binding_ok` hiess wie eine
    Bindung an das angezeigte Objekt und war ohne extern gesetzte Erwartung nur eine
    Selbstkonsistenz-Pruefung — `derived` und `claimed` stammen BEIDE aus demselben signierten
    `subjectContext`, stimmen also ueberein, solange niemand das Statement von Hand baut. Wer ein
    gueltiges Receipt kopiert und behauptet, es gehoere zu einem anderen PR, aendert am Envelope
    nichts; er luegt daneben. Die Achse stand dabei auf `True`, und ein Verbraucher, der sie liest
    (`automation_summary` tut das), sah ein gruenes Bindungs-Signal fuer eine Bindung, die nicht
    geprueft wurde.

    ZWEI ACHSEN STATT EINER, weil zwei Fragen gestellt sind:

      internal_subject_consistency_ok  — passt der Statement-Digest zum signierten Kontext?
                                         Immer beantwortbar, immer nur INTERNE Konsistenz.
      expected_subject_match           — ist das der Kontext, den der Leser gerade ansieht?
                                         Nur beantwortbar mit unabhaengig erfassten Zielbytes.

    DREI ZUSTAENDE fuer die zweite Achse, nie zwei: `MATCH` · `MISMATCH` · `NOT_EVALUATED`. Der
    dritte ist ausdruecklich KEINE Freigabe — er sagt, dass niemand gefragt hat.

    `subject_binding_ok` BLEIBT als zusammengefuehrte Achse erhalten (Verbraucher lesen sie), aber
    sie ist ab jetzt NUR `True`, wenn beide Fragen positiv beantwortet sind. Ohne Zielkontext ist
    sie `None` — nicht `True` und nicht `False`, denn beides waere eine Aussage, die hier niemand
    treffen kann. Die Richtung ist einseitig: die Aenderung kann ein Ergebnis nur von gruen
    wegnehmen, nie hinzufuegen.

    EIN HELFER, ZWEI AUFRUFER. Die Bindungslogik stand bis hierher zweimal im Modul (v0.1 und
    v0.2). Zwei Kopien sind zwei Wahrheiten, die auseinanderlaufen — die Datei fuehrt dieselbe
    Begruendung schon fuer `_DECLARATION_FIELDS`. Ein Fix, der nur eine Kopie erreicht, ist genau
    der Fehlermodus, gegen den dieser Auftrag gebaut ist."""
    try:
        derived = _subject_digest(predicate)
        subj = (statement.get("subject") or [{}])[0]
        claimed = ((subj.get("digest") or {}).get("sha256") or "")
        intern = derived == claimed
        r["internal_subject_consistency_ok"] = intern
        if not intern:
            r["errors"].append(
                "subject digest does not match the signed subjectContext — this receipt does not "
                "bind the object it names")

        if expected_subject_digest is None:
            r["expected_subject_match"] = "NOT_EVALUATED"
            r["subject_binding_ok"] = False if not intern else None
            r["warnings"].append(
                "no expected_subject_digest was supplied: this run checked only that the receipt "
                "is internally consistent, NOT that it belongs to the object you are looking at. "
                "A valid receipt for a different pull request passes that check.")
            return

        r["subject_expectation"] = "checked"
        # The expectation by its characters (round 12, lens run 11 O1): at cd5d39f4 `derived !=
        # expected_subject_digest` ran a `str` subclass's own `__ne__`, which answered False for
        # another pull request's digest. An expectation that is no string is not computable, as before.
        erwartet = _zeichen_von(expected_subject_digest)
        if erwartet is None:
            raise TypeError("expected_subject_digest must be a string")
        expected_subject_digest = erwartet
        if derived != expected_subject_digest:
            r["expected_subject_match"] = "MISMATCH"
            r["subject_binding_ok"] = False
            r["errors"].append(
                f"subjectContext digest {derived[:16]}… is not the expected "
                f"{expected_subject_digest[:16]}… (receipt belongs to a different pull "
                "request or issue)")
            return
        r["expected_subject_match"] = "MATCH"
        r["subject_binding_ok"] = intern
    except (AgentReviewError, KeyError, TypeError, IndexError) as exc:
        r["internal_subject_consistency_ok"] = False
        r["expected_subject_match"] = "NOT_EVALUATED"
        r["subject_binding_ok"] = False
        r["errors"].append(f"subject binding not computable: {exc}")


def _empty_result() -> dict:
    return {"ok": None, "structure_ok": None, "crypto_ok": None, "predicate_type_ok": None,
            "statement_shape_ok": None, "reason_code": None, "reason_codes": [],
            "advisory_codes": [],
            "time_semantics": None, "observed_time_assurance": None,
            "subject_binding_ok": None, "subject_expectation": "not_supplied",
            "internal_subject_consistency_ok": None,
            "expected_subject_match": "NOT_EVALUATED",
            "internal_consistency_ok": None,
            "body_core_digest_match": "NOT_EVALUATED",
            "disclosure_core_digest_match": "NOT_EVALUATED",
            "findings_root_ok": None, "assurance_ok": None,
            "currentness": "CURRENTNESS_UNKNOWN", "automation": None,
            "warnings": [], "errors": []}


def _finalize_failclosed(r: dict) -> dict:
    """DIE DRITTE Automations-Flaeche — und bis zum 02.09.2026 die einzige ohne Nachkorrektur.

    Gemessen von einer adversarialen Linse: das Modul stellt an DREI Stellen eine
    `automation`-Flaeche her (`_verify_agent_review_inner`, `_verify_v02_inner` und hier), aber nur
    zwei riefen `_automation_darf_nicht_nachsichtiger_sein_als_ok`. Der strukturelle Waechter
    verlangte `count >= 2` — eine Schwelle, die die Zahl der Kopien von GESTERN einfriert und
    deshalb gruen meldete, waehrend genau der Fall eintrat, den sie verhindern soll.

    Heute nicht ausnutzbar (alle vier Aufrufstellen setzen vorher `structure_ok = False`, also
    blockt `STRUCTURE_NOT_OK` ohnehin) — aber eine fehlende zweite Verteidigungslinie an einer
    Stelle, die eine Zeile von einem echten Loch entfernt ist.
    """
    from .automation_verdict import automation_summary  # noqa: PLC0415
    r["ok"] = False
    r["automation"] = automation_summary(r, required_checks={
        "crypto": "crypto_ok", "structure": "structure_ok", "policy": None,
        "references": ["internal_subject_consistency_ok", "subject_binding_ok", "findings_root_ok", "assurance_ok"]})
    return r


INTOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
_HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")


class ShapeError(str):
    """A shape error that carries a STABLE machine-readable code alongside its human sentence.

    WHY A ``str`` SUBCLASS AND NOT A TUPLE. Both callers already do
    ``r["errors"].extend(shape_errs)`` and ``not shape_errs``; the result is serialised to JSON and
    read by people. A tuple would have broken every one of those. A ``str`` subclass keeps each of
    them working byte-for-byte while adding ``.code`` for machines — the reason code is an ADDITION
    to the evidence, never a replacement for the sentence.

    WHY CODES AT ALL (Gegenlese Runde 2, acceptance criterion for P0.1, 2026-08-31): *"Falsches
    ``_type``, String Subject, String Declaration, leere oder mehrfache Subjects und falsche
    Digestformen ergeben stabile Reason Codes."* Before this, ``verify_agent_review`` returned
    ``ok=False`` with a good sentence and an EMPTY ``reason_codes`` — a consumer could see THAT it
    failed but had nothing stable to branch on, and a reworded sentence would silently break any
    consumer that matched on the text.

    The code is deliberately part of the raising site, not derived from the message: a mapping from
    text to code is a change-detector on the wording, which is the defect one layer over.
    """

    code: str
    __slots__ = ("code",)

    def __new__(cls, code: str, message: str) -> "ShapeError":
        selbst = super().__new__(cls, message)
        selbst.code = code
        return selbst

    def __getnewargs__(self) -> tuple[str, str]:  # type: ignore[override]
        # THE OVERRIDE WIDENS ON PURPOSE, and mypy is right to say so: ``str`` promises
        # ``tuple[str]``, we return two. That is the whole point — ``__new__`` here takes
        # (code, message), so a one-element tuple cannot rebuild the object. The ignore is
        # narrow (this line, this rule) and documented rather than blanket: a bare
        # ``# type: ignore`` would also swallow the next, real error on this line.
        """Both arguments, so copy/deepcopy/pickle can rebuild this.

        WITHOUT THIS, THE REJECTION PATH THROWS — and only the rejection path. ``str`` supplies a
        one-argument ``__getnewargs__``; ``__new__`` here takes two, so ``copy.deepcopy(result)``
        raised ``TypeError: ShapeError.__new__() missing 1 required positional argument``. A valid
        receipt carries no ShapeError and copies fine, so every happy-path test stayed green while
        every consumer that logs, copies or hands off a REJECTED result broke. For a public
        library that is the worst possible distribution of a defect: invisible where it is tested,
        live where it is used.

        Measured by adversarial review on 2026-09-01, not by us.
        """
        return (self.code, str(self))


def _shape_err(code: str, message: str) -> ShapeError:
    return ShapeError(code, message)


#: DREI LAGEN, DIE EINE MELDUNG UNTERSCHEIDEN MUSS — und die Nennung des Typs gehoert nur in eine.
#:
#: GEMESSEN von einer adversarialen Linse am 02.09.2026: `digest` FEHLT und `digest = null` ergaben
#: beide "must be an object, got NoneType". Fuer den zweiten Fall stimmt das; fuer den ersten nennt
#: die Meldung den Typ eines Wertes, DEN ES NICHT GIBT. Dieselbe Kollaps-Klasse an drei weiteren
#: Stellen (`_type`, `subject`, `subject[0].name`). Das Modul fuehrt ABSENT sonst ueberall als
#: eigenen Zustand (`ABSENT_IN_RECEIPT` gegen `NOT_MEASURABLE`); die Formpruefung folgte der
#: eigenen Hausregel nicht.
#:
#: EINE Stelle, nicht fuenf: eine Regel, die an fuenf Orten wiederholt wird, driftet am sechsten.
def _feldlage(behaelter: object, schluessel: str) -> str:
    """`absent` (Schluessel fehlt) · `null` (da, aber None) · `vorhanden`.

    NICHT-MAPPINGS WERFEN, statt „absent" zu antworten. Gemessen von einer adversarialen Linse am
    02.09.2026: `_feldlage('nur ein String', 'k')` lieferte `'absent'` und
    `_feldlage(['a','b'], 'k')` ebenso — „der Schluessel fehlt" ist fuer einen Behaelter, der gar
    keine Schluessel haben KANN, die falsche der drei Antworten, und sie liest sich wie eine
    Messung. `int`/`None` warfen dagegen `TypeError`, also war das Verhalten zusaetzlich
    uneinheitlich. Alle vier heutigen Aufrufstellen garantieren ein `dict`; der Riegel steht fuer
    die fuenfte.
    """
    if not isinstance(behaelter, dict):
        raise TypeError(f"_feldlage erwartet ein dict, bekam {type(behaelter).__name__} — "
                        f"'absent' waere hier eine Antwort ueber einen Behaelter, der keine "
                        f"Schluessel haben kann")
    if schluessel not in behaelter:
        return "absent"
    return "null" if behaelter[schluessel] is None else "vorhanden"


def _lagen_satz(pfad: str, lage: str, wert: object, erwartet: str) -> str:
    """Ein Satz, der die LAGE beschreibt statt einen Typ zu erfinden."""
    if lage == "absent":
        return f"{pfad} is missing — it must be {erwartet}"
    if lage == "null":
        return f"{pfad} is null — it must be {erwartet}"
    if lage != "vorhanden":
        # DER HELFER VERTEIDIGT SEINE EIGENE INVARIANTE. Ohne diesen Zweig fiel jede unbekannte
        # Lage (`"abesnt"`, `"ABSENT"`, `""`, `None`) auf den Satz zurueck, der einen Typ fuer
        # einen moeglicherweise nicht existierenden Wert nennt — also genau in den Defekt, gegen
        # den er gebaut ist. Gemessen von einer adversarialen Linse am 02.09.2026; heute nicht
        # erreichbar, weil `_feldlage` nur drei Werte liefert, aber der Kommentar darueber warnt
        # selbst vor Drift „am sechsten Ort".
        raise ValueError(f"unbekannte Feldlage {lage!r} fuer {pfad} — erlaubt sind "
                         f"'absent', 'null', 'vorhanden'")
    return f"{pfad} must be {erwartet}, got {type(wert).__name__}"


@_ein_stand
def validate_statement_shape(statement: object, predicate: object) -> list[ShapeError]:
    """Type the whole in-toto Statement BEFORE any semantics are computed (P0.1, P0.3).

    WHY THIS EXISTS, measured on 2026-08-31 against our own r2 receipt. With a valid signature AND
    the correct expected subject digest, the verifier accepted a statement with a wrong ``_type``,
    with TWO subjects, and with a subject name pointing at a foreign repository — ``ok=True`` in all
    three cases. The subject array is the binding statement layer in the in-toto spec; leaving it
    unchecked means a signature authenticates bytes whose shape nobody agreed on.

    THE MEASUREMENT THAT NEARLY WENT WRONG, recorded because it is the reusable part: without an
    expected digest those same three mutations came back ``ok=False``, and that looked like the
    checks already existed. They did not. The red came from a different axis entirely — the missing
    target comparison. A verdict is not a reason; only reading the reason showed which was which.

    Returns a list of errors. Empty means the statement is shaped as this profile requires.
    """
    errs: list[ShapeError] = []
    if not isinstance(statement, dict):
        return [_shape_err("STATEMENT_NOT_OBJECT",
                           f"statement must be a JSON object, got {type(statement).__name__}")]

    t = statement.get("_type")
    if t != INTOTO_STATEMENT_TYPE:
        lage = _feldlage(statement, "_type")
        if lage == "absent":
            errs.append(_shape_err(
                "STATEMENT_TYPE_ABSENT",
                "_type is missing — the in-toto spec requires it, and a statement without one "
                "has no agreed shape at all (this is not the same as carrying the wrong one)"))
        else:
            errs.append(_shape_err(
                "STATEMENT_TYPE_MISMATCH",
                f"_type is {render_safe(t)}, expected {INTOTO_STATEMENT_TYPE!r} "
                "(the in-toto spec requires it; an unread _type is an unagreed shape)"))

    subj = statement.get("subject")
    if not isinstance(subj, list):
        lage = _feldlage(statement, "subject")
        errs.append(_shape_err(
            "SUBJECT_ABSENT_FIELD" if lage == "absent" else "SUBJECT_NOT_ARRAY",
            _lagen_satz("subject", lage, subj,
                        "an array (the subject array is the binding statement layer)")))
        return errs
    if len(subj) != 1:
        # ZWEI LAGEN, ZWEI CODES — dieselbe Klasse wie beim digest eine Ebene tiefer, und hier war
        # der Satz genauso aktiv falsch: fuer `got 0` gab er "more than one leaves it open which
        # object the receipt speaks about" aus. Null ist nicht mehr als eins. Ein Receipt ohne
        # Subjekt spricht ueber NICHTS; eines mit mehreren laesst offen, ueber WELCHES. Das sind
        # verschiedene Defekte mit verschiedenen Ursachen (kaputtes Statement gegen
        # Verwechslungsangriff), und ein Verbraucher muss sie trennen koennen.
        if not subj:
            errs.append(_shape_err(
                "SUBJECT_ABSENT",
                "the subject array is empty — the receipt binds no object at all, so there is "
                "nothing a verifier could hold the signature against"))
        else:
            errs.append(_shape_err(
                "SUBJECT_CARDINALITY",
                f"this profile binds exactly one subject, got {len(subj)} "
                "(more than one leaves it open which object the receipt speaks about)"))
        return errs
    s0 = subj[0]
    if not isinstance(s0, dict):
        errs.append(_shape_err(
            "SUBJECT_ENTRY_NOT_OBJECT",
            f"subject[0] must be an object, got {type(s0).__name__}"))
        return errs

    dig = s0.get("digest")
    if not isinstance(dig, dict):
        lage = _feldlage(s0, "digest")
        errs.append(_shape_err(
            "SUBJECT_DIGEST_ABSENT" if lage == "absent" else "SUBJECT_DIGEST_NOT_OBJECT",
            _lagen_satz("subject[0].digest", lage, dig,
                        "an object (it is what binds the receipt to the reviewed object)")))
    elif set(dig) != {"sha256"}:
        # DREI ZUSTAENDE, DREI CODES — und jeder Satz beschreibt seinen eigenen Fall.
        #
        # ZWEIMAL AN EINEM TAG DIESELBE KLASSE. Erst deckte EIN Code (`SUBJECT_DIGEST_ALGORITHMS`)
        # "gar kein Digest" und "zu viele" ab, mit einem Satz, der nur den zweiten Fall erklaerte —
        # gemessen gab er fuer `digest={}` woertlich "got [] (an extra algorithm ...)" aus. Der Fix
        # dagegen teilte in fehlend/ueberzaehlig — und liess dabei WIEDER einen Code ueber zwei
        # Zustaende stehen: `digest={}` und `digest={sha512}` bekamen beide "carries no sha256".
        # Das sind verschiedene Lagen, und die zweite ist die gefaehrlichere: dort ist das Subjekt
        # SEHR WOHL gebunden, nur an etwas, das dieser Verifier nicht liest. Gefunden von der
        # Pflicht-Gegenlesung, nicht von mir.
        #
        # Die Vorfassung deckte beides mit EINEM Code und EINEM Satz. Eine adversariale
        # Gegenlesung hat am 02.09.2026 die Ausgabe fuer `digest={}` gemessen:
        #
        #     subject[0].digest must carry exactly sha256, got []
        #     (an extra algorithm lets a producer choose which one a verifier reads)
        #
        # Es gibt keinen "extra algorithm". Ein Verbraucher konnte "Digest fehlt" nicht von
        # "Digest hat zu viele" unterscheiden, und der Satz erklaerte ihm den falschen Fall —
        # zwei entgegengesetzte Zustaende unter einem Namen.
        # The keys of `dig` are the caller's, not the package's (deep gate E for 7.0.0, finding L6-01): `sorted(dig)`
        # wrote them raw into the sentence, and a key 10**5000 raised CPython's ValueError, two keys of different types
        # a TypeError, where this function promises a list of errors. `render_key_list` gives the bytes
        # `str(sorted(dig))` gave when every key is a plain text within the bounds of its contract (a `str` of
        # exactly that type that `repr()` writes in at most 256 characters); for other keys each key is written
        # bounded, the list grows with their number, and its form is not promised. A digest the reading at the call cannot take as one state is refused before this
        # body (`canonical._ein_stand`, second delta reading, findings L6E2-02 and L6E2-07; third, C700ED3-L1-03).
        if not dig:
            errs.append(_shape_err(
                "SUBJECT_DIGEST_EMPTY",
                "subject[0].digest is an empty object — the subject is bound to nothing at all"))
        elif "sha256" not in dig:
            errs.append(_shape_err(
                "SUBJECT_DIGEST_SHA256_ABSENT",
                f"subject[0].digest carries {render_key_list(dig)} but no sha256 — the subject is bound "
                "by an algorithm this verifier does not read, which is not the same as being "
                "unbound: a producer can point the two at different objects"))
        else:
            errs.append(_shape_err(
                "SUBJECT_DIGEST_EXTRA_ALGORITHMS",
                f"subject[0].digest must carry exactly sha256, got {render_key_list(dig)} "
                "(an extra algorithm lets a producer choose which one a verifier reads)"))
    elif not (isinstance(dig["sha256"], str) and _HEX64.match(dig["sha256"])):
        errs.append(_shape_err(
            "SUBJECT_DIGEST_FORM",
            "subject[0].digest.sha256 must be 64 lowercase hex characters"))

    name = s0.get("name")
    if not (isinstance(name, str) and name):
        # VIER LAGEN, VIER ANTWORTEN. Die Vorfassung nannte alle `SUBJECT_NAME_EMPTY` — auch
        # `name = 42`, und 42 ist nicht leer, so wenig wie 0 mehr als 1 ist. Gemessen von einer
        # adversarialen Linse am 02.09.2026 als Befund C-3; dieselbe Funktion trennte fuer
        # `subject` und `digest` bereits, fuer `name` nicht.
        lage = _feldlage(s0, "name")
        if lage == "absent":
            errs.append(_shape_err(
                "SUBJECT_NAME_ABSENT",
                "subject[0].name is missing — it must be a non-empty string naming the object "
                "this receipt speaks about"))
        elif lage == "null":
            errs.append(_shape_err(
                "SUBJECT_NAME_NULL",
                "subject[0].name is null — it must be a non-empty string naming the object "
                "this receipt speaks about"))
        elif not isinstance(name, str):
            errs.append(_shape_err(
                "SUBJECT_NAME_NOT_STRING",
                f"subject[0].name must be a string, got {type(name).__name__} — a non-string "
                "name cannot be compared against the one derived from the signed subjectContext"))
        else:
            errs.append(_shape_err(
                "SUBJECT_NAME_EMPTY",
                "subject[0].name is the empty string — it must name the object this receipt "
                "speaks about"))
    elif isinstance(predicate, dict):
        # The name is DERIVED from the signed subjectContext. A name that disagrees with it points
        # the reader at a different object than the signature covers.
        # ZUERST: KANN ueberhaupt ein Name abgeleitet werden?
        #
        # `_subject_name` faellt auf `{}` zurueck (`predicate.get("subjectContext") or {}`) und
        # liefert dann `github-issue::` — einen Wert, den nichts im Receipt traegt. Gemessen von
        # einer adversarialen Linse am 02.09.2026 (Befund C-1): fehlte der `subjectContext` ganz,
        # meldete diese Stelle "the signed subjectContext derives 'github-issue::'", obwohl es
        # keinen gab; fehlte nur `kind`, sagte sie dem Leser, das signierte Objekt sei ein ISSUE,
        # waehrend nichts im Receipt das sagt. Vier Lagen unter einem Code, und fuer drei davon
        # ERFAND die Meldung ihren Vergleichswert.
        #
        # Ein abgeleiteter Name ist nur dann eine Aussage ueber das signierte Objekt, wenn der
        # subjectContext die Felder TRAEGT, aus denen er abgeleitet wird. Sonst ist die richtige
        # Antwort "hier laesst sich nichts vergleichen" — nicht ein erfundener Vergleich.
        sc = predicate.get("subjectContext") if isinstance(predicate, dict) else None
        _hat_ref = isinstance(sc, dict) and isinstance(sc.get("humanRef"), str) and sc["humanRef"]
        # `repositoryId` GEHOERT DAZU, und sein Fehlen war die naechste Auspraegung derselben Klasse.
        #
        # Die erste Fassung dieser Vorpruefung deckte VIER der FUENF Felder ab, aus denen
        # `_subject_name` ableitet. Eine adversariale Linse hat am 02.09.2026 gemessen, was das
        # kostet: fehlt `repositoryId`, meldet der Vergleich weiterhin „the signed subjectContext
        # derives 'github-pr::PR_kw1'" — byte-genau die Signatur des Defekts, den diese Aenderung
        # schliesst, nur ein Feld weiter. Bei `repositoryId: null` steht sogar ein Python-`None`
        # im erwarteten Namen.
        #
        # Das Kriterium ist mechanisch und wird von einem Test gehalten:
        # `felder(_subject_name) - felder(_ableitbar) == set()`. Wer `_subject_name` um ein Feld
        # erweitert, ohne es hier aufzunehmen, faellt dort.
        _ableitbar = bool(_hat_ref) or (
            isinstance(sc, dict) and sc.get("kind") in ("githubPullRequest", "githubIssue")
            and sc.get("repositoryId")
            and (sc.get("pullRequestNodeId") or sc.get("issueNodeId")))
        if not _ableitbar:
            errs.append(_shape_err(
                "SUBJECT_NAME_UNDERIVABLE",
                "subject[0].name cannot be checked: the predicate carries no subjectContext with "
                "a usable kind and node id, so there is nothing to derive an expected name from. "
                "This is NOT a disagreement about the name — it is a receipt that does not say "
                "what object it speaks about."))
        else:
            try:
                erwartet = _subject_name(predicate)
            except Exception:                                    # noqa: BLE001
                erwartet = None
            if erwartet is not None and name != erwartet:
                errs.append(_shape_err(
                    "SUBJECT_NAME_DISAGREES",
                    f"subject[0].name is {name!r} but the signed subjectContext derives "
                    f"{erwartet!r} — the visible name and the signed object disagree"))

    for k in statement:
        if k not in ("_type", "subject", "predicateType", "predicate"):
            errs.append(_shape_err(
                "UNKNOWN_STATEMENT_FIELD",
                f"unknown statement field {render_safe(k)} — this profile allows no extras"))
    return errs


# ── agent-review/v0.2 · Zeitaussagen nach Quelle und Assurance getrennt ────────────────────────
#
# WARUM ES DIESE VERSION GIBT (Owner-Entscheid 31.08.2026). Das `times`-Objekt von v0.1 mischt vier
# Aussagen VERSCHIEDENER AUTORITAET in einer flachen Struktur: eine vom Produzenten deklarierte
# Zeit, eine behauptete Beobachtungszeit, eine behauptete Signaturzeit und eine extern verankerte.
# Das widerspricht der eigenen Dreiteilung aus `declaration`, `observations` und `policy` — Zeiten
# muessen denselben Schichten folgen wie jede andere Aussage.
#
# DER KONKRETE ANLASS war messbar: drei Receipts desselben Tages trugen im selben Feld `observedAt`
# drei verschiedene Bedeutungen — die Reviewzeit (15:45Z), den Erzeugungszeitpunkt (19:59Z) und
# nichts (null). Kein Leser kann daraus ableiten, was gemeint war.
#
# WAS v0.2 AENDERT, in einem Satz: ein vom Agenten gesetzter Wert wird nicht dadurch BEOBACHTET,
# dass das Feld `observedAt` heisst. Beobachtung beginnt bei einem getrennt benannten Beobachter,
# externe Zeit bei ueberpruefbarer Ankerevidenz.
AGENT_REVIEW_PREDICATE_TYPE_V02 = "https://b7n0de.com/proofbundle/predicates/agent-review/v0.2"
#: v0.3 (6.1.0) = v0.2 plus `producer.verifier`, the verifier block. A new predicate type, not a
#: loosened v0.2 -- the reasoning stands at `_PRODUCER_FIELDS_V03`. Time semantics, observation
#: rules and every other v0.2 requirement are UNCHANGED; `verify_agent_review_v03` is the v0.2
#: verifier with the block admitted and reported.
AGENT_REVIEW_PREDICATE_TYPE_V03 = "https://b7n0de.com/proofbundle/predicates/agent-review/v0.3"

_TIME_CLAIM_KINDS = {"reviewCompleted", "receiptCreated", "reviewStarted", "evidenceCollected"}
_TIME_ASSURANCE = {"selfDeclared", "runnerObserved", "platformAttested", "independentlyWitnessed"}
_V02_ASSURANCE_ALLOWED_FOR_CLAIMS = {"selfDeclared"}
# Die sieben Zustaende je Zeitachse. NOT_EVALUATED ist ausdruecklich KEINE Freigabe, CONFLICT
# ausdruecklich kein Fehler des Lesers — beides sind Befunde, die genannt und nicht geglaettet werden.
TIME_AXIS_STATES = ("ABSENT", "SELF_DECLARED", "RUNNER_OBSERVED", "PLATFORM_ATTESTED",
                    "EXTERNALLY_ANCHORED", "CONFLICT", "NOT_EVALUATED")


@_ein_stand
def validate_time_claim(tc: object) -> list[str]:
    """Eine fachliche Zeitaussage traegt IMMER ihre Quelle und ihre Assurance."""
    errs: list[str] = []
    if not isinstance(tc, dict):
        return [f"timeClaim must be an object, got {type(tc).__name__}"]
    for k in tc:
        if k not in ("kind", "value", "assertedBy", "assurance", "evidenceRef"):
            errs.append(f"unknown timeClaim field {render_safe(k)}")
    for req in ("kind", "value", "assertedBy", "assurance"):
        if req not in tc:
            errs.append(f"timeClaim is missing {req!r} — a time without a source is not a claim, "
                        "it is a number")
    if "kind" in tc and not is_member(tc.get("kind"), _TIME_CLAIM_KINDS):
        errs.append(f"timeClaim.kind must be one of {sorted(_TIME_CLAIM_KINDS)}")
    if "assurance" in tc and not is_member(tc.get("assurance"), _TIME_ASSURANCE):
        errs.append(f"timeClaim.assurance must be one of {sorted(_TIME_ASSURANCE)}")
    # DIE TRAGENDE REGEL: eine DEKLARIERTE Zeit kann nicht mehr als selbst deklariert sein. Wer
    # eine hoehere Sprosse behauptet, meint eine Beobachtung — und die gehoert in `observations`,
    # mit Beobachter-Identitaet und Beleg.
    #
    # THROUGH is_member, AS THE CHECK ABOVE. A set difference of two constants is still a set, and
    # `x in` a set hashes x: `assurance: []` raised TypeError here after the check above had already
    # recorded the typed error, and `verify_agent_review_v02` answered `internal_error` on a signed
    # receipt (review of fc863e2e). For a hashable value the answer is the same.
    if is_member(tc.get("assurance"), _TIME_ASSURANCE - _V02_ASSURANCE_ALLOWED_FOR_CLAIMS):
        errs.append(f"timeClaim.assurance {tc.get('assurance')!r} claims more than a declaration "
                    "can carry — a time above selfDeclared belongs in observations, with a named "
                    "observer and its own evidence")
    if "value" in tc and not (isinstance(tc["value"], str) and tc["value"]):
        errs.append("timeClaim.value must be a non-empty string")
    if "assertedBy" in tc and not (isinstance(tc["assertedBy"], str) and tc["assertedBy"]):
        errs.append("timeClaim.assertedBy must be a non-empty string")
    if "evidenceRef" in tc and tc["evidenceRef"] is not None and not _is_digest(tc["evidenceRef"]):
        errs.append("timeClaim.evidenceRef must be a sha256 digest object or null")
    return errs


@_ein_stand
def validate_agent_review_v03_predicate(predicate: object, *, strict: bool = False) -> list[str]:
    """v0.3 = v0.2 plus `producer.verifier`, validated by `proofbundle.verifier_block`.

    Everything v0.2 requires is required here unchanged; the ONLY difference is that the closed
    producer field set admits the block. The v0.2 validator keeps refusing it, so a receipt that
    says v0.2 and carries the block is invalid under every verifier -- see `_PRODUCER_FIELDS_V03`.
    """
    return validate_agent_review_v02_predicate(predicate, strict=strict,
                                               _producer_zusatz=_PRODUCER_FIELDS_V03)


@_ein_stand
def validate_agent_review_v02_predicate(predicate: object, *, strict: bool = False,
                                        _producer_zusatz: frozenset = frozenset()) -> list[str]:
    """v0.2 zusaetzlich zu allem, was v0.1 schon verlangt.

    Der Kern in drei Saetzen: fachliche Zeiten stehen unter `declaration.timeClaims`. `observedAt`
    ist in einem reinen Tier-1-Predicate UNZULAESSIG — es ist einer getrennten Observation
    vorbehalten. Und eine Observation ohne benannten Beobachter ist keine.

    ``_producer_zusatz`` belongs to the v0.3 validator, which CONTAINS this one (as this one
    contains v0.1): one truth with a named exception instead of a copied list. A v0.2 call leaves
    it empty, and the block stays an unknown field for v0.2.
    """
    errs = validate_agent_review_predicate(predicate, strict=strict,
                                          decl_zusatz=_DECLARATION_FIELDS_V02,
                                          cov_zusatz=_COVERAGE_FIELDS_V02,
                                          producer_zusatz=_producer_zusatz)
    if not isinstance(predicate, dict):
        return errs
    zeiten = predicate.get("times")
    if isinstance(zeiten, dict) and zeiten.get("observedAt") is not None:
        beob = predicate.get("observations")
        if not (isinstance(beob, list) and beob):
            errs.append(
                "v0.2: times.observedAt is set on a Tier 1 predicate — an observation time needs a "
                "separately named observer with its own evidence, not a producer-supplied value. "
                "Record the business time as declaration.timeClaims[kind=reviewCompleted] instead")
    # disclosureCoreDigest ist in v0.2 PFLICHT (P0.2 der Gegenlesung Runde 2).
    #
    # WARUM HIER UND NICHT IN v0.1. Sechs bereits ausgestellte v0.1-Receipts tragen das Feld nicht,
    # zwei davon sind veroeffentlicht und eines liegt in einem bezeugten Checkpoint. Es dort
    # nachtraeglich zu verlangen wuerde sie ungueltig machen — eine Schnittstelle brechen, statt
    # sie zu haerten. v0.2 ist noch nicht ausgestellt worden, hier kostet die Pflicht nichts und
    # traegt alles: ohne sie ist der sichtbare Block in einem v0.2-Receipt unverbindlich, und
    # genau das war der Befund.
    # fixCommit traegt in v0.2 die VOLLE 40-stellige SHA (Teil A4).
    #
    # WARUM DIE VOLLE. Ein gekuerzter Hash ist eine Suchanfrage, keine Angabe: er bindet nichts,
    # solange nicht klar ist, in welchem Repo und zu welchem Zeitpunkt gesucht wird, und Kollisionen
    # kurzer Praefixe sind in grossen Repos alltaeglich. Ein Receipt, das sagt "behoben in a1b2c3d",
    # verlangt vom Leser genau die Arbeit, die es ihm abnehmen soll.
    #
    # WARUM HIER UND NICHT IN `_validate_finding`. Diese Funktion ist zwischen v0.1 und v0.2
    # GETEILT — der v0.2-Validator ruft oben zuerst den v0.1. Die Regel dort einzubauen wuerde die
    # Altfassung mitverschaerfen und damit sechs bereits ausgestellte Receipts nachtraeglich
    # beurteilen. Dieselbe Ruecksicht wie bei disclosureCoreDigest unten.
    # `declaration.findings`, NICHT `predicate.findings` — die Regel griff sonst NIE.
    #
    # GEMESSEN am 04.09.2026 an einem Fall aus dem echten Korpus: ein `fixCommit` mit sieben
    # Zeichen kam mit NULL Fehlern durch. Meine dreizehn A4-Tests waren dabei alle bestanden,
    # weil sie ihr Praedikat SELBST bauten — mit einem Top-Level-`findings`, das es in der echten
    # Form nicht gibt. Der A4-Mutant fing zehn davon und bewies damit nichts ueber die Regel: er
    # traf dieselbe erfundene Form. Test, Mutant und Regel teilten denselben Irrtum.
    #
    # Ein selbstgebautes Fixture prueft die Form, die man im Kopf hat, nicht die, die es gibt —
    # und ein Gate-Meta-Test kann eine Regel nicht retten, wenn beide dieselbe Wirklichkeit
    # verfehlen. Deshalb steht der Fall jetzt im Konformitaetskorpus, der die echte Form erzwingt.
    # `as_list`, not `(... or [])`: `findings: 5` made this VALIDATOR raise `TypeError` on c3bd89a4
    # (and with it both verifiers and both renderers, which call it), after the v0.1 part above had
    # already recorded "findings must be an array".
    _dec = predicate.get("declaration")
    for i, f in enumerate(as_list(as_dict(_dec).get("findings"))):
        if not isinstance(f, dict):
            continue
        fc = f.get("fixCommit")
        if fc is None:
            continue
        if not (isinstance(fc, str) and len(fc) == 40 and all(c in "0123456789abcdef" for c in fc)):
            errs.append(_shape_err(
                "FIXCOMMIT_NOT_FULL_SHA",
                f"declaration.findings[{i}].fixCommit must be the full 40-character "
                f"lowercase hex sha — got {render_safe(fc)}"))

    sc = predicate.get("subjectContext")
    if isinstance(sc, dict) and not isinstance(sc.get("disclosureCoreDigest"), str):
        errs.append(
            "v0.2: subjectContext.disclosureCoreDigest is required — without it the visible "
            "disclosure block is unbound, and an edit from 'selfDeclared' to "
            "'independentlyWitnessed' would leave every digest unchanged")

    # limitationCodes sind in v0.2 PFLICHT (P0.4.6) — aus demselben Grund wie
    # disclosureCoreDigest, und mit derselben Ruecksicht auf v0.1.
    if not isinstance(predicate.get("limitationCodes"), list):
        errs.append(
            "v0.2: limitationCodes is required — a free-text limitation cannot be held against a "
            "policy without being read, and what a relying party cannot evaluate it does not "
            "evaluate (use derive_limitation_codes)")

    dec = predicate.get("declaration")
    if isinstance(dec, dict) and "timeClaims" in dec:
        tcs = dec.get("timeClaims")
        if not isinstance(tcs, list):
            errs.append(f"declaration.timeClaims must be an array, got {type(tcs).__name__}")
        else:
            for i, tc in enumerate(tcs):
                errs.extend(f"timeClaims[{i}]: {e}" for e in validate_time_claim(tc))
    return errs


def _als_zeitpunkt(wert: object) -> float | None:
    """RFC 3339 zu einem vergleichbaren Zeitpunkt — oder None, wenn nicht bestimmbar.

    WARUM NICHT DIE ZEICHENKETTEN VERGLEICHEN (Jury-Linse 2, 01.09.2026). Ein lexikografischer
    Vergleich stimmt nur, solange alle Werte denselben Offset tragen. Konkret vorgelegt und
    nachgemessen: `2026-08-31T15:00:00+02:00` ist 13:00 UTC und liegt damit VOR
    `2026-08-31T14:00:00Z` — als Zeichenkette ist es groesser, und der Widerspruchs-Test
    schwieg.

    HEUTE NICHT AUSLOESBAR, und das ist genau der Grund, es JETZT zu reparieren: die Validierung
    verweigert nicht-leere `observations` noch vollstaendig, ein solcher Wert kommt also nicht
    durch. Er kommt durch, sobald Tier 2 die Beobachtungen oeffnet — und dann repariert das
    niemand mehr, weil dann alles andere dringend ist.

    None heisst NICHT BESTIMMBAR und nie "gleich": ein unparsbarer Wert darf keinen Widerspruch
    behaupten und ihn auch nicht ausschliessen.
    """
    if not isinstance(wert, str) or not wert:
        return None
    from datetime import datetime  # noqa: PLC0415
    roh = wert[:-1] + "+00:00" if wert.endswith("Z") else wert
    try:
        dt = datetime.fromisoformat(roh)
    except (ValueError, OverflowError):
        return None
    if dt.tzinfo is None:
        # Ohne Zone ist der Zeitpunkt nicht bestimmt. Ihn als UTC zu lesen waere eine Annahme,
        # und eine Annahme ueber eine Zeit ist genau das, was dieses Modul nicht tut.
        return None
    # RT-06-Nachbar (Sweep aller datetime-Stellen, 2026-09-05): ``timestamp()`` einer bewussten Zeit,
    # deren UTC-Augenblick vor dem Jahr 1 liegt (``0001-01-01T00:00:00+23:00``), wirft OverflowError —
    # aus einem signierten Praedikat heraus, auf einer Flaeche, die nie wirft. Nicht bestimmbar ist None.
    try:
        return dt.timestamp()
    except OverflowError:
        return None


def _zeitachsen(predicate: dict) -> dict:
    """Die getrennten Achsen. KEIN Gesamturteil ueber Zeit — das ist der ganze Punkt.

    Jede Achse sagt, WORAUS ihr Wert stammt, nicht ob er stimmt. Eine relying party entscheidet
    danach, welche Quelle ihrer Policy genuegt; der Verifier entscheidet das nicht fuer sie.
    """
    # EXPLIZITE VERENGUNG statt eines Ternaers: mypy kann `x if isinstance(x, dict) else {}` nicht
    # narrowen, weil `dict.get` Optional[Any] liefert. Ein type:ignore haette die Pruefung
    # stillgelegt statt sie zu erfuellen — und genau diese Stellen sind die, an denen heute rohe
    # AttributeError aus dem Verifier fielen.
    _d = predicate.get("declaration")
    dec: dict = _d if isinstance(_d, dict) else {}
    _t = dec.get("timeClaims")
    tcs: list = _t if isinstance(_t, list) else []
    _b = predicate.get("observations")
    beob: list = _b if isinstance(_b, list) else []
    _z = predicate.get("times")
    zeiten: dict = _z if isinstance(_z, dict) else {}

    fach = [tc for tc in tcs if isinstance(tc, dict) and tc.get("kind") == "reviewCompleted"]
    # DISTINCT BY EQUALITY, NOT BY HASH (measured on c3bd89a4). The set hashed every `value`, and a
    # signed v0.2 receipt whose `reviewCompleted` value was `[]` made `verify_agent_review_v02` answer
    # `internal_error` although the validator had already refused the value. A list compares with `==`
    # and hashes nothing; for a hashable value the count is the one the set gave.
    werte: list = []
    for tc in fach:
        if tc.get("value") not in werte:
            werte.append(tc.get("value"))
    event = "ABSENT" if not fach else ("CONFLICT" if len(werte) > 1 else "SELF_DECLARED")

    obs = "ABSENT"
    mit_id: list = []
    if beob:
        mit_id = [b for b in beob if isinstance(b, dict)
                  and isinstance(b.get("observer"), dict) and b["observer"].get("id")]
        # Eine Beobachtung ohne benannten Beobachter hebt nichts an — sie bleibt Selbstauskunft
        # (Policytest 13). Eine Identitaet, die niemand nachschlagen kann, ist keine.
        obs = "RUNNER_OBSERVED" if mit_id else "SELF_DECLARED"
    elif zeiten.get("observedAt") is not None:
        obs = "SELF_DECLARED"

    # WIDERSPRUCH ZWISCHEN DEKLARIERTER EREIGNISZEIT UND BEOBACHTUNG (Policytest 14).
    #
    # Ein Zeuge kann nicht beobachten, was noch nicht geschehen ist. Liegt die Beobachtung eines
    # BENANNTEN Beobachters VOR der deklarierten Ereigniszeit, widersprechen sich beide Aussagen
    # unzulaessig — und dann ist der richtige Zustand CONFLICT, nicht "die staerkere gewinnt".
    # Eine Rangfolge waere hier der Fehler: sie wuerde einen kaputten Beleg in einen schwachen
    # verwandeln, und ein schwacher Beleg wird benutzt.
    if event == "SELF_DECLARED" and mit_id:
        ereignis = _als_zeitpunkt(
            next((tc.get("value") for tc in fach if isinstance(tc.get("value"), str)), None))
        beobachtet = [t for t in (_als_zeitpunkt(b.get("observedAt")) for b in mit_id)
                      if t is not None]
        if ereignis is not None and any(bo < ereignis for bo in beobachtet):
            event = "CONFLICT"
            obs = "CONFLICT"

    sig = "SELF_DECLARED" if zeiten.get("signedAt") else "ABSENT"
    # externalTime wird NIE aus einem Payloadfeld gesetzt. Ohne geprueften Anker heisst es
    # NOT_EVALUATED — nicht ABSENT, denn wir haben nicht nachgesehen, ob es einen gibt.
    ext = "NOT_EVALUATED"
    return {"event_time_status": event, "observation_time_status": obs,
            "signature_time_status": sig, "external_time_status": ext}


#: Was eine Policy verlangen kann, und welche ACHSE sie dafuer ansieht. Die Zuordnung ist der
#: eigentliche Inhalt der Policytests 9 bis 12: eine Frische-Policy fragt die EREIGNIS-Achse, eine
#: TTL-Policy die SIGNATUR-Achse. Wer sie verwechselt, laesst einen RFC-3161-Zeitstempel eine
#: fachliche Reviewzeit belegen — und das tut er nicht, er belegt nur, dass das Receipt existierte.
_POLICY_ACHSE = {"freshness": "event_time_status", "ttl": "signature_time_status",
                 "certificate_validity": "signature_time_status",
                 "currentness": "observation_time_status",
                 "existence": "external_time_status"}

#: Stufen, die eine Policy als BELEG gelten laesst. `SELF_DECLARED` steht bewusst NICHT darin:
#: eine Selbstauskunft ueber die eigene Zeit ist genau die Aussage, die eine Zeitpolicy pruefen
#: soll, und sie kann sich nicht selbst erfuellen.
_POLICY_GENUEGT = frozenset(("RUNNER_OBSERVED", "PLATFORM_ATTESTED", "EXTERNALLY_ANCHORED"))


def _gelesen_oder_leer(wert: Any) -> Any:
    """A caller's dict as the plain copy of what it stores (round 12); a dict that holds a value that is
    no JSON value reads as empty. Any other JSON value is its plain copy, and a value of another type
    is None: both are no dict, as before, and an object that claims to be one through ``__class__`` is
    never read through its own methods."""
    try:
        return _pruefkopie(wert)
    except ValueError:
        return {} if issubclass(type(wert), dict) else None


@_ein_stand
def evaluate_time_policy(axes: dict, policy: dict) -> dict:
    """Die Entscheidung einer RELYING PARTY, nicht des Verifiers (Policytests 9 bis 14).

    WARUM SIE GETRENNT IST. Der Verifier meldet, WORAUS ein Zeitwert stammt; er entscheidet nicht,
    ob das jemandem genuegt. Diese Funktion entscheidet — aber nur, wenn ihr jemand eine BENANNTE
    Policy uebergibt. Ohne Policy gibt es keine Zeitfreigabe, und ein Verifier, der eine erfindet,
    nimmt dem Leser die Entscheidung ab, die ihm gehoert.

    DREI ERGEBNISSE, nie zwei: `accept` · `reject` · `insufficient_evidence`. Der dritte ist der
    haeufigste und der wichtigste — er heisst "die Achse traegt deine Anforderung nicht", nicht
    "das Receipt ist schlecht".

    CONFLICT wird IMMER zu `reject`, egal was die Policy verlangt: zwei einander widersprechende
    Zeitaussagen sind kein schwacher Beleg, sondern ein kaputter.

    Both inputs are read once, into the plain copies of what they store (round 12): a `str` subclass
    axis state cannot answer "not CONFLICT" through its own `__eq__`. An input that is no JSON value
    is read as empty, which decides nothing.
    """
    axes, policy = _gelesen_oder_leer(axes), _gelesen_oder_leer(policy)
    art = policy.get("kind") if isinstance(policy, dict) else None
    # EXPLIZITE VERENGUNG statt eines type:ignore — dieselbe Hausregel wie in `_zeitachsen`.
    # `is_member` schuetzt gegen unhashbare Eingaben, es verengt aber keinen Typ; der
    # isinstance-Test daneben tut beides sichtbar.
    if not isinstance(art, str) or not is_member(art, _POLICY_ACHSE):
        return {"decision": "insufficient_evidence", "policy_kind": art,
                "reason": f"unknown policy kind {render_safe(art)} — allowed: {sorted(_POLICY_ACHSE)}"}
    achse = _POLICY_ACHSE[art]
    zustand = axes.get(achse, "NOT_EVALUATED")
    # A state counts only as a plain str: `axes` is the caller's, and an object whose own __eq__ and
    # __hash__ answered for the membership test below was accepted (measured). Anything else is a state
    # nobody evaluated.
    if type(zustand) is not str:
        zustand = "NOT_EVALUATED"
    if zustand == "CONFLICT":
        return {"decision": "reject", "policy_kind": art, "axis": achse, "axis_state": zustand,
                "reason": "the axis reports CONFLICT — two time statements contradict each other, "
                          "which is a broken claim, not a weak one"}
    if is_member(zustand, _POLICY_GENUEGT):
        return {"decision": "accept", "policy_kind": art, "axis": achse, "axis_state": zustand,
                "reason": f"{achse} is {zustand}, which comes from a named source outside the "
                          f"producer"}
    return {"decision": "insufficient_evidence", "policy_kind": art, "axis": achse,
            "axis_state": zustand,
            "reason": (f"{achse} is {zustand} — a producer's own statement about its own time "
                       f"cannot satisfy a {art} policy, because that is precisely the statement "
                       f"the policy exists to check")}


@_ein_stand
def apply_time_evidence(axes: dict, evidence: dict) -> dict:
    """Geprüfte externe Zeitevidenz auf die Achsen anwenden — und NUR auf die richtige.

    DIE GRENZE IST DER GANZE PUNKT (Policytests 11 und 12). Ein RFC-3161-Zeitstempel und ein
    OpenTimestamps-Beleg sagen beide dasselbe: dieses Byte-Objekt existierte vor diesem Zeitpunkt.
    Sie sagen NICHTS darueber, wann ein Mensch oder ein Agent den Review tatsaechlich durchgefuehrt
    hat. Deshalb heben sie die SIGNATUR- und EXISTENZ-Achse an und lassen die EREIGNIS-Achse
    unberuehrt — auch dann, wenn das im Einzelfall unbequem ist.

    `verified` MUSS ausdruecklich True sein. Eine mitgelieferte, ungepruefte Evidenz hebt nichts
    an; sonst waere die Anhebung eine Behauptung der Gegenseite.
    """
    # ONE READING (verify lane on pull request 312): `verified` and `kind` were read through the evidence's
    # own `get` and `isinstance`, and `kind` compared through the caller's `__eq__`, so a dict subclass that
    # stored nothing lifted both axes. The evidence is read once, as the plain copy of what it stores, and
    # the axes as the pairs the caller's map stores; no method of either runs.
    aus = dict(dict.items(axes)) if issubclass(type(axes), dict) else dict(axes)
    beleg = _richtlinie_von(evidence)
    if beleg is None or beleg.get("verified") is not True:
        return aus
    art = _zeichen_von(beleg.get("kind"))
    if art == "rfc3161":
        aus["signature_time_status"] = "PLATFORM_ATTESTED"
        aus["external_time_status"] = "EXTERNALLY_ANCHORED"
    elif art == "opentimestamps":
        # OTS belegt eine EXISTENZGRENZE, keine Signaturzeit eines benannten Dienstes.
        aus["external_time_status"] = "EXTERNALLY_ANCHORED"
    else:
        return aus
    return aus


# `_automation_darf_nicht_nachsichtiger_sein_als_ok` IST WEG — die Invariante lebt jetzt IN
# `automation_verdict.automation_summary`.
#
# Sie war ein separater Aufruf, den jede Flaeche selbst machen musste. Ein adversariales Tiefen-Gate
# hat am 02.09.2026 gemessen, was das kostet: eine vierte Flaeche mit `automation_verdict.
# automation_summary(...)` statt `automation_summary(...)` lieferte `ok=False, safe=True,
# blockers=[]` bei 89 gruenen Tests. Der Waechter dagegen pruefte die SCHREIBWEISE des Aufrufs.
#
# Der Klassen-Fix ist nicht ein besserer Waechter, sondern eine Stelle, an der man es nicht mehr
# vergessen KANN. Gemessen mit entfernten separaten Aufrufen: 0 Verstoesse bei 14 echten Aufrufstellen (hier stand '18' — das waren grep-Treffer inklusive drei Kommentarzeilen und einer def-Zeile; gemessen wurde ein VORKOMMEN statt einer EIGENSCHAFT).

@_ein_stand
def verify_agent_review(envelope: dict, public_key: bytes, *, strict: bool = False,
                        expected_subject_digest: str | None = None,
                        observed_body: str | None = None) -> dict:
    """Verify a DSSE-signed agent-review receipt — the PUBLIC surface, which never raises.

    THE GUARANTEE, and why it is a guarantee and not a nicety (measured 2026-08-31): a signed
    statement with ``subject`` or ``declaration`` in the wrong type left this function with a raw
    ``AttributeError`` instead of a typed fail-closed result. A verifier that crashes on malformed
    input is blind exactly where an attacker aims — the caller sees a stack trace, not ``ok=False``,
    and a pipeline that catches broadly cannot tell "invalid receipt" from "verifier broke".

    Anything unexpected becomes ``ok=False`` with the stable reason code ``internal_error``. That
    code is deliberately distinguishable from a normal rejection: it means the verifier itself hit
    something it did not model, which is a defect to report, not a verdict about the receipt.
    """
    try:
        return _verify_agent_review_inner(envelope, public_key, strict=strict,
                                          expected_subject_digest=expected_subject_digest,
                                          observed_body=observed_body)
    except Exception as exc:                                     # noqa: BLE001 — that is the point
        r = _empty_result()
        r["structure_ok"] = False
        r["errors"].append(f"internal_error: the verifier raised {type(exc).__name__} on this input "
                           f"— this is a defect in the verifier, not a verdict about the receipt")
        # EINE Quelle: der fatale Code steht in der Liste, `reason_code` ist die Ableitung daraus.
        # Zwei getrennt gepflegte Felder fuer dieselbe Groesse waeren die naechste Drift.
        r["reason_codes"].append("internal_error")
        r["reason_code"] = "internal_error"
        return _finalize_failclosed(r)


def _verify_agent_review_inner(envelope: dict, public_key: bytes, *, strict: bool = False,
                               expected_subject_digest: str | None = None,
                               observed_body: str | None = None) -> dict:
    """Separate axes, never one collapsed PASS (F12).

    ``currentness`` is ALWAYS ``CURRENTNESS_UNKNOWN`` here and that is not a defect: this verifier is
    offline, and whether the PR still looks like the reviewed state is a question only a live lookup
    or a trusted checkpoint can answer (F04). Reporting ``CURRENT`` from offline data would be the
    exact overclaim this predicate exists to avoid.
    """
    from . import dsse  # noqa: PLC0415
    from ._strict_json import loads_strict  # noqa: PLC0415
    from .budget import DEFAULT_BUDGET  # noqa: PLC0415
    r = _empty_result()
    try:
        # ONE READING (round 11, class A, owner decision option A): `body` is the payload the signature was
        # checked over, read once from the plain copy of the envelope (`dsse._verify_and_load`). At fa555f13
        # verify_envelope and load_payload read the caller's envelope twice, and a dict subclass answering
        # the second read with another statement got ok=True for a statement the key never signed.
        crypto_ok, body = dsse._verify_and_load(envelope, public_key,
                                                payload_type=INTOTO_STATEMENT_PAYLOAD_TYPE)
        r["crypto_ok"] = bool(crypto_ok)
        if not r["crypto_ok"]:
            r["errors"].append(dsse._unverified_sentence(envelope, INTOTO_STATEMENT_PAYLOAD_TYPE))
        DEFAULT_BUDGET.check("input_bytes", len(body))
        statement = loads_strict(body.decode("utf-8"))
    except (ProofBundleError, ValueError, UnicodeDecodeError) as exc:
        r["structure_ok"] = False
        r["errors"].append(f"DSSE payload is not a well-formed in-toto Statement: {exc}")
        return _finalize_failclosed(r)

    ptype = statement.get("predicateType") if isinstance(statement, dict) else None
    r["predicate_type_ok"] = ptype == AGENT_REVIEW_PREDICATE_TYPE
    if not r["predicate_type_ok"]:
        if ptype == AGENT_REVIEW_PREDICATE_TYPE_V02:
            # KEIN RATEN UEBER VERSIONSGRENZEN (Owner-Entscheid 31.08.2026). Ein v0.1-Verifier
            # kennt die Zeitsemantik von v0.2 nicht; wuerde er sie nach v0.1-Regeln deuten, waere
            # eine Beobachtungszeit ploetzlich wieder eine Produzentenangabe. Ablehnen ist hier
            # die STAERKERE Antwort, nicht die bequemere.
            r["reason_codes"].append("UNKNOWN_PREDICATE_VERSION")
            r["errors"].append(
                "predicateType is agent-review/v0.2 — this is the v0.1 verifier and it refuses "
                "rather than guessing. Use verify_agent_review_v02; the two versions differ in "
                "what a time field MEANS, and a wrong guess would silently upgrade a declaration "
                "into an observation")
        else:
            r["errors"].append(
                f"predicateType is {ptype!r}, expected agent-review/v0.1 (confusion attack?)")

    predicate = statement.get("predicate") if isinstance(statement, dict) else None
    # DIE TYPISIERUNG KOMMT VOR DER SEMANTIK (P0.1). Solange die Statement-Form nicht steht, ist
    # jede Achse darunter eine Rechnung auf Sand — und genau dort fielen die rohen AttributeError.
    shape_errs = validate_statement_shape(statement, predicate)
    r["errors"].extend(shape_errs)
    r["statement_shape_ok"] = not shape_errs
    # DIE CODES REISEN MIT (P0.1-Abnahme der Gegenlese Runde 2). Der Satz bleibt fuer
    # Menschen, der Code ist das, worauf eine Maschine sich verlassen darf: eine
    # umformulierte Fehlermeldung bricht sonst still jeden Verbraucher, der auf den Text
    # gematcht hat.
    #
    # DER VERTRAG ZWISCHEN DEN BEIDEN FELDERN, praezise (eine fruehere Fassung dieses
    # Kommentars sagte "`reason_code` ist die ABLEITUNG aus der Liste" — das war FALSCH und
    # eine adversariale Gegenlesung hat es am 01.09.2026 gemessen):
    #   `reason_codes`  traegt NUR FATALE Codes — Gruende, aus denen `ok` False wurde.
    #   `reason_code`   traegt den ERSTEN daraus, sonst None.
    #   `advisory_codes` traegt Hinweise, die den Ausgang NICHT bestimmen.
    #
    # DIE TRENNUNG IST AM 02.09.2026 ENTSTANDEN, weil eine adversariale Gegenlesung die Falle
    # gemessen hat, die die Vorfassung offen liess. Damals trug `reason_codes` ALLE Codes. Eine
    # fehlgeschlagene SIGNATURPRUEFUNG an einem Receipt mit `times.observedAt` kam so zurueck:
    #
    #     ok = False
    #     errors = ['DSSE signature verification failed — payload is unauthenticated']
    #     reason_code  = None
    #     reason_codes = ['LEGACY_SELF_DECLARED_OBSERVED_AT']
    #
    # Eine LEERE Liste sagt ehrlich "kein maschineller Grund". Eine Liste mit genau einem
    # Zeit-Hinweis laedt dazu ein, `reason_codes[0]` als Grund zu lesen — und der Grund war die
    # Signatur. Die Falle wurde fuer den SKALAR ausdruecklich geschlossen und fuer die LISTE offen
    # gelassen: ein Fix, der eine Haelfte schliesst. Jetzt kann ein Hinweis dort strukturell nicht
    # mehr stehen, statt dass ein Kommentar davor warnt.
    #
    # Ein informatorischer Code wird NIE zum `reason_code`. Ein GUELTIGES Receipt mit
    # `times.observedAt` hat ok=True, null Fehler, `reason_codes=[]`, `reason_code=None` und
    # `advisory_codes=[LEGACY_SELF_DECLARED_OBSERVED_AT]`.
    def _codes_sammeln(fehler) -> None:
        """Traegt die Codes einer Fehlerliste ein — EINE Stelle fuer beide Quellen."""
        for _e in fehler:
            _c = getattr(_e, "code", None)
            if _c and _c not in r["reason_codes"]:
                r["reason_codes"].append(_c)
        if r["reason_code"] is None and r["reason_codes"]:
            r["reason_code"] = r["reason_codes"][0]
    _codes_sammeln(shape_errs)
    struct_errs = validate_agent_review_predicate(predicate, strict=strict)
    r["errors"].extend(struct_errs)
    _codes_sammeln(struct_errs)

    canonical_ok = None
    if _rfc8785_available():
        canonical_ok, _kanon_fehler = _canonical_binding(statement, body)
        if canonical_ok is False:
            r["errors"].append(_kanon_fehler)
            _codes_sammeln(r["errors"][-1:])
    else:
        r["errors"].append(
            "RFC-8785 (JCS) canonicalizer unavailable — proofbundle requires rfc8785 (core dependency); "
            "hash_binding fail-closed, cannot verify canonicality")

    r["structure_ok"] = ((not struct_errs) and (not shape_errs)
                         and bool(r["predicate_type_ok"]) and canonical_ok is True)

    # Semantik NUR bei getypter Statement-Form: ein String in `subject` oder `declaration`
    # darf hier nicht mehr ankommen, sonst waere die Huelle oben die einzige Verteidigung.
    if isinstance(predicate, dict) and r["crypto_ok"] and not shape_errs:
        # Subject binding: the statement's subject digest must be the one derivable from the
        # signed subjectContext. A receipt copied onto another PR carries the old context and fails.
        # ZWEI ACHSEN, EIN HELFER — siehe `_zielbindung`. Bis zum 01.09.2026 stand die Logik
        # hier UND in v0.2, und die Achse hiess wie eine Bindung, war aber ohne Zielkontext eine
        # Selbstkonsistenz-Pruefung, die auf `True` stand.
        _zielbindung(r, predicate, statement, expected_subject_digest)

        # findingsRoot, when present, must actually cover the published list (P0 test 11).
        #
        # `or {}` FAENGT NUR FALSY, NICHT FALSCH GETYPT (gemessen 31.08.2026). Ein String im Feld
        # `declaration` ist wahrheitswertig, ueberlebt das `or` und laesst zwei Zeilen spaeter eine
        # rohe AttributeError fallen. Die Never-Raise-Huelle oben faengt sie — aber als
        # `internal_error`, und das ist die Meldung eines VERIFIER-Defekts, nicht ein Urteil ueber
        # das Receipt. Eine bekannte Eingabeklasse gehoert getypt, sonst verdeckt der Notausgang
        # genau die Faelle, fuer die er gebaut wurde.
        _dec_roh = predicate.get("declaration")
        dec_getypt = isinstance(_dec_roh, dict)
        dec: dict = _dec_roh if isinstance(_dec_roh, dict) else {}
        if not dec_getypt:
            r["errors"].append(
                f"declaration must be an object, got {type(_dec_roh).__name__} — findingsRoot "
                "and assurance cannot be evaluated, so both fail closed rather than staying unknown")
        if not dec_getypt:
            # BEIDE Achsen fail-closed, und die Folgebloecke werden UEBERSPRUNGEN. Mein erster
            # Entwurf setzte die Werte hier und liess die Bloecke laufen — sie ueberschrieben
            # beide zwei Zeilen spaeter, und `assurance_ok` stand wieder auf True. Ein Fix, der
            # danach verworfen wird, sieht im Quelltext richtig aus und wirkt nicht.
            r["findings_root_ok"] = False
            r["assurance_ok"] = False
        elif isinstance(dec.get("findingsRoot"), str):
            try:
                # `as_list`: `findings: 5` beside a findingsRoot made the loop in `findings_root`
                # raise `TypeError` (measured on c3bd89a4, internal_error on a signed receipt).
                r["findings_root_ok"] = findings_root(as_list(dec.get("findings"))) == dec["findingsRoot"]
                if not r["findings_root_ok"]:
                    r["errors"].append(
                        "findingsRoot does not cover the published findings list — a finding was added, "
                        "removed or altered after the root was taken")
            except AgentReviewError as exc:
                r["findings_root_ok"] = False
                r["errors"].append(f"findingsRoot not computable: {exc}")
        else:
            r["findings_root_ok"] = None

        # No rung above selfDeclared may appear in a v0.1 receipt, whatever the producer wrote.
        #
        # KEINE MENGE UEBER FREMDE DATEN, und der Grund ist nicht Stil (gemessen 31.08.2026, von
        # CI gefunden). Die erste Fassung baute `rungs` als set-Comprehension ueber Werte, die der
        # Produzent bestimmt. Ein unhashbarer Wert — eine Liste im Feld `assurance` — liess dort
        # eine ROHE TypeError aus einem Verify-Pfad fallen, der vertraglich immer ein typisiertes
        # Ergebnis liefert. Ausgefuehrt bestaetigt: `unhashable type: 'list'` statt ok=False.
        # Der Linter meldete nur den `in`-Test eine Zeile darunter; der schwerere Defekt war die
        # Menge selbst, und ohne den ausgefuehrten Gegenversuch haette ich nur den kleineren
        # gefixt und mich fuer fertig gehalten.
        #
        # AND THE LIST ITSELF WAS THE NEXT DOOR (measured on c3bd89a4): `(x or [])` let a truthy
        # non-list through, `authoring: {"a": []}` made `dict + list` raise here, and a signed receipt
        # came back as `internal_error` while the validator had already said "authoring must be an
        # array". The same line stands in the v0.2 path below and in `derive_limitation_codes`.
        rungs = [] if not dec_getypt else [
            i.get("assurance")
            for i in as_list(dec.get("authoring")) + as_list(dec.get("reviewRuns"))
            if isinstance(i, dict)]
        over = sorted({repr(x) for x in rungs
                       if x is not None and not is_member(x, _ASSURANCE_ALLOWED_V0_1)})
        if dec_getypt:
            r["assurance_ok"] = not over
        if over:
            r["errors"].append(
                f"assurance rung(s) {over} claimed in a v0.1 receipt — this version has no witness "
                "outside the producing agent; a valid signature does not raise a self-report")

    # ── v0.1 IST SEMANTISCH EINGEFROREN (Owner-Entscheid 31.08.2026) ───────────────────────────
    #
    # Die urspruengliche Forderung lautete "observedAt in Tier 1 verbieten". Umgesetzt haette sie
    # ein bereits VEROEFFENTLICHTES Receipt ungueltig gemacht, dessen observedAt eine Owner-Anordnung
    # desselben Tages ausdruecklich verlangt hatte. Der Entscheid nimmt weder das eine noch das
    # andere: v0.1 behaelt seine Semantik, v0.2 traegt die Trennung. Ein rueckwirkendes Verbot waere
    # ein Versionsbruch — und die Regel "nur Receipts nach Datum X ablehnen" waere besonders
    # schwach, weil der Verifier dann ausgerechnet an einer nicht bezeugten Zeit entscheiden
    # muesste, welche Semantik gilt. Die Version steht im predicateType, nie in einer Uhrzeit.
    #
    # WAS DER HINWEIS TUT UND WAS NICHT: er blockt nicht (ok bleibt unberuehrt), aber er nimmt dem
    # Wert jede Kraft. Ein selbst gesetztes observedAt darf keine Frische-, TTL-, Currentness- oder
    # Zeit-Assurance-Policy erfuellen — es ist eine Produzentenangabe, kein Beobachtungsbeleg.
    if isinstance(predicate, dict):
        _zeiten = predicate.get("times")
        _beob = (_zeiten or {}).get("observedAt") if isinstance(_zeiten, dict) else None
        if r["predicate_type_ok"]:
            r["time_semantics"] = "LEGACY_V0_1"
        # AN `predicate_type_ok` GEBUNDEN wie seine zwei Nachbarn in diesem Block.
        #
        # Der Satz sagt woertlich "this v0.1 receipt". Gemessen von einer adversarialen Linse am
        # 02.09.2026: er erschien auch, wenn der `predicateType` v0.2 oder voellig unbekannt war —
        # eine versionsspezifische Aussage ueber die Versionsgrenze getragen, in einem Feld, auf
        # das Verbraucher verzweigen sollen. `time_semantics` und der ABSENT-Zweig direkt darunter
        # waren gegattet, dieser Append nicht. Das Modul verlangt an zwei Stellen ausdruecklich
        # "KEIN RATEN UEBER VERSIONSGRENZEN".
        if _beob is not None and r["predicate_type_ok"]:
            r["observed_time_assurance"] = "SELF_DECLARED_OR_UNKNOWN"
            r["advisory_codes"].append("LEGACY_SELF_DECLARED_OBSERVED_AT")
            r["warnings"].append(
                "LEGACY_SELF_DECLARED_OBSERVED_AT: this v0.1 receipt carries a producer-supplied "
                "observedAt. It is structurally valid and does NOT make the receipt invalid, but it "
                "is a self-declaration, not an observation by a separate party — it must never "
                "satisfy a freshness, TTL, currentness or time-assurance policy. agent-review/v0.2 "
                "records such a time as a declared reviewCompleted claim and reserves observedAt "
                "for a named external observer.")
        elif r["predicate_type_ok"]:
            r["observed_time_assurance"] = "ABSENT"

    # ZWEI AUSSAGEN, ZWEI FELDER (Gegenlesung Runde 2, 31.08.2026 — angenommen).
    # `internal_consistency_ok` heisst: dieses Receipt ist in sich stimmig und unveraendert.
    # `ok` heisst: du darfst es als Beleg FUER DAS OBJEKT VOR DIR benutzen. Die zweite Aussage
    # kann ohne eine von aussen gesetzte Erwartung nicht getroffen werden, und eine Warnung daneben
    # traegt sie nicht: ein Aufrufer, der nur `ok` liest — etwa eine Pipeline, die prueft "gibt es
    # ein gueltiges Receipt" — bekaeme sonst gruen fuer ein Receipt, das zu einem anderen Vorgang
    # gehoert. Genau dieser Angriff wurde vorgelegt, und er traegt.
    _pruefe_sichtbaren_block(r, predicate, observed_body)

    r["internal_consistency_ok"] = bool(
        r["crypto_ok"] and r["structure_ok"] and r["predicate_type_ok"]
        and r["subject_binding_ok"] is not False
        and r["findings_root_ok"] is not False
        and r["assurance_ok"] is not False
        and r["body_core_digest_match"] not in ("MISMATCH", "NOT_MEASURABLE")
        and r["disclosure_core_digest_match"] not in ("MISMATCH", "NOT_MEASURABLE"))
    r["ok"] = bool(r["internal_consistency_ok"] and r["subject_expectation"] == "checked")
    if r["internal_consistency_ok"] and r["subject_expectation"] != "checked":
        r["errors"].append(
            "ok=False because no expected subject digest was supplied: the receipt is internally "
            "consistent (see internal_consistency_ok) but nothing here establishes that it belongs "
            "to the object you are looking at")

    from .automation_verdict import automation_summary  # noqa: PLC0415
    r["automation"] = automation_summary(r, required_checks={
        "crypto": "crypto_ok", "structure": "structure_ok", "policy": None,
        "references": ["internal_subject_consistency_ok", "subject_binding_ok", "findings_root_ok", "assurance_ok"],
    })
    return r


def _leeres_v02_ergebnis() -> dict:
    """`_empty_result` PLUS the fields that exist since v0.2, ONE place for both paths.

    `_empty_result` is byte-pinned to 5.1.0 (tests/test_a2_verifier_byteidentitaet_und_weiche.py),
    so the time axes and the verifier block are added here and not there. Measured by lens B on
    2026-09-18: the except path of `verify_agent_review_v02` built its result from the bare
    `_empty_result`, so an internal_error result had FEWER keys than every other result of the
    same verifier, and a consumer reading `r["event_time_status"]` fell there with KeyError. Both
    paths now build from this one function.
    """
    r = _empty_result()
    r.update({"event_time_status": "NOT_EVALUATED", "observation_time_status": "NOT_EVALUATED",
              "signature_time_status": "NOT_EVALUATED", "external_time_status": "NOT_EVALUATED",
              "policy_decision": None, "time_consistency_ok": None,
              "time_policy_decision": None,
              "verifier_block": None})
    return r


def _internal_error_ergebnis(fassung: str, exc: BaseException) -> dict:
    """The never-raise hull: a defect of the verifier is NAMED as such, never as a verdict."""
    r = _leeres_v02_ergebnis()
    r["structure_ok"] = False
    r["reason_codes"].append("internal_error")
    r["reason_code"] = "internal_error"
    r["errors"].append(_shape_err(
        "internal_error",
        f"internal_error: the {fassung} verifier raised {type(exc).__name__} on this input — "
        "this is a defect in the verifier, not a verdict about the receipt"))
    return _finalize_failclosed(r)


@_ein_stand
def verify_agent_review_v03(envelope: dict, public_key: bytes, *, strict: bool = False,
                            expected_subject_digest: str | None = None,
                            observed_body: str | None = None,
                            policy: dict | None = None) -> dict:
    """The v0.3 verifier: v0.2 with `producer.verifier` admitted and reported.

    Same axes, same time semantics, same policy handling as `verify_agent_review_v02`; the one
    addition is `verifier_block` in the result (`proofbundle.verifier_block.report`). It refuses
    a v0.2 or v0.1 predicateType with a pointer to the right verifier rather than reinterpreting:
    a v0.2 receipt was signed under a rule that has no block, and reading it as v0.3 would judge
    it by a rule its producer never accepted. `verify_agent_review_any` routes by predicateType.
    """
    try:
        return _verify_v02_inner(envelope, public_key, strict=strict,
                                 expected_subject_digest=expected_subject_digest,
                                 observed_body=observed_body, policy=policy, fassung="v0.3")
    except Exception as exc:                                     # noqa: BLE001 — dieselbe Huelle
        return _internal_error_ergebnis("v0.3", exc)


@_ein_stand
def verify_agent_review_v02(envelope: dict, public_key: bytes, *, strict: bool = False,
                            expected_subject_digest: str | None = None,
                            observed_body: str | None = None,
                            policy: dict | None = None) -> dict:
    """Der v0.2-Verifier — getrennte Zeitachsen, kein Gesamturteil ueber Zeit.

    ER DEUTET v0.1 NIE STILLSCHWEIGEND NACH v0.2-REGELN. Ein v0.1-Receipt hat sein `observedAt`
    unter einer anderen Bedeutung erhalten; es hier als fehlende Observation zu werten waere eine
    rueckwirkende Umdeutung. Also: ablehnen, mit Verweis auf den richtigen Verifier.
    The same holds for v0.3 (6.1.0): a receipt with a verifier block belongs to `verify_agent_review_v03`.

    Er liefert dieselben Achsen wie v0.1 PLUS event_time_status, observation_time_status,
    signature_time_status und external_time_status. `policy_decision` bleibt None: ohne benannte
    relying-party-Policy gibt es keine Zeitfreigabe, und ein Verifier, der eine erfindet, nimmt
    dem Leser die Entscheidung ab, die ihm gehoert.
    """
    try:
        return _verify_v02_inner(envelope, public_key, strict=strict,
                                 expected_subject_digest=expected_subject_digest,
                                 observed_body=observed_body, policy=policy)
    except Exception as exc:                                     # noqa: BLE001 — dieselbe Huelle
        return _internal_error_ergebnis("v0.2", exc)


def _verify_v02_inner(envelope: dict, public_key: bytes, *, strict: bool = False,
                      expected_subject_digest: str | None = None,
                      observed_body: str | None = None,
                      policy: dict | None = None, fassung: str = "v0.2") -> dict:
    from . import dsse  # noqa: PLC0415
    from ._strict_json import loads_strict  # noqa: PLC0415
    from .budget import DEFAULT_BUDGET  # noqa: PLC0415
    # ONE BODY FOR v0.2 AND v0.3. The two versions differ in exactly two quantities: the expected
    # predicateType and the validator. Everything else (time axes, policy, binding) is v0.2
    # semantics, and a second body would be a second truth about it.
    if fassung not in ("v0.2", "v0.3"):
        raise ValueError(f"fassung must be 'v0.2' or 'v0.3', got {fassung!r}")
    erwartet = AGENT_REVIEW_PREDICATE_TYPE_V03 if fassung == "v0.3" else AGENT_REVIEW_PREDICATE_TYPE_V02
    pruefer = (validate_agent_review_v03_predicate if fassung == "v0.3"
               else validate_agent_review_v02_predicate)
    r = _leeres_v02_ergebnis()
    try:
        # ONE READING (round 11, class A, owner decision option A): `body` is the payload the signature was
        # checked over, read once from the plain copy of the envelope (`dsse._verify_and_load`). At fa555f13
        # verify_envelope and load_payload read the caller's envelope twice, and a dict subclass answering
        # the second read with another statement got ok=True for a statement the key never signed.
        crypto_ok, body = dsse._verify_and_load(envelope, public_key,
                                                payload_type=INTOTO_STATEMENT_PAYLOAD_TYPE)
        r["crypto_ok"] = bool(crypto_ok)
        if not r["crypto_ok"]:
            r["errors"].append(dsse._unverified_sentence(envelope, INTOTO_STATEMENT_PAYLOAD_TYPE))
        DEFAULT_BUDGET.check("input_bytes", len(body))
        statement = loads_strict(body.decode("utf-8"))
    except (ProofBundleError, ValueError, UnicodeDecodeError) as exc:
        r["structure_ok"] = False
        r["errors"].append(f"DSSE payload is not a well-formed in-toto Statement: {exc}")
        return _finalize_failclosed(r)

    ptype = statement.get("predicateType") if isinstance(statement, dict) else None
    r["predicate_type_ok"] = ptype == erwartet
    if not r["predicate_type_ok"]:
        if ptype == AGENT_REVIEW_PREDICATE_TYPE:
            r["reason_codes"].append("UNKNOWN_PREDICATE_VERSION")
            r["errors"].append(
                f"predicateType is agent-review/v0.1 — this is the {fassung} verifier and it refuses "
                "rather than reinterpreting. In v0.1 a producer-supplied observedAt was allowed; "
                "judging it by v0.2 rules would rewrite what that receipt meant when it was signed")
        elif ptype in (AGENT_REVIEW_PREDICATE_TYPE_V02, AGENT_REVIEW_PREDICATE_TYPE_V03):
            # THE SISTER VERSION IS NOT REINTERPRETED. v0.3 is v0.2 plus one field, but a v0.2
            # receipt was signed under a rule that does not know the field, and reading a v0.3
            # receipt under v0.2 rules would refuse its block as an unknown field. Both are a
            # verdict about the wrong version; `verify_agent_review_any` picks the right one by
            # predicateType.
            _andere = "v0.3" if ptype == AGENT_REVIEW_PREDICATE_TYPE_V03 else "v0.2"
            r["reason_codes"].append("UNKNOWN_PREDICATE_VERSION")
            r["errors"].append(_shape_err(
                "UNKNOWN_PREDICATE_VERSION",
                f"predicateType is agent-review/{_andere} — this is the {fassung} verifier and it "
                f"refuses rather than reinterpreting; use verify_agent_review_{_andere.replace('.', '')} "
                "or verify_agent_review_any, which routes by predicateType"))
        else:
            r["errors"].append(f"predicateType is {ptype!r}, expected agent-review/{fassung}")

    predicate = statement.get("predicate") if isinstance(statement, dict) else None
    shape_errs = validate_statement_shape(statement, predicate)
    r["errors"].extend(shape_errs)
    r["statement_shape_ok"] = not shape_errs
    # DIE CODES REISEN MIT (P0.1-Abnahme der Gegenlese Runde 2). Der Satz bleibt fuer
    # Menschen, der Code ist das, worauf eine Maschine sich verlassen darf: eine
    # umformulierte Fehlermeldung bricht sonst still jeden Verbraucher, der auf den Text
    # gematcht hat.
    #
    # DER VERTRAG ZWISCHEN DEN BEIDEN FELDERN, praezise (eine fruehere Fassung dieses
    # Kommentars sagte "`reason_code` ist die ABLEITUNG aus der Liste" — das war FALSCH und
    # eine adversariale Gegenlesung hat es am 01.09.2026 gemessen):
    #   `reason_codes`  traegt NUR FATALE Codes — Gruende, aus denen `ok` False wurde.
    #   `reason_code`   traegt den ERSTEN daraus, sonst None.
    #   `advisory_codes` traegt Hinweise, die den Ausgang NICHT bestimmen.
    #
    # DIE TRENNUNG IST AM 02.09.2026 ENTSTANDEN, weil eine adversariale Gegenlesung die Falle
    # gemessen hat, die die Vorfassung offen liess. Damals trug `reason_codes` ALLE Codes. Eine
    # fehlgeschlagene SIGNATURPRUEFUNG an einem Receipt mit `times.observedAt` kam so zurueck:
    #
    #     ok = False
    #     errors = ['DSSE signature verification failed — payload is unauthenticated']
    #     reason_code  = None
    #     reason_codes = ['LEGACY_SELF_DECLARED_OBSERVED_AT']
    #
    # Eine LEERE Liste sagt ehrlich "kein maschineller Grund". Eine Liste mit genau einem
    # Zeit-Hinweis laedt dazu ein, `reason_codes[0]` als Grund zu lesen — und der Grund war die
    # Signatur. Die Falle wurde fuer den SKALAR ausdruecklich geschlossen und fuer die LISTE offen
    # gelassen: ein Fix, der eine Haelfte schliesst. Jetzt kann ein Hinweis dort strukturell nicht
    # mehr stehen, statt dass ein Kommentar davor warnt.
    #
    # Ein informatorischer Code wird NIE zum `reason_code`. Ein GUELTIGES Receipt mit
    # `times.observedAt` hat ok=True, null Fehler, `reason_codes=[]`, `reason_code=None` und
    # `advisory_codes=[LEGACY_SELF_DECLARED_OBSERVED_AT]`.
    def _codes_sammeln(fehler) -> None:
        """Traegt die Codes einer Fehlerliste ein — EINE Stelle fuer beide Quellen."""
        for _e in fehler:
            _c = getattr(_e, "code", None)
            if _c and _c not in r["reason_codes"]:
                r["reason_codes"].append(_c)
        if r["reason_code"] is None and r["reason_codes"]:
            r["reason_code"] = r["reason_codes"][0]
    _codes_sammeln(shape_errs)
    struct_errs = pruefer(predicate, strict=strict)
    r["errors"].extend(struct_errs)
    _codes_sammeln(struct_errs)

    canonical_ok = None
    if _rfc8785_available():
        canonical_ok, _kanon_fehler = _canonical_binding(statement, body)
        if canonical_ok is False:
            r["errors"].append(_kanon_fehler)
            _codes_sammeln(r["errors"][-1:])
    else:
        r["errors"].append("RFC-8785 (JCS) canonicalizer unavailable — hash_binding fail-closed")

    r["structure_ok"] = ((not struct_errs) and (not shape_errs)
                         and bool(r["predicate_type_ok"]) and canonical_ok is True)
    # `time_semantics` names the SEMANTICS, not the version: v0.3 took over the time rules of
    # v0.2 unchanged, and a consumer that checks for "V0_2" checks exactly that.
    r["time_semantics"] = "V0_2" if r["predicate_type_ok"] else None

    # THE VERIFIER BLOCK IS REPORTED, NEVER JUDGED INTO `ok` (P19, 6.1.0). A malformed block is
    # already a structural error above; a well-formed one names the build that produced the
    # receipt and the vector set it stood against, and `matches_this_verifier` says whether the
    # build running this verification is that build. A receipt from another build is not
    # thereby invalid -- it is a receipt whose producer can now be named. Absent block: present
    # False, everything else None, and NOT_EVALUATED is not a pass.
    #
    # ONLY THE VERSION THAT KNOWS THE BLOCK READS IT. Measured by the first v0.3 test on
    # 2026-09-18: a v0.2-typed receipt carrying the block was refused (unknown producer field)
    # AND reported `verifier_block.present: True, valid: True` -- a refused field, read as if it
    # had been accepted, is two verdicts over one receipt. Under v0.2 the block is an unknown
    # field and nothing else; `verifier_block` stays None there.
    #
    # AND IT IS READ WHENEVER THERE IS A PREDICATE OBJECT TO READ IT FROM (lens A, 2026-09-18,
    # P1). The first form also required an empty `shape_errs`: a v0.3 receipt with a valid block
    # and an unrelated statement defect (a wrong subject name) then reported `verifier_block`
    # as None -- the one field this feature exists to provide, dropped exactly when a relying
    # party audits a rejected receipt. `ok` is unaffected either way; the report is a report.
    if fassung == "v0.3" and isinstance(predicate, dict):
        from .verifier_block import report as _verifier_block_report  # noqa: PLC0415
        r["verifier_block"] = _verifier_block_report(predicate)

    if isinstance(predicate, dict) and r["crypto_ok"] and not shape_errs and r["predicate_type_ok"]:
        r.update(_zeitachsen(predicate))
        # COVERAGE_LEGACY_FIELDS ist ein HINWEIS, kein Grund (CAP-1 Teil B): ein v0.2-Predicate,
        # dessen Abdeckung nur die alten Zaehler traegt (observedRuns/expectedRuns/knownGaps/
        # collectionMethod) und keine Strata, ist gueltig und behaelt seine Bedeutung — aber ein
        # Leser soll sehen, dass die Abdeckung nicht in der Sprache von CAP-1 vorliegt. Die
        # alten Namen sind Aliasse mit Verfall (COMPATIBILITY.md), kein Verhalten in dieser Fassung.
        _cov = predicate.get("coverage")
        if isinstance(_cov, dict) and not any(k in _cov for k in _COVERAGE_FIELDS_V02):
            _adv = list(r.get("advisory_codes") or [])
            if "COVERAGE_LEGACY_FIELDS" not in _adv:
                _adv.append("COVERAGE_LEGACY_FIELDS")
            r["advisory_codes"] = _adv
        # CONFLICT IST FATAL, UNABHAENGIG VON JEDER POLICY (Linse 1 auf PR 185, 05.09.2026).
        #
        # Das Modul sagte an zwei Stellen, CONFLICT werde "IMMER zu reject" — und meinte damit
        # `evaluate_time_policy`, die im ganzen Baum KEINEN Produktions-Aufrufer hatte. Der
        # Verifizierer rief nur `evaluate_limitation_policy`, und die liest keine Zeitachse.
        # Gemessen: ein Predicate mit zwei einander widersprechenden `reviewCompleted`-Zeiten ist
        # unter der MITGELIEFERTEN Standard-Policy ok=True und safeForAutomation=True gewesen.
        # Die Behebung von 02.09. trug nur ueber POLICY_NOT_EVALUATED, also nur OHNE Policy —
        # genau der Pfad, den die Policy-Achse abschafft.
        #
        # Zwei Zeitaussagen, die einander widersprechen, sind kein schwacher Beleg, sondern ein
        # kaputter. Das ist eine Eigenschaft des Receipts, nicht der relying party — deshalb
        # eigene Achse `time_consistency_ok`, eigener Code, und `ok` haengt daran.
        _konflikt = [k for k in ("event_time_status", "observation_time_status")
                     if r.get(k) == "CONFLICT"]
        r["time_consistency_ok"] = not _konflikt
        if _konflikt:
            # Der Erzeuger steht DIREKT im append — die Ratsche der codelosen Fehlerstellen liest
            # das Argument des Aufrufs, und ein Name davor zaehlte als Fehler ohne Code.
            r["errors"].append(_shape_err(
                "TIME_CLAIMS_CONFLICT",
                f"{', '.join(_konflikt)} report CONFLICT — two time statements in this receipt "
                f"contradict each other, which is a broken claim, not a weak one; no policy can "
                f"accept it"))
            _codes_sammeln(r["errors"][-1:])
        # DERSELBE Helfer wie in v0.1 — ein Fix, der nur eine Kopie erreicht, ist der
        # Fehlermodus, gegen den dieser Auftrag gebaut ist.
        _zielbindung(r, predicate, statement, expected_subject_digest)

        _dv = predicate.get("declaration")
        dec_v2: dict = _dv if isinstance(_dv, dict) else {}
        # FAIL-CLOSED WIE IM v0.1-PFAD, und der Grund ist gemessen (Tiefen-Gate 5.1.0, 01.09.2026):
        # ist `declaration` KEIN Objekt, faellt `dec_v2` auf `{}`, damit ist `rungs` leer, damit
        # `over` leer, damit `assurance_ok = not [] = True` — die Achse meldet Gruen, obwohl sie
        # nichts geprueft hat. Der v0.1-Pfad hat dafuer seit jeher einen ausdruecklichen Riegel
        # (mit dem Kommentar, warum die Folgebloecke uebersprungen werden muessen); der v0.2-Pfad
        # hatte ihn nicht. Gleiche Eingabe, zwei Antworten.
        #
        # DIE KLASSE, zum dritten Mal in diesem Modul an einem Tag: "ein Fix erreichte nur eine
        # Kopie". Deshalb steht die Bedingung hier WOERTLICH gleich und wird von einem Test
        # gehalten, der BEIDE Pfade gegen dieselbe Eingabe faehrt.
        if not isinstance(_dv, dict):
            r["assurance_ok"] = False
            r["findings_root_ok"] = False
            r["errors"].append(
                "declaration must be an object — findingsRoot and assurance cannot be evaluated, "
                "so both fail closed rather than staying unknown")
        elif isinstance(dec_v2.get("findingsRoot"), str):
            try:
                r["findings_root_ok"] = findings_root(as_list(dec_v2.get("findings"))) == dec_v2["findingsRoot"]
                if not r["findings_root_ok"]:
                    r["errors"].append("findingsRoot does not cover the published findings list")
            except AgentReviewError as exc:
                r["findings_root_ok"] = False
                r["errors"].append(f"findingsRoot not computable: {exc}")
        if isinstance(_dv, dict):
            # NUR wenn die Deklaration ein Objekt ist. Mein erster Entwurf setzte den Riegel oben
            # und liess diesen Block laufen — er ueberschrieb `assurance_ok` zwei Zeilen spaeter
            # wieder auf True. Dieselbe Falle, die der v0.1-Kommentar bereits namentlich nennt:
            # "ein Fix, der danach verworfen wird, sieht im Quelltext richtig aus und wirkt nicht."
            # `as_list`, as in the v0.1 path: `authoring: {"a": []}` raised `TypeError` here on
            # c3bd89a4, and v0.2 and v0.3 answered a signed receipt with `internal_error`.
            rungs = [i.get("assurance")
                     for i in as_list(dec_v2.get("authoring")) + as_list(dec_v2.get("reviewRuns"))
                     if isinstance(i, dict)]
            over = sorted({repr(x) for x in rungs
                           if x is not None and not is_member(x, _ASSURANCE_ALLOWED_V0_1)})
            r["assurance_ok"] = not over
            if over:
                r["errors"].append(f"assurance rung(s) {over} claimed in a Tier 1 receipt")

    _pruefe_sichtbaren_block(r, predicate, observed_body)

    # DIE POLICY ENTSCHEIDET, NICHT DER VERIFIZIERER (Teil A3).
    #
    # Bis hierher stand `policy_decision` fest auf None und `ok` konnte trotzdem True werden. Damit
    # sagte ein gruenes Ergebnis "kryptographisch und strukturell in Ordnung" und wurde als
    # "brauchbar" gelesen — zwei verschiedene Aussagen unter einem Namen. Ohne benannte Policy gibt
    # es keine Freigabe: die relying party hat nichts erklaert, gegen das entschieden werden
    # koennte, und ein Verifizierer, der sich eine ausdenkt, entscheidet an ihrer Stelle.
    #
    # DER DIGEST DER POLICY STEHT IM ERGEBNIS, damit eine spaetere Lesung sagen kann, GEGEN WAS
    # entschieden wurde. Eine Policy ohne benannte Fassung ist keine.
    if policy is not None:
        try:
            # `statement` WIRD IN EINEM try GEBUNDEN und ist auf manchen Pfaden gar nicht da.
            # Die erste Fassung las es hier direkt und riss den Verifizierer mit einem NameError
            # ab — den er selbst korrekt als "Defekt im Verifizierer, kein Urteil ueber das
            # Receipt" meldete. `locals()` statt einer Annahme: die Klasse verschwindet, nicht nur
            # der eine Pfad.
            _st = locals().get("statement")
            _praed = _st.get("predicate") if isinstance(_st, dict) else None
            # A PREDICATE THAT IS NO OBJECT IS NOT AN EMPTY ONE. `_praed or {}` replaced a falsy value
            # only: measured on 8ecb6edf, `predicate: []`, `0` or an absent predicate was held against
            # the policy as `{}`, and `[1]`, `"x"` or `5` reached `evaluate_limitation_policy`, whose
            # refusal named the policy. There is nothing to evaluate; the refusal names the shape, and
            # PREDICATE_NOT_OBJECT from the validator above is the verdict's first reason.
            if not isinstance(_praed, dict):
                _lage = ("absent" if not (isinstance(_st, dict) and "predicate" in _st)
                         else "null" if _praed is None
                         else "an array" if isinstance(_praed, list)
                         else "a string" if isinstance(_praed, str)
                         else "a boolean" if isinstance(_praed, bool) else "a number")
                raise AgentReviewError(
                    f"the predicate is {_lage}, not an object, so there is nothing to hold against the "
                    f"policy")
            # ONE READING OF THE POLICY (deep gate 6.2.0 at 2348f0a7, found by the extended sweep): the plain
            # copy of what it stores, for the limitation rule and the time rule alike. `policy.get("time")`
            # read the caller's dict through its own `get`. A policy that is no JSON object is refused here and
            # lands in the except below as insufficient_evidence (fail-closed).
            _pol = _richtlinie_von(policy)
            if _pol is None:
                raise ValueError("the policy is not a JSON object that can be read by what it stores")
            _pe = evaluate_limitation_policy(_praed, _pol)
            r["policy_decision"] = _pe["decision"]
            r["policy_name"] = _pe.get("policy_name")
            r["policy_digest"] = _pe.get("policy_digest")
            r["policy_reason"] = {k: v for k, v in _pe.items() if k != "decision"}
            # DIE ZEIT-POLICY HAT JETZT EINEN AUFRUFER. Eine Policy-Datei darf unter `time` eine
            # Zeitanforderung fuehren (`{"kind": "freshness" | "ttl" | ...}`); dann wird sie
            # gegen die vier Achsen gehalten, und die strengere Entscheidung gewinnt:
            # reject > insufficient_evidence > accept. Ohne `time` bleibt die Achse ungefahren
            # (`time_policy_decision: None`) — die Standard-Policy fuehrt keine, und das steht
            # im Ergebnis. Ein Mechanismus ohne Aufrufer war die Luecke, nicht die Mechanik.
            _zp = _pol.get("time")
            if _zp is not None:
                _achsen = {k: r.get(k) for k in ("event_time_status", "observation_time_status",
                                                 "signature_time_status", "external_time_status")}
                _ze = evaluate_time_policy(_achsen, _zp)
                r["time_policy_decision"] = _ze["decision"]
                r["policy_reason"]["time"] = _ze
                _rang = {"accept": 0, "insufficient_evidence": 1, "reject": 2}
                if _rang.get(_ze["decision"], 2) > _rang.get(r["policy_decision"], 0):
                    r["policy_decision"] = _ze["decision"]
        except Exception as _pexc:  # noqa: BLE001 — never-raise bleibt die Zusage
            r["policy_decision"] = "insufficient_evidence"
            # FATAL, ALSO AUCH IN reason_codes: die Entscheidung faellt auf insufficient_evidence,
            # `ok` wird False — und ein Code, der `ok` kippt, gehoert in die Liste der Gruende,
            # nicht nur in den Fehlertext (Linse 1 auf PR 185, F3/F7: dieselbe Tabelle).
            r["errors"].append(_shape_err(
                "POLICY_NOT_EVALUABLE", f"policy could not be evaluated: {_pexc}"))
            _codes_sammeln(r["errors"][-1:])
    else:
        r["policy_decision"] = None
        # ADVISORY, NICHT REASON (Linse 1 auf PR 185, F7). Die Doku-Tabelle sagt: `reason_codes`
        # traegt NUR fatale Codes — Gruende, aus denen `ok` False wurde. Ohne Policy bleibt `ok`
        # unberuehrt; der Code beschreibt eine nicht gefahrene Achse, keinen Fehlschlag. Er stand
        # trotzdem in `reason_codes` und oeffnete fuer die LISTE genau die Falle, die der Kommentar
        # unten fuer den SKALAR schliesst. Die Automation blockt weiter (`policy_ok` None).
        adv = list(r.get("advisory_codes") or [])
        if POLICY_NOT_EVALUATED not in adv:
            adv.append(POLICY_NOT_EVALUATED)
        r["advisory_codes"] = adv
        # ANHAENGEN, NICHT ERSETZEN — dieselbe Regel wie in der Weiche, und ich habe sie hier
        # zuerst gebrochen. `reason_code` traegt den Grund des URTEILS; ihn mit
        # POLICY_NOT_EVALUATED zu belegen, weil er an DIESER Stelle noch None ist, verdraengt den
        # echten Grund, der erst weiter unten gesetzt wird. Gemessen an 51 roten Tests.

    r["internal_consistency_ok"] = bool(
        r["crypto_ok"] and r["structure_ok"] and r["predicate_type_ok"]
        and r["subject_binding_ok"] is not False
        and r["findings_root_ok"] is not False
        and r["assurance_ok"] is not False
        and r["body_core_digest_match"] not in ("MISMATCH", "NOT_MEASURABLE")
        and r["disclosure_core_digest_match"] not in ("MISMATCH", "NOT_MEASURABLE"))
    # OHNE POLICY KEIN `ok` (Teil A3). Die drei Bedingungen sind verschiedene Aussagen und werden
    # hier zu einer: der Beleg ist in sich stimmig, er wurde gegen die MITGEBRACHTE Erwartung
    # geprueft, UND eine benannte Policy hat ihn nicht abgelehnt. Faellt die dritte weg, sagt ein
    # gruenes `ok` nur noch "die Bytes stimmen" und wird trotzdem als "brauchbar" gelesen.
    # EINE ABLEHNUNG BLOCKT, EIN NICHT GEFAHRENER LAUF NICHT. Die erste Fassung verlangte
    # `policy_decision == "accept"` und machte damit aus einer NICHT GEFAHRENEN Pruefung ein
    # NICHTBESTEHEN — ein Beleg ohne uebergebene Policy stand auf ok=False bei leerer Fehlerliste.
    # Das Haus fuehrt diese Unterscheidung schon: `test_automation_nie_nachsichtiger_als_ok`
    # zeigt sie in der eigenen Zusicherung ("ein FEHLENDES ok ... ist 'nicht anwendbar', nicht
    # 'nicht bestanden'"), und die Policy-Achse haengt bereits in `automation_summary`. Sie ein
    # zweites Mal an `ok` zu haengen wirft die beiden Aussagen zusammen, die das Haus absichtlich
    # trennt — und genau das wirft der Absatz oben dem ALTEN Verhalten vor.
    #
    # STILL BLEIBT NICHTS: ohne Policy traegt das Ergebnis `policy_decision=None` PLUS den Code
    # POLICY_NOT_EVALUATED, und `safeForAutomation` blockt darauf. Wer handeln will, sieht die
    # fehlende Achse; wer nur die Stimmigkeit wissen will, bekommt keine erfundene Ablehnung.
    # ERLAUBNISLISTE, NICHT BLOCKLISTE — und die Unterscheidung, die hier zaehlt, ist eine
    # ASYMMETRIE, die ich zuerst uebersehen habe (un-Gegenlesung 04.09.2026, REJECT):
    #
    #   None                    der Aufrufer wollte die Pruefung NICHT. Seine Entscheidung, sein
    #                           Risiko, und der Reason Code sagt es. `ok` bleibt unberuehrt.
    #   "accept"                gefragt und erfuellt.
    #   "insufficient_evidence" gefragt und NICHT erfuellt. Das ist ein negatives Ergebnis ueber
    #                           DIESEN Beleg, kein "nicht anwendbar" — und ausnutzbar: wer einen
    #                           Beleg absichtlich so unvollstaendig baut, dass die Policy nicht
    #                           entscheiden kann, bekaeme sonst ok=True als Freigabe geschenkt.
    #   "reject"                gefragt und abgelehnt.
    #
    # Die Vorgaengerfassung schrieb `!= "reject"`. Das ist eine BLOCKLISTE: ein kuenftiger fuenfter
    # Wert (etwa "escalate") kaeme still als ok=True durch, ohne dass jemand diese Zeile ansieht.
    # Eine Erlaubnisliste zwingt die Entscheidung an die Stelle, an der der Wert eingefuehrt wird.
    r["ok"] = bool(r["internal_consistency_ok"] and r["subject_expectation"] == "checked"
                   and r.get("policy_decision") in ("accept", None)
                   and r.get("time_consistency_ok") is not False)
    if r["internal_consistency_ok"] and r["subject_expectation"] != "checked":
        r["errors"].append("ok=False because no expected subject digest was supplied")

    from .automation_verdict import automation_summary  # noqa: PLC0415
    # v0.2 FUEHRT eine Policy-Achse, also darf der Aufruf nicht "es gibt hier keine" sagen.
    #
    # `automation_summary` schreibt seinen Vertrag aus: `policy=None` heisst "this predicate type
    # carries no policy/authorization layer at all". Fuer v0.1 stimmt das. Fuer v0.2 NICHT — dessen
    # Ergebnis fuehrt `policy_decision`. GEMESSEN von einer adversarialen Linse am 02.09.2026:
    # `POLICY_NOT_EVALUATED` war fuer v0.2 strukturell unerreichbar, und `safeForAutomation` blieb
    # `True` selbst bei `event_time_status=CONFLICT` — den dasselbe Modul "a broken claim, not a
    # weak one" nennt und den `evaluate_time_policy` IMMER ablehnt.
    #
    # UND WARUM ES KEIN PFADVERGLEICH FAND: beide Verifier uebergaben DIESELBE Zeile. Ein
    # Vergleich v0.1 gegen v0.2 findet Gleichheit und meldet gruen. Eine Paritaetspruefung faengt
    # nur ASYMMETRISCHE Fehler; der geteilte Code ist der wahrscheinlichste Ort eines gemeinsamen
    # Irrtums.
    #
    # DIE FOLGE IST ABSICHTLICH STRENG: ohne uebergebene Policy bleibt `policy_decision` None, der
    # Blocker `POLICY_NOT_EVALUATED` greift, und `safeForAutomation` ist False. Ein Receipt, dessen
    # Policy nie ausgewertet wurde, IST nicht automatisierbar-sicher. Zulaessig ist das, weil v0.2
    # unveroeffentlicht ist: 0 Vorkommen im Tag v5.0.0, kein Aussteller, keine Receipts im Repo.
    # EIN BOOLEAN, KEIN STRING — und die Vorgaengerfassung haengte hier das Enum ein.
    # `automation_summary` prueft `policy_val is not True` (automation_verdict.py:121); ein String
    # ist NIE `is True`, also feuerte `POLICY_FAILED` bei JEDER ausgewerteten Policy — auch bei
    # voller Zustimmung. GEMESSEN 04.09.2026: `policy_decision="accept"` und trotzdem
    # `safeForAutomation=False, blockers=["POLICY_FAILED"]`. Die Achse blockte damit nicht
    # streng, sie unterschied GAR NICHTS, und der genannte Grund war schlicht falsch.
    # Der Fehler ist aelter als diese Runde (eingefuehrt in cece0cc), wurde aber erst folgenreich,
    # als die Policy-Achse ueberhaupt etwas zu sagen bekam. None bleibt None, damit
    # POLICY_NOT_EVALUATED weiter greift — "nicht gefragt" ist nicht "durchgefallen".
    _pd = r.get("policy_decision")
    r["policy_ok"] = None if _pd is None else (_pd == "accept")
    # `time_consistency_ok` steht NICHT unter den Referenzen, und das ist die zweite Fassung. Die
    # erste trug es dort ein, damit ein CONFLICT die Automation blockt — und fiel an zwei Riegeln:
    # ein referenziertes Feld muss im byte-gepinnten `_empty_result` stehen (sonst blockt es in
    # v0.1 still nie), und das Skelett darf sich nicht aendern. Beides braucht es nicht:
    # `automation_summary` blockt seit dem 02.09. mit RECEIPT_NOT_OK, sobald `ok` nicht True ist,
    # und `ok` haengt oben an `time_consistency_ok`. Die Flaeche ist damit nie nachsichtiger als
    # das Urteil, ohne dass die v0.1-Form angefasst wird.
    r["automation"] = automation_summary(r, required_checks={
        "crypto": "crypto_ok", "structure": "structure_ok", "policy": "policy_ok",
        "references": ["internal_subject_consistency_ok", "subject_binding_ok", "findings_root_ok", "assurance_ok"],
    })
    return r


# ── die Weiche: beide Fassungen lesen, alles andere ablehnen (Teil A2) ─────────────────────────

#: Ein v0.1-Receipt bleibt lesbar, und das Ergebnis SAGT, dass es die Altfassung ist. Ohne diesen
#: Code muesste ein Leser den predicateType selbst auswerten, um zu wissen, unter welchen Regeln
#: das `ok` zustande kam — und genau das ist die Arbeit, die ein Verifizierer abnehmen soll.
AGENT_REVIEW_LEGACY_V01 = "AGENT_REVIEW_LEGACY_V01"


@_ein_stand
def verify_agent_review_any(envelope: dict, public_key: bytes, **kw) -> dict:
    """Alle drei Fassungen lesen, alles andere ablehnen — und NIE werfen.

    WARUM DIE KENNZEICHNUNG HIER SITZT UND NICHT IM v0.1-VERIFIZIERER. Teil A2 verlangt zweierlei,
    das sich zu widersprechen scheint: `verify_agent_review` soll fuer v0.1 BYTE-IDENTISCH zum
    Stand 5.1.0 bleiben, UND ein v0.1-Ergebnis soll die Altfassung ausweisen. Beides zugleich geht
    nur, wenn die Kennzeichnung ausserhalb der byte-gepinnten Funktion entsteht. Der Preis ist
    ehrlich benannt: wer `verify_agent_review` DIREKT ruft, bekommt die Kennzeichnung nicht — sie
    gehoert der Weiche, und ein Aufrufer, der die Fassung nicht wissen will, hat sie schon gewaehlt.

    `ok` BLEIBT, WAS ES FUER v0.1 WAR. Die Weiche fuegt Felder hinzu und entfernt keines; sie
    urteilt nicht neu. Ein Dispatcher, der das Urteil seiner Fassung nachbessert, waere ein
    zweiter Verifizierer mit demselben Namen.
    """
    import inspect as _insp  # noqa: PLC0415
    from . import dsse  # noqa: PLC0415
    from ._strict_json import loads_strict  # noqa: PLC0415
    # ARGUMENTE JE FASSUNG (Linse 1 auf PR 185, F2). `**kw` lief ungefiltert in beide Zweige;
    # `policy=` ist v0.2-only, und welcher Zweig laeuft, entscheidet der predicateType IM
    # UMSCHLAG — also der Absender. Derselbe Aufruf war fuer v0.2 ein Urteil und fuer v0.1 ein
    # roher TypeError. Ein Argument, das KEINE Fassung kennt, ist ein Fehler des Aufrufers und
    # wird VOR dem Lesen des Umschlags gemeldet, fuer beide Fassungen gleich; ein Argument, das
    # nur die andere Fassung kennt, wird weggelassen und im Ergebnis GENANNT.
    _p03 = set(_insp.signature(verify_agent_review_v03).parameters) - {"envelope", "public_key"}
    _p02 = set(_insp.signature(verify_agent_review_v02).parameters) - {"envelope", "public_key"}
    _p01 = set(_insp.signature(verify_agent_review).parameters) - {"envelope", "public_key"}
    _fremd = sorted(set(kw) - _p03 - _p02 - _p01)
    if _fremd:
        raise TypeError(f"verify_agent_review_any() got unexpected keyword argument(s) {_fremd} — "
                        f"unknown to every predicate version")

    def _nur(erlaubt: set) -> tuple[dict, list]:
        return ({k: v for k, v in kw.items() if k in erlaubt},
                sorted(k for k in kw if k not in erlaubt))

    def _vermerke_weggelassen(r: dict, weg: list) -> None:
        if not weg:
            return
        r.setdefault("warnings", []).append(
            f"argument(s) {weg} do not apply to this predicate version and were not evaluated")
        adv = list(r.get("advisory_codes") or [])
        if "ARGUMENT_NOT_APPLICABLE_TO_VERSION" not in adv:
            adv.append("ARGUMENT_NOT_APPLICABLE_TO_VERSION")
        if "policy" in weg:
            r["policy_decision"] = None
            if POLICY_NOT_EVALUATED not in adv:
                adv.append(POLICY_NOT_EVALUATED)
        r["advisory_codes"] = adv

    try:
        # DERSELBE DEKODER WIE DSSE (F6). Die DSSE-Spezifikation verlangt, dass ein Verifizierer
        # beide base64-Alphabete annimmt, und `dsse.verify_envelope` tut das. Die erste Fassung
        # dieser Weiche dekodierte nur das Standard-Alphabet: ein kryptografisch gueltiger
        # url-safe Umschlag war direkt ok=True und ueber die Weiche ENVELOPE_UNREADABLE — eine
        # zweite Wahrheit ueber dieselben Bytes. Und derselbe strikte JSON-Leser wie im Inneren.
        #
        # ONE READING (round 11, class A): the switch reads the envelope once into its plain copy
        # (`dsse._read_once`) and hands THAT copy to the verifier it chooses. At fa555f13 it read
        # `payload` for the type and handed the caller's envelope on, whose verifier read it twice
        # more; a dict subclass answering the third read with another statement got ok=True.
        envelope = dsse._read_once(envelope)
        payload = loads_strict(dsse.load_payload(envelope).decode("utf-8"))
        typ = payload.get("predicateType")
    except Exception:  # noqa: BLE001 — never-raise ist die Zusage dieser Flaeche
        r = _empty_result()
        r["ok"] = False
        r["reason_code"] = "AGENT_REVIEW_ENVELOPE_UNREADABLE"
        r["reason_codes"] = ["AGENT_REVIEW_ENVELOPE_UNREADABLE"]
        r["predicateVersionStatus"] = "unknown"
        return r
    if typ == AGENT_REVIEW_PREDICATE_TYPE_V03:
        # v0.3 AND v0.2 ARE BOTH `current` (6.1.0): v0.3 adds an optional field and does not
        # deprecate v0.2; a producer that needs 6.0.0 readers keeps issuing v0.2.
        kw03, weg = _nur(_p03)
        r = verify_agent_review_v03(envelope, public_key, **kw03)
        r["predicateVersionStatus"] = "current"
        _vermerke_weggelassen(r, weg)
        return r
    if typ == AGENT_REVIEW_PREDICATE_TYPE_V02:
        kw02, weg = _nur(_p02)
        r = verify_agent_review_v02(envelope, public_key, **kw02)
        r["predicateVersionStatus"] = "current"
        _vermerke_weggelassen(r, weg)
        return r
    if typ == AGENT_REVIEW_PREDICATE_TYPE:
        kw01, weg = _nur(_p01)
        r = verify_agent_review(envelope, public_key, **kw01)
        r["predicateVersionStatus"] = "legacy"
        # HINWEIS, NICHT GRUND (F7): die Altfassung ist kein Fehlschlag, und `reason_codes`
        # traegt laut Doku-Tabelle nur fatale Codes. Der Ausweis steht in `advisory_codes`;
        # `ok` und `reason_code` bleiben, was der byte-gepinnte v0.1-Verifizierer sagt.
        adv = list(r.get("advisory_codes") or [])
        if AGENT_REVIEW_LEGACY_V01 not in adv:
            adv.append(AGENT_REVIEW_LEGACY_V01)
        r["advisory_codes"] = adv
        _vermerke_weggelassen(r, weg)
        return r
    r = _empty_result()
    r["ok"] = False
    r["predicate_type_ok"] = False
    r["reason_code"] = "AGENT_REVIEW_PREDICATE_TYPE_UNKNOWN"
    r["reason_codes"] = ["AGENT_REVIEW_PREDICATE_TYPE_UNKNOWN"]
    r["predicateVersionStatus"] = "unknown"
    r["errors"] = [f"unknown predicateType: {typ!r}"]
    return r


# ── die benannte Policy (Teil A3) ──────────────────────────────────────────────────────────────

#: EINE POLICY IST EINE DATEI, KEIN CODE.
#:
#: Was im Verifizierer steht, ist keine Policy einer relying party, sondern eine Annahme des
#: Verifizierers ueber sie. Als Datei laesst sie sich zitieren, ihr Digest nennen und ersetzen,
#: ohne den Verifizierer anzufassen — und eine spaetere Lesung kann sagen, GEGEN WAS entschieden
#: wurde. Deshalb steht der Digest im Ergebnis.
STANDARD_POLICY_NAME = "agent-review/default"
POLICY_NOT_EVALUATED = "POLICY_NOT_EVALUATED"


@_ein_stand
def standard_policy_path() -> Path:
    """Die Standard-Policy liegt IM PAKET, nicht im Repo-Baum.

    GEMESSEN am 04.09.2026 vom Tor `published-artifact-gate` (hermetic-cleanroom, PR 185): die erste
    Fassung rechnete `Path(__file__).resolve().parents[2] / "conformance" / …` — im Checkout ist das
    die Repo-Wurzel, im installierten Paket ist es `…/lib/python3.12/`, und dort gibt es keinen
    Ordner `conformance`. Jeder Aufruf von `load_policy()` aus dem veroeffentlichten Paket fiel mit
    `policy not readable`. Der Verifizierer haette die Policy-Achse nur im Checkout gehabt, und
    genau das Paket, das ein Fremder installiert, waere die Ausnahme gewesen.

    Deshalb dasselbe Muster wie `policy_profiles.profile_path`: `importlib.resources` unter dem
    Paketordner `policies/` (package-data `policies/*.json`). Die Kopie unter
    `conformance/agent_review/policies/default_v1.json` bleibt fuer die Leser des Korpus und ist
    byte-gleich — ein Test haelt das fest, damit es EINE Policy mit EINEM Digest bleibt.
    """
    import importlib.resources  # noqa: PLC0415
    ref = importlib.resources.files("proofbundle") / "policies" / "agent-review-default-v1.json"
    # as_file() waere fuer eine gezippte Installation noetig; policies/*.json liegen in jeder
    # unterstuetzten Installationsform als echte Dateien (dieselbe Annahme wie profile_path).
    return Path(str(ref))


@_ein_stand(aussen={"pfad": "pfad"})
def load_policy(pfad=None) -> dict:
    """Die Policy LESEN, mit ihrem Digest. Ein Leser ohne Digest kann spaeter nicht sagen, welche
    Fassung entschieden hat — und eine Policy, deren Fassung offen ist, ist keine."""
    import hashlib as _h  # noqa: PLC0415
    from pathlib import Path as _P  # noqa: PLC0415
    from ._strict_json import loads_strict  # noqa: PLC0415
    from .errors import ProofBundleError  # noqa: PLC0415
    # Eine oeffentliche Flaeche darf keine ROHE Ausnahme durchlassen — das ist eine Eigenschaft des
    # Projekts (tests/test_never_raise_surface_family_property.py), nicht Geschmack: wer einen
    # rohen TypeError faengt, faengt auch den aus einer ganz anderen Zeile mit. `_P(5)` wirft
    # TypeError, `_P(b"x")` einen anderen — beide werden hier zu EINER benannten Klasse.
    if pfad is None:
        p = standard_policy_path()
    else:
        try:
            p = _P(pfad)
        except TypeError as e:
            raise AgentReviewError(f"policy path must be a path-like object, not {type(pfad).__name__}") from e
    try:
        roh = p.read_bytes()
    except OSError as e:
        raise AgentReviewError(f"policy not readable: {p}: {e}") from e
    # A key written twice has no one value: a last-wins reader would take `"blocking": []` after
    # `"blocking": [...]` and lift the blocking list, while a first-wins reader would block. The digest
    # binds the bytes, not one reading of them, so a policy with a duplicate key is refused.
    # STRICT READER (OQ-21), as the trust policy is read: the same holds for NaN, Infinity, 1e400, an integer
    # outside +-(2**53 - 1), nesting past the depth bound, more members than the node budget and a lone
    # surrogate, which the duplicate-key rule alone let through. Its refusals (BundleFormatError and the
    # sibling BudgetExceeded) are both ProofBundleError.
    try:
        d = loads_strict(roh)
    except ProofBundleError as e:
        raise AgentReviewError(f"policy refused by the strict JSON reader: {p}: {e}") from e
    except (UnicodeDecodeError, ValueError) as e:
        raise AgentReviewError(f"policy is not valid UTF-8 JSON: {p}: {e}") from e
    if not isinstance(d, dict):
        raise AgentReviewError(f"policy must be a JSON object, got {type(d).__name__}: {p}")
    _pruefe_policy_form(d, quelle=str(p))
    d["_digest"] = "sha256:" + _h.sha256(roh).hexdigest()
    d["_path"] = str(p)
    return d


_POLICY_LISTENFELDER = ("blocking", "never_blocking")


def _pruefe_policy_form(policy: dict, *, quelle: str | None = None) -> None:
    """Die Form einer Policy pruefen — bevor irgendetwas aus ihr entscheidet.

    GEMESSEN von Linse 1 auf PR 185 (05.09.2026): `blocking: "COVERAGE_PARTIAL"` (Zeichenkette
    statt Liste) ergab `set()` ueber die ZEICHEN, `blocking_hit=[]`, decision=accept, ok=True,
    safeForAutomation=True — und errors, warnings, reason_codes ALLE leer. Und
    `require_coverage_status: "XPARTIALX"` machte aus dem Mengentest einen Teilstring-Test:
    accept, wo die Liste `["COMPLETE"]` korrekt insufficient_evidence sagt. Ein Tippfehler in der
    Datei schaltete das Tor lautlos ab. `load_policy` prueft die Datei beim Lesen, und weil eine
    Policy auch als dict UEBERGEBEN werden kann, prueft `evaluate_limitation_policy` noch einmal —
    dieselbe Funktion, nicht eine zweite Regel.

    Unbekannte Codes in den Listen sind ebenfalls ein Fehler: ein Code, den kein Predicate je
    traegt, sperrt nie, und das saehe aus wie eine Entscheidung. Unbekannte SCHLUESSEL bleiben
    erlaubt — eine Policy darf Begruendungen und Messungen neben ihren Regeln fuehren.
    """
    wo = f" ({quelle})" if quelle else ""
    for feld in _POLICY_LISTENFELDER:
        if feld not in policy or policy[feld] is None:
            continue
        v = policy[feld]
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            raise AgentReviewError(f"policy{wo}: {feld} must be a list of code strings, not "
                                   f"{type(v).__name__} — a string would be read as a set of "
                                   f"characters and match nothing")
        fremd = sorted(x for x in v if not is_member(x, LIMITATION_CODES))
        if fremd:
            raise AgentReviewError(f"policy{wo}: {feld} names unknown code(s) {fremd} — allowed: "
                                   f"{sorted(LIMITATION_CODES)}")
        if len(set(v)) != len(v):
            raise AgentReviewError(f"policy{wo}: {feld} contains duplicates")
    req = policy.get("require_coverage_status")
    if req is not None:
        if not isinstance(req, list) or not all(isinstance(x, str) for x in req):
            raise AgentReviewError(f"policy{wo}: require_coverage_status must be a list of status "
                                   f"strings or null, not {type(req).__name__} — a string would "
                                   f"turn the membership test into a substring test")
        fremd = sorted(x for x in req if not is_member(x, _COVERAGE_STATUS))
        if fremd:
            raise AgentReviewError(f"policy{wo}: require_coverage_status names unknown status(es) "
                                   f"{fremd} — allowed: {sorted(_COVERAGE_STATUS)}")
    zeit = policy.get("time")
    if zeit is not None:
        art = zeit.get("kind") if isinstance(zeit, dict) else None
        if not isinstance(art, str) or not is_member(art, _POLICY_ACHSE):
            raise AgentReviewError(f"policy{wo}: time must be an object with kind in "
                                   f"{sorted(_POLICY_ACHSE)}, got {render_safe(zeit)}")
    name = policy.get("name")
    if name is not None and not isinstance(name, str):
        raise AgentReviewError(f"policy{wo}: name must be a string, not {type(name).__name__}")


@_ein_stand
def evaluate_limitation_policy(predicate: dict, policy: dict) -> dict:
    """Die abgeleiteten Einschraenkungscodes gegen die Policy halten.

    ABGELEITET, NICHT GELESEN: `derive_limitation_codes` erzeugt sie aus dem Predicate. Die im
    Predicate STEHENDEN Codes waeren eine Selbstauskunft des Ausstellers — sie hier zu benutzen
    hiesse, den Geprueften nach seinem Urteil zu fragen.
    """
    # DIESELBE Eigenschaft wie in `load_policy`: keine rohe Ausnahme ueber eine oeffentliche
    # Flaeche. Gefunden NICHT vom Riegel — der prueft nur einstellige Flaechen —, sondern vom
    # Klassen-Blick nach dem Fund an `load_policy`. Ein Nachbar derselben Klasse, anderer Ort.
    if not isinstance(predicate, dict):
        raise AgentReviewError(f"predicate must be a dict, not {type(predicate).__name__}")
    if not isinstance(policy, dict):
        raise AgentReviewError(f"policy must be a dict, not {type(policy).__name__}")
    # Both read once, into the plain copies of what they store (round 12); a value that is no JSON
    # value is this surface's AgentReviewError.
    predicate = _eine_kopie(predicate, AgentReviewError, "agent-review predicate")
    policy = _eine_kopie(policy, AgentReviewError, "limitation policy")
    _pruefe_policy_form(policy, quelle=policy.get("_path") if isinstance(policy.get("_path"), str) else None)
    codes = set(derive_limitation_codes(predicate))
    nie = set(policy.get("never_blocking") or [])
    sperrend = set(policy.get("blocking") or []) - nie
    getroffen = sorted(codes & sperrend)
    cov = predicate.get("coverage") if isinstance(predicate, dict) else None
    cov_status = (cov or {}).get("status") if isinstance(cov, dict) else None
    erlaubt = policy.get("require_coverage_status")
    grund = {"limitation_codes": sorted(codes), "blocking_hit": getroffen,
             "coverage_status": cov_status,
             "policy_name": policy.get("name"), "policy_digest": policy.get("_digest")}
    if getroffen:
        return {"decision": "reject", **grund}
    if erlaubt is not None and cov_status not in erlaubt:
        # NICHT "reject". Eine fehlende Abdeckungsangabe ist kein Nachweis eines Mangels, sondern
        # das Fehlen eines Nachweises — die dritte Antwort gibt es genau dafuer.
        return {"decision": "insufficient_evidence", **grund}
    return {"decision": "accept", **grund}
