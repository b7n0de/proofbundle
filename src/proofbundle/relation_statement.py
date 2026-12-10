"""Standalone lineage profile ``relation-statement/v0.1`` — EXPERIMENTAL (3.6.0).

A relation-statement is an INDEPENDENT, DSSE-signed statement ABOUT a target receipt: a
retroactive retraction / supersession / amendment that carries EXACTLY ONE typed relationship
edge and NO outcome/decision payload of its own — the statement IS the relation. It never
touches the target's bytes (append-only status precedent: W3C Bitstring Status List v1.0,
CT/OCSP revocation, SCITT protected-object-binding).

Honesty boundary (verbatim, enforced by claims-hygiene): a relation statement proves the
ISSUER DECLARED the relation over exact bytes; it does NOT retract the target's cryptographic
validity, and whether the issuer MAY declare it is a relying-party policy decision. The target
receipt stays valid for its bytes forever — a ``retracts`` statement sets a visible state
BESIDE it, it never invalidates crypto (lattice monotonicity: ``lineage``/policy never feed
``cryptoValid``).

Reuse, not re-implementation (SPEC §8.1): the edge is validated by
:func:`relation.validate_relationships`, resolved by :func:`relation.verify_relationship_edges`,
and gated by :func:`relation.evaluate_relations_policy` — the SAME functions the decision and
outcome paths call, and the SAME functions the independent Rust verifier mirrors. Only the
standalone predicate shape and the ``reject_retracted``/``reject_superseded`` self-assertion gate
live here.
"""
from __future__ import annotations

import hashlib
from typing import Any

from .canonical import (_FEHLT, _abschnitt_von, _bytes_von, _ein_stand, _eine_kopie, _pruefkopie,
                        _richtlinie_von)
from .errors import ProofBundleError
from ._membership import is_member
from ._schema_shapes import SEMVER_0_1_X as _SEMVER_0_1_X   # 0.1.x as ECMA-262 reads it, one definition

RELATION_STATEMENT_PREDICATE_TYPE = "https://b7n0de.com/proofbundle/predicates/relation-statement/v0.1"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
INTOTO_STATEMENT_PAYLOAD_TYPE = "application/vnd.in-toto+json"

_REQUIRED = ("schemaVersion", "statementId", "relationships")
_ALLOWED_TOP = set(_REQUIRED)


def _as_dict(v):
    """adversarial re-audit r5/r6 class-fix: Config-Sub-Feld als dict, sonst {} (das ``_as_dict(x.get(k))``-Idiom ersetzte nur FALSY)."""
    return v if isinstance(v, dict) else {}


def _as_list(v):
    return v if isinstance(v, (list, tuple)) else []


class RelationStatementError(ProofBundleError):
    """A relation-statement/v0.1 predicate is malformed (fail-closed)."""


@_ein_stand
def validate_relation_statement_predicate(predicate: Any) -> list[str]:
    """Return a list of fail-closed errors (empty == valid). RETURNS, never raises — do NOT wrap
    in try/except (a caller that treats "no exception" as valid would report a malformed predicate
    as valid). Fail-closed: an unknown top-level field, a bad schemaVersion, an empty statementId,
    or anything other than EXACTLY ONE well-formed edge is an error."""
    from .relation import validate_relationships  # noqa: PLC0415

    try:
        predicate = _pruefkopie(predicate)   # one reading, by what it stores (round 12)
    except ValueError as exc:
        return [f"predicate is not a JSON value: {exc}"]
    errors: list[str] = []
    if not isinstance(predicate, dict):
        return ["predicate must be a JSON object"]

    for k in predicate:
        if not is_member(k, _ALLOWED_TOP):
            errors.append(f"unknown field {k!r} (additionalProperties:false)")
    for req in _REQUIRED:
        if req not in predicate:
            errors.append(f"missing required field {req!r}")

    sv = predicate.get("schemaVersion")
    if "schemaVersion" in predicate and not (isinstance(sv, str) and _SEMVER_0_1_X.match(sv)):
        errors.append("schemaVersion must match 0.1.x")

    sid = predicate.get("statementId")
    if "statementId" in predicate and not (isinstance(sid, str) and sid):
        errors.append("statementId must be a non-empty string")

    rels = predicate.get("relationships")
    if "relationships" in predicate:
        # A relation-statement carries EXACTLY ONE edge — it IS a single typed assertion over one
        # target (SPEC §2 WP-A1). The edge itself reuses the in-receipt edge schema verbatim.
        errors.extend(validate_relationships(rels))
        if isinstance(rels, list) and len(rels) != 1:
            errors.append(
                f"a relation-statement must carry EXACTLY ONE relationship edge, got {len(rels)}")
    return errors


@_ein_stand
def require_valid_relation_statement_predicate(predicate: Any) -> None:
    """Raise :class:`RelationStatementError` if the predicate is invalid; return None if valid."""
    errs = validate_relation_statement_predicate(predicate)
    if errs:
        raise RelationStatementError("invalid relation-statement predicate: " + "; ".join(errs))


# ── Emit (DSSE in-toto Statement) ──────────────────────────────────────────────
def _rfc8785_bytes(obj: Any) -> bytes:
    from . import canonical  # noqa: PLC0415
    try:
        return canonical.canonicalize_statement(obj)
    except canonical.CanonicalizerUnavailable as exc:
        raise RelationStatementError(
            "relation statements need the RFC 8785 (JCS) canonicalizer — install proofbundle[eval]") from exc
    except canonical.NOT_CANONICALIZABLE as exc:
        # Everything the shared path refuses, the canonicalizer's own refusal and the structural
        # budget's before it, leaves as this module's typed error (canonical.NOT_CANONICALIZABLE); the
        # verify path already reads it as a verdict.
        raise RelationStatementError(
            f"a relation statement value is not RFC 8785 (JCS) canonicalizable: {exc}") from exc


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
    return plain_json(predicate, what="the relation-statement predicate",
                      error=lambda m: RelationStatementError(f"invalid relation-statement predicate: {m}"))


@_ein_stand
def build_relation_statement(predicate: dict, *, subject_name: str | None = None,
                             subject_sha256: str | None = None) -> dict:
    """Build a STANDARD in-toto Statement v1 whose predicate is the relation-statement. The subject
    is by DEFAULT a commitment to the predicate (sha256 over its RFC-8785 canonical form). A
    caller-supplied override is self-attested and NOT cross-checked (No-Overclaim)."""
    predicate = _predicate_once(predicate)  # lens run 8, finding B: one read, checked and signed
    predicate = _eine_kopie(predicate, RelationStatementError, "relation-statement predicate")   # one reading (round 12)
    errs = validate_relation_statement_predicate(predicate)
    if errs:
        raise RelationStatementError("invalid relation-statement predicate: " + "; ".join(errs))
    name = subject_name or f"relation-statement:{predicate.get('statementId', '')}"
    sha = subject_sha256 or hashlib.sha256(_rfc8785_bytes(predicate)).hexdigest()
    from ._statement_payload import refuse_an_unwritable_subject  # noqa: PLC0415
    return refuse_an_unwritable_subject({
        "_type": STATEMENT_TYPE,
        "subject": [{"name": name, "digest": {"sha256": sha}}],
        "predicateType": RELATION_STATEMENT_PREDICATE_TYPE,
        "predicate": predicate,
    }, RelationStatementError)


@_ein_stand(aussen={"signer": "signierer"})
def emit_relation_statement(predicate: dict, signer, *, subject_name: str | None = None,
                            subject_sha256: str | None = None, keyid: str | None = None) -> dict:
    """Sign a relation-statement as a DSSE-signed in-toto Statement. Emission is RFC-8785 canonical.
    Fail-closed: an invalid predicate raises before signing."""
    from . import dsse  # noqa: PLC0415
    predicate = _predicate_once(predicate)  # lens run 8, finding B: one read, checked and signed
    predicate = _eine_kopie(predicate, RelationStatementError, "relation-statement predicate")   # one reading (round 12)
    errs = validate_relation_statement_predicate(predicate)
    if errs:
        raise RelationStatementError("invalid relation-statement predicate: " + "; ".join(errs))
    statement = build_relation_statement(predicate, subject_name=subject_name,
                                         subject_sha256=subject_sha256)
    body = _rfc8785_bytes(statement)
    return dsse.sign_envelope(body, signer, payload_type=INTOTO_STATEMENT_PAYLOAD_TYPE, keyid=keyid)


# ── Verify (pure, offline, fail-closed) ────────────────────────────────────────
# Stable standalone policy code, exit-3 class (mirrors relation.CODE_LINEAGE_REQUIREMENT_FAILED —
# the same code the decision/outcome paths use, so a relying party sees one vocabulary).
_SELF_ASSERTED_RETRACTORS = frozenset({"retracts"})


def _empty_result() -> dict:
    return {
        "ok": None, "crypto_ok": None, "structure_ok": None, "predicate_type_ok": None,
        "subject_binding": None, "subject_derived_ok": None,
        "lineage": None, "lineage_ok": None,
        "policy_ok": None, "relations_policy_failed": None,
        "relations_policy_codes": None, "warnings": [], "errors": [],
    }


def _finalize_failclosed(r: dict) -> dict:
    """RE-GATE never-raise (REGATE-BUDGET-01 / RE-TCE-01): a crypto/budget/parse failure over untrusted
    input yields ok=False — a fail-closed verdict dict, never a raw exception out of this dict-returning
    verify surface (mirrors decision/outcome). relation-statement carries no separate automation field."""
    r["ok"] = False
    return r


@_ein_stand
def verify_relation_statement(envelope: dict, public_key: bytes, *, strict: bool = False,
                              require_derived_subject: bool = False,
                              related: dict | None = None, policy: dict | None = None) -> dict:
    """Verify a DSSE-signed relation-statement. Crypto FIRST, then structure over the EXACT signed
    bytes, then the (pure, offline) lineage + relations-policy evaluation — reusing the shared
    relation engine, never re-implementing it.

    Fail-closed. Never raises on a malformed relations block (a fail-closed RESULT instead). A
    duplicate-JSON-key / non-JSON payload raises :class:`BundleFormatError` exactly like the other
    verify paths. Read ``ok`` (or ``crypto_ok``) — never an individual ``*_ok`` alone; on a forged
    envelope every trust-derived field stays None.

    Lattice monotonicity (INVARIANT): neither ``lineage`` nor the relations policy ever raises
    ``crypto_ok``. A ``retracts`` statement over a VERIFIED target does NOT make the target
    crypto-invalid — it is a visible declared state; ``reject_retracted``/``reject_superseded``
    turn a relying party's continued automated use of the target into an exit-3 policy block, never
    a crypto kill.
    """
    from . import anchors as _anchors  # noqa: PLC0415
    from . import dsse  # noqa: PLC0415
    from ._statement_payload import load_statement_strict  # noqa: PLC0415
    from .relation import (  # noqa: PLC0415
        CODE_LINEAGE_REQUIREMENT_FAILED,
        LINEAGE_FAIL,
        LINEAGE_VERIFIED,
        SUCCESSOR_RELATIONS,
        _abschnitt_urteil,
        _kanten_urteil,
        _related_lesen,
        _stamp_lineage_origin,
    )
    r = _empty_result()
    # A `related` that is neither None nor a dict is handed on as it is: the shared engine refuses it
    # (`relation._related_abgelehnt`, deep gate at 7409b123, L4-620b-01). It was replaced by None here, so a
    # Mapping that is no dict holding a verified retraction read as nothing attached.
    # ONE READING OF THE KEY AND THE POLICY (deep gate 6.2.0 at 2348f0a7, L4-620-01), as in
    # decision.verify_decision_receipt: the policy was read through its own `get` and `__getitem__` at the
    # relations gate and the self-assertion gate, and a dict subclass hid a verified retraction.
    schluessel = _bytes_von(public_key)
    if schluessel is None:
        schluessel = public_key
    richtlinie = _richtlinie_von(policy)

    try:
        # RE-GATE never-raise (REGATE-BUDGET-01 / RE-TCE-01): crypto verify + body load + input_bytes budget
        # + strict parse inside the never-raise try; the except catches ProofBundleError so an oversized/wide/
        # malformed untrusted envelope yields a fail-closed verdict, never a raw uncaught BudgetExceeded (a
        # ProofBundleError sibling of BundleFormatError the old narrow except let escape) out of this
        # dict-returning verify surface (mirrors decision/outcome).
        # ONE READING (round 11, class A, owner decision option A): `body` is the payload the signature was
        # checked over, read once from the plain copy of the envelope (`dsse._verify_and_load`). At fa555f13
        # verify_envelope and load_payload read the caller's envelope twice, and a dict subclass answering
        # the second read with another statement got ok=True for a statement the key never signed.
        crypto_ok, body = dsse._verify_and_load(envelope, schluessel,
                                                payload_type=INTOTO_STATEMENT_PAYLOAD_TYPE)
        r["crypto_ok"] = bool(crypto_ok)
        if not r["crypto_ok"]:
            # A sentence says a signature was checked only where one was (deep gate E for 7.0.0, L6-02).
            r["errors"].append(dsse._unverified_sentence(envelope, INTOTO_STATEMENT_PAYLOAD_TYPE))
        # L4-01 (deep gate 2026-09-05): the ONE payload oracle shared with the --with-related resolver, so
        # "well-formed standalone" and "well-formed as an attached target" can never mean two things.
        # (input_bytes budget + strict parse + object check; canonicality is judged below, as before.)
        statement = load_statement_strict(body)
    except (ProofBundleError, ValueError, UnicodeDecodeError) as exc:
        r["structure_ok"] = False
        r["errors"].append(f"DSSE payload is not a well-formed in-toto Statement: {exc}")
        return _finalize_failclosed(r)

    ptype = statement.get("predicateType") if isinstance(statement, dict) else None
    r["predicate_type_ok"] = ptype == RELATION_STATEMENT_PREDICATE_TYPE
    if not r["predicate_type_ok"]:
        r["errors"].append(
            f"predicateType is {ptype!r}, expected relation-statement/v0.1 (confusion attack?)")

    predicate = statement.get("predicate") if isinstance(statement, dict) else None
    struct_errs = validate_relation_statement_predicate(predicate)
    r["errors"].extend(struct_errs)

    canonical_ok = None
    if _rfc8785_available():
        try:
            canonical_ok = _rfc8785_bytes(statement) == body
        except Exception:  # noqa: BLE001
            canonical_ok = False
        if canonical_ok is False:
            r["errors"].append("payload is not RFC-8785 canonical (hash_binding fail-closed)")
    else:
        # PB06-RELSTMT-CANON-FAILOPEN (rfc8785 is now a declared CORE dependency): an absent canonicalizer is
        # a broken install, not a lenient mode — fail closed REGARDLESS of strict (mirrors decision.py). The
        # old `canonical_ok is None and not strict` branch let a payload whose canonicality could not be
        # verified pass with ok=True in default mode (a False Accept the decision sibling already closed).
        r["errors"].append(
            "RFC-8785 (JCS) canonicalizer unavailable — proofbundle requires rfc8785 (core dependency); "
            "hash_binding fail-closed, cannot verify canonicality")
    canonicality_ok = canonical_ok is True  # absent (None) or non-canonical (False) never passes (fail-closed)
    r["structure_ok"] = (not struct_errs) and bool(r["predicate_type_ok"]) and canonicality_ok

    _sw = None  # Nachtrag 46d: the single reading of supersededByAttached, reused by the relation origin stamp
    # below. Preset BEFORE the predicate-dict block (mirrors decision.py / outcome.py): the relations-policy
    # branch reads `_sw` gated on crypto_ok + a relations section, NOT on a dict predicate — a validly signed
    # statement whose predicate is not a dict skips the block below, so without this preset the read is unbound.
    if isinstance(predicate, dict) and r["crypto_ok"]:
        try:
            _subject_hex = _anchors.statement_content_root(body).hex()
        except Exception:  # noqa: BLE001
            _subject_hex = None
        # Reuse the SHARED engine — the statement's single edge is resolved exactly like an in-receipt
        # edge (target attached + verified + digest names it -> VERIFIED; absent -> DECLARED_UNRESOLVED;
        # cycle/depth/attached-but-wrong/subject-mismatch -> FAIL).
        # ONE READING of the attached targets (`relation._related_lesen`), as on the decision and outcome paths:
        # the edges are judged over it, and B22 below reads the same reading. `verify_relationship_edges` is
        # `_kanten_urteil` over `_related_lesen(related)`, so the lineage verdict is the one it gave before.
        _related_gelesen = _related_lesen(related)
        r["lineage"] = _kanten_urteil(predicate.get("relationships"), _related_gelesen, subject_hex=_subject_hex)
        # DER ANGEHAENGTE ARM FEHLTE AUF DIESER FLAECHE (deep gate Lauf 7, Fund L4-600-02, P1).
        #
        # `reject_superseded` traegt zwei disjunkte Bedeutungen (relation.py:604-610): den EIGENEN
        # verifizierten Nachfolge-Rand des Statements (die Selbstauskunft, weiter unten) UND einen
        # ANGEHAENGTEN, verifizierten Nachbarn, der eine Nachfolge oder Ruecknahme ueber DIESES
        # Objekt erklaert. Den zweiten wertet der gemeinsame Bewerter aus (relation.py:637), aber
        # nur, wenn jemand ihm den Schluessel `supersededByAttached` fuellt. decision.py:682 und
        # outcome.py:673 tun das seit jeher; diese Flaeche tat es nie, und deshalb war der Arm hier
        # WIRKUNGSLOS: die Flaeche nimmt die Flagge entgegen und konnte sie in diesem Fall nie
        # behaupten.
        #
        # DER UNABHAENGIGE ZEUGE, an dem es auffiel: der Rust-Verifizierer setzt den Schluessel in
        # BEIDEN Modi (tools/pb_verify_rs/src/main.rs:1482, ausserhalb des statement_mode-Zweigs)
        # und legt den Selbstauskunfts-Arm nur OBENDRAUF (main.rs:1502). Python endete mit 0, wo
        # Rust mit 3 endet — ein Paritaetsbruch auf einer ausgelieferten Eigenschaft, und kein
        # Vektor dieser Flaeche stand im Kreuzvergleich, weshalb das Differential still blieb.
        # Gesetzt hat ihn verify_relationship_edges selbst (siehe dort); hier wird er nur GELESEN.
        _sw = r["lineage"].get("supersededByAttached")
        if _sw:
            r["warnings"].append(f"lineage: {_sw}")
        if r["lineage"]["lineage"] == LINEAGE_FAIL:
            r["errors"].extend(r["lineage"]["errors"] or ["relation: lineage verification FAILED"])
        r["lineage_ok"] = False if r["lineage"]["lineage"] == LINEAGE_FAIL else None
        # B22 on this command too (deep gate 6.6.0 at d8881edc, iteration 1, review of the fix of finding Z4): an
        # attached target that is not a verified dict fails the requested lineage check, also where no edge names it.
        _unbelegt = [lbl for lbl, ziel, _grund in _related_gelesen[1]
                     if not (type(ziel) is dict and ziel.get("verified") is True)]
        if _unbelegt and r["lineage"]["lineage"] != LINEAGE_FAIL:
            r["lineage_ok"] = False
            r["errors"].append(f"relation:target_verification_failed: {len(_unbelegt)} attached related "
                               "target(s) did not verify under their key (fail-closed)")

        # Subject binding (mirrors decision/outcome): warn on an EXTERNAL_ATTESTED subject; a hard fail
        # only under require_derived_subject.
        if _rfc8785_available():
            from . import subject_binding as _sb  # noqa: PLC0415
            try:
                _cls = _sb.classify_subject(statement)
            except Exception:  # noqa: BLE001
                _cls = None
            if _cls is not None:
                r["subject_binding"] = {"mode": _cls["mode"], "matches": _cls["matches"]}
                if _cls["mode"] == "AMBIGUOUS":
                    # Deep gate 2026-09-05, L4-02: never silently subject[0]; order-invariant by count.
                    r["warnings"].append(
                        "subject is AMBIGUOUS — the statement carries more than one subject; which object "
                        "it commits to is undecided (never silently the first one)")
                elif not _cls["matches"]:
                    r["warnings"].append(
                        "subject is EXTERNAL_ATTESTED — it does not commit to this predicate "
                        "(subject-rehang); trust it only via a policy that pins the external attester")
                if require_derived_subject:
                    r["subject_derived_ok"] = _cls["matches"]
                    if not _cls["matches"]:
                        r["errors"].append(
                            "require_derived_subject: subject is not a DERIVED commitment to the "
                            + ("predicate (AMBIGUOUS: more than one subject) " if _cls["mode"] == "AMBIGUOUS"
                               else "predicate ")
                            + "(fail-closed)")
            elif require_derived_subject:
                r["subject_derived_ok"] = False
                r["errors"].append(
                    "require_derived_subject: could not classify the subject binding "
                    "(canonicalization raised) — fail-closed")
        elif require_derived_subject:
            r["subject_derived_ok"] = False
            r["errors"].append(
                "require_derived_subject but RFC-8785 canonicalizer unavailable — cannot verify "
                "subject derivation (install proofbundle[eval]), fail-closed")

    # Relations trust-policy gate — REUSED identically to the decision/outcome path
    # (require_relation_resolution / relation_signer / require_relation_target). The successor issuer
    # key is the STATEMENT's own signing key (--pub). Plus the ONE standalone extension:
    # reject_retracted / reject_superseded fire on the statement's OWN verified assertion.
    if policy is not None and not issubclass(type(policy), dict):
        # RE-GATE never-raise (REGATE-CRYPTO-RELSTMT-POLICY / mirror decision.py + outcome.py): a caller-
        # supplied non-dict `policy` (a JSON scalar or list) must be a fail-closed policy verdict, not a raw
        # AttributeError from policy.get('relations'). A requested-but-malformed policy is never a silent pass.
        r["policy_ok"] = False
        r["errors"].append("trust policy must be a JSON object — malformed policy argument (fail-closed)")
    # Every present section goes to the gate, which refuses one that is no dict with its own code (deep gate at
    # 7409b123, the sweep of L4-620b-01), JSON null included (the cross-check of 2026-09-29: `{"relations": null}`
    # judged a verified retraction with no rule); only an absent section is no relations rule.
    elif _abschnitt_von(policy, richtlinie, "relations", _FEHLT) is not _FEHLT and r["crypto_ok"]:
        import base64 as _b64  # noqa: PLC0415
        # The section by what the policy stores (`_abschnitt_von`, deep gate 6.2.0, L4-620-01): the gate
        # refuses a section it cannot read with its own code, and the self-assertion gate below reads only
        # the plain copy of the section; a section with no plain copy has already failed the gate.
        _abschnitt = _abschnitt_von(policy, richtlinie, "relations")
        relations = _richtlinie_von(_abschnitt) or {}
        # Nachtrag 48/48b (Z309, F2): bind relation_signer to the verified successor receipt by stamping the
        # lineage result with the key this statement verified under (only on a passing signature, as required here).
        _successor_b64 = _b64.b64encode(schluessel).decode()
        _stamp_lineage_origin(r.get("lineage"), _successor_b64, _sw)
        _viol = _abschnitt_urteil(
            _abschnitt, _as_dict(r.get("lineage")),
            successor_key_b64=_successor_b64)
        # Standalone self-assertion gate (SPEC §2.5): a VERIFIED retracts/supersedes statement of a
        # (pinned/authorized) signer is a LIVE blocker for a relying party who asks "is my target still
        # safe for automation?". reject_retracted covers `retracts`; reject_superseded covers the
        # successor relations (supersedes/revises/corrects) — the same visible-state-not-crypto-kill
        # semantics as the in-receipt retracts-then-use vector.
        edges = _as_dict(r.get("lineage")).get("edges") or []
        edge0 = edges[0] if edges else {}
        rel0 = edge0.get("relation")
        resolved = edge0.get("resolution") == LINEAGE_VERIFIED
        if resolved and relations.get("reject_retracted") and is_member(rel0, _SELF_ASSERTED_RETRACTORS):
            _viol = list(_viol) + [{
                "code": CODE_LINEAGE_REQUIREMENT_FAILED,
                "message": ("reject_retracted: a verified relation-statement RETRACTS the target; "
                            "the target stays crypto-valid for its bytes but is no longer safe for "
                            "automated use under this policy")}]
        if resolved and relations.get("reject_superseded") and is_member(rel0, SUCCESSOR_RELATIONS):
            _viol = list(_viol) + [{
                "code": CODE_LINEAGE_REQUIREMENT_FAILED,
                "message": (f"reject_superseded: a verified relation-statement declares {rel0!r} over "
                            "the target; continued automated use of the target is blocked by this "
                            "policy (the target's crypto is untouched)")}]
        r["policy_ok"] = not _viol
        if _viol:
            r["relations_policy_failed"] = True
            for v in _viol:
                r["errors"].append(f"{v['code']}: {v['message']}")
            r["relations_policy_codes"] = sorted({v["code"] for v in _viol})
    if richtlinie is None and policy is not None and issubclass(type(policy), dict):
        # A dict holding a value that is no JSON value cannot be read as a whole (deep gate 6.2.0,
        # L4-620-01); a requested policy that cannot be read is never a silent pass.
        r["policy_ok"] = False
        r["errors"].append("trust policy holds a value that is no JSON value — not evaluated (fail-closed)")
    elif richtlinie is not None:
        # The loader's rule over the whole policy, as in outcome.verify_outcome_receipt (verify lens on the
        # cross-check fix at bc3d275f): a top-level typo such as "relationz" read as no relations rule.
        from .policy import _abgelehnt_vom_loader, _gemeinsame_fehler, _regelfehler  # noqa: PLC0415
        _grund = _abgelehnt_vom_loader(richtlinie)
        if _grund is not None:
            r["policy_ok"] = False
            r["errors"].append("trust policy rejected before evaluation (fail-closed, the same rule "
                               f"load_policy applies): {_grund}")
        elif r["crypto_ok"]:
            # Every rule the policy sets is one this verifier applies (T16), and the shared fields apply here too
            # (owner point 6), as in outcome.verify_outcome_receipt. A relation statement has no purpose of its own
            # among the registered ones, so a policy that declares one is for another path.
            _regel = _regelfehler(richtlinie, "relation_statement")
            _fehler = ([_regel] if _regel is not None else []) + _gemeinsame_fehler(richtlinie, None)
            if _fehler:
                r["policy_ok"] = False
                r["errors"].extend(_fehler)

    r["ok"] = bool(
        r["crypto_ok"] and r["structure_ok"] and r["predicate_type_ok"]
        and r["subject_derived_ok"] is not False
        and r["lineage_ok"] is not False
        and r["policy_ok"] is not False)
    return r
