"""A sentence says a signature was checked only where one is checked.

Finding C700-L3-05 of deep gate D for 7.0.0. The 7.0.0 entry of CHANGELOG.md counted a `sig` in another base64
form among the signatures that are "checked and does not verify". Measured on main c8fabf2c, `dsse._verify_body`
runs no Ed25519 check for a `sig` that neither alphabet decodes in its canonical padded form (one without its
padding, or one that mixes the two alphabets). The strict decoder refuses it and the loop skips it, so an envelope
whose one signature it is has none that verifies, and the commands end with exit 1 when the envelope is otherwise
readable. A payloadType other than the pinned one is answered before any signature is read, with no check either. Four more places said the same of one
or both cases, the next entry of the changelog, the docstring of
tests/test_a_malformed_dsse_envelope_is_malformed_input.py, a comment in
tests/test_rust_reads_a_malformed_dsse_envelope_as_python_does.py and a comment of the pilot profile in
tools/pilot/github_write_profile.py, which read `crypto_ok` False as "a signature was checked and failed".

THE PROPERTY, in two parts. The count, for each case, of the calls of `dsse.verify_ed25519_pinned`, the check of a
`sig` under the key the verifier trusts, measured by wrapping it, with the verdict beside it, and the `crypto_ok` the decision verifier
reports for the two cases. And the text, at every place above. Each place names both cases. A sentence that names
one of them says that no signature is checked for it, calls nothing checked, and when it names the `sig` it names
it as the envelope's one signature, because an envelope with a further signature that verifies still verifies.
It says the envelope is otherwise readable, since one whose payload does not decode is refused before either case
is reached, and that it is not refused (review round 10 of the class fix, P2). A comment that introduces the cases
is judged the same way as a whole, except that it may give the verdict as exit 1 or False instead of "not
refused".

LIMITS, said here. The text part reads the sentences of these five places and no others; of the docstring it reads
the THE PROPERTY paragraph alone, since another paragraph there may name a `sig` for another finding (C700-L3-01 in
the integration of 7.0.0 did, and turned this case red at the integrated head). It recognises the
cases, the scope of one signature and a claim of a check by their wording, so a sentence that says the same in
other words is not caught. The scope is found anywhere in the unit: a comment, judged as a whole, meets it with
"one signature" in another clause than the one naming the sig (review round 3 of the class fix, P2). The count part is what keeps the wording honest over time, since a verifier that
starts to check such a `sig` changes the count and fails this file. The Rust verifier skips the same entries
(`signatur_passt` in tools/pb_verify_rs/src/main.rs) and answers another payloadType before the loop
(`dsse_bestandteile`), read in the source and not counted here.
"""
from __future__ import annotations

import ast
import base64
import json
import re
from pathlib import Path

import pytest

from proofbundle import dsse
from proofbundle.decision import emit_decision_receipt, verify_decision_receipt
from proofbundle.emit import generate_signer
from proofbundle.errors import BundleFormatError

REPO = Path(__file__).resolve().parent.parent
PAYLOAD_TYPE = "application/vnd.in-toto+json"
SIGNER = generate_signer()
PUB = SIGNER.public_key().public_bytes_raw()
OTHER = generate_signer().public_key().public_bytes_raw()


def _envelope() -> dict:
    """A signed envelope whose `sig` ends in padding and carries at least two characters of "+" and "/", so that
    replacing the first of them leaves a value with characters of both alphabets (the reproducer's precondition)."""
    for i in range(1000):
        env = dsse.sign_envelope(b'{"a":%d}' % i, SIGNER, payload_type=PAYLOAD_TYPE, keyid="")
        sig = env["signatures"][0]["sig"]
        if sig.endswith("=") and sum(sig.count(c) for c in "+/") >= 2:
            return env
    raise AssertionError("no envelope with a padded sig that carries two characters of the standard alphabet")


ENV = _envelope()
SIG = ENV["signatures"][0]["sig"]
RAW = base64.b64decode(SIG)


def _mixed(sig: str) -> str:
    first = min(i for i, c in enumerate(sig) if c in "+/")
    return sig[:first] + {"+": "-", "/": "_"}[sig[first]] + sig[first + 1:]


MIXED = _mixed(SIG)
URLSAFE = base64.urlsafe_b64encode(RAW).decode()


def test_precondition_the_mixed_form_carries_both_alphabets_and_the_urlsafe_form_differs():
    assert any(c in "+/" for c in MIXED) and any(c in "-_" for c in MIXED), MIXED
    assert URLSAFE != SIG and URLSAFE.endswith("=")


def _with_sigs(*sigs: str) -> dict:
    return dict(ENV, signatures=[{"sig": s} for s in sigs])


# (case, envelope, key, calls of verify_ed25519_pinned, verdict). The controls run one check each.
CASES = {
    "control, the intact envelope": (ENV, PUB, 1, True),
    "control, a flipped bit in the signature": (
        _with_sigs(base64.b64encode(bytes([RAW[0] ^ 1]) + RAW[1:]).decode()), PUB, 1, False),
    "control, another key": (ENV, OTHER, 1, False),
    "control, the URL-safe alphabet with its padding, which the decoder accepts": (_with_sigs(URLSAFE), PUB, 1, True),
    "a sig in the standard alphabet without its padding": (_with_sigs(SIG.rstrip("=")), PUB, 0, False),
    "a sig in the URL-safe alphabet without its padding": (_with_sigs(URLSAFE.rstrip("=")), PUB, 0, False),
    "a sig that mixes the two alphabets": (_with_sigs(MIXED), PUB, 0, False),
    "a payloadType other than the pinned one": (dict(ENV, payloadType="application/json"), PUB, 0, False),
    "an unreadable sig beside a second sig that verifies": (_with_sigs(SIG.rstrip("="), SIG), PUB, 1, True),
}


@pytest.mark.parametrize("case", sorted(CASES))
def test_the_count_of_ed25519_checks_for_each_case(monkeypatch, case):
    env, key, expected, verdict_expected = CASES[case]
    calls = []
    real = dsse.verify_ed25519_pinned

    def counting(*args, **kwargs):
        calls.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(dsse, "verify_ed25519_pinned", counting)
    verdict = dsse.verify_envelope(env, key, payload_type=PAYLOAD_TYPE)
    assert len(calls) == expected, (case, len(calls))
    assert verdict is verdict_expected, (case, verdict)


def _decision() -> dict:
    predicate = json.loads((REPO / "examples" / "decision_receipt_deny.json").read_text(encoding="utf-8"))
    for n in range(64):
        predicate["decisionId"] = "dec-" + "x" * n
        env = emit_decision_receipt(predicate, SIGNER, strict=False)
        if env["signatures"][0]["sig"].endswith("="):
            return env
    raise AssertionError("no decision receipt with a padded sig")


def test_the_decision_verifier_reports_crypto_ok_false_for_the_two_cases_with_no_check():
    """The pilot profile reads this value. False, not None, although no signature is checked."""
    env = _decision()
    unpadded = dict(env, signatures=[dict(env["signatures"][0], sig=env["signatures"][0]["sig"].rstrip("="))])
    assert verify_decision_receipt(env, PUB)["crypto_ok"] is True
    assert verify_decision_receipt(unpadded, PUB)["crypto_ok"] is False
    assert verify_decision_receipt(dict(env, payloadType="application/json"), PUB)["crypto_ok"] is False


@pytest.mark.parametrize("case", ["a sig without its padding", "a payloadType other than the pinned one"])
def test_with_a_payload_that_does_not_decode_both_cases_are_refused_before_any_check(monkeypatch, case):
    """The two cases stay a verification failure only in an envelope that is otherwise readable (review round 9 of
    the class fix): with a payload that does not decode, the envelope is refused before its type or any signature
    is read, and the decision verifier reports ``crypto_ok`` None, the exit 2 of malformed input."""
    if case == "a sig without its padding":
        env = _with_sigs(SIG.rstrip("="))
    else:
        env = dict(ENV, payloadType="application/json")
    calls = []
    real = dsse.verify_ed25519_pinned

    def counting(*args, **kwargs):
        calls.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(dsse, "verify_ed25519_pinned", counting)
    with pytest.raises(BundleFormatError):
        dsse.verify_envelope(dict(env, payload="@@@@"), PUB, payload_type=PAYLOAD_TYPE)
    assert calls == []
    dec = _decision()
    if case == "a sig without its padding":
        dec = dict(dec, signatures=[dict(dec["signatures"][0], sig=dec["signatures"][0]["sig"].rstrip("="))])
    else:
        dec = dict(dec, payloadType="application/json")
    assert verify_decision_receipt(dict(dec, payload="@@@@"), PUB)["crypto_ok"] is None


# The text part. A claim that a signature was checked, the two cases, the scope of one signature, and the words
# that say no signature is checked.
CLAIM = re.compile(r"\b(?:is|was|are|were) checked and (?:does|do|did) not verify|\bchecked and failed\b", re.I)
NO_CHECK = re.compile(r"\bno signature is checked\b", re.I)
READABLE = re.compile(r"\botherwise readable\b", re.I)
NOT_REFUSED = re.compile(r"\bnot refused\b", re.I)
#: A comment may give the verdict as exit 1 or False instead (review round 11 of the class fix, P2: the comment rule
#: dropped the verdict and asked for nothing in its place).
COMMENT_VERDICT = re.compile(r"\bnot refused\b|\bexit 1\b|\bFalse\b")
CASE_PATTERNS = {
    "sig": re.compile(r"`sig`|\bsig without its padding\b", re.I),
    "payloadType": re.compile(r"\b(?:another|other) `?payloadType`?|`?payloadType`? other than", re.I),
}
ONE_SIGNATURE = re.compile(r"\bone (?:`sig`|sig\b|signature\b)", re.I)
#: The forms of the sig case: the ones neither alphabet decodes with its padding. "Another base64 form" alone also
#: names the URL-safe alphabet with its padding, which the decoder accepts (review round 2 of the class fix, P2).
FORMS = re.compile(r"\bneither (?:base64 )?alphabet\b|\bwithout its padding\b|\bcannot decode\b", re.I)
SENTENCE_END = re.compile(r"(?<=[.])\s+(?=[A-Z`])")

ENTRIES = (
    "- **`decision verify`, `outcome verify` and `relation-statement verify` end an envelope they cannot decode",
    "- **The Rust verifier `pb_verify_rs` ends a DSSE envelope refused before any signature check",
)
DOCSTRINGS = ("tests/test_a_malformed_dsse_envelope_is_malformed_input.py",)
# A comment that introduces the cases named below it: (file, the first line under the comment).
COMMENTS = (
    ("tests/test_rust_reads_a_malformed_dsse_envelope_as_python_does.py", "KONTROLLEN = {"),
    ("tools/pilot/github_write_profile.py", "vorab = verify_decision_receipt(decision_env, gate_key)"),
)


def _sentences(text: str) -> list:
    return SENTENCE_END.split(" ".join(text.split()))


def _changelog_entry(start: str) -> str:
    lines = [z for z in (REPO / "CHANGELOG.md").read_text(encoding="utf-8").splitlines() if z.startswith(start)]
    assert len(lines) == 1, (start, len(lines))
    return lines[0]


def _property_paragraph(text: str) -> str:
    """The paragraph of a docstring that begins with THE PROPERTY, up to the next blank line."""
    absaetze = [a for a in re.split(r"\n\s*\n", text) if a.lstrip().startswith("THE PROPERTY")]
    assert len(absaetze) == 1, ("one THE PROPERTY paragraph", len(absaetze))
    return absaetze[0]


def _docstring(rel: str) -> str:
    text = ast.get_docstring(ast.parse((REPO / rel).read_text(encoding="utf-8")))
    assert text, rel
    return text


def _comment_above(rel: str, anchor: str) -> str:
    lines = (REPO / rel).read_text(encoding="utf-8").splitlines()
    at = [i for i, z in enumerate(lines) if z.strip() == anchor]
    assert len(at) == 1, (rel, anchor, len(at))
    block = []
    i = at[0] - 1
    while i >= 0 and lines[i].strip().startswith("#"):
        block.insert(0, lines[i].strip().lstrip("#").strip())
        i -= 1
    assert block, (rel, anchor)
    return " ".join(block)


def _unit_codes(unit: str, verdict: "re.Pattern" = NOT_REFUSED) -> "tuple[set, set]":
    """The rules one sentence or comment breaks, as codes, and the cases it names. ``no_check``: it names a case and
    does not say that no signature is checked; ``claim``: it calls a case checked; ``scope``: it names the sig case
    without the envelope's one signature; ``forms``: it names the sig case without the forms neither alphabet decodes;
    ``readable``: it names a case without saying the envelope is otherwise readable; ``refused``: it names a case
    without the verdict, "not refused" in a sentence and also exit 1 or False in a comment (``verdict``)."""
    named = {name for name, pattern in CASE_PATTERNS.items() if pattern.search(unit)}
    codes = set()
    if named:
        if not NO_CHECK.search(unit):
            codes.add("no_check")
        if CLAIM.search(unit):
            codes.add("claim")
        if "sig" in named and not ONE_SIGNATURE.search(unit):
            codes.add("scope")
        if "sig" in named and not FORMS.search(unit):
            codes.add("forms")
        if not READABLE.search(unit):
            codes.add("readable")
        if not verdict.search(unit):
            codes.add("refused")
    return codes, named


def _missing(named: set) -> set:
    return {f"missing:{name}" for name in set(CASE_PATTERNS) - named}


def _sentence_codes(text: str) -> set:
    codes, named = set(), set()
    for sentence in _sentences(text):
        found, cases = _unit_codes(sentence)
        codes |= found
        named |= cases
    return codes | _missing(named)


def _comment_codes(comment: str) -> set:
    """A comment over the cases is judged as a whole: it names both, and that whole follows the sentence rule."""
    codes, named = _unit_codes(comment, COMMENT_VERDICT)
    return codes | _missing(named)


def _sentence_problems(place: str, text: str) -> list:
    return [f"{place}: {code}" for code in sorted(_sentence_codes(text))]


def _comment_problems(place: str, comment: str) -> list:
    return [f"{place}: {code}" for code in sorted(_comment_codes(comment))]


@pytest.mark.parametrize("start", ENTRIES)
def test_a_changelog_entry_says_no_signature_is_checked_for_the_two_cases(start):
    assert _sentence_problems(start[:60], _changelog_entry(start)) == []


@pytest.mark.parametrize("rel", DOCSTRINGS)
def test_a_docstring_says_no_signature_is_checked_for_the_two_cases(rel):
    assert _sentence_problems(rel, _property_paragraph(_docstring(rel))) == []


def test_control_the_docstring_rule_reads_the_property_paragraph_alone():
    """A paragraph about another finding that names a `sig` is not held to the two cases, and the old wording inside
    THE PROPERTY still is (C700-L3-01 beside this fix at the integrated head of 7.0.0)."""
    anderer = ("A list in which no entry is an object with a string `sig` holds no signature, and no signature was "
               "checked.")
    alt = "THE PROPERTY: " + OLD_SENTENCES[0]
    assert _sentence_problems("d", _property_paragraph(anderer + "\n\n" + alt))
    assert _sentence_problems("d", anderer)
    neu = "THE PROPERTY: " + ONE_RULE_EACH["no_check"].replace("stay exit 1.", "stay exit 1, although no signature is checked.")
    assert _sentence_problems("d", _property_paragraph(anderer + "\n\n" + neu)) == []


@pytest.mark.parametrize("rel,anchor", COMMENTS)
def test_a_comment_over_the_cases_says_no_signature_is_checked(rel, anchor):
    assert _comment_problems(rel, _comment_above(rel, anchor)) == []


#: Wording each rule must refuse: what main c8fabf2c carried, and the forms the first version of this file let pass.
OLD_SENTENCES = (
    "A signature that was checked and does not verify, a `sig` in another base64 form among them, stays exit 1, "
    "and so does a `payloadType` other than the in-toto type.",
    "A signature that is checked and does not verify, another key and another `payloadType` among them, stays "
    "exit 1, and both alphabets with padding still verify.",
    "A signature that was checked and does not verify stays a crypto failure (exit 1), and that includes a `sig` "
    "in another base64 form, which is a signature that does not verify, and a payloadType other than the one "
    "pinned.",
    "Two cases stay exit 1 as well although no signature is checked in either, namely a `sig` in another base64 "
    "form, which the verifier cannot decode and so skips, and a `payloadType` other than the in-toto type.",
)
OLD_COMMENTS = (
    "Signatures that are checked and do not verify: a verification failure on both sides.",
    "crypto_ok is False when a signature was checked and failed, None when the envelope gave nothing to check; the "
    "second is input not in the profile's shape and stays a gap below.",
    "A verification failure on both sides. For another payloadType no signature is checked.",
    "False also covers a `sig` the verifier cannot decode and another payloadType, for which no signature is "
    "checked.",
)


@pytest.mark.parametrize("sentence", OLD_SENTENCES)
def test_control_the_sentence_rule_refuses_the_old_wordings(sentence):
    assert _sentence_problems("old", sentence), sentence


@pytest.mark.parametrize("comment", OLD_COMMENTS)
def test_control_the_comment_rule_refuses_the_old_wordings(comment):
    assert _comment_problems("old", comment), comment


#: One wording per rule that keeps every other rule, so that each rule is shown to refuse on its own (review round 2
#: of the class fix, P2): a rule that is dropped turns exactly its control green.
ONE_RULE_EACH = {
    "no_check": "In an envelope that is otherwise readable, one whose one `sig` neither alphabet decodes with its "
                "padding, and another `payloadType`, are not refused and stay exit 1.",
    "claim": "In an otherwise readable envelope, which is not refused, no signature is checked for another "
             "`payloadType`, and one whose one `sig` neither alphabet decodes with its padding is checked and does "
             "not verify.",
    "scope": "Two cases of an otherwise readable envelope are not refused and stay exit 1 although no signature is "
             "checked, a `sig` that neither alphabet decodes with its padding and another `payloadType`.",
    "forms": "Two cases of an otherwise readable envelope are not refused and stay exit 1 although no signature is "
             "checked: an envelope whose one `sig` is in another base64 form, and another `payloadType`.",
    "readable": "An envelope whose one `sig` neither alphabet decodes with its padding, and another `payloadType`, "
                "are not refused and stay exit 1, although no signature is checked in either.",
    "refused": "In an otherwise readable envelope, one whose one `sig` neither alphabet decodes with its padding and "
               "another `payloadType` end with exit 2, although no signature is checked in either.",
    "missing:sig": "For another `payloadType` in an otherwise readable envelope, which is not refused, no signature "
                   "is checked.",
    "missing:payloadType": "For an otherwise readable envelope whose one `sig` neither alphabet decodes with its "
                           "padding, which is not refused, no signature is checked.",
}


@pytest.mark.parametrize("rule", sorted(ONE_RULE_EACH))
def test_control_each_rule_refuses_on_its_own(rule):
    assert _sentence_codes(ONE_RULE_EACH[rule]) == {rule}
    assert _comment_codes(ONE_RULE_EACH[rule]) == {rule}


# ── the sentences a verifier writes at run time (deep gate E for 7.0.0, finding L6-02, P3) ─────────────────────
# Seven verifiers wrote "DSSE signature verification failed" for every False, also for the two cases above in which no
# signature is checked; the CLI added "CRYPTO: FAIL" and "(crypto failure)". Measured at 310936a3 with the count of
# this file: 0 checks and the sentence written. Every verifier takes its sentence from `dsse._unverified_sentence` now.
@pytest.mark.parametrize("case", sorted(c for c, v in CASES.items() if v[3] is False))
def test_the_sentence_names_no_check_exactly_where_the_count_is_zero(monkeypatch, case):
    env, key, expected, _verdict = CASES[case]
    satz = dsse._unverified_sentence(env, PAYLOAD_TYPE)
    if expected == 0:
        assert satz in (dsse.UNVERIFIED_OTHER_TYPE, dsse.UNVERIFIED_NO_READABLE_SIG), (case, satz)
        assert not CLAIM.search(satz) and "verification failed" not in satz, satz
    else:
        assert satz == dsse.UNVERIFIED_CHECKED, (case, satz)


def test_no_verifier_writes_the_sentence_of_a_checked_signature_itself():
    """The sentence of a checked signature stands in `dsse` alone; a verifier that wrote it as a literal would write it
    for the two cases with no check as well (the shape of all seven sites at 310936a3)."""
    treffer = []
    for pfad in sorted((REPO / "src" / "proofbundle").rglob("*.py")):
        if pfad.name == "dsse.py":
            continue
        for knoten in ast.walk(ast.parse(pfad.read_text(encoding="utf-8"))):
            if isinstance(knoten, ast.Constant) and isinstance(knoten.value, str) \
                    and "signature verification failed" in knoten.value:
                treffer.append(f"{pfad.relative_to(REPO)}:{knoten.lineno}")
    assert treffer == []


def _relation_statement_envelope() -> dict:
    from proofbundle.relation_statement import emit_relation_statement  # noqa: PLC0415
    return emit_relation_statement({"schemaVersion": "0.1.0", "statementId": "urn:uuid:l6-02", "relationships": [
        {"relation": "retracts", "targetReceiptDigest": {"digestAlgorithm": "jcs-sha256-v1", "digest": "d" * 64},
         "reasonCode": "withdrawal", "reason": "l6-02", "declaredAt": "2026-09-29T00:00:00Z"}]}, SIGNER)


@pytest.mark.parametrize("case", ["other payloadType", "unreadable sig", "control: a checked signature that fails"])
def test_a_relation_statement_says_no_signature_was_checked_for_the_two_cases(case):
    from proofbundle.relation_statement import verify_relation_statement  # noqa: PLC0415
    env = _relation_statement_envelope()
    sig = env["signatures"][0]["sig"]
    if case == "other payloadType":
        env = dict(env, payloadType="text/plain")
    elif case == "unreadable sig":
        env = dict(env, signatures=[{"sig": sig.rstrip("=") if sig.endswith("=") else sig[:-1] + "-"}])
    else:
        env = dict(env, signatures=[{"sig": ("A" if sig[0] != "A" else "B") + sig[1:]}])
    r = verify_relation_statement(env, PUB)
    assert r["crypto_ok"] is False and r["ok"] is False
    if case.startswith("control"):
        assert dsse.UNVERIFIED_CHECKED in r["errors"], r["errors"]
    else:
        assert not any("signature verification failed" in e for e in r["errors"]), r["errors"]
        assert any("no signature was checked" in e for e in r["errors"]), r["errors"]


# Each verifier and each CLI command, with its own envelope (Cowork's acceptance for L6-02: red before, green after,
# per verifier and per command).
H64 = lambda c: c * 64  # noqa: E731 - a 64-hex digest of one repeated character
T0 = "2026-09-26T00:00:00Z"


def _agent_review_predicate(v02: bool) -> dict:
    p = json.loads((REPO / "conformance" / "agent_review" / "agent-review-v02-positive-control-fixcommit-full-sha-is-accepted"
                    / "predicate.json").read_text(encoding="utf-8"))
    if not v02:
        del p["limitationCodes"]
        p["subjectContext"].pop("disclosureCoreDigest")
        p["coverage"] = {"status": "COMPLETE", "observedRuns": 1, "expectedRuns": 1, "sources": ["s"], "window": "w",
                         "collectionMethod": "m"}
    return p


def _verifiers() -> dict:
    from proofbundle import agent_review, outcome, run_ledger, verification_summary  # noqa: PLC0415
    from proofbundle.relation_statement import verify_relation_statement  # noqa: PLC0415
    return {
        "decision": (_decision, lambda e: verify_decision_receipt(e, PUB)),
        "outcome": (lambda: outcome.emit_outcome_receipt(
            {"schemaVersion": "0.1.0", "outcomeId": "o", "decisionRef": {"sha256": H64("1")},
             "executor": {"id": "e", "keyId": "k"}, "requestedActionDigest": {"sha256": H64("2")}, "status": "executed",
             "performedAt": T0, "limitations": ["l"], "policyPurpose": "outcome", "sequence": {"runId": "r", "seq": 1}},
            SIGNER, strict=False), lambda e: outcome.verify_outcome_receipt(e, PUB)),
        "relation_statement": (_relation_statement_envelope, lambda e: verify_relation_statement(e, PUB)),
        "verification_summary": (lambda: verification_summary.emit_verification_summary(
            {"schemaVersion": "0.1.0", "summaryId": "v", "producedAt": T0, "nonClaims": ["n"], "producer": {"id": "p"},
             "levels": [{"kind": "decision", "receiptRef": {"sha256": H64("8")}, "status": "VERIFIED",
                         "evidenceClass": "decision_claim", "checks": ["c"]}]}, SIGNER, strict=False),
            lambda e: verification_summary.verify_verification_summary(e, PUB)),
        "run_ledger": (lambda: run_ledger.emit_run_ledger(
            {"schemaVersion": "0.1.0", "studyId": "s", "runBudget": 3, "nonClaims": ["n"], "selectedSeq": 1,
             "runs": [{"seq": 1, "status": "completed", "resultDigest": {"sha256": H64("1")}, "prevDigest": None}]},
            SIGNER, strict=False), lambda e: run_ledger.verify_run_ledger(e, PUB)),
        "agent_review v0.1": (lambda: agent_review.emit_agent_review(_agent_review_predicate(False), SIGNER, strict=False,
                                                                     legacy_v01=True),
                              lambda e: agent_review.verify_agent_review(e, PUB)),
        "agent_review v0.2": (lambda: agent_review.emit_agent_review(_agent_review_predicate(True), SIGNER, strict=False),
                              lambda e: agent_review.verify_agent_review_v02(e, PUB)),
    }


def _the_three(env: dict) -> dict:
    sig = env["signatures"][0]["sig"]
    return {"other payloadType": dict(env, payloadType="text/plain"),
            "unreadable sig": dict(env, signatures=[dict(env["signatures"][0], sig=sig.rstrip("="))]),
            "control": dict(env, signatures=[dict(env["signatures"][0], sig=("A" if sig[0] != "A" else "B") + sig[1:])])}


@pytest.mark.parametrize("verifier", sorted(_verifiers()))
def test_each_verifier_says_no_signature_was_checked_only_for_the_two_cases(verifier):
    build, verify = _verifiers()[verifier]
    env = build()
    assert env["signatures"][0]["sig"].endswith("="), "the unreadable case needs a padded sig"
    for case, mutated in _the_three(env).items():
        r = verify(mutated)
        assert r["crypto_ok"] is False, (verifier, case, r["crypto_ok"])
        if case == "control":
            assert dsse.UNVERIFIED_CHECKED in r["errors"], (verifier, case, r["errors"])
        else:
            assert not any("signature verification failed" in e for e in r["errors"]), (verifier, case, r["errors"])
            assert any("no signature was checked" in e for e in r["errors"]), (verifier, case, r["errors"])


@pytest.mark.parametrize("command", ["decision", "outcome", "relation-statement"])
def test_each_cli_verify_command_says_no_signature_was_checked_only_for_the_two_cases(command, tmp_path, capsys):
    from proofbundle import cli  # noqa: PLC0415
    build = _verifiers()[{"relation-statement": "relation_statement"}.get(command, command)][0]
    key = tmp_path / "key.pub"
    key.write_text(base64.b64encode(PUB).decode(), encoding="utf-8")
    for case, mutated in _the_three(build()).items():
        datei = tmp_path / f"{case.replace(' ', '_')}.json"
        datei.write_text(json.dumps(mutated), encoding="utf-8")
        rc = cli.main([command, "verify", str(datei), "--pub", base64.b64encode(PUB).decode()])
        text = capsys.readouterr().out
        assert rc == 1, (command, case, rc, text[-300:])
        if case == "control":
            assert "crypto failure" in text, (command, case, text[-300:])
        else:
            assert "crypto failure" not in text and "signature verification failed" not in text, (command, case, text[-400:])
            assert "no signature was checked" in text, (command, case, text[-400:])


# ── the named limit (delta reading of deep gate E for 7.0.0, cloud lens L2, finding C700ED-L2-01, P3) ──────────────
# The count above is the count of calls of `verify_ed25519_pinned`, and the CHANGELOG entry called it the count of
# "Ed25519 checks" and promised the sentence of no check "exactly where none ran". That check answers False before any
# Ed25519 arithmetic for a key it refuses (malformed, non-canonical or of small order, SPEC section 4b: such a key
# verifies nothing) and, in `verify_ed25519`, for a `sig` that does not decode to 64 bytes. For those the verifiers
# keep the sentence of a checked signature while the verification of RFC 8032 section 5.1.7 never runs; measured at
# 48bacbfe by the lens with the Ed25519 primitive counted. The entry and the docstring of `_unverified_sentence` name
# the count and this limit now, and these cases hold the limit as named: one call of the check, no call of the
# primitive, the verdict False and the sentence of a checked signature. The control holds that the second count counts.
LIMIT_CASES = {
    "a trusted key of small order (the identity point)": (ENV, b"\x01" + b"\x00" * 31),
    "a trusted key of 31 bytes": (ENV, PUB[:31]),
    "a sig that decodes to 3 bytes": (_with_sigs("AAAA"), PUB),
    "a sig that is the empty string": (_with_sigs(""), PUB),
}


def _both_counts(monkeypatch) -> "tuple[list, list]":
    """Count the calls of the check and of the Ed25519 primitive it ends in, the `verify` of the class
    `proofbundle.signature` imports from `cryptography`."""
    from proofbundle import signature  # noqa: PLC0415
    pinned, primitive = [], []
    real_pinned, real_class = dsse.verify_ed25519_pinned, signature.Ed25519PublicKey

    def counting_pinned(*args, **kwargs):
        pinned.append(1)
        return real_pinned(*args, **kwargs)

    class _Counting:
        @staticmethod
        def from_public_bytes(data):
            inner = real_class.from_public_bytes(data)

            class _Key:
                def verify(self, sig, msg):
                    primitive.append(1)
                    return inner.verify(sig, msg)
            return _Key()

    monkeypatch.setattr(dsse, "verify_ed25519_pinned", counting_pinned)
    monkeypatch.setattr(signature, "Ed25519PublicKey", _Counting)
    return pinned, primitive


@pytest.mark.parametrize("case", sorted(LIMIT_CASES))
def test_the_named_limit_reaches_the_check_and_runs_no_ed25519_arithmetic(monkeypatch, case):
    env, key = LIMIT_CASES[case]
    pinned, primitive = _both_counts(monkeypatch)
    assert dsse.verify_envelope(env, key, payload_type=PAYLOAD_TYPE) is False, case
    assert (len(pinned), len(primitive)) == (1, 0), (case, len(pinned), len(primitive))
    assert dsse._unverified_sentence(env, PAYLOAD_TYPE) == dsse.UNVERIFIED_CHECKED, case


@pytest.mark.parametrize("case", ["control, the intact envelope", "control, another key"])
def test_control_the_primitive_count_counts_a_verification_that_runs(monkeypatch, case):
    env, key, expected, verdict = CASES[case]
    pinned, primitive = _both_counts(monkeypatch)
    assert dsse.verify_envelope(env, key, payload_type=PAYLOAD_TYPE) is verdict
    assert (len(pinned), len(primitive)) == (1, 1), (case, len(pinned), len(primitive))


def test_the_changelog_entry_and_the_docstring_name_the_count_and_the_limit():
    """Red at the commit before this one: the entry said "the count of Ed25519 checks" and "exactly where none ran"."""
    entry = _changelog_entry("- **A verifier says that no signature was checked where none was.**")
    doc = " ".join((dsse._unverified_sentence.__doc__ or "").split())
    for place, text in (("CHANGELOG entry", entry), ("docstring of _unverified_sentence", doc)):
        assert "verify_ed25519_pinned" in text, place
        assert "count of Ed25519 checks" not in text and "Ed25519 checks counted" not in text, place
        assert "64 bytes" in text and ("no Ed25519 arithmetic" in text or "before any Ed25519 arithmetic" in text), place
    for word in ("small order", "64 bytes", "SPEC section 4b", "RFC 8032 section 5.1.7"):
        assert word in entry, word
