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

THE PROPERTY, in two parts. The count, for each case, of the Ed25519 checks the verifier runs, measured by
wrapping `dsse.verify_ed25519_pinned`, with the verdict beside it, and the `crypto_ok` the decision verifier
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


# (case, envelope, key, Ed25519 checks the verifier runs, verdict). The controls run one check each.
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
