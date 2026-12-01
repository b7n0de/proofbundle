"""A sentence says a signature was checked only where one is checked.

Finding C700-L3-05 of deep gate D for 7.0.0. The 7.0.0 entry of CHANGELOG.md counted a `sig` in another base64
form among the signatures that are "checked and does not verify". Measured on main c8fabf2c, `dsse._verify_body`
runs no Ed25519 check for such a `sig`. The strict decoder refuses it and the loop skips it, so the envelope has
no signature that verifies and the commands end with exit 1. A payloadType other than the pinned one is answered
before any signature is read, with no check either. Four more places said the same of one or both cases, the
next entry of the changelog, the docstring of tests/test_a_malformed_dsse_envelope_is_malformed_input.py, a
comment in tests/test_rust_reads_a_malformed_dsse_envelope_as_python_does.py and a comment of the pilot profile
in tools/pilot/github_write_profile.py, which read `crypto_ok` False as "a signature was checked and failed".

THE PROPERTY, in two parts. The count, for each case, of the Ed25519 checks the verifier runs, measured by
wrapping `dsse.verify_ed25519_pinned`, and the `crypto_ok` the decision verifier reports for the two cases. And
the text, at every place above. A sentence that names one of the two cases says that no signature is checked
for it and calls nothing checked, and a comment that introduces them does the same. Each place has to name the
cases at least once, so a place that loses them fails instead of passing with nothing to judge.

LIMITS, said here. The text part reads the sentences of these five places and no others, and it recognises the
cases and a claim of a check by their wording, so a sentence that says the same in other words is not caught.
The count part is what keeps the wording honest over time, since a verifier that starts to check such a `sig`
changes the count and fails this file. The Rust verifier skips the same entries (`signatur_passt` in
tools/pb_verify_rs/src/main.rs) and answers another payloadType before the loop (`dsse_bestandteile`), read in
the source and not counted here.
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

REPO = Path(__file__).resolve().parent.parent
PAYLOAD_TYPE = "application/vnd.in-toto+json"
SIGNER = generate_signer()
PUB = SIGNER.public_key().public_bytes_raw()
OTHER = generate_signer().public_key().public_bytes_raw()


def _envelope() -> dict:
    """A signed envelope whose `sig` ends in padding and carries a "+" or "/", so every other form differs."""
    for i in range(1000):
        env = dsse.sign_envelope(b'{"a":%d}' % i, SIGNER, payload_type=PAYLOAD_TYPE, keyid="")
        sig = env["signatures"][0]["sig"]
        if sig.endswith("=") and any(c in sig for c in "+/"):
            return env
    raise AssertionError("no envelope with a padded sig that differs between the alphabets")


ENV = _envelope()
SIG = ENV["signatures"][0]["sig"]
RAW = base64.b64decode(SIG)


def _mixed(sig: str) -> str:
    first = min(i for i, c in enumerate(sig) if c in "+/")
    return sig[:first] + {"+": "-", "/": "_"}[sig[first]] + sig[first + 1:]


def _with_sig(sig: str) -> dict:
    return dict(ENV, signatures=[{"sig": sig}])


# (case, envelope, key, Ed25519 checks the verifier runs). The first three are controls, one check each.
CASES = {
    "control, the intact envelope": (ENV, PUB, 1),
    "control, a flipped bit in the signature": (_with_sig(base64.b64encode(bytes([RAW[0] ^ 1]) + RAW[1:]).decode()),
                                                PUB, 1),
    "control, another key": (ENV, OTHER, 1),
    "a sig in the standard alphabet without its padding": (_with_sig(SIG.rstrip("=")), PUB, 0),
    "a sig in the URL-safe alphabet without its padding": (
        _with_sig(base64.urlsafe_b64encode(RAW).decode().rstrip("=")), PUB, 0),
    "a sig that mixes the two alphabets": (_with_sig(_mixed(SIG)), PUB, 0),
    "a payloadType other than the pinned one": (dict(ENV, payloadType="application/json"), PUB, 0),
}


@pytest.mark.parametrize("case", sorted(CASES))
def test_the_count_of_ed25519_checks_for_each_case(monkeypatch, case):
    env, key, expected = CASES[case]
    calls = []
    real = dsse.verify_ed25519_pinned

    def counting(*args, **kwargs):
        calls.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(dsse, "verify_ed25519_pinned", counting)
    verdict = dsse.verify_envelope(env, key, payload_type=PAYLOAD_TYPE)
    assert len(calls) == expected, (case, len(calls))
    assert verdict is (case == "control, the intact envelope"), (case, verdict)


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


# The text part. A claim that a signature was checked, a case with no check, and the words that say so.
CLAIM = re.compile(r"\b(?:is|was|are|were) checked and (?:does|do|did) not verify|\bchecked and failed\b", re.I)
NO_CHECK = "no signature is checked"
SIG_CASE = re.compile(r"`sig`|\bsig without its padding\b", re.I)
TYPE_CASE = re.compile(r"\b(?:another|other) `?payloadType`?|`?payloadType`? other than", re.I)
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


def _sentence_problems(place: str, text: str) -> list:
    problems, named = [], 0
    for sentence in _sentences(text):
        if not (SIG_CASE.search(sentence) or TYPE_CASE.search(sentence)):
            continue
        named += 1
        if NO_CHECK not in sentence:
            problems.append(f"{place}: names a case with no check and does not say so: {sentence[:200]}")
        if CLAIM.search(sentence):
            problems.append(f"{place}: calls a case with no check checked: {sentence[:200]}")
    if not named:
        problems.append(f"{place}: names neither case, so there is nothing to judge")
    return problems


@pytest.mark.parametrize("start", ENTRIES)
def test_a_changelog_entry_says_no_signature_is_checked_for_the_two_cases(start):
    assert _sentence_problems(start[:60], _changelog_entry(start)) == []


@pytest.mark.parametrize("rel", DOCSTRINGS)
def test_a_docstring_says_no_signature_is_checked_for_the_two_cases(rel):
    assert _sentence_problems(rel, _docstring(rel)) == []


def _comment_problems(place: str, comment: str) -> list:
    """A comment over the cases names them by what follows it, so it is judged as a whole."""
    problems = []
    if NO_CHECK not in comment:
        problems.append(f"{place}: introduces cases with no check and does not say so: {comment[:200]}")
    if CLAIM.search(comment):
        problems.append(f"{place}: calls a case with no check checked: {comment[:200]}")
    return problems


@pytest.mark.parametrize("rel,anchor", COMMENTS)
def test_a_comment_over_the_cases_says_no_signature_is_checked(rel, anchor):
    assert _comment_problems(rel, _comment_above(rel, anchor)) == []


def test_control_the_text_rule_fails_the_sentences_main_carried():
    """The rule judged against the wording of main c8fabf2c, one sentence of each kind: each fails."""
    old = [
        "A signature that was checked and does not verify, a `sig` in another base64 form among them, stays exit 1, "
        "and so does a `payloadType` other than the in-toto type.",
        "A signature that is checked and does not verify, another key and another `payloadType` among them, stays "
        "exit 1, and both alphabets with padding still verify.",
        "A signature that was checked and does not verify stays a crypto failure (exit 1), and that includes a `sig` "
        "in another base64 form, which is a signature that does not verify, and a payloadType other than the one "
        "pinned.",
    ]
    for sentence in old:
        assert _sentence_problems("old", sentence), sentence
    for comment in ("Signatures that are checked and do not verify: a verification failure on both sides.",
                    "crypto_ok is False when a signature was checked and failed, None when the envelope gave nothing "
                    "to check; the second is input not in the profile's shape and stays a gap below."):
        assert _comment_problems("old", comment), comment
