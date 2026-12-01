"""A producer writes nothing its own verifier refuses: JCS bytes within the readers' input budget, and a
subjectProfile in the form proofbundle writes.

Two findings of deep gate D for 7.0.0, one class.

C700-L1-02. `canonicalize_statement` and the object path of `statement_content_root` bounded each string, the
nodes and the depth, and not the bytes RFC 8785 writes for them. Measured on main c8fabf2c, an object of two
strings of 999000 control characters each (each under `string_len`) was written as 11988015 bytes and hashed,
and `loads_strict` and `pb_verify_rs strict-parse` both refuse those bytes with `input_bytes`. The Rust
`content-root` had the same gap: an input within the budget is written longer when it holds numbers such as
`1e15`, which RFC 8785 writes as sixteen digits, and it printed a root over bytes its own parser refuses. Both
now refuse what they would write past `input_bytes`.

C700-L3-04. `to_eval_result_predicate` read `subject_profile` as text only. Measured on main c8fabf2c, it wrote
`public_model`, `release_gate` and `Public-Model`, the last of which its own verifier refuses, while
`resolve_subject`, the exporters and `to_eval_result_v02_predicate` refuse every form but the hyphen forms and
the CHANGELOG said what proofbundle writes is unchanged. It now refuses them as they do, and so does
`to_eval_result_statement`, which builds its predicate through it.

THE PROPERTY. The bytes `canonicalize_statement` returns are read by `loads_strict`, up to exactly `input_bytes`
and not one byte more, and both verifiers answer one content-root operation alike. Every subject profile the
eval-result builders accept is one their verifier reads, and a statement built and signed with it verifies.

LIMITS, said here. The bytes are measured after RFC 8785 wrote them, so writing them still costs what it cost;
the budget bounds what is returned, not the work. The Rust parity is measured on inputs that grow when written
(numbers): one far past the bound with its control, and two at the bound itself, exactly `input_bytes` and one
byte more.
"""
from __future__ import annotations

import base64
import json
import subprocess
from pathlib import Path

import pytest

from proofbundle import dsse, generate_signer, intoto
from proofbundle._strict_json import loads_strict
from proofbundle.budget import DEFAULT_BUDGET, BudgetExceeded
from proofbundle.canonical import canonicalize_statement, statement_content_root
from proofbundle.errors import BundleFormatError
from proofbundle.evalclaim import build_eval_claim, decode_eval_claim, emit_eval_receipt, issuer_fingerprint

try:
    import _pb_verify_rs  # tests/_pb_verify_rs.py, the one way to the binary
    from _lastdeckel import gedeckelt  # LAUF11-L3: a load built from a budget is capped
except ModuleNotFoundError:  # `python -m unittest tests.<module>` puts the root on sys.path
    from tests import _pb_verify_rs
    from tests._lastdeckel import gedeckelt

# Each load built from a budget value is capped by the memory a test may use (LAUF11-L3): a mutant that raises the budget
# then fails the boundary cases below instead of growing the run.
LIMIT = gedeckelt(DEFAULT_BUDGET.input_bytes, bytes_je_element=1)
MILLION = gedeckelt(DEFAULT_BUDGET.string_len, bytes_je_element=1)


# C700-L1-02 -----------------------------------------------------------------------------------------------

def test_the_finding_two_strings_of_control_characters_are_refused_before_any_byte_is_returned():
    probe = {"a": "\x01" * 999_000, "b": "\x01" * 999_000}
    with pytest.raises(BudgetExceeded, match="input_bytes"):
        canonicalize_statement(probe)
    with pytest.raises(BudgetExceeded, match="input_bytes"):
        statement_content_root(probe)


def test_control_one_such_string_is_written_and_read_back():
    control = {"v": "\x01" * 999_000}
    written = canonicalize_statement(control)
    assert len(written) == 5_994_008
    assert loads_strict(written) == control
    assert len(statement_content_root(control)) == 32


def _strings_of_total_length(total: int) -> list:
    """Strings whose JCS array is exactly ``total`` bytes: 8 of a million characters and one of the rest."""
    head = 2 + 8 * (MILLION + 2) + 8 + 2   # brackets, eight strings with quotes, eight commas, the last quotes
    return ["a" * MILLION] * 8 + ["a" * (total - head)]


def test_the_bound_is_exactly_input_bytes():
    at = _strings_of_total_length(LIMIT)
    written = canonicalize_statement(at)
    assert len(written) == LIMIT
    assert loads_strict(written) == at
    with pytest.raises(BudgetExceeded, match="input_bytes"):
        canonicalize_statement(_strings_of_total_length(LIMIT + 1))


def _grows_when_written(strings: int, length: int, numbers: int) -> bytes:
    """A JSON array within the input budget whose JCS form is longer: `1e15` is written as sixteen digits."""
    return ("[" + ",".join(['"' + "a" * length + '"'] * strings + ["1e15"] * numbers) + "]").encode("ascii")


def _rust_content_root(tmp_path: Path, document: bytes) -> "tuple[int, str]":
    path = tmp_path / "statement.json"
    path.write_bytes(document)
    done = subprocess.run([str(_pb_verify_rs.binary_or_skip()), "content-root", str(path)],  # noqa: S603
                          capture_output=True, text=True, timeout=300)
    return done.returncode, (done.stdout + done.stderr).strip()


def test_both_verifiers_refuse_a_content_root_over_bytes_past_the_budget(tmp_path):
    document = _grows_when_written(7, MILLION, 199_990)
    assert len(document) <= LIMIT
    parsed = loads_strict(document)
    with pytest.raises(BudgetExceeded, match="input_bytes"):
        statement_content_root(parsed)
    rc, out = _rust_content_root(tmp_path, document)
    assert rc != 0 and "input_bytes" in out, (rc, out[-300:])


def test_control_both_verifiers_give_one_root_for_the_same_shape_within_the_budget(tmp_path):
    document = _grows_when_written(7, 100_000, 199_990)
    python = statement_content_root(loads_strict(document)).hex()
    rc, out = _rust_content_root(tmp_path, document)
    assert (rc, out) == (0, python)


def _document_written_as(total: int) -> bytes:
    """A JSON array whose JCS form is exactly ``total`` bytes and which is one byte shorter itself: eight strings of a
    million characters, one of the rest and the number `1e3`, which RFC 8785 writes as `1000`."""
    fixed = 8 * (MILLION + 2) + 2 + 3 + 9 + 2   # eight strings with quotes, the last quotes, "1e3", nine commas, brackets
    document = ("[" + ",".join(['"' + "a" * MILLION + '"'] * 8 + ['"' + "a" * (total - 1 - fixed) + '"', "1e3"])
                + "]").encode("ascii")
    assert len(document) == total - 1
    return document


@pytest.mark.parametrize("over", [0, 1])
def test_both_verifiers_hold_the_bound_at_exactly_input_bytes(tmp_path, over):
    """Review round 1 of the class fix (P2): the Rust bound measured at the edge, with an input both parsers read."""
    document = _document_written_as(LIMIT + over)
    assert len(document) <= LIMIT
    parsed = loads_strict(document)
    rc, out = _rust_content_root(tmp_path, document)
    if over:
        with pytest.raises(BudgetExceeded, match="input_bytes"):
            statement_content_root(parsed)
        assert rc != 0 and "input_bytes" in out, (rc, out[-300:])
    else:
        assert len(canonicalize_statement(parsed)) == LIMIT
        assert (rc, out) == (0, statement_content_root(parsed).hex())


# C700-L3-04 -----------------------------------------------------------------------------------------------

SIGNER = generate_signer()
PUB = SIGNER.public_key().public_bytes_raw()


def _claim() -> dict:
    claim, _ = build_eval_claim(suite="s", suite_version="1", metric="m", comparator=">=", threshold="0.9",
                                score="0.95", n=10, model_id="m", dataset_id="d", issuer=issuer_fingerprint(SIGNER),
                                timestamp="2026-07-05T12:00:00Z", model_salt=b"\x11" * 16, dataset_salt=b"\x11" * 16)
    return decode_eval_claim(emit_eval_receipt(claim, SIGNER))


CLAIM = _claim()
SUBJECT_SHA = "ab" * 32


@pytest.mark.parametrize("profile", ["public_model", "release_gate", "Public-Model", "receipt ", "bogus", ""])
def test_the_builders_refuse_a_profile_that_is_not_one_proofbundle_writes(profile):
    with pytest.raises(BundleFormatError, match="subject_profile must be one of receipt, public-model, release-gate"):
        intoto.to_eval_result_predicate(CLAIM, subject_profile=profile)
    with pytest.raises(BundleFormatError, match="subject_profile must be one of"):
        intoto.to_eval_result_statement(CLAIM, subject=[{"name": "x", "digest": {"sha256": SUBJECT_SHA}}],
                                        subject_profile=profile)


#: The three profiles proofbundle writes, named here and not read from the module, so that a profile lost there
#: fails this file instead of dropping its own case (review round 2 of the class fix, P2).
WRITTEN_PROFILES = ("receipt", "public-model", "release-gate")


def test_the_module_writes_exactly_the_three_profiles():
    assert intoto.SUBJECT_PROFILES == WRITTEN_PROFILES


@pytest.mark.parametrize("profile", WRITTEN_PROFILES)
def test_every_profile_a_builder_writes_is_one_its_verifier_reads(profile):
    predicate = intoto.to_eval_result_predicate(CLAIM, subject_profile=profile)
    assert predicate["subjectProfile"] == profile
    subject = intoto.resolve_subject(profile, CLAIM, subject_name="artifact", subject_sha256=SUBJECT_SHA)
    statement = intoto.to_eval_result_statement(CLAIM, subject=subject, subject_profile=profile)
    envelope = dsse.sign_envelope(canonicalize_statement(statement), SIGNER,
                                  payload_type=intoto.INTOTO_STATEMENT_PAYLOAD_TYPE)
    verdict = intoto.verify_eval_result_dsse(envelope, PUB)
    assert verdict["ok"] is True, verdict["content_root_detail"]
    signed = json.loads(base64.b64decode(envelope["payload"]))
    assert signed["predicate"]["subjectProfile"] == profile


def test_control_the_verifier_still_reads_the_snake_case_spelling_it_reads():
    """The reading side is unchanged: a signed statement that spells the profile in snake_case verifies."""
    statement = intoto.to_eval_result_statement(CLAIM, subject=intoto.resolve_subject(
        "public-model", CLAIM, subject_name="artifact", subject_sha256=SUBJECT_SHA), subject_profile="public-model")
    statement["predicate"]["subjectProfile"] = "public_model"
    envelope = dsse.sign_envelope(canonicalize_statement(statement), SIGNER,
                                  payload_type=intoto.INTOTO_STATEMENT_PAYLOAD_TYPE)
    assert intoto.verify_eval_result_dsse(envelope, PUB)["ok"] is True
