"""Under every type that is not one of our two, the library demands a boolean `passed` in every claim, as the CLI does.

THE FINDING. Deep gate E for 7.0.0, cloud lens L3, finding C700E-L3-01, confirmed by two of three jurors. The rule
that the library demands `passed` under the type URI of the upstream eval-result draft hung on the exact text of that
URI (`_judge_upstream_claim_passed`). Measured at 310936a3: the URI with a trailing slash, and
https://in-toto.io/attestation/eval-result/v0.2, gave `ok` True and `predicate_claim_ok` None for a claim without
`passed` or with `passed` "false", with the type expected and with the check opted out, while
`proofbundle intoto --verify` refused the same signed statement with exit 1. Target Z9 of the preregistration of run E:
a foreign type of the eval result without `passed` is refused alike by library and CLI.

THE RULE HELD HERE. A statement of a type that is not one of `EVAL_RESULT_PREDICATE_TYPES` whose predicate carries
`claims` must carry a boolean `passed` in every claim, or the library gives `ok` False and `predicate_claim_ok` False
and names the claim. Held as controls: our v0.1 without `passed` verifies in both, a foreign statement whose every
claim carries `passed` true verifies in the library when the caller expects its type, the CLI refuses every foreign
type (exit 1) with or without `passed`, and a foreign statement without claims is judged as before with the check
opted out (WP-I1, tests/test_predicate_type_enforcement.py), `ok` true as scripts/pre_tag_attestation.py reads it.
"""
from __future__ import annotations

import base64
import copy
import io
import json
from contextlib import redirect_stderr, redirect_stdout

import pytest

from proofbundle import dsse, intoto
from proofbundle.cli import main
from proofbundle.emit import generate_signer

UPSTREAM = "https://in-toto.io/attestation/eval-result/v0.1"
FOREIGN = [UPSTREAM + "/", "https://in-toto.io/attestation/eval-result/v0.2", "https://example.org/attestation/x/v1"]
CLAIM = {"metric": "m", "comparator": ">=", "threshold": "0.5"}
WITHOUT = [("no passed", dict(CLAIM)), ("passed 'false'", dict(CLAIM, passed="false")), ("passed 0", dict(CLAIM, passed=0))]


def _statement(predicate_type: str, claims: list) -> dict:
    return {"_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": "artifact", "digest": {"sha256": "a" * 64}}],
            "predicateType": predicate_type,
            "predicate": {"verifier": {"id": "https://b7n0de.com/proofbundle"}, "evaluatedAt": "2026-10-17T12:00:00Z",
                          "suite": {"name": "s", "version": "1"}, "claims": claims, "sampleSize": 1,
                          "commitments": {"model": {"alg": "sha256-salted-v1", "value": "a1" * 32, "salted": True},
                                          "dataset": {"alg": "sha256-salted-v1", "value": "b2" * 32, "salted": True}},
                          "assuranceLevel": "self_attested", "subjectProfile": "receipt"}}


@pytest.fixture(scope="module")
def signer():
    return generate_signer()


def _sign(signer, statement: dict) -> dict:
    body = json.dumps(statement, separators=(",", ":"), sort_keys=True).encode()
    return dsse.sign_envelope(body, signer, payload_type=intoto.INTOTO_STATEMENT_PAYLOAD_TYPE)


def _pub(signer) -> bytes:
    return signer.public_key().public_bytes_raw()


def _cli(signer, env: dict, tmp_path) -> int:
    f = tmp_path / "e.json"
    f.write_text(json.dumps(env), encoding="utf-8")
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        return main(["intoto", str(f), "--verify", "--pub", base64.b64encode(_pub(signer)).decode()])


@pytest.mark.parametrize("expected", ["the type", None], ids=["type expected", "check opted out"])
@pytest.mark.parametrize("name, claim", WITHOUT, ids=[w[0] for w in WITHOUT])
@pytest.mark.parametrize("typ", FOREIGN)
def test_a_foreign_type_without_a_boolean_passed_is_refused_by_the_library(signer, typ, name, claim, expected):
    env = _sign(signer, _statement(typ, [dict(CLAIM, passed=True), claim]))
    r = intoto.verify_eval_result_dsse(env, _pub(signer), expected_predicate_type=typ if expected else None)
    assert r["signature_ok"] is True, r
    assert (r["ok"], r["predicate_claim_ok"]) == (False, False), r
    assert r["predicate_member_detail"].startswith("predicate claims[1].passed:"), r
    assert typ in r["predicate_member_detail"], r


@pytest.mark.parametrize("typ", FOREIGN)
def test_library_and_cli_agree_on_a_foreign_type_without_passed(signer, tmp_path, typ):
    env = _sign(signer, _statement(typ, [dict(CLAIM)]))
    lib_ok = intoto.verify_eval_result_dsse(copy.deepcopy(env), _pub(signer), expected_predicate_type=typ)["ok"]
    assert (lib_ok, _cli(signer, env, tmp_path) != 0) == (False, True)


def test_the_upstream_reason_is_worded_as_before(signer):
    r = intoto.verify_eval_result_dsse(_sign(signer, _statement(UPSTREAM, [dict(CLAIM)])), _pub(signer),
                                       expected_predicate_type=UPSTREAM)
    assert r["predicate_member_detail"] == ("predicate claims[0].passed: is required by the upstream eval-result draft "
                                            f"({UPSTREAM}) and absent"), r


@pytest.mark.parametrize("typ", FOREIGN)
def test_CONTROL_a_foreign_type_with_passed_in_every_claim_verifies_in_the_library(signer, typ):
    env = _sign(signer, _statement(typ, [dict(CLAIM, passed=True), dict(CLAIM, passed=False)]))
    r = intoto.verify_eval_result_dsse(env, _pub(signer), expected_predicate_type=typ)
    assert r["ok"] is True, r


@pytest.mark.parametrize("typ", FOREIGN)
def test_CONTROL_the_cli_refuses_every_foreign_type_with_passed_too(signer, tmp_path, typ):
    assert _cli(signer, _sign(signer, _statement(typ, [dict(CLAIM, passed=True)])), tmp_path) == 1


def test_CONTROL_our_v01_without_passed_still_verifies_in_both(signer, tmp_path):
    env = _sign(signer, _statement(intoto.EVAL_RESULT_PREDICATE_TYPE, [dict(CLAIM)]))
    assert intoto.verify_eval_result_dsse(copy.deepcopy(env), _pub(signer))["ok"] is True
    assert _cli(signer, env, tmp_path) == 0


def test_CONTROL_a_foreign_statement_without_claims_is_judged_as_before(signer):
    st = {"_type": "https://in-toto.io/Statement/v1", "subject": [{"name": "a", "digest": {"sha256": "a" * 64}}],
          "predicateType": "https://example.org/attestation/pre-tag/v1", "predicate": {"releaseVersion": "7.0.0"}}
    r = intoto.verify_eval_result_dsse(_sign(signer, st), _pub(signer), expected_predicate_type=None)
    assert (r["ok"], r["signature_ok"], r["content_root_ok"], r["statement_ok"]) == (True, True, True, True), r
    assert r["predicate_claim_ok"] is None and r["predicate_member_detail"] == "", r
