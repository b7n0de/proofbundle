"""A value of the wrong form is refused, never read as absent (deep gate of 7.0.0, fix class C).

Four findings of one class, measured at bba68b11: a value whose form the reader did not accept was treated as if it
were not there, and the verdict passed where the same value in its right form, or its absence, would not have.

C700-L3-02 and C700-L3-03 (P2). Under the type URI of the upstream eval-result draft, `verify_eval_result_dsse`
returned ok True for a claim whose `passed` is null, "false", 0 or [true], for a `claims` that is absent, empty,
null, an object or holds only entries that are no objects, and for a predicate that is no object. The draft writes
`claims` as an array of one or more claim objects and `passed` as a boolean.

C700-L2-05 (P3). `evaluate_public_transparency` dropped a `consistency_confirmed` of 0, "False", "no" or 0.0
without a word beside a verified proof, where False is a FAIL.

C700-L2-02 (P3). A CCF consistency receipt whose protected `ccf.v1` txid names seqno 14 as "2.014", "02.14" or the
integer 14 passed beside a checkpoint of size 13, where "2.14" is a FAIL: the size was read as absent.

The expected values come from the drafts and the existing rules of the same surfaces, not from the code under test;
the RFC 6962 and CCF constructions are the own reference of tests/test_557_consistency_needs_a_verified_proof.py.
"""
from __future__ import annotations

import base64

import pytest

from proofbundle import dsse, generate_signer
from proofbundle.intoto import (CONTENT_ROOT_ALG, INTOTO_STATEMENT_PAYLOAD_TYPE, _declare_content_root_alg,
                                _serialize_statement, verify_eval_result_dsse)
from proofbundle.public_transparency import evaluate_public_transparency

try:
    import test_557_consistency_needs_a_verified_proof as t557
except ImportError:  # pragma: no cover - run as a package
    from tests import test_557_consistency_needs_a_verified_proof as t557

UPSTREAM = "https://in-toto.io/attestation/eval-result/v0.1"
_SIGNER = generate_signer()
_PUB = _SIGNER.public_key().public_bytes_raw()
_CLAIM = {"metric": "acc", "comparator": ">=", "threshold": "0.8"}


def _upstream(predicate):
    statement = _declare_content_root_alg({"_type": "https://in-toto.io/Statement/v1",
                                           "subject": [{"name": "m", "digest": {"sha256": "a" * 64}}],
                                           "predicateType": UPSTREAM, "predicate": predicate}, CONTENT_ROOT_ALG)
    env = dsse.sign_envelope(_serialize_statement(statement, CONTENT_ROOT_ALG), _SIGNER,
                             payload_type=INTOTO_STATEMENT_PAYLOAD_TYPE)
    return verify_eval_result_dsse(env, _PUB, expected_predicate_type=UPSTREAM)


# name -> (predicate, the start of the reason)
_UPSTREAM_REFUSED = {
    "passed null": ({"claims": [dict(_CLAIM, passed=None)]}, "predicate claims[0].passed: must be a boolean"),
    "passed the text false": ({"claims": [dict(_CLAIM, passed="false")]}, "predicate claims[0].passed: must be a boolean"),
    "passed the number 0": ({"claims": [dict(_CLAIM, passed=0)]}, "predicate claims[0].passed: must be a boolean"),
    "passed a list": ({"claims": [dict(_CLAIM, passed=[True])]}, "predicate claims[0].passed: must be a boolean"),
    "passed absent (before 7.0.0 too)": ({"claims": [dict(_CLAIM)]}, "predicate claims[0].passed: is required"),
    "the second claim's passed is wrong": ({"claims": [dict(_CLAIM, passed=True), dict(_CLAIM, passed=1)]},
                                           "predicate claims[1].passed: must be a boolean"),
    "claims absent": ({}, "predicate claims: must be an array of one or more claims"),
    "claims empty": ({"claims": []}, "predicate claims: must be an array of one or more claims"),
    "claims null": ({"claims": None}, "predicate claims: must be an array of one or more claims"),
    "claims an object": ({"claims": dict(_CLAIM, passed=True)}, "predicate claims: must be an array of one or more claims"),
    "claims [5]": ({"claims": [5]}, "predicate claims[0]: must be an object"),
    "claims [\"x\"]": ({"claims": ["x"]}, "predicate claims[0]: must be an object"),
    "predicate a list": ([dict(_CLAIM, passed=True)], "predicate: must be an object"),
    "predicate null": (None, "predicate: must be an object"),
    "predicate a text": ("x", "predicate: must be an object"),
}


@pytest.mark.parametrize("fall", sorted(_UPSTREAM_REFUSED))
def test_an_upstream_statement_of_the_wrong_form_is_refused(fall):
    predicate, grund = _UPSTREAM_REFUSED[fall]
    r = _upstream(predicate)
    assert r["ok"] is False, r
    assert r["predicate_claim_ok"] is False, r
    assert r["predicate_member_detail"].startswith(grund), r["predicate_member_detail"]
    assert UPSTREAM in r["predicate_member_detail"]


def test_control_an_upstream_statement_of_the_right_form_verifies():
    for claims in ([dict(_CLAIM, passed=True)], [dict(_CLAIM, passed=False), dict(_CLAIM, passed=True)]):
        r = _upstream({"claims": claims})
        assert r["ok"] is True, r
        assert r["predicate_member_detail"] == "", r


def test_control_the_reason_for_an_absent_passed_is_word_for_word_as_before():
    r = _upstream({"claims": [dict(_CLAIM)]})
    assert r["predicate_member_detail"] == (
        f"predicate claims[0].passed: is required by the upstream eval-result draft ({UPSTREAM}) and absent")


# ---- C700-L2-05: consistency_confirmed --------------------------------------------------------------
def _rfc6962(**kw):
    d1, d, proof = t557._honest()
    note, vk = t557._checkpoint(len(d), t557._mth(d))
    beweis = t557._proof_input(old_origin=t557.ORIGIN, old_tree_size=len(d1), old_root_b64=t557._b64(t557._mth(d1)),
                               proof_b64=proof)
    return evaluate_public_transparency(note, t557.POLICY, log_vkey=vk, consistency_proof=beweis, **kw)


@pytest.mark.parametrize("wert", [0, "False", "no", 0.0, 1, "yes", [True], {}])
def test_a_consistency_statement_of_another_form_is_a_fail_beside_a_verified_proof(wert):
    r = _rfc6962(consistency_confirmed=wert)
    assert r["statuses"]["CONSISTENCY"] == "FAIL", r
    assert r["PUBLIC_TRANSPARENCY"] == "FAIL", r
    assert any(e.startswith("consistency_confirmed must be True, False or None") for e in r["errors"]), r["errors"]


@pytest.mark.parametrize("wert,status", [(None, "PASS"), (True, "PASS"), (False, "FAIL")])
def test_control_the_three_forms_keep_their_verdicts(wert, status):
    r = _rfc6962(consistency_confirmed=wert)
    assert r["statuses"]["CONSISTENCY"] == status, r
    assert not any("must be True, False or None" in e for e in r["errors"]), r["errors"]


# ---- C700-L2-02: the CCF txid -----------------------------------------------------------------------
def _ccf(txid, *, n=13, m=5):
    b1 = t557._leaves(m)
    b2 = b1 + t557._leaves(n - m, b"new")
    rc, tr = t557._ccf_receipt(b2, m, n, txid)
    note, vk = t557._checkpoint(n, t557._ccf_root(b2))
    return evaluate_public_transparency(note, t557.POLICY, log_vkey=vk,
                                        consistency_proof=t557._ccf_input(rc, tr, m, t557._ccf_root(b1)))


@pytest.mark.parametrize("txid", ["2.014", "02.14", 14, "2.013", "02.13", 13, "", "2.", ".13", "2.13 ", "x"])
def test_a_txid_that_is_no_view_seqno_is_refused_beside_a_newer_size(txid):
    r = _ccf(txid)
    assert r["statuses"]["CONSISTENCY"] == "FAIL", r
    assert any("consistency_newer_size_mismatch" in e and "no CCF transaction ID" in e for e in r["errors"]), r["errors"]


def test_a_txid_that_is_a_float_is_refused_earlier_as_malformed():
    """The strict CBOR reader refuses a float before any status, so this form never reaches the size rule; it is a
    FAIL all the same (measured at the fix)."""
    r = _ccf(2.13)
    assert r["statuses"]["CONSISTENCY"] == "FAIL", r
    assert any("malformed" in e and "float" in e for e in r["errors"]), r["errors"]


@pytest.mark.parametrize("txid,status", [("2.13", "PASS"), ("2.14", "FAIL"), (None, "PASS")])
def test_control_a_canonical_txid_and_no_txid_keep_their_verdicts(txid, status):
    r = _ccf(txid)
    assert r["statuses"]["CONSISTENCY"] == status, r
    assert not any("no CCF transaction ID" in e for e in r["errors"]), r["errors"]


def _ccf_roh(ccf_v1, *, n=13, m=5):
    b1 = t557._leaves(m)
    b2 = b1 + t557._leaves(n - m, b"new")
    rc, tr = t557._ccf_receipt(b2, m, n, None, ccf_v1_roh=ccf_v1)
    note, vk = t557._checkpoint(n, t557._ccf_root(b2))
    return evaluate_public_transparency(note, t557.POLICY, log_vkey=vk,
                                        consistency_proof=t557._ccf_input(rc, tr, m, t557._ccf_root(b1)))


@pytest.mark.parametrize("ccf_v1", [[{"txid": "2.14"}], [{"txid": "2.13"}], "2.13", 13, [], True])
def test_a_ccf_v1_that_is_no_map_is_refused_beside_a_newer_size(ccf_v1):
    """Review round 1 of the fix: a ccf.v1 value that is present but no map was read as no txid at all, so a receipt
    whose header names seqno 14 in a list passed beside a size of 13. Present is present, whatever its form."""
    r = _ccf_roh(ccf_v1)
    assert r["statuses"]["CONSISTENCY"] == "FAIL", r
    assert any("consistency_newer_size_mismatch" in e for e in r["errors"]), r["errors"]


def test_control_a_ccf_v1_map_without_txid_and_the_right_map_keep_their_verdicts():
    """A map without txid names none, as before (no txid read); the right map agrees with the size."""
    assert _ccf_roh({"other": 1})["statuses"]["CONSISTENCY"] == "PASS"
    assert _ccf_roh({"txid": "2.13"})["statuses"]["CONSISTENCY"] == "PASS"


def test_without_a_newer_size_a_txid_of_another_form_is_not_judged():
    """The rule cross-checks a newer size the caller gives; without one, as in the Rust second verifier's call,
    a txid is not read, in any form."""
    from proofbundle.scitt_ccf import verify_consistency_receipt  # noqa: PLC0415
    b1 = t557._leaves(5)
    b2 = b1 + t557._leaves(8, b"new")
    for txid in ("2.014", 14, "2.13"):
        rc, tr = t557._ccf_receipt(b2, 5, 13, txid)
        res = verify_consistency_receipt(rc, older_root=t557._ccf_root(b1), older_issuer="probe.example", rp_trust=tr)
        assert res.status == "confirmed_without_tree_sizes", (txid, res)
