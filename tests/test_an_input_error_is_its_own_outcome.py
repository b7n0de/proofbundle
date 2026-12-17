"""The input error of the receipt procedure is its own outcome of the statement check: no status, not accepted.

Draft 2 (mappings) Section 5.2.2, step 5: if the verification procedure of the receipts draft stops with a
resource-limit error, or with the input error of its Section 5 because the receipt key is not 32 octets,
"propagate that error and stop without accepting the statement". The statement check already propagated the
resource limit as ``resource_limit`` (tests/test_a_resource_limit_is_its_own_outcome.py). Until this test it
turned the input error into the status ``receipt_not_verified`` with the error named in its detail, the status a
receipt that FAILS a step gets. A key of the wrong length is a fault of the relying party's configuration, not a
property of the receipt: it now gives ``input_error``, which is no status of Section 5.2.2, and the statement is
not accepted. The owner chose to change the code and keep the text of the draft (2026-12-17).

A 32-byte key that is not the receipt's key is no input error: the receipt procedure runs and fails step 10 (the
receipt's key hint is not that key), so that stays ``receipt_not_verified``. The forward direction is unchanged: it
makes no statement and raises.
"""
from __future__ import annotations

import base64
import importlib.util
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from proofbundle import signed_eval_receipt as ser

REPO = Path(__file__).resolve().parents[1]
DRAFT1 = json.loads((REPO / "tests" / "fixtures" / "signed_eval_receipt" / "draft1_vectors.json")
                    .read_text(encoding="utf-8"))
COSE = json.loads((REPO / "tests" / "fixtures" / "receipt_cose" / "vectors.json").read_text(encoding="utf-8"))
#: The Draft 1 PURE TEST seed of the issuer key, written out (tests/test_sdist_ohne_signierwerkzeug.py).
_DRAFT_TEST_SEED = b'#eR\x04\x10t\x8d\xe8w\x8bTD\x10\xb1W\x92\xfc\xf1t\xe0\xfb\xa4\x80j\x8c\x1a\xfb\xdb\xb0\x94k\x07'
KEY = Ed25519PrivateKey.from_private_bytes(_DRAFT_TEST_SEED)
PUB = KEY.public_key().public_bytes_raw()
B1_TEXT = DRAFT1["payloads"]["B1"]["text"].encode("utf-8")
P1 = next(x for x in DRAFT1["vectors"] if x["id"] == "P1")["receipt_text"].encode("utf-8").replace(
    b"@B1@", base64.b64encode(B1_TEXT))
B1_STATEMENT = bytes.fromhex(next(v for v in COSE["backward"] if v["id"] == "B1")["statement_hex"])
PAIRS = [(COSE["issuer"], PUB)]
needs_cbor2 = pytest.mark.skipif(importlib.util.find_spec("cbor2") is None,
                                 reason="the [scitt] extra (cbor2) is not installed")

#: Receipt keys the receipt procedure refuses as an input error: no value of exactly 32 bytes.
INPUT_ERROR_KEYS = [PUB[:31], PUB + b"\x00", b"", bytearray(PUB[:31]), PUB.hex(), None, 32]
INPUT_ERROR_IDS = ["31 bytes", "33 bytes", "empty", "bytearray of 31", "the key as hex text", "None", "the int 32"]


@pytest.mark.parametrize("key", INPUT_ERROR_KEYS, ids=INPUT_ERROR_IDS)
def test_the_receipt_procedure_reports_these_keys_as_an_input_error(key):
    verdict = ser.verify_signed_eval_receipt(P1, key)
    assert (verdict.ok, verdict.input_error, verdict.step) == (False, True, None), verdict


@needs_cbor2
@pytest.mark.parametrize("key", INPUT_ERROR_KEYS, ids=INPUT_ERROR_IDS)
def test_the_statement_check_propagates_the_input_error_as_its_own_outcome(key):
    from proofbundle import receipt_cose as rc
    result = rc.check_statement(B1_STATEMENT, receipt=P1, receipt_key=key, statement_keys=PAIRS)
    assert (result.status, result.ok) == ("input_error", False), (result.status, result.detail)
    assert result.status not in ("receipt_not_verified", "malformed")
    assert result.receipt_step is None
    assert "input error" in result.detail and result.detail.startswith("step 5 "), result.detail


@needs_cbor2
def test_input_error_is_an_outcome_and_no_status_of_section_5_2_2():
    from proofbundle import receipt_cose as rc
    assert rc.INPUT_ERROR == "input_error"
    assert rc.INPUT_ERROR in rc.STATUSES
    assert rc.STATUSES.count(rc.INPUT_ERROR) == 1


@needs_cbor2
def test_the_controls_keep_their_outcomes():
    """The right key accepts B1 with P1; another valid 32-byte key is no input error, the procedure runs and fails
    step 10, and the statement stays receipt_not_verified with that step named; the resource limit stays
    resource_limit."""
    from proofbundle import receipt_cose as rc
    assert rc.check_statement(B1_STATEMENT, receipt=P1, receipt_key=PUB, statement_keys=PAIRS).ok
    other = Ed25519PrivateKey.from_private_bytes(bytes(range(32))).public_key().public_bytes_raw()
    assert other != PUB and len(other) == 32
    v = ser.verify_signed_eval_receipt(P1, other)
    assert (v.ok, v.input_error, v.step) == (False, False, 10), v
    result = rc.check_statement(B1_STATEMENT, receipt=P1, receipt_key=other, statement_keys=PAIRS)
    assert (result.status, result.receipt_step) == ("receipt_not_verified", "10"), (result.status, result.detail)
    schema = b'"schema":"' + ser.RECEIPT_TYPE.encode("ascii") + b'"'
    deep = P1.replace(schema, b'"schema":' + b"[" * 200 + b"]" * 200)
    assert rc.check_statement(B1_STATEMENT, receipt=deep, receipt_key=PUB,
                              statement_keys=PAIRS).status == rc.RESOURCE_LIMIT


@needs_cbor2
def test_the_forward_direction_still_makes_no_statement_for_such_a_key():
    from proofbundle import receipt_cose as rc
    with pytest.raises(rc.ReceiptCoseError):
        rc.receipt_to_statement(P1, PUB[:31], KEY, issuer=COSE["issuer"])
