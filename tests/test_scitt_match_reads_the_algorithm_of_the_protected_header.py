"""`proofbundle scitt match` checks a signature only under a protected header that names Ed25519.

THE FINDING. docs/residual_risk/RESTRISIKO_661.md line 51: the reader checked the signature of a candidate with
Ed25519 under the supplied key, whatever algorithm its protected header named. A candidate whose header named -7
(ES256) or -35 (ES384) and whose signature was an Ed25519 signature under the key reported ``signature`` true. By the
owner's choice of 2026-11-21 the fix is part of 7.0.0: the algorithm of the protected header has to match the key.

THE RULE HELD HERE. The supplied key is an Ed25519 key. ``signature`` is the library's result only when label 1 of
the protected header is the integer -19 (Ed25519, RFC 9864) or -8 (EdDSA, RFC 9053); for any other algorithm, and for
a header that names none, it is False with a reason, with or without a ToBeSigned. The unprotected header is not
read for it. Only an integer key 1 is label 1 and only an integer value names an algorithm, because the strict reader
gives a CBOR true as the Python key True and a float as a float, and Python finds True under 1 and calls -19.0 equal
to -19.

Every candidate below carries a real Ed25519 signature under a throwaway key, over its own ToBeSigned as the oracle
of the interop folder builds it (``interop/scitt-statement-identification-03/check_cases.py``), so that only the
header decides. Each refusal case is red on main at 746c68db, where the same candidate reported ``signature`` true,
or null without a ToBeSigned.

THE KEY IS A LITERAL SEED, NOT THE ISSUER KEY OF THE INTEROP FOLDER. This file ships in the sdist, and
``tests/test_sdist_ohne_signierwerkzeug.py`` refuses a shipped file that loads key material from outside its own
source: a seed read from ``test_keys.json`` made that guard red. Which key signs does not matter here, because the
reader is given the public half of the same key.
"""
from __future__ import annotations

import base64
import contextlib
import importlib.util
import io
import json
import struct
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from proofbundle import cli
from proofbundle.scitt_statement_id import match_statement

REPO = Path(__file__).resolve().parents[1]
FOLDER = REPO / "interop" / "scitt-statement-identification-03"


def _oracle():
    spec = importlib.util.spec_from_file_location("_scitt_id_03_oracle_alg", FOLDER / "check_cases.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ORACLE = _oracle()
_SEED = bytes(range(32))    # a throwaway seed written out in the source; see the module docstring
_KEY = Ed25519PrivateKey.from_private_bytes(_SEED)
PUBLIC = _KEY.public_key().public_bytes_raw()
PAYLOAD = b"review"


def _bstr(b: bytes) -> bytes:
    return (bytes([0x40 + len(b)]) if len(b) < 24 else b"\x58" + bytes([len(b)])) + b


def _candidate(protected: bytes, unprotected: bytes = b"\xa0") -> tuple:
    """(reference, candidate): tag 18 over [protected, unprotected, PAYLOAD, an Ed25519 signature under the issuer
    key over the ToBeSigned with this protected header], and the ToBeSigned reference under SHA-256."""
    tbs = ORACLE.to_be_signed(protected, b"", PAYLOAD)
    candidate = b"\xd2\x84" + _bstr(protected) + unprotected + _bstr(PAYLOAD) + _bstr(_KEY.sign(tbs))
    reference = b"\x83\x2f\x6aToBeSigned\x58\x20" + ORACLE.digest(-16, tbs)
    return reference, candidate


def _match(protected: bytes, *, unprotected: bytes = b"\xa0", external_aad: bytes | None = b"",
           public_key: bytes | None = PUBLIC) -> dict:
    reference, candidate = _candidate(protected, unprotected)
    return match_statement(reference, candidate, scheme="ToBeSigned", alg=-16, external_aad=external_aad,
                           public_key=public_key)


#: Protected headers in CBOR: label 1 (alg) with each value.
ED25519 = b"\xa1\x01\x32"          # {1: -19}
EDDSA = b"\xa1\x01\x27"            # {1: -8}
ES256 = b"\xa1\x01\x26"            # {1: -7}
ES384 = b"\xa1\x01\x38\x22"        # {1: -35}
RS256 = b"\xa1\x01\x39\x01\x00"    # {1: -257}
A128GCM = b"\xa1\x01\x01"          # {1: 1}, a content encryption algorithm
TEXT = b"\xa1\x01\x65EdDSA"        # {1: "EdDSA"}
FLOAT = b"\xa1\x01\xfb" + struct.pack(">d", -19.0)    # {1: -19.0}
TRUE_KEY = b"\xa1\xf5\x32"         # {true: -19}, no label 1
OTHER_LABEL = b"\xa1\x04\x41k"     # {4: h'6b'}, a kid and no alg
EMPTY_MAP = b"\xa0"                # {}
EMPTY = b""                        # the empty protected header


@pytest.mark.parametrize("protected", [ED25519, EDDSA], ids=["-19", "-8"])
def test_CONTROL_a_header_that_names_ed25519_checks_the_signature(protected):
    res = _match(protected)
    assert (res["match"], res["signature"]) == ("MATCH", True), res["reasons"]
    assert not any("checks no signature" in r for r in res["reasons"])


def test_CONTROL_a_wrong_signature_under_ed25519_is_still_false():
    reference, candidate = _candidate(ED25519)
    broken = candidate[:-1] + bytes([candidate[-1] ^ 1])
    res = match_statement(reference, broken, scheme="ToBeSigned", alg=-16, external_aad=b"", public_key=PUBLIC)
    assert res["signature"] is False
    assert not any("checks no signature" in r for r in res["reasons"])


@pytest.mark.parametrize("protected, named", [
    (ES256, "-7"), (ES384, "-35"), (RS256, "-257"), (A128GCM, "1"), (TEXT, "EdDSA"), (FLOAT, "-19.0"),
], ids=["-7", "-35", "-257", "1", "text", "float"])
def test_a_header_that_names_another_algorithm_gives_false(protected, named):
    res = _match(protected)
    assert res["match"] == "MATCH"                # the digest is not the question here
    assert res["signature"] is False
    assert any(f"names alg {named}" in r or f"names alg '{named}'" in r for r in res["reasons"]), res["reasons"]


@pytest.mark.parametrize("protected", [EMPTY, EMPTY_MAP, OTHER_LABEL, TRUE_KEY],
                         ids=["empty", "empty-map", "kid-only", "true-key"])
def test_a_header_that_names_no_algorithm_gives_false(protected):
    res = _match(protected)
    assert res["signature"] is False
    assert any("names no algorithm" in r for r in res["reasons"]), res["reasons"]


def test_the_unprotected_header_does_not_name_the_algorithm():
    res = _match(EMPTY, unprotected=b"\xa1\x01\x32")    # {1: -19} only where it is not authenticated
    assert res["signature"] is False
    assert any("names no algorithm" in r for r in res["reasons"]), res["reasons"]


def test_a_wrong_algorithm_is_false_without_a_tobesigned_too():
    res = _match(ES256, external_aad=None)
    assert (res["match"], res["signature"]) == ("INDETERMINATE", False)
    res = _match(ED25519, external_aad=None)          # control: the right algorithm and no ToBeSigned stays null
    assert (res["match"], res["signature"]) == ("INDETERMINATE", None)


def test_without_a_key_nothing_is_said_about_the_signature():
    for protected in (ES256, EMPTY, ED25519):
        res = _match(protected, public_key=None)
        assert res["signature"] is None
        assert not any("checks no signature" in r for r in res["reasons"])


def test_a_real_es256_signature_is_false_for_the_reason_of_the_header():
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    tbs = ORACLE.to_be_signed(ES256, b"", PAYLOAD)
    r, s = decode_dss_signature(ec.derive_private_key(7, ec.SECP256R1()).sign(tbs, ec.ECDSA(hashes.SHA256())))
    candidate = b"\xd2\x84" + _bstr(ES256) + b"\xa0" + _bstr(PAYLOAD) + _bstr(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
    res = match_statement(b"\x83\x2f\x6aToBeSigned\x58\x20" + ORACLE.digest(-16, tbs), candidate, scheme="ToBeSigned",
                          alg=-16, external_aad=b"", public_key=PUBLIC)
    assert res["signature"] is False
    assert any("names alg -7" in r for r in res["reasons"]), res["reasons"]


def test_the_algorithms_are_those_receipt_cose_reads():
    from proofbundle import receipt_cose
    from proofbundle.scitt_statement_id import _ED25519_ALGS
    assert sorted(_ED25519_ALGS) == sorted(receipt_cose.ALGS) == [-19, -8]


def test_the_command_line_reports_the_refusal(tmp_path):
    reference, candidate = _candidate(ES256)
    (tmp_path / "r").write_bytes(reference)
    (tmp_path / "c").write_bytes(candidate)
    (tmp_path / "a").write_bytes(b"")
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main(["scitt", "match", str(tmp_path / "c"), "--reference", str(tmp_path / "r"), "--scheme",
                         "ToBeSigned", "--alg", "-16", "--external-aad", str(tmp_path / "a"), "--pub",
                         base64.b64encode(PUBLIC).decode(), "--json"])
    res = json.loads(out.getvalue())
    assert (code, res["match"], res["signature"]) == (0, "MATCH", False)
    assert any("names alg -7" in r for r in res["reasons"]), res["reasons"]
