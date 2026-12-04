"""`proofbundle scitt match` reads both headers of a candidate as RFC 9052 sections 3 and 3.1 ask, as `scitt_ccf` does.

THE FINDING. Deep gate E for 7.0.0, cloud lens L3, finding C700E-L3-04, confirmed by two of three jurors (J2 rated it
P1, J3 P0). At 310936a3 the reader checked the signature, and reported ``signature`` true, for a candidate whose
unprotected header carried crit [99], for one whose two headers both carried alg, and for one whose protected header
carried the key 2.0 with the value [99]. RFC 9052 section 3 makes a header label an integer or a text string and lets no
label stand in both headers; section 3.1 places crit in the protected header. `scitt_ccf` refuses all three: a label in
both buckets is malformed there, crit in the unprotected header is outside the profile
(tests/test_both_statement_surfaces_read_crit_and_alg_by_one_rule_d700r2.py), and its reader does not pass a key of
another type. So two SCITT surfaces of the package read the same header differently.

THE RULE HELD HERE. ``signature`` is False with a reason when a key of either header is not an integer or a text
string, when the unprotected header carries crit (label 2), or when a label stands in both headers; labels are the same
only when type and value are, so the integer 1 and the text "1" are two labels. Every candidate carries a real Ed25519
signature under a throwaway key over its own ToBeSigned, built as the oracle of the interop folder builds it, so that
only the headers decide. Each refused case is red at the parent of the fix, and each control stays green there.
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
    spec = importlib.util.spec_from_file_location("_scitt_id_03_oracle_headers", FOLDER / "check_cases.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ORACLE = _oracle()
_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))    # a throwaway seed written out in the source
PUBLIC = _KEY.public_key().public_bytes_raw()
PAYLOAD = b"review"


def _bstr(b: bytes) -> bytes:
    return (bytes([0x40 + len(b)]) if len(b) < 24 else b"\x58" + bytes([len(b)])) + b


def _match(protected: bytes, unprotected: bytes) -> dict:
    tbs = ORACLE.to_be_signed(protected, b"", PAYLOAD)
    candidate = b"\xd2\x84" + _bstr(protected) + unprotected + _bstr(PAYLOAD) + _bstr(_KEY.sign(tbs))
    reference = b"\x83\x2f\x6aToBeSigned\x58\x20" + ORACLE.digest(-16, tbs)
    return match_statement(reference, candidate, scheme="ToBeSigned", alg=-16, external_aad=b"", public_key=PUBLIC)


ALG = b"\x01\x32"                                   # 1: -19
FLOAT_2 = b"\xfb" + struct.pack(">d", 2.0)           # the key 2.0
CRIT_99 = b"\x81\x18\x63"                            # [99]

#: (id, protected, unprotected, a part of the reason)
REFUSED = [
    ("crit [99] in the unprotected header", b"\xa1" + ALG, b"\xa1\x02" + CRIT_99, "unprotected header carries crit"),
    ("crit [1] in the unprotected header", b"\xa1" + ALG, b"\xa1\x02\x81\x01", "unprotected header carries crit"),
    ("alg in both headers", b"\xa1" + ALG, b"\xa1" + ALG, "stands in both headers"),
    ("kid in both headers", b"\xa2" + ALG + b"\x04\x41k", b"\xa1\x04\x41k", "stands in both headers"),
    ("a text label in both headers", b"\xa2" + ALG + b"\x61a\x00", b"\xa1\x61a\x00", "stands in both headers"),
    ("protected key 2.0 with [99]", b"\xa2" + ALG + FLOAT_2 + CRIT_99, b"\xa0", "is not a label"),
    ("unprotected key 2.0 with [99]", b"\xa1" + ALG, b"\xa1" + FLOAT_2 + CRIT_99, "is not a label"),
    ("unprotected key true", b"\xa1" + ALG, b"\xa1\xf5\x00", "is not a label"),
    ("unprotected byte string key", b"\xa1" + ALG, b"\xa1\x41\x01\x00", "is not a label"),
    ("protected byte string key", b"\xa2" + ALG + b"\x41\x01\x00", b"\xa0", "is not a label"),
]

#: (id, protected, unprotected): headers RFC 9052 allows, under which the signature is checked as before
CONTROLS = [
    ("nothing unprotected", b"\xa1" + ALG, b"\xa0"),
    ("kid unprotected only", b"\xa1" + ALG, b"\xa1\x04\x41k"),
    ("a text label unprotected only", b"\xa1" + ALG, b"\xa1\x61a\x00"),
    ("crit [1] protected", b"\xa2" + ALG + b"\x02\x81\x01", b"\xa0"),
    ("the integer 1 protected and the text 1 unprotected", b"\xa1" + ALG, b"\xa1\x611\x00"),
]


@pytest.mark.parametrize("protected, unprotected, why", [r[1:] for r in REFUSED], ids=[r[0] for r in REFUSED])
def test_a_header_rfc9052_forbids_gives_signature_false(protected, unprotected, why):
    res = _match(protected, unprotected)
    assert res["match"] == "MATCH"                    # the digest is not the question here
    assert res["signature"] is False
    assert any(why in r for r in res["reasons"]), res["reasons"]


@pytest.mark.parametrize("protected, unprotected", [c[1:] for c in CONTROLS], ids=[c[0] for c in CONTROLS])
def test_CONTROL_headers_rfc9052_allows_check_the_signature(protected, unprotected):
    res = _match(protected, unprotected)
    assert (res["match"], res["signature"]) == ("MATCH", True), res["reasons"]
    assert not any("checks no signature" in r or "no signature is checked" in r for r in res["reasons"])


def test_the_command_line_reports_the_refusal(tmp_path):
    protected, unprotected = b"\xa1" + ALG, b"\xa1\x02" + CRIT_99
    tbs = ORACLE.to_be_signed(protected, b"", PAYLOAD)
    (tmp_path / "c").write_bytes(b"\xd2\x84" + _bstr(protected) + unprotected + _bstr(PAYLOAD) + _bstr(_KEY.sign(tbs)))
    (tmp_path / "r").write_bytes(b"\x83\x2f\x6aToBeSigned\x58\x20" + ORACLE.digest(-16, tbs))
    (tmp_path / "a").write_bytes(b"")
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main(["scitt", "match", str(tmp_path / "c"), "--reference", str(tmp_path / "r"), "--scheme",
                         "ToBeSigned", "--alg", "-16", "--external-aad", str(tmp_path / "a"), "--pub",
                         base64.b64encode(PUBLIC).decode(), "--json"])
    res = json.loads(out.getvalue())
    assert (code, res["match"], res["signature"]) == (0, "MATCH", False)
    assert any("unprotected header carries crit" in r for r in res["reasons"]), res["reasons"]
