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

THE HEADER VALUES (delta reading of deep gate E for 7.0.0, finding L3D-01). The reader still reported ``signature`` true
for a kid of text or an integer and for a content type of -1 or of a byte string, where `scitt_ccf` answers
``malformed`` for the same bytes. It now runs the statement rules of `scitt_ccf` itself. The cases below hold for each
form that `scitt match` says ``signature`` False with the rule's name in the reason, with or without the [scitt] extra,
since the rules are plain Python; and, where the extra (cbor2) is installed, that `scitt_ccf.verify_statement_signature`
says ``malformed`` for the same bytes. The first form of these cases asked the oracle unconditionally and failed under an
interpreter without the extra, where `scitt_ccf` answers ``no_lib``.

THE LIMIT (second delta reading of deep gate E for 7.0.0, findings L6E2-04, C700ED2-L2-01 and C700ED2-L3-01).
`scitt_ccf` refuses headers before its statement rules run: its CBOR reader reads only the CBOR of its profile (no head
that is not the shortest, no indefinite length, no float, no undefined, no simple value but false, true and null, a tag
only where the profile names one), and its key selection refuses a protected x5chain that holds no DER certificate.
The entry said every header value `scitt_ccf` refuses gives ``signature`` false, and for each of these forms
`scitt match` checked the signature and reported true. The entry and the docstring name the
limit now, and the cases below hold it from both sides: `scitt match` checks the signature, and `scitt_ccf` answers
``malformed``. A change that closes the limit turns them red and has to change the two sentences with them.

IV AND PARTIAL IV (second delta reading, findings L6E2-05 and C700ED2-L3-04, held by three of three jurors). RFC 9052
section 3.1 types IV (label 5) and Partial IV (label 6) as byte strings. Neither reader checks that, and an IV of 7
gave ``signature`` true where the docstring said a signature is checked only under headers RFC 9052 section 3 allows
and the entry that both headers are read as sections 3 and 3.1 ask. The two sentences now say what is read (keys,
crit, a label in both headers) and name the type of IV and Partial IV as a limit. The cases below hold the limit, and
the repository's independent strict reader (tools/scitt_ccf_external/pr31_strict_reader) is the oracle that each form
is not of the type RFC 9052 gives it.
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

#: (id, protected, unprotected, the scitt_ccf rule): a header VALUE scitt_ccf refuses for a Signed Statement (L3D-01)
REFUSED_VALUES = [
    ("kid text unprotected", b"\xa1" + ALG, b"\xa1\x04\x61k", "statement kid is bstr"),
    ("kid int unprotected", b"\xa1" + ALG, b"\xa1\x04\x07", "statement kid is bstr"),
    ("kid text protected", b"\xa2" + ALG + b"\x04\x61k", b"\xa0", "statement kid is bstr"),
    ("content type -1 unprotected", b"\xa1" + ALG, b"\xa1\x03\x20", "statement content type is uint / tstr"),
    ("content type bstr protected", b"\xa2" + ALG + b"\x03\x41x", b"\xa0", "statement content type is uint / tstr"),
]

#: (id, protected, unprotected): header values `scitt_ccf` refuses before its statement rules, which `scitt match`
#: accepts as Section 6 of the draft does, the named limit (L6E2-04)
LIMIT = [
    ("x5chain that holds no certificate, protected", b"\xa2" + ALG + b"\x18\x21" + _bstr(b"not-a-certificate"), b"\xa0"),
    ("x5chain array whose leaf holds no certificate, protected",
     b"\xa2" + ALG + b"\x18\x21\x82" + _bstr(b"not-a-certificate") + _bstr(b"second"), b"\xa0"),
    ("a float under label 99, unprotected", b"\xa1" + ALG, b"\xa1\x18\x63\xfb" + struct.pack(">d", 1.5)),
    ("tag 1 under label 99, unprotected", b"\xa1" + ALG, b"\xa1\x18\x63\xc1\x00"),
    ("tag 1 under label 99, protected", b"\xa2" + ALG + b"\x18\x63\xc1\x00", b"\xa0"),
    ("alg -19 in a head that is not the shortest, protected", b"\xa1\x01\x38\x12", b"\xa0"),
    ("undefined under label 99, protected", b"\xa2" + ALG + b"\x18\x63\xf7", b"\xa0"),
    ("simple value 16 under label 99, unprotected", b"\xa1" + ALG, b"\xa1\x18\x63\xf0"),
    ("an indefinite array under label 99, unprotected", b"\xa1" + ALG, b"\xa1\x18\x63\x9f\x01\xff"),
]

#: (id, protected, unprotected, label, value): IV or Partial IV that is no byte string (L6E2-05, C700ED2-L3-04)
IV_LIMIT = [
    ("protected IV 7", b"\xa2" + ALG + b"\x05\x07", b"\xa0", 5, 7),
    ("protected Partial IV text", b"\xa2" + ALG + b"\x06\x61x", b"\xa0", 6, "x"),
    ("unprotected IV 7", b"\xa1" + ALG, b"\xa1\x05\x07", 5, 7),
    ("unprotected Partial IV null", b"\xa1" + ALG, b"\xa1\x06\xf6", 6, None),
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


#: scitt_ccf reads a statement with the [scitt] extra (cbor2); scitt match reads the header rules without it.
needs_cbor2 = pytest.mark.skipif(importlib.util.find_spec("cbor2") is None,
                                 reason="the oracle scitt_ccf needs the [scitt] extra (cbor2); scitt match does not")


def _candidate(protected: bytes, unprotected: bytes) -> bytes:
    tbs = ORACLE.to_be_signed(protected, b"", PAYLOAD)
    return b"\xd2\x84" + _bstr(protected) + unprotected + _bstr(PAYLOAD) + _bstr(_KEY.sign(tbs))


@pytest.mark.parametrize("protected, unprotected, regel", [r[1:] for r in REFUSED_VALUES], ids=[r[0] for r in REFUSED_VALUES])
def test_a_header_value_scitt_ccf_refuses_gives_signature_false(protected, unprotected, regel):
    """Holds with or without the [scitt] extra: the rules scitt match runs are plain Python."""
    res = _match(protected, unprotected)
    assert (res["match"], res["signature"]) == ("MATCH", False), res["reasons"]
    assert any(regel in r and "no signature is checked" in r for r in res["reasons"]), res["reasons"]


@needs_cbor2
@pytest.mark.parametrize("protected, unprotected", [r[1:3] for r in REFUSED_VALUES], ids=[r[0] for r in REFUSED_VALUES])
def test_the_oracle_scitt_ccf_refuses_the_same_bytes_as_malformed(protected, unprotected):
    from proofbundle import scitt_ccf
    assert scitt_ccf.verify_statement_signature(_candidate(protected, unprotected))[0] == "malformed"


@pytest.mark.parametrize("protected, unprotected", [r[1:] for r in LIMIT], ids=[r[0] for r in LIMIT])
def test_LIMIT_a_value_scitt_ccf_refuses_before_its_statement_rules_does_not_stop_the_check(protected, unprotected):
    res = _match(protected, unprotected)
    assert (res["match"], res["signature"]) == ("MATCH", True), res["reasons"]


@needs_cbor2
@pytest.mark.parametrize("protected, unprotected", [r[1:] for r in LIMIT], ids=[r[0] for r in LIMIT])
def test_LIMIT_the_oracle_scitt_ccf_refuses_the_same_bytes_as_malformed(protected, unprotected):
    from proofbundle import scitt_ccf
    assert scitt_ccf.verify_statement_signature(_candidate(protected, unprotected))[0] == "malformed"


@pytest.mark.parametrize("protected, unprotected", [r[1:3] for r in IV_LIMIT], ids=[r[0] for r in IV_LIMIT])
def test_LIMIT_an_iv_or_partial_iv_that_is_no_byte_string_does_not_stop_the_check(protected, unprotected):
    res = _match(protected, unprotected)
    assert (res["match"], res["signature"]) == ("MATCH", True), res["reasons"]


def _pr31_reader():
    pfad = REPO / "tools" / "scitt_ccf_external" / "pr31_strict_reader" / "reader.py"
    if not pfad.is_file():
        pytest.skip("NOT MEASURED: the independent reader under tools/ is not in this tree")
    spec = importlib.util.spec_from_file_location("_pr31_strict_reader_iv", pfad)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_independent_reader_types_iv_and_partial_iv_as_byte_strings():
    reader = _pr31_reader()
    assert reader._header_type_ok(5, b"\0" * 12) and reader._header_type_ok(6, b"\x01")
    for name, _p, _u, label, value in IV_LIMIT:
        assert reader._header_type_ok(label, value) is False, name


def test_the_entry_and_the_docstring_name_the_rules_and_the_limit():
    import proofbundle.scitt_statement_id as mod
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    entry = next(z for z in changelog.splitlines()
                 if z.startswith("- **`scitt match` checks a signature only under a protected header that names Ed25519.**"))
    assert "every other header value the statement rules of `scitt_ccf` refuse give `signature` false" in entry
    assert "every other header value `scitt_ccf` refuses for a Signed Statement" not in entry
    assert "`scitt_ccf` refuses three kinds" not in entry
    assert "Both headers are read as RFC 9052 sections 3 and 3.1 ask," not in entry
    for words in ("Both headers are read for their keys, for crit and for a label in both of them",
                  "types as byte strings and forbids in the same header", "neither for their type nor as a pair"):
        assert words in entry, words
    for words in ("a head that is not the shortest, an indefinite length, a float, undefined or any simple value but "
                  "false, true and null", "a tag the profile does not name", "not DER X.509", "form by form"):
        assert words in entry, words
    doc = " ".join(mod.__doc__.split())
    assert "values that the statement rules of `scitt_ccf` accept" in doc
    for words in ("a head that is not the shortest, an indefinite length, a float, undefined and every simple value "
                  "but false, true and null", "is not DER X.509, as a byte string or as the first element of an array",
                  "C700ED2-L3-01", "headers whose keys and buckets RFC 9052 section 3 allows",
                  "types IV (label 5) and Partial IV (label 6) as byte strings", "C700ED2-L3-04"):
        assert words in doc, words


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
