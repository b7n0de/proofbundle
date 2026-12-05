"""`proofbundle scitt match` reads both headers of a candidate as RFC 9052 sections 3 and 3.1 ask, as `scitt_ccf` does.

THE FINDING. Deep gate E for 7.0.0, cloud lens L3, finding C700E-L3-04, confirmed by two of three jurors (J2 rated it
P1, J3 P0). At 310936a3 the reader checked the signature, and reported ``signature`` true, for a candidate whose
unprotected header carried crit [99], for one whose two headers both carried alg, and for one whose protected header
carried the key 2.0 with the value [99]. RFC 9052 section 3 makes a header label an integer or a text string and says
an application SHOULD verify that no label stands in both headers; section 3.1 places crit in the protected header.
`scitt_ccf` refuses all three: a label in both buckets is malformed there, crit in the unprotected header is outside the profile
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
`scitt_ccf` refuses headers before its statement rules run: its CBOR reader reads only the CBOR of its own profile, and
its key selection checks the certificate of a protected x5chain. The entry said every header value `scitt_ccf` refuses
gives ``signature`` false, and for such forms `scitt match` checked the signature and reported true. The entry and the
docstring name the limit now, and the cases below hold it from both sides for a value no statement rule refuses:
`scitt match` checks the signature, and `scitt_ccf` answers ``malformed``. A change that closes the limit turns them red
and has to change the two sentences with them.

THE LIMIT, NARROWED (fifth delta reading of deep gate E for 7.0.0, findings L6E5-08 and C700ED5-L2-01). The two sentences
still promised the check for all valid CBOR that `scitt_ccf` refuses before its statement rules. Where a statement rule
refuses a value as this reader reads it, the rule refuses and no signature is checked: seven forms were measured, a kid
that is a float, a tag 24 or undefined, a content type that is a float, an x5chain under tag 24, and CWT claims whose key
is true or 1.0 with the issuer value 5. The value decides there, not the key (sixth delta reading, finding C700ED6-L2-01):
a rule reads a claim under the key true or 1.0 as under 1, as Python finds it, so with a text value no rule refuses and
the signature is checked (CWT_KEY_BY_VALUE). The sentences now say that the rules of this reader decide, and the cases below hold the three outcomes:
a rule refuses (RULE_REFUSES, each form valid CBOR by cbor2 and malformed for `scitt_ccf` where the extra is installed),
no rule refuses (LIMIT), and no verdict (NO_VERDICT).

THE LIMIT AS A CLASS (third delta reading, findings L6E3-05 and C700ED3-L2-01). The two sentences of the limit had
listed the refused forms, and each reading found forms the list left out. The sentences no longer list forms, and
`test_LIMIT_every_refusal_of_the_profile_reader_is_named` reads every refusal of `_cbor_prescan` from its source: each is
either a limit form with a case below, measured against `scitt_ccf`, or a refusal that the strict reader of this module
makes as well (input that is no valid CBOR, a duplicate key, invalid UTF-8, bytes after the item). A refusal added there
is in neither list, and the test turns red. The wording test holds that the two sentences carry no list, that the IV
rule is quoted as RFC 9052 section 3.1 words it (the same security layer, finding C700ED3-L2-02), and that no sentence
says RFC 9052 section 3 forbids a label in both headers (finding C700ED3-L2-03).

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
    # the four forms the third delta reading found outside the listed limit (L6E3-05, C700ED3-L2-01)
    ("a map with a byte-string key under label 99, unprotected", b"\xa1" + ALG, b"\xa1\x18\x63\xa1\x41k\x01"),
    ("a nesting of 20 arrays under label 99, unprotected", b"\xa1" + ALG, b"\xa1\x18\x63" + b"\x81" * 20 + b"\x01"),
    ("a byte string of 70000 bytes under label 99, unprotected", b"\xa1" + ALG,
     b"\xa1\x18\x63\x5a" + (70000).to_bytes(4, "big") + b"x" * 70000),
    ("tag 1 around a text on the CWT claim exp, protected", b"\xa2" + ALG + b"\x0f\xa1\x04\xc1\x61x", b"\xa0"),
    # fourth delta reading of deep gate E for 7.0.0, finding C700ED4-L2-01: valid CBOR the pre-scan reads and cbor2,
    # the second half of the reader of scitt_ccf, refuses (an epoch time of 2**40 seconds, past the year 9999)
    ("tag 1 around 2**40 on the CWT claim exp, protected", b"\xa2" + ALG + b"\x0f\xa1\x04\xc1\x1b" + (2 ** 40).to_bytes(8, "big"),
     b"\xa0"),
]

F15 = b"\xfb" + struct.pack(">d", 1.5)
F10 = b"\xfb" + struct.pack(">d", 1.0)
#: (id, protected, unprotected): valid CBOR that `scitt_ccf` refuses before its statement rules, under a label a statement
#: rule reads, so the rule refuses it as `scitt match` reads it and no signature is checked (L6E5-08, C700ED5-L2-01)
RULE_REFUSES = [
    ("kid a float 1.5, unprotected", b"\xa1" + ALG, b"\xa1\x04" + F15),
    ("kid tag 24 around a byte string, unprotected", b"\xa1" + ALG, b"\xa1\x04\xd8\x18\x41k"),
    ("kid undefined, protected", b"\xa2" + ALG + b"\x04\xf7", b"\xa0"),
    ("content type a float 1.5, protected", b"\xa2" + ALG + b"\x03" + F15, b"\xa0"),
    ("x5chain tag 24 around a byte string, protected", b"\xa2" + ALG + b"\x18\x21\xd8\x18\x41k", b"\xa0"),
    ("CWT claims with the key 1.0, protected", b"\xa2" + ALG + b"\x0f\xa1" + F10 + b"\x05", b"\xa0"),
    ("CWT claims with the key true, protected", b"\xa2" + ALG + b"\x0f\xa1\xf5\x05", b"\xa0"),
]

#: (id, unprotected): valid CBOR under label 99 that neither reader reads, so scitt match gives no verdict (finding
#: C700ED4-L2-02); the protected header is {1: -19}
NO_VERDICT = [
    ("an array as a map key", b"\xa1\x18\x63\xa1\x81\x01\x01"),
    ("a nesting of 70 arrays", b"\xa1\x18\x63" + b"\x81" * 69 + b"\x80"),
]

#: Each refusal of `_cbor_prescan`, by the start of its message, and how this test holds it. A LIMIT form is valid CBOR
#: that `scitt match` reads and `scitt_ccf` refuses; the id names its case in LIMIT. BOTH means the strict reader of
#: `scitt match` refuses the same input too, so it is no limit of this reader.
PROFILE_REFUSALS = {
    "float or extended simple value": ("LIMIT", "a float under label 99, unprotected"),
    "head not in its shortest form": ("LIMIT", "alg -19 in a head that is not the shortest, protected"),
    "indefinite length": ("LIMIT", "an indefinite array under label 99, unprotected"),
    "nesting deeper than": ("LIMIT", "a nesting of 20 arrays under label 99, unprotected"),
    "map key is neither an integer nor a text string": ("LIMIT", "a map with a byte-string key under label 99, unprotected"),
    "tag ": ("LIMIT", "tag 1 under label 99, unprotected"),
    "tag 1 must wrap an integer": ("LIMIT", "tag 1 around a text on the CWT claim exp, protected"),
    "simple value": ("LIMIT", "simple value 16 under label 99, unprotected"),
    "input of ": ("LIMIT", "a byte string of 70000 bytes under label 99, unprotected"),
    "input ends where a data item was expected": ("BOTH", "no valid CBOR: RFC 8949 section 5.3.1"),
    "input ends inside a head": ("BOTH", "no valid CBOR: RFC 8949 section 5.3.1"),
    "reserved additional information": ("BOTH", "no valid CBOR: RFC 8949 section 3, additional information 28 to 30"),
    "string runs past the end of the input": ("BOTH", "no valid CBOR: RFC 8949 section 5.3.1"),
    "text string is not valid UTF-8": ("BOTH", "loads_strict_cbor refuses invalid UTF-8 (THE READ CHECK)"),
    "array declares more elements than bytes remain": ("BOTH", "no valid CBOR: RFC 8949 section 5.3.1"),
    "map declares more pairs than bytes remain": ("BOTH", "no valid CBOR: RFC 8949 section 5.3.1"),
    "duplicate map key": ("BOTH", "loads_strict_cbor refuses duplicate keys (THE READ CHECK)"),
    "tag 18 must wrap an array": ("BOTH", "THE READ CHECK asks for an array of four elements"),
    "input is ": ("BOTH", "not bytes: no candidate at all"),
    " is not a non-negative integer": ("BOTH", "a limit argument of the caller, not of the input"),
    " trailing byte(s) after the data item": ("BOTH", "THE READ CHECK asks for one data item"),
}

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
def test_a_header_this_reader_refuses_gives_signature_false(protected, unprotected, why):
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


@pytest.mark.parametrize("protected, unprotected", [r[1:] for r in RULE_REFUSES], ids=[r[0] for r in RULE_REFUSES])
def test_RULE_REFUSES_a_value_a_statement_rule_refuses_leaves_no_signature_checked(protected, unprotected):
    res = _match(protected, unprotected)
    assert (res["match"], res["signature"]) == ("MATCH", False), res["reasons"]
    assert any("which scitt_ccf refuses" in r and "no signature is checked" in r for r in res["reasons"]), res["reasons"]


@needs_cbor2
@pytest.mark.parametrize("protected, unprotected", [r[1:] for r in RULE_REFUSES], ids=[r[0] for r in RULE_REFUSES])
def test_RULE_REFUSES_each_form_is_valid_cbor_and_scitt_ccf_refuses_it_before_its_rules(protected, unprotected):
    import cbor2

    from proofbundle import scitt_ccf
    candidate = _candidate(protected, unprotected)
    cbor2.loads(candidate)                       # the external decoder reads the candidate and its protected header
    cbor2.loads(protected)
    assert scitt_ccf.verify_statement_signature(candidate)[0] == "malformed"
    with pytest.raises(scitt_ccf.ScittFormatError) as refusal:
        scitt_ccf._validate_statement(candidate)
    assert not any(rule.name in str(refusal.value) for rule in scitt_ccf._STATEMENT_RULES), str(refusal.value)


#: (id, protected): CWT claims under the key true or 1.0 with a text value, which a rule reads under 1 and accepts, so the
#: signature is checked (sixth delta reading of deep gate E for 7.0.0, finding C700ED6-L2-01)
CWT_KEY_BY_VALUE = [
    ("CWT claims with the key true and a text value, protected", b"\xa2" + ALG + b"\x0f\xa1\xf5\x61x"),
    ("CWT claims with the key 1.0 and a text value, protected", b"\xa2" + ALG + b"\x0f\xa1" + F10 + b"\x61x"),
]


@pytest.mark.parametrize("protected", [r[1] for r in CWT_KEY_BY_VALUE], ids=[r[0] for r in CWT_KEY_BY_VALUE])
def test_RED_a_cwt_claim_under_the_key_true_or_1_0_is_decided_by_its_value(protected):
    res = _match(protected, b"\xa0")
    assert (res["match"], res["signature"]) == ("MATCH", True), res["reasons"]
    tbs = ORACLE.to_be_signed(protected, b"", PAYLOAD)
    kipp = bytearray(_KEY.sign(tbs))
    kipp[0] ^= 1                                   # the check ran: one flipped bit of the signature turns it false
    candidate = b"\xd2\x84" + _bstr(protected) + b"\xa0" + _bstr(PAYLOAD) + _bstr(bytes(kipp))
    reference = b"\x83\x2f\x6aToBeSigned\x58\x20" + ORACLE.digest(-16, tbs)
    assert match_statement(reference, candidate, scheme="ToBeSigned", alg=-16, external_aad=b"",
                           public_key=PUBLIC)["signature"] is False
    import proofbundle.scitt_statement_id as mod
    doc = " ".join(mod.__doc__.split())
    entry = next(z for z in (REPO / "CHANGELOG.md").read_text(encoding="utf-8").splitlines()
                 if z.startswith("- **`scitt match` checks a signature only under a protected header that names Ed25519.**"))
    assert "CWT claims whose key is true or 1.0)" not in doc and "CWT claims whose key is true;" not in entry
    for text in (doc, entry):
        assert "as under 1, as Python finds it, and decides by its value" in text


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


def _prescan_refusals() -> list:
    import re

    import proofbundle._cbor_prescan as prescan
    text = Path(prescan.__file__).read_text(encoding="utf-8")
    return [m.group(1) for m in re.finditer(r'raise CborRefused\(f?"([^"]+)"', text)]


def test_LIMIT_every_refusal_of_the_profile_reader_is_named():
    """Each refusal of `_cbor_prescan` is a LIMIT form with its case here, or one the strict reader makes too."""
    refusals = _prescan_refusals()
    assert len(refusals) >= 15, refusals
    ids = {r[0] for r in LIMIT}
    for message in refusals:
        named = [k for k in PROFILE_REFUSALS if message.startswith(k) or k in message]
        assert named, f"a refusal of _cbor_prescan that this test does not name: {message!r}"
        for k in named:
            kind, what = PROFILE_REFUSALS[k]
            assert kind in ("LIMIT", "BOTH"), k
            if kind == "LIMIT":
                assert what in ids, (k, what)


@needs_cbor2
@pytest.mark.parametrize("start", [k for k, v in PROFILE_REFUSALS.items() if v[0] == "LIMIT"])
def test_LIMIT_each_named_refusal_is_the_reason_scitt_ccf_gives_for_its_form(start):
    from proofbundle import scitt_ccf
    form = next(r for r in LIMIT if r[0] == PROFILE_REFUSALS[start][1])
    candidate = _candidate(form[1], form[2])
    assert scitt_ccf.verify_statement_signature(candidate)[0] == "malformed"
    with pytest.raises(scitt_ccf.ScittFormatError) as refusal:     # the reason stands in the refusal, not the verdict
        scitt_ccf._validate_statement(candidate)
    assert start.strip() in str(refusal.value), (start, str(refusal.value))


@pytest.mark.parametrize("unprotected", [r[1] for r in NO_VERDICT], ids=[r[0] for r in NO_VERDICT])
def test_NO_VERDICT_valid_cbor_neither_reader_reads_gives_no_verdict(unprotected):
    from proofbundle import scitt_statement_id
    with pytest.raises(scitt_statement_id.NoVerdict):
        _match(b"\xa1" + ALG, unprotected)


def test_the_entry_and_the_docstring_name_the_rules_and_the_limit():
    import proofbundle.scitt_statement_id as mod
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    entry = next(z for z in changelog.splitlines()
                 if z.startswith("- **`scitt match` checks a signature only under a protected header that names Ed25519.**"))
    assert "every other header value the statement rules of `scitt_ccf` refuse give `signature` false" in entry
    assert "every other header value `scitt_ccf` refuses for a Signed Statement" not in entry
    assert "`scitt_ccf` refuses three kinds" not in entry
    assert "Both headers are read as RFC 9052 sections 3 and 3.1 ask," not in entry
    doc = " ".join(mod.__doc__.split())
    assert "values that the statement rules of `scitt_ccf` accept" in doc
    for text in (entry, doc):
        # THE LIMIT names no list of forms any more (L6E3-05, C700ED3-L2-01) and still names the limit itself
        for gone in ("a head that is not the shortest", "an indefinite length, a float", "form by form"):
            assert gone not in text, gone
        for words in ("accepts every valid CBOR data item", "with limits on size and nesting",
                      "MUST NOT both be present in the same security layer", "in one header or across both"):
            assert words in text, words
        # the IV rule as RFC 9052 section 3.1 words it (C700ED3-L2-02); no ban ascribed to section 3 (C700ED3-L2-03)
        assert "forbids the two in the same header" not in text and "forbids in the same header" not in text
    assert "SHOULD verify" in doc and "section 3 allows" not in doc
    # the same rule for this file (fourth delta reading of deep gate E for 7.0.0, finding L6E4-09): its own docstring said
    # section 3 lets no label stand in both headers, and a test name said rfc9052_forbids
    eigen = Path(__file__).read_text(encoding="utf-8")
    eigen_doc = " ".join((eigen.split('"""', 2)[1]).split())
    assert "lets no label stand in both headers" not in eigen_doc
    assert "says an application SHOULD verify that no label stands in both headers" in eigen_doc
    import ast
    namen = [f.name for f in ast.parse(eigen).body if isinstance(f, ast.FunctionDef)]
    assert not [n for n in namen if "forbid" in n], namen
    for words in ("Both headers are read for their keys, for crit and for a label in both of them",
                  "neither for their type nor as a pair"):
        assert words in entry, words
    # fourth delta reading, findings C700ED4-L2-01 and -02: the entry promised the signature check and a test for every
    # refusal of the whole reader; it promises what the cases above hold
    assert "the same test holds the limit for every refusal of that CBOR reader" not in entry
    assert "`signature` is still checked here and" not in entry
    for words in ("`scitt match` gives no verdict and ends with exit 2", "its pre-scan, that valid CBOR can meet",
                  "its second half, cbor2, refuses more"):
        assert words in entry, words
    for words in ("C700ED2-L3-01", "types IV (label 5) and Partial IV (label 6) as byte strings", "C700ED2-L3-04",
                  "C700ED3-L2-01", "C700ED3-L2-02", "C700ED3-L2-03"):
        assert words in doc, words
    # fifth delta reading, findings L6E5-08 and C700ED5-L2-01: neither sentence promises the check for every such form,
    # each says that the rules of this reader decide, and so does the docstring of this file
    assert "does not keep a signature from being checked here, where" not in doc
    assert "`signature` is still checked here where this reader can read the candidate itself" not in entry
    assert "is judged here by the rules of this reader alone, and that refusal decides nothing" in doc
    assert "this reader judges the candidate by its own rules alone" in entry
    # and the narrowed sentence promises no check either: without a key, or with a signature that is no 64 bytes, none is made
    assert "where no rule refuses it, the signature is checked" not in entry
    assert "does not keep the signature from being checked" in entry
    assert "leaves no signature checked" in doc and "no signature is checked" in entry
    assert "gives no verdict" in doc and "gives no verdict" in entry
    assert "hold it from both sides for a value no statement rule refuses" in eigen_doc


def test_the_reason_for_a_label_in_both_headers_says_what_rfc9052_says():
    res = _match(b"\xa1" + ALG, b"\xa1" + ALG)
    why = next(r for r in res["reasons"] if "stands in both headers" in r)
    assert "SHOULD verify" in why and "forbids" not in why, why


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
