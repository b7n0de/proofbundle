"""What a producer that reads its own output before signing judges, and against which reader.

6.6.0 (deep gate at c71eeb12, lens L6, finding Z7B) let the status list and enclave issuers judge only the budget and
left a question of form, such as an integer outside the I-JSON range, to their verifiers. 7.0.0 changes that rule for
the two token issuers. A witness of the P2 fixes found that `issue_status_list_token` signed an `iat`, `exp` or `ttl`
of 2**60 that `verify_status_snapshot` refuses (finding L2-B1, P2), while 7.0.0 holds every other producer to the
reader of its own verifier (C700R2-L1-03 to -05).

THE PROPERTY since 7.0.0:
- `issue_status_list_token` and `issue_enclave_attestation` read both token segments with `loads_strict`, the reader
  of their verifiers, and sign nothing it refuses, for its budget or for its form. A refusal comes before the signer is
  called.
- `dsse.sign_envelope` and `sign_trust_pack` judge the budget of a `+json` body through
  `_strict_json.enforce_budget_only`. The primitive's own verifier, `verify_envelope`, reads no body, so a question of
  form there belongs to the statement verifier that does; the statement producers canonicalize before they sign.

THE ORACLE is `loads_strict` itself: for every input below it refuses, and the generator splits the inputs by the
reason it gives. A size reason must be refused by the producer check too, a form reason must not. Without the fix the
two issuer cases are red; the generator over `enforce_budget_only` cannot run there, the function does not exist.
"""
from __future__ import annotations

import base64
import json
import warnings

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from proofbundle._strict_json import loads_strict
from proofbundle.budget import DEFAULT_BUDGET, BudgetExceeded, VerificationBudget
from proofbundle.dsse import sign_envelope
from proofbundle.errors import BundleFormatError, ProofBundleError
from proofbundle.statuslist import issue_status_list_token, verify_status_snapshot

try:
    from _lastdeckel import gedeckelt  # LAUF11-L3: a load built from a budget is capped
except ModuleNotFoundError:  # `python -m unittest tests.<module>` puts the root on sys.path
    from tests._lastdeckel import gedeckelt

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    from proofbundle.experimental.enclave import issue_enclave_attestation, verify_enclave_attestation

_KEY = Ed25519PrivateKey.from_private_bytes(b"\x11" * 32)
_PUB = _KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
_URI = "https://example.test/status"
_BINDING = "B" * 43
_PROFILE = "https://example.test/profile"

#: A budget small enough that each axis is passed by a few bytes; the reasons are the same as under DEFAULT_BUDGET.
_ENG = VerificationBudget(input_bytes=4096, json_nodes=20, json_depth=8, string_len=64, int_bits=64)


def _statusliste(iat: int, uri: str = _URI) -> str:
    return issue_status_list_token([0], uri=uri, signer=_KEY, iat=iat)


def _enklave(iat: int, binding: str = _BINDING) -> str:
    return issue_enclave_attestation(binding, _KEY, profile=_PROFILE, tier="hardware", iat=iat)


class _Zaehler:
    """A signer that counts its calls: a refusal must come before anything is signed."""

    def __init__(self) -> None:
        self.aufrufe = 0

    def sign(self, nachricht: bytes) -> bytes:
        self.aufrufe += 1
        return _KEY.sign(nachricht)


#: (name, keyword arguments of issue_status_list_token besides the list) whose token `verify_status_snapshot` refuses for
#: its form; the last three are the cases of finding L2-B1
_STATUSLISTE_FORM = (
    ("iat 2**53", {"iat": 2**53}), ("iat 2**53 + 1", {"iat": 2**53 + 1}), ("iat 2**60", {"iat": 2**60}),
    ("exp 2**60", {"iat": 1_700_000_000, "exp": 2**60}), ("ttl 2**60", {"iat": 1_700_000_000, "ttl": 2**60}),
)


@pytest.mark.parametrize("name", [n for n, _ in _STATUSLISTE_FORM])
def test_the_status_list_issuer_refuses_a_value_its_verifier_refuses_before_signing(name):
    """[COUNTS] Signed until 7.0.0, then refused by `verify_status_snapshot` for the I-JSON range (finding L2-B1). Now
    the issuer refuses it, and the signer is never called."""
    zaehler = _Zaehler()
    with pytest.raises(BundleFormatError, match="verify_status_snapshot refuses"):
        issue_status_list_token([0], uri=_URI, signer=zaehler, **dict(_STATUSLISTE_FORM)[name])
    assert zaehler.aufrufe == 0, "nothing is signed"


#: (name, keyword arguments of issue_enclave_attestation) whose attestation `verify_enclave_attestation` refuses for its form
_ENKLAVE_FORM = (("iat 2**53", {"iat": 2**53}), ("iat 2**53 + 1", {"iat": 2**53 + 1}), ("iat 2**60", {"iat": 2**60}),
                 ("exp 2**60", {"iat": 1, "exp": 2**60}))


@pytest.mark.parametrize("name", [n for n, _ in _ENKLAVE_FORM])
def test_the_enclave_issuer_refuses_a_value_its_verifier_refuses_before_signing(name):
    """[COUNTS] The neighbour of L2-B1 at `issue_enclave_attestation`, refused before the signer is called."""
    zaehler = _Zaehler()
    with pytest.raises(BundleFormatError, match="verify_enclave_attestation refuses"):
        issue_enclave_attestation(_BINDING, zaehler, profile=_PROFILE, tier="hardware", **dict(_ENKLAVE_FORM)[name])
    assert zaehler.aufrufe == 0, "nothing is signed"


@pytest.mark.parametrize("iat", [2**53 - 1, 0])
def test_CONTROL_both_issuers_sign_the_edge_of_the_ijson_range_and_it_verifies(iat):
    """[COUNTS] The last integer I-JSON carries is signed once by each issuer, and each verifier gives ok with it (Codex
    reading of this change, round 1, P1: the first form read only the returned field, not the verdict)."""
    zaehler = _Zaehler()
    urteil = verify_status_snapshot(issue_status_list_token([0], uri=_URI, signer=zaehler, iat=iat), expected_uri=_URI,
                                    index=0, issuer_pubkey=_PUB)
    assert zaehler.aufrufe == 1 and urteil["ok"] is True and urteil["iat"] == iat, urteil
    urteil = verify_enclave_attestation(issue_enclave_attestation(_BINDING, zaehler, profile=_PROFILE, tier="hardware",
                                                                  iat=iat), verifier_pubkey=_PUB, expected_binding=_BINDING)
    assert zaehler.aufrufe == 2 and urteil["ok"] is True and urteil["iat"] == iat, urteil


def test_CONTROL_a_uri_exactly_at_string_len_is_signed_and_verifies_and_one_more_is_not_signed():
    """[COUNTS] The budget at its value: a `uri` of exactly `string_len` characters is signed and verifies; one character
    more is refused before the signer is called."""
    # capped by the memory a test may use (LAUF11-L3); the cap is 64 MiB of characters and cuts no legitimate value
    grenze = gedeckelt(DEFAULT_BUDGET.string_len, bytes_je_element=1)
    assert grenze == DEFAULT_BUDGET.string_len, "the cap cut the bound, so this case would not stand at the budget"
    uri = "https://example.test/" + "u" * (grenze - len("https://example.test/"))
    zaehler = _Zaehler()
    urteil = verify_status_snapshot(issue_status_list_token([0], uri=uri, signer=zaehler, iat=1), expected_uri=uri,
                                    index=0, issuer_pubkey=_PUB)
    assert zaehler.aufrufe == 1 and urteil["ok"] is True, urteil
    with pytest.raises(BundleFormatError, match="string_len"):
        issue_status_list_token([0], uri=uri + "u", signer=zaehler, iat=1)
    assert zaehler.aufrufe == 1, "one character over the bound nothing is signed"


def test_CONTROL_both_issuers_sign_an_ordinary_iat_that_verifies():
    """[COUNTS] The control that lets the two cases above fail: an ordinary token verifies end to end."""
    assert verify_status_snapshot(_statusliste(1), expected_uri=_URI, index=0, issuer_pubkey=_PUB)["ok"] is True
    assert verify_enclave_attestation(_enklave(1), verifier_pubkey=_PUB, expected_binding=_BINDING)["ok"] is True


def test_ANTI_both_issuers_still_refuse_what_their_verifier_refuses_for_its_budget():
    """[COUNTS] The finding of c3472f6f stays closed: a `uri` and a `binding` of 1,100,000 characters pass
    `string_len` and are refused before anything is signed (Codex reading of the 7.0.0 change, round 1, P1: shown with a
    counting signer, not only by the error)."""
    zaehler = _Zaehler()
    with pytest.raises(BundleFormatError, match="string_len"):
        issue_status_list_token([0], uri="https://example.test/" + "u" * 1_100_000, signer=zaehler, iat=1)
    with pytest.raises(BundleFormatError, match="string_len"):
        issue_enclave_attestation("B" * 1_100_000, zaehler, profile=_PROFILE, tier="hardware", iat=1)
    assert zaehler.aufrufe == 0, "nothing is signed"


def test_the_dsse_primitive_signs_a_json_body_outside_the_ijson_range_as_before():
    """[COUNTS] The DSSE primitive reads its `+json` payload through the same function now; what it signed before, an
    integer past the I-JSON range among them, it still signs."""
    env = sign_envelope(b'{"a": 9007199254740993}', _KEY, payload_type="application/vnd.in-toto+json")
    assert base64.b64decode(env["payload"]) == b'{"a": 9007199254740993}'


#: Inputs `loads_strict` refuses for a question of FORM: the producer check leaves each to the verifier.
_FORM = {
    "integer above the I-JSON range": b'{"iat": 9007199254740992}',
    "integer below the I-JSON range": b'{"iat": -9007199254740992}',
    "NaN": b'{"x": NaN}',
    "Infinity": b'{"x": Infinity}',
    "a number without a finite double": b'{"x": 1e400}',
    "a duplicate key": b'{"a": 1, "a": 2}',
    "a lone surrogate": b'{"a": "\\ud800"}',
    "a UTF-8 byte order mark": b'\xef\xbb\xbf{"a": 1}',
    "UTF-16": '{"a": 1}'.encode("utf-16"),
    "text that is not JSON": b'{"a": ',
}

#: Inputs `loads_strict` refuses for their SIZE under `_ENG`, one per axis: the producer check refuses each too.
#: `int_bits` is measured below the I-JSON range (2**45 under a bound of 40 bits): an integer past 53 bits is refused
#: by `loads_strict` for its form first, measured on the first run of this file, so it could not show the axis.
_ENG_INT = VerificationBudget(input_bytes=4096, json_nodes=20, json_depth=8, string_len=64, int_bits=40)
_GROESSE = {
    "input_bytes": (json.dumps({"a": "x" * 60, "b": ["y" * 60] * 15}).encode() + b" " * 4096, _ENG),
    "json_nodes": (json.dumps({"l": list(range(30))}).encode(), _ENG),
    "json_depth": (b"[" * 12 + b"]" * 12, _ENG),
    "string_len": (json.dumps({"a": "s" * 65}).encode(), _ENG),
    "int_bits": (json.dumps({"a": 2**45}).encode(), _ENG_INT),
}


@pytest.mark.parametrize("name", sorted(_FORM))
def test_GENERATOR_a_question_of_form_is_left_to_the_verifier(name):
    """[COUNTS] The oracle refuses each input; the producer check does not, under the default budget and the tight
    one alike."""
    from proofbundle._strict_json import enforce_budget_only
    data = _FORM[name]
    with pytest.raises((ProofBundleError, ValueError)):
        loads_strict(data)
    assert enforce_budget_only(data) is None
    assert enforce_budget_only(data, budget=_ENG) is None


@pytest.mark.parametrize("achse", sorted(_GROESSE))
def test_GENERATOR_every_axis_of_the_budget_is_refused_by_the_producer_check(achse):
    """[COUNTS] The oracle refuses each input for its axis; the producer check refuses it too, with a budget error."""
    from proofbundle._strict_json import enforce_budget_only
    data, eng = _GROESSE[achse]
    with pytest.raises(ProofBundleError) as orakel:
        loads_strict(data, budget=eng)
    with pytest.raises(ProofBundleError) as pruefung:
        enforce_budget_only(data, budget=eng)
    for exc in (orakel.value, pruefung.value):
        if achse == "json_depth":
            assert isinstance(exc, BundleFormatError) and "nesting is too deep" in str(exc), exc
        else:
            assert isinstance(exc, BudgetExceeded) and achse in str(exc), exc
    # ANTI: the same input under the default budget is within it, so the size and nothing else decided above.
    assert enforce_budget_only(data) is None


@pytest.mark.parametrize("achse", sorted(_GROESSE))
def test_GENERATOR_a_lone_surrogate_beside_an_axis_does_not_hide_the_size(achse):
    """[COUNTS] Codex, round one of this fix (P1): the first form returned on a lone surrogate before it measured
    anything, so a string past `string_len` with one surrogate passed. Each axis input of the generator above gets a
    member holding a lone surrogate; the producer check still refuses it for that axis."""
    from proofbundle._strict_json import enforce_budget_only
    data, eng = _GROESSE[achse]
    if achse == "json_depth":
        data = b'{"s": "\\ud800", "t": ' + data + b"}"
    elif achse == "input_bytes":
        data = b'{"s": "\\ud800", ' + data.lstrip()[1:]
    else:
        data = b'{"s": "\\ud800", ' + data[1:]
    with pytest.raises(ProofBundleError) as pruefung:
        enforce_budget_only(data, budget=eng)
    exc = pruefung.value
    if achse == "json_depth":
        assert isinstance(exc, BundleFormatError) and "nesting is too deep" in str(exc), exc
    else:
        assert isinstance(exc, BudgetExceeded) and achse in str(exc), exc


def test_both_issuers_refuse_an_over_budget_string_with_a_lone_surrogate_before_signing():
    """[COUNTS] The same at the issuers: a `uri` and a `binding` of 1,000,001 characters followed by a lone surrogate
    were signed by the first form of this fix; nothing may be signed, and the reason is the size."""
    gerufen = []

    class Zaehler:
        def sign(self, msg):
            gerufen.append(1)
            return _KEY.sign(msg)

    with pytest.raises(BundleFormatError, match="string_len"):
        issue_status_list_token([0], uri="u" * 1_000_001 + "\ud800", signer=Zaehler(), iat=1)
    with pytest.raises(BundleFormatError, match="string_len"):
        issue_enclave_attestation("B" * 1_000_001 + "\ud800", Zaehler(), profile=_PROFILE, tier="hardware", iat=1)
    assert gerufen == [], "nothing is signed before the refusal"


@pytest.mark.parametrize("ziffern", [4300, 4301, 5000, 20000])
def test_GENERATOR_an_integer_literal_longer_than_the_interpreter_converts_is_refused_for_int_bits(ziffern):
    """[COUNTS] Found in this fix before its pull request: `json.loads` raises a plain ValueError for a literal of more
    than `sys.get_int_max_str_digits()` digits (4300 by default), and the first form read every ValueError as a
    question of form. Measured with the default budget: 4300 nines were refused for `int_bits`, 4301 and 20000 nines
    passed. Each length here is far over `int_bits`; the producer check refuses it for that axis, at both signs, and
    the oracle refuses it as well."""
    from proofbundle._strict_json import enforce_budget_only
    for zahl in ("9" * ziffern, "-" + "9" * ziffern):
        data = ('{"iat": ' + zahl + "}").encode()
        with pytest.raises(ProofBundleError):
            loads_strict(data)
        with pytest.raises(BudgetExceeded, match="int_bits"):
            enforce_budget_only(data)


def test_the_dsse_primitive_refuses_an_integer_literal_longer_than_the_interpreter_converts():
    """[COUNTS] The same hole at the DSSE primitive, which takes the raw `+json` body from its caller: 4301 nines are
    over `int_bits`, and nothing is signed."""
    with pytest.raises(BundleFormatError, match="int_bits"):
        sign_envelope(b'{"a": ' + b"9" * 4301 + b"}", _KEY, payload_type="application/vnd.in-toto+json")


@pytest.mark.parametrize("vorzeichen", [1, -1])
def test_a_literal_longer_than_one_piece_is_measured_exactly(vorzeichen):
    """[COUNTS] A literal of more than 600 digits whose lower bound is within `int_bits` is converted in pieces, and the
    walk measures its exact bit length: 2**2400 has 723 digits and 2401 bits, so a bound of 2401 admits it and a bound
    of 2400 refuses it. A wrong piecewise conversion would move the edge."""
    from proofbundle._strict_json import enforce_budget_only
    data = ('{"a": %d}' % (vorzeichen * 2**2400)).encode()
    assert enforce_budget_only(data, budget=VerificationBudget(int_bits=2401)) is None
    with pytest.raises(BudgetExceeded, match="int_bits"):
        enforce_budget_only(data, budget=VerificationBudget(int_bits=2400))


def test_a_lone_surrogate_within_the_budget_is_refused_by_both_issuers_before_signing():
    """[COUNTS] A short `uri` or `binding` with a lone surrogate was signed until 7.0.0 and refused by the verifier; the
    issuers read it with the verifier's reader now, and nothing is signed."""
    zaehler = _Zaehler()
    with pytest.raises(BundleFormatError):
        issue_status_list_token([0], uri=_URI + "\ud800", signer=zaehler, iat=1)
    with pytest.raises(BundleFormatError):
        issue_enclave_attestation(_BINDING + "\ud800", zaehler, profile=_PROFILE, tier="hardware", iat=1)
    assert zaehler.aufrufe == 0, "nothing is signed"
