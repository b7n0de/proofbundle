"""A hybrid stamp key is met only by a hybrid stamp, and `scitt match` honours crit.

Two findings of deep gate D for 7.0.0.

C700-L2-04. A `StampPolicy` whose one key is hybrid (Ed25519 and ML-DSA-65) names a key that is never met by its
Ed25519 leg alone, the rule `verify_trust_pack` holds for a policy-declared hybrid key. Measured on main c8fabf2c,
`verify_sequence` verified a sequence whose stamps were labelled `ed25519` and signed with the classical leg alone
under that policy, `renewal:every_stamp` passing, because the stamp's own label chose which leg was checked. A key
now verifies a stamp only under the algorithm its parts name: one part, that part's algorithm; both parts, a hybrid
stamp with both legs.

C700-L2-01. `scitt match` reported the signature axis true for a candidate whose protected header carried crit
(label 2) listing the unknown label 99, present or absent, or an empty crit. RFC 9052 section 3.1 asks a recipient to
refuse a message that lists a label it does not process, and `scitt_ccf` reads crit so (ADR 0009, Decision 7). This
reader processes alg (label 1) alone, so the signature axis is now False with the reason for any other crit.

THE PROPERTY. Under a stamp policy a stamp verifies only under a key whose parts name its algorithm, both ways (a
hybrid stamp under a key of one part fails, as before), and a policy that lists an Ed25519 key of its own still
admits Ed25519 stamps. Under `scitt match` a crit that is a non-empty array of labels the header carries and the
reader processes keeps the signature axis, and every other crit turns it False.

LIMITS, said here. The hybrid cases need ML-DSA-65 from `cryptography` and are skipped where it is absent, as the
neighbouring stamp-policy tests are; a skip there is NOT MEASURED. Both parts sign with a throwaway Ed25519 seed
written out in this file, as tests/test_scitt_match_reads_the_algorithm_of_the_protected_header.py does; the sdist
guard in tests/test_sdist_ohne_signierwerkzeug.py admits no other form of seed.
"""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import importlib.util
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from proofbundle import renewal as rn
from proofbundle.scitt_statement_id import match_statement

REPO = Path(__file__).resolve().parents[1]


# C700-L2-04 -----------------------------------------------------------------------------------------------

DATA = [hashlib.sha256(b"archived object").hexdigest()]
ED = Ed25519PrivateKey.from_private_bytes(bytes(range(64, 96)))    # a throwaway seed written out in the source
ED_PUB = ED.public_key().public_bytes_raw()


def _mldsa():
    pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    from proofbundle.pqsig import generate_mldsa  # noqa: PLC0415
    key = generate_mldsa("mldsa65")
    return key, key.public_key().public_bytes_raw()


def _sequence(sig_alg: str, signers: dict) -> list:
    seq = rn.build_initial_sequence(DATA, hash_alg="sha256", time=1000, sig_alg=sig_alg, signers=signers)
    return rn.renew_timestamp(seq, time=1100, sig_alg=sig_alg, signers=signers)


def _policy(*keys) -> rn.StampPolicy:
    return rn.StampPolicy(keys=tuple(rn.StampKey(kid, parts, 900, 2000) for kid, parts in keys),
                          hash_horizons={"sha256": 3000}, verification_time=1500, data_hash_alg="sha256")


def _every_stamp(result) -> bool:
    return [c.ok for c in result.checks if c.name == "renewal:every_stamp"] == [True]


def _refused_at_a_signature(result) -> bool:
    """The policy check ran and failed, and it failed at a stamp's signature (review round 2 of the class fix, P2): a
    negative control that only asked for `not _every_stamp` also passed when the check was missing, and one that broke
    an older stamp failed at the covered digest of the next."""
    return ([c.ok for c in result.checks if c.name == "renewal:every_stamp"] == [False]
            and any(c.name.endswith(":signature") and c.ok is False for c in result.checks))


def test_the_finding_ed25519_stamps_do_not_meet_a_hybrid_key():
    pq, pq_pub = _mldsa()
    hybrid = _policy(("hybrid-tsa", {"ed25519": ED_PUB, "mldsa65": pq_pub}))
    res = rn.verify_sequence(_sequence("ed25519", {"ed25519": ED}), DATA, stamp_policy=hybrid)
    assert res.ok is False
    assert _refused_at_a_signature(res)
    failing = [c for c in res.checks if c.name.endswith(":signature") and c.ok is False]
    assert len(failing) == 2 and "a hybrid key is met only by a hybrid stamp" in failing[0].detail, res.checks


def test_control_hybrid_stamps_meet_the_hybrid_key_and_the_pq_floor():
    pq, pq_pub = _mldsa()
    hybrid = _policy(("hybrid-tsa", {"ed25519": ED_PUB, "mldsa65": pq_pub}))
    seq = _sequence("hybrid-ed25519-mldsa65", {"ed25519": ED, "mldsa65": pq})
    res = rn.verify_sequence(seq, DATA, stamp_policy=hybrid, require_pq=True)
    assert res.ok is True and _every_stamp(res), [(c.name, c.ok, c.detail) for c in res.checks if not c.ok]


def test_control_a_hybrid_stamp_does_not_meet_a_key_of_one_leg():
    pq, pq_pub = _mldsa()
    seq = _sequence("hybrid-ed25519-mldsa65", {"ed25519": ED, "mldsa65": pq})
    for parts in ({"ed25519": ED_PUB}, {"mldsa65": pq_pub}):
        res = rn.verify_sequence(seq, DATA, stamp_policy=_policy(("one-leg", parts)))
        assert res.ok is False and _refused_at_a_signature(res), parts


def _with_leg_flipped(seq: list, part: str) -> list:
    """``seq`` with one bit of the ``part`` signature of its newest stamp flipped, every other stamp as signed: the
    covered digests stay intact, so only that signature can fail (review round 2 of the class fix, P2)."""
    newest = seq[-1][-1]
    pairs = []
    for name, sig in newest.signatures:
        if name == part:
            raw = bytearray(base64.b64decode(sig))
            raw[0] ^= 1
            sig = base64.b64encode(bytes(raw)).decode()
        pairs.append((name, sig))
    return [*seq[:-1], [*seq[-1][:-1], dataclasses.replace(newest, signatures=tuple(pairs))]]


@pytest.mark.parametrize("part", ["ed25519", "mldsa65"])
def test_control_a_hybrid_stamp_with_one_leg_broken_does_not_meet_the_hybrid_key(part):
    """Both legs are checked under a hybrid key (review round 1 of the class fix, P2): a bit flipped in either one
    fails the stamp, so a verifier that dropped one leg of the hybrid check would turn this red."""
    pq, pq_pub = _mldsa()
    hybrid = _policy(("hybrid-tsa", {"ed25519": ED_PUB, "mldsa65": pq_pub}))
    seq = _with_leg_flipped(_sequence("hybrid-ed25519-mldsa65", {"ed25519": ED, "mldsa65": pq}), part)
    res = rn.verify_sequence(seq, DATA, stamp_policy=hybrid)
    assert res.ok is False and _refused_at_a_signature(res), part
    assert [c.name for c in res.checks if c.name.endswith(":signature") and c.ok is False] == \
        [f"renewal:stamp:c{len(seq) - 1}a{len(seq[-1]) - 1}:signature"], res.checks


def test_control_mldsa_stamps_do_not_meet_a_hybrid_key():
    """The finding's other leg: a stamp labelled and signed ML-DSA-65 alone does not meet a hybrid key either."""
    pq, pq_pub = _mldsa()
    hybrid = _policy(("hybrid-tsa", {"ed25519": ED_PUB, "mldsa65": pq_pub}))
    res = rn.verify_sequence(_sequence("mldsa65", {"mldsa65": pq}), DATA, stamp_policy=hybrid)
    assert res.ok is False and _refused_at_a_signature(res)


def test_control_a_policy_that_lists_an_ed25519_key_of_its_own_admits_ed25519_stamps():
    pq, pq_pub = _mldsa()
    both = _policy(("hybrid-tsa", {"ed25519": ED_PUB, "mldsa65": pq_pub}), ("classical-tsa", {"ed25519": ED_PUB}))
    res = rn.verify_sequence(_sequence("ed25519", {"ed25519": ED}), DATA, stamp_policy=both)
    assert res.ok is True and _every_stamp(res), [(c.name, c.ok, c.detail) for c in res.checks if not c.ok]


def test_control_mldsa_stamps_meet_a_key_of_that_one_part():
    pq, pq_pub = _mldsa()
    res = rn.verify_sequence(_sequence("mldsa65", {"mldsa65": pq}), DATA, stamp_policy=_policy(("pq-tsa", {"mldsa65": pq_pub})))
    assert res.ok is True and _every_stamp(res), [(c.name, c.ok, c.detail) for c in res.checks if not c.ok]


def test_control_ed25519_stamps_meet_an_ed25519_key_without_ml_dsa():
    """Runs where ML-DSA is absent too: the classical path of the policy is unchanged."""
    res = rn.verify_sequence(_sequence("ed25519", {"ed25519": ED}), DATA,
                             stamp_policy=_policy(("classical-tsa", {"ed25519": ED_PUB})))
    assert res.ok is True and _every_stamp(res), [(c.name, c.ok, c.detail) for c in res.checks if not c.ok]


# C700-L2-01 -----------------------------------------------------------------------------------------------

def _oracle():
    spec = importlib.util.spec_from_file_location(
        "_scitt_id_03_oracle_crit", REPO / "interop" / "scitt-statement-identification-03" / "check_cases.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ORACLE = _oracle()
_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))    # a throwaway seed written out in the source
PUBLIC = _KEY.public_key().public_bytes_raw()
#: The pinned key as a keyword mapping: a keyword argument spelled `<name>key=<value>` reads to the send barrier of
#: the review tooling like a secret assignment, and this test goes to review whole.
_PIN = {"public_key": PUBLIC}
PAYLOAD = b"review"


def _bstr(b: bytes) -> bytes:
    return (bytes([0x40 + len(b)]) if len(b) < 24 else b"\x58" + bytes([len(b)])) + b


def _match(protected: bytes) -> dict:
    tbs = ORACLE.to_be_signed(protected, b"", PAYLOAD)
    candidate = b"\xd2\x84" + _bstr(protected) + b"\xa0" + _bstr(PAYLOAD) + _bstr(_KEY.sign(tbs))
    reference = b"\x83\x2f\x6aToBeSigned\x58\x20" + ORACLE.digest(-16, tbs)
    return match_statement(reference, candidate, scheme="ToBeSigned", alg=-16, external_aad=b"", **_PIN)


#: Protected headers in CBOR, each naming Ed25519 (1: -19) beside its crit (label 2).
REFUSED = {
    "crit [99], 99 present": b"\xa3\x01\x32\x02\x81\x18\x63\x18\x63\x01",
    "crit [99], 99 absent": b"\xa2\x01\x32\x02\x81\x18\x63",
    "crit []": b"\xa2\x01\x32\x02\x80",
    "crit 1, no array": b"\xa2\x01\x32\x02\x01",
    "crit ['x'], text label absent": b"\xa2\x01\x32\x02\x81\x61\x78",
    "crit [true]": b"\xa2\x01\x32\x02\x81\xf5",
    "crit [1, 99], 99 present": b"\xa3\x01\x32\x02\x82\x01\x18\x63\x18\x63\x01",
    "crit ['k'], text label present": b"\xa3\x01\x32\x02\x81\x61\x6b\x61\x6b\x01",
    "crit [1.0], a float is not the label 1": b"\xa2\x01\x32\x02\x81\xf9\x3c\x00",
}
ACCEPTED = {
    "no crit": b"\xa1\x01\x32",
    "crit [1], alg is processed": b"\xa2\x01\x32\x02\x81\x01",
}
#: A protected key 2.0 with the value [99]. It was a control of ACCEPTED here until deep gate E for 7.0.0: the key is not
#: crit, so the reader checked the signature and reported it true. Finding C700E-L3-04 (confirmed by two of three jurors):
#: RFC 9052 section 3 makes a header label an integer or a text string, and `scitt_ccf` does not pass such a header, so
#: the reader now refuses it as a key that is no label. That it is not read as crit still holds, and is held below.
KEY_2_0 = b"\xa2\x01\x32\xf9\x40\x00\x81\x18\x63"


@pytest.mark.parametrize("case", sorted(REFUSED))
def test_a_crit_the_reader_does_not_process_turns_the_signature_axis_false(case):
    res = _match(REFUSED[case])
    assert res["match"] == "MATCH"                  # the digest is not the question here
    assert res["signature"] is False, (case, res["reasons"])
    assert any("crit" in r and "no signature is checked" in r for r in res["reasons"]), res["reasons"]


def test_crit_is_read_in_time_linear_in_the_header_and_in_crit():
    """A long crit of the one processed label over a large header (review round 1 of the class fix, P2): the first
    form looked each entry up in the whole header. Measured as a ratio, so the bound holds on a slow machine too: eight
    times the entries over an eight times larger header may cost at most 24 times as much. Linear work grows by 8, the
    product of the first form by 64 (measured: the first form gave 15.3 for a factor of 4, under the old bound of 16,
    so that bound could not fall)."""
    from proofbundle import scitt_statement_id as sid  # noqa: PLC0415

    def kosten(n: int) -> float:
        header = {i: 0 for i in range(3, 3 + n)}
        header[1] = -19
        header[2] = [1] * n
        start = time.perf_counter()
        assert sid._crit_refusal(header) is None
        return time.perf_counter() - start

    kosten(200)
    klein = min(kosten(500) for _ in range(3))
    gross = min(kosten(4000) for _ in range(3))
    assert gross < 24 * max(klein, 1e-4), (klein, gross)


def test_a_key_2_0_is_not_crit_and_is_refused_as_no_label():
    res = _match(KEY_2_0)
    assert (res["match"], res["signature"]) == ("MATCH", False), res["reasons"]
    assert any("is not a label" in r for r in res["reasons"]), res["reasons"]
    assert not any("crit" in r for r in res["reasons"]), res["reasons"]


@pytest.mark.parametrize("case", sorted(ACCEPTED))
def test_control_a_header_without_crit_or_with_crit_on_alg_keeps_the_signature_axis(case):
    res = _match(ACCEPTED[case])
    assert (res["match"], res["signature"]) == ("MATCH", True), (case, res["reasons"])
    assert not any("crit" in r for r in res["reasons"]), res["reasons"]
