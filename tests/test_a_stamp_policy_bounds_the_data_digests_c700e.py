"""A stamp policy bounds the hash algorithm of the data digests at V, not only the algorithms of the stamps.

THE FINDING. Deep gate E for 7.0.0, cloud lens L3, finding C700E-L3-05, confirmed by two of three jurors. Under a
`StampPolicy` whose SHA-1 horizon (2010) lay before V (2029), a sequence whose only binding to the data was SHA-1 data
digests verified at 310936a3, because the horizons reached the hash algorithm of each stamp and never the one of the
data. The sequence never re-hashes the data (a departure from RFC 4998 section 5.2 the release notes name), so the
binding to the data rests on that algorithm until V. Target Z5 of the preregistration of run E: a hash algorithm
without a horizon is never read as one without a limit.

THE RULE HELD HERE. The policy names the algorithm of the data digests (`data_hash_alg`). Under the policy the check
`renewal:data_digests:horizon` fails, and `ok` is False, when the policy names none, names an algorithm this verifier
does not know or one without a horizon, when a data digest does not have that algorithm's length, or when V is not
before its horizon. Held as controls: a policy whose data algorithm is before its horizon verifies, and a sequence
verified without a policy is judged as before. Times are integers in the unit of an ATS time.
"""
from __future__ import annotations

import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from proofbundle import renewal as rn

KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(96, 128)))    # a throwaway seed written out in the source
PUB = KEY.public_key().public_bytes_raw()
OBJECT = b"an archived object"
SHA1 = [hashlib.sha1(OBJECT, usedforsecurity=False).hexdigest()]
SHA256 = [hashlib.sha256(OBJECT).hexdigest()]
V = 2029


def _sequence(data: list) -> list:
    seq = rn.build_initial_sequence(data, hash_alg="sha256", time=2020, sig_alg="ed25519", signers={"ed25519": KEY})
    return rn.renew_timestamp(seq, time=2021, sig_alg="ed25519", signers={"ed25519": KEY})


def _policy(data_hash_alg, horizons=None) -> rn.StampPolicy:
    return rn.StampPolicy(keys=(rn.StampKey("tsa", {"ed25519": PUB}, 2000, 2040),),
                          hash_horizons=horizons or {"sha256": 2035, "sha1": 2010},
                          verification_time=V, data_hash_alg=data_hash_alg)


def _failing(res) -> set:
    return {c.name for c in res.checks if not c.ok}


def _data_detail(res) -> str:
    return " ".join(c.detail for c in res.checks if c.name == "renewal:data_digests:horizon")


def test_the_finding_sha1_data_digests_past_their_horizon_do_not_verify():
    res = rn.verify_sequence(_sequence(SHA1), SHA1, stamp_policy=_policy("sha1"))
    assert res.ok is False
    assert _failing(res) == {"renewal:data_digests:horizon", "renewal:every_stamp"}, [str(c) for c in res.checks]
    assert "not before its horizon 2010" in _data_detail(res)


@pytest.mark.parametrize("data_hash_alg, horizons, data, why", [
    (None, None, SHA256, "names no hash algorithm for the data digests"),
    ("sha256", {"sha256": 2035}, SHA1, "is not of the 64 hex characters"),
    ("md6", None, SHA256, "no hash algorithm this verifier knows"),
    ("sha3-256", {"sha256": 2035}, [hashlib.sha3_256(OBJECT).hexdigest()], "names no horizon for 'sha3-256'"),
    ("sha256", {"sha256": V}, SHA256, "not before its horizon"),
], ids=["not named", "digest of another length", "unknown algorithm", "no horizon", "horizon at V"])
def test_a_data_algorithm_the_policy_does_not_bound_at_v_is_refused(data_hash_alg, horizons, data, why):
    res = rn.verify_sequence(_sequence(data), data, stamp_policy=_policy(data_hash_alg, horizons))
    assert res.ok is False
    assert "renewal:data_digests:horizon" in _failing(res), [str(c) for c in res.checks]
    assert why in _data_detail(res), _data_detail(res)


def test_CONTROL_data_digests_before_their_horizon_verify():
    res = rn.verify_sequence(_sequence(SHA256), SHA256, stamp_policy=_policy("sha256"))
    assert res.ok is True, [str(c) for c in res.checks if not c.ok]
    assert any(c.name == "renewal:every_stamp" and c.ok and "'sha256' before its horizon at V" in c.detail
               for c in res.checks)


def test_CONTROL_without_a_policy_the_verdict_is_unchanged():
    res = rn.verify_sequence(_sequence(SHA1), SHA1, authority_keys={"ed25519": PUB})
    assert res.ok is True
    assert not any(c.name == "renewal:data_digests:horizon" for c in res.checks)


def test_from_dict_requires_the_data_algorithm():
    d = {"keys": [{"key_id": "tsa", "public_keys": {"ed25519": PUB.hex()}, "not_before": 2000, "not_after": 2040}],
         "hash_horizons": {"sha256": 2035}, "verification_time": V}
    with pytest.raises(rn.RenewalError):
        rn.StampPolicy.from_dict(d)
    assert rn.StampPolicy.from_dict(dict(d, data_hash_alg="sha256")).data_hash_alg == "sha256"
