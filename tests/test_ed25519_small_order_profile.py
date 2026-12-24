"""The Ed25519 primitive refuses the small-order class: one key-and-R check that every path reaches.

THE FINDING (cloud report CLOUD-DRAFTS-JONES-OVERLAP-01, 2026-12-17, M3; measured again here on the export of main).
`signature.verify_ed25519` answered True for the identity point as the public key (``01`` followed by 31 zero bytes)
with the signature R = identity, S = 0, for every message; and for every other point of small order, in all fourteen
32-byte spellings, for the signatures a forger makes with no private key. `verify_ed25519_pinned`, the trust-anchor
variant, refused those keys, but it did not refuse a MIXED-ORDER key (a point of order L plus a torsion component),
and neither did any path that reaches the primitive: the bundle's own key, DSSE, `decision verify`, the SD-JWT issuer
key, the checkpoint keys. Draft -14, Section 3.2 step 3, says the expected key "MUST decode successfully ..., it MUST
NOT be the identity point, and multiplying it by L MUST give the identity point", S must be below L, and the equation
is the one "without the cofactor 8". The profile now lives in one place (``signature._ed25519_profile_refusal``) and
``verify_ed25519`` applies it, so ``verify_ed25519_pinned`` and every caller of either inherit it.

HOW EVERY REFUSAL HERE CAN FALL. Each test first shows that the input is LIVE: the backing library (``cryptography``,
OpenSSL), called directly, accepts the forgery or the mixed-order holder signature. With the profile removed from
``verify_ed25519`` these tests are red (measured on the base of this change).

ORACLE. Curve arithmetic of RFC 8032 section 5.1, written in this file, sharing no code with ``proofbundle``. Generated
vectors only: the seed below is a fixed test value, not a key anyone holds.
"""
from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from proofbundle import dsse, signature
from proofbundle.bundle import verify_bundle
from proofbundle.decision import verify_decision_receipt
from proofbundle.signature import (TRUST_ANCHOR_REFUSAL, ed25519_trust_anchor_weakness, verify_ed25519,
                                    verify_ed25519_pinned)

from _pb_verify_rs import binary_or_skip

REPO = Path(__file__).resolve().parents[1]
INBAND = REPO / "tests" / "fixtures" / "ed25519_small_order_inband"
SPECCHECK = REPO / "tests" / "fixtures" / "ed25519_speccheck_cases.json"
INTOTO = "application/vnd.in-toto+json"

# ---- the oracle: RFC 8032 section 5.1 in extended coordinates -------------------------------------------------
P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)
ID = (0, 1, 1, 0)


def add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % P
    b = (p[1] + p[0]) * (q[1] + q[0]) % P
    c = 2 * p[3] * q[3] * D % P
    d = 2 * p[2] * q[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def mul(n, p):
    q = ID
    while n:
        if n & 1:
            q = add(q, p)
        p, n = add(p, p), n >> 1
    return q


def enc(p) -> bytes:
    zi = pow(p[2], P - 2, P)
    x, y = p[0] * zi % P, p[1] * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def is_id(p) -> bool:
    return p[0] % P == 0 and (p[1] - p[2]) % P == 0


def with_y(y: int, sign: int = 0):
    """The point with this y (taken mod p) and x of this parity, or None: no square root."""
    y %= P
    u, v = (y * y - 1) % P, (D * y * y + 1) % P
    x = u * pow(v, 3, P) * pow(u * pow(v, 7, P), (P - 5) // 8, P) % P
    if (v * x * x - u) % P:
        x = x * SQRT_M1 % P
    if (v * x * x - u) % P:
        return None
    if (x & 1) != sign:
        x = (P - x) % P
    return (x, y, 1, x * y % P)


BASE = with_y(4 * pow(5, P - 2, P) % P)


def torsion():
    """The eight points of small order, derived as [L]Q for points Q found from y = 2, 3, ... and their multiples."""
    found = {enc(ID): ID}
    y = 2
    while len(found) < 8:
        q = with_y(y)
        y += 1
        if q is None:
            continue
        t = mul(L, q)
        for k in range(8):
            pt = mul(k, t)
            found[enc(pt)] = pt
    return list(found.values())


TORSION = torsion()


def order_of(pt) -> int:
    return next(n for n in (1, 2, 4, 8) if is_id(mul(n, pt)))


def spellings(pt) -> list:
    """Every 32-byte spelling of a torsion point: y and, where y + p < 2**255, also y + p, each with the x sign of the
    point, and with both sign bits where x = 0 (the sign of x = 0 means nothing)."""
    zi = pow(pt[2], P - 2, P)
    x, y = pt[0] * zi % P, pt[1] * zi % P
    return [(yy | (s << 255)).to_bytes(32, "little") for yy in (y, y + P) if yy < 2 ** 255
            for s in ((0, 1) if x == 0 else (x & 1,))]


SMALL_ORDER_KEYS = sorted({e for pt in TORSION for e in spellings(pt)})


def group_element_of(spelling: bytes):
    """The point a library reads from a spelling: y reduced mod p, x by the sign bit."""
    v = int.from_bytes(spelling, "little")
    return with_y(v & ((1 << 255) - 1), v >> 255)


def h512(*parts: bytes) -> int:
    return int.from_bytes(hashlib.sha512(b"".join(parts)).digest(), "little")


def forge_without_a_key(key: bytes, message: bytes, start: int = 0):
    """A signature under a key of small order, made with no private key: R = [S]B with S ground until k = H(R||A||M)
    mod L is a multiple of the key's order, so [k]A is the neutral element and [S]B = R + [k]A holds."""
    a = group_element_of(key)
    n = order_of(a)
    for i in range(start, start + 4000):
        s = (i * 7919 + 13) % L
        r = enc(mul(s, BASE))
        if h512(r, key, message) % L % n == 0:
            return r + s.to_bytes(32, "little")
    raise AssertionError("no forgery found")


SEED = hashlib.sha256(b"ed25519 small-order profile test seed 0001").digest()    # generated, not a real key


def scalar_of(seed: bytes) -> int:
    a = int.from_bytes(hashlib.sha512(seed).digest()[:32], "little")
    return (a & ((1 << 254) - 8)) | (1 << 254)


A_SCALAR = scalar_of(SEED)
HONEST_PUB = enc(mul(A_SCALAR, BASE))


def honest_sign(message: bytes, seed: bytes = SEED) -> bytes:
    a = scalar_of(seed)
    pub = enc(mul(a, BASE))
    prefix = hashlib.sha512(seed).digest()[32:]
    r = h512(prefix, message) % L
    r_enc = enc(mul(r, BASE))
    k = h512(r_enc, pub, message) % L
    return r_enc + ((r + k * a) % L).to_bytes(32, "little")


def mixed_key(t):
    """A' = [a]B + T for T of small order (not the identity): canonical, not of small order, and not of order L."""
    return enc(add(mul(A_SCALAR, BASE), t))


def holder_signs_under_mixed_key(key: bytes, t, message: bytes) -> bytes:
    """A valid cofactorless signature under the mixed-order key, by the holder of the secret: the nonce is ground until
    k mod L is a multiple of ord(T), so [k]T is the neutral element and the equation [S]B = R + [k]A' holds."""
    n = order_of(t)
    for i in range(4000):
        r = h512(b"nonce", key, message, i.to_bytes(4, "little")) % L
        r_enc = enc(mul(r, BASE))
        k = h512(r_enc, key, message) % L
        if k % n == 0:
            return r_enc + ((r + k * A_SCALAR) % L).to_bytes(32, "little")
    raise AssertionError("no nonce found")


def library(key: bytes, sig: bytes, message: bytes) -> bool:
    """The BACKING library alone, with no profile: what `verify_ed25519` answered before this change."""
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(sig, message)
        return True
    except (InvalidSignature, ValueError):
        return False


MESSAGES = (b"", b"any message", b"another message \x00\xff")
NAME = {k: f"ord{order_of(group_element_of(k))}-{k[:2].hex()}..{k[-1:].hex()}" for k in SMALL_ORDER_KEYS}


# ---- the oracle itself ----------------------------------------------------------------------------------------
def test_the_oracle_derives_eight_points_and_fourteen_spellings():
    assert len(TORSION) == 8 and sorted(order_of(t) for t in TORSION) == [1, 2, 4, 4, 8, 8, 8, 8]
    assert len(SMALL_ORDER_KEYS) == 14
    # against the library, with keys it generated itself (the distribution ships this file, and no shipped module loads a
    # private key from a value it did not write out itself: tests/test_sdist_ohne_signierwerkzeug.py)
    for _ in range(4):
        key = Ed25519PrivateKey.generate()
        seed = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        assert enc(mul(scalar_of(seed), BASE)) == key.public_key().public_bytes_raw()
        assert honest_sign(b"m", seed) == key.sign(b"m")
    assert is_id(mul(L, BASE)) and not is_id(BASE)


# ---- the finding: the identity key and R = identity, S = 0 ----------------------------------------------------
IDENTITY_PUB = (1).to_bytes(32, "little")
UNIVERSAL = IDENTITY_PUB + bytes(32)          # R = the identity point, S = 0


@pytest.mark.parametrize("message", MESSAGES)
def test_the_identity_key_with_r_identity_s_zero_verifies_nothing(message):
    assert library(IDENTITY_PUB, UNIVERSAL, message), "the forgery must be live against the backing library"
    assert verify_ed25519(IDENTITY_PUB, UNIVERSAL, message) is False
    assert verify_ed25519_pinned(IDENTITY_PUB, UNIVERSAL, message) is False


@pytest.mark.parametrize("key", SMALL_ORDER_KEYS, ids=lambda k: NAME[k])
def test_no_spelling_of_a_small_order_point_as_key_verifies_a_forgery(key):
    """Every one of the fourteen spellings, the non-canonical ones (y = p, p + 1) and both x signs included."""
    for message in MESSAGES:
        forged = forge_without_a_key(key, message)
        assert library(key, forged, message), "the forgery must be live against the backing library"
        assert verify_ed25519(key, forged, message) is False, (NAME[key], message)
        assert verify_ed25519_pinned(key, forged, message) is False, (NAME[key], message)


def test_the_fixed_signature_with_s_zero_under_each_small_order_key_over_many_messages():
    forged_somewhere = 0
    for key in SMALL_ORDER_KEYS:
        for i in range(24):
            message = b"message %d" % i
            for r in SMALL_ORDER_KEYS:
                sig = r + bytes(32)
                if library(key, sig, message):
                    forged_somewhere += 1
                assert verify_ed25519(key, sig, message) is False
    assert forged_somewhere > 0, "at least one fixed signature must be live against the backing library"


@pytest.mark.parametrize("r", SMALL_ORDER_KEYS, ids=lambda k: NAME[k])
def test_a_small_order_r_with_these_sampled_signatures_under_an_honest_key_is_refused(r):
    """Only the sampled signatures (four values of S, one message): under an honest key the equation does not hold for them.
    It claims no more. An R of small order is NOT refused as such: the neutral element with the nonce 0 is valid under the
    equation (the test further down), and the profile accepts it."""
    for s in (0, 1, 2, L - 1):
        sig = r + s.to_bytes(32, "little")
        assert verify_ed25519(HONEST_PUB, sig, b"message") is False
        assert verify_ed25519_pinned(HONEST_PUB, sig, b"message") is False


# ---- S >= L, non-canonical encodings ---------------------------------------------------------------------------
def test_s_not_below_l_is_refused_whatever_the_library_says(monkeypatch):
    good = honest_sign(b"s bound")
    assert verify_ed25519(HONEST_PUB, good, b"s bound") is True
    s = int.from_bytes(good[32:], "little")
    malleated = [good[:32] + v.to_bytes(32, "little") for v in (s + L, s + 2 * L, L, 2 ** 256 - 1)]
    for bad in malleated:
        assert verify_ed25519(HONEST_PUB, bad, b"s bound") is False
        assert verify_ed25519_pinned(HONEST_PUB, bad, b"s bound") is False

    class Permissive:                                    # a backing library that never raises: the profile alone decides
        @staticmethod
        def from_public_bytes(_key):
            class _K:
                @staticmethod
                def verify(_sig, _message):
                    return None
            return _K()

    monkeypatch.setattr(signature, "Ed25519PublicKey", Permissive)
    for bad in malleated:
        assert verify_ed25519(HONEST_PUB, bad, b"s bound") is False, "S >= L must not rest on the library"
    # the same permissive library still cannot make a small-order key, a non-canonical R, or a mixed-order key
    # verify: the profile refuses before the library, or right after it. Every non-canonical R is tried: y = p + j for
    # j = 0 .. 18 (the only 255-bit values at or above p), both x signs, among them the spellings of no small-order
    # point (j = 2 .. 18), so a refusal cannot rest on the small-order spellings alone.
    for key in SMALL_ORDER_KEYS:
        assert verify_ed25519(key, UNIVERSAL, b"m") is False, NAME[key]
    for j in range(19):
        for sign in (0, 1):
            r = ((P + j) | (sign << 255)).to_bytes(32, "little")
            assert verify_ed25519(HONEST_PUB, r + (1).to_bytes(32, "little"), b"m") is False, (j, sign)
    assert verify_ed25519(HONEST_PUB, honest_sign(b"m"), b"m") is True
    for t in TORSION:
        if order_of(t) > 1:
            assert verify_ed25519(mixed_key(t), good, b"m") is False
    assert verify_ed25519(HONEST_PUB, good, b"s bound") is True


def test_an_r_that_is_the_neutral_element_is_not_refused_as_such_when_the_equation_holds():
    """Draft -14, Section 3.2 step 3 excludes the neutral element for the KEY and says nothing of R beyond the equation, so a
    signature with R = neutral element and the nonce 0 that meets the cofactorless equation is valid there, and here: a
    verifier that refused it would split from one that follows the draft on a hostile but valid input. (The profile of the
    Signed Evaluation Receipts refuses it, in its own function, `signed_eval_receipt._profile`; that stays.) The key is an
    honest key, so the neutral element as R can come only from its holder."""
    message = b"nonce zero"
    r = (1).to_bytes(32, "little")
    s = h512(r, HONEST_PUB, message) % L * A_SCALAR % L
    sig = r + s.to_bytes(32, "little")
    assert library(HONEST_PUB, sig, message) is True, "precondition: the equation holds"
    assert verify_ed25519(HONEST_PUB, sig, message) is True
    assert verify_ed25519_pinned(HONEST_PUB, sig, message) is True
    assert verify_ed25519(HONEST_PUB, sig, message + b"!") is False


def test_an_r_of_mixed_order_that_meets_only_the_cofactored_equation_is_refused():
    """The equation is the cofactorless one, as draft -14 Section 3.2 step 3 says. A signature with R = [r]B + T (T of small
    order, not the neutral element) under an honest key meets the cofactored equation (8 times each side) and not the
    cofactorless one. The library refuses it, and so does the primitive: the test pins the library's cofactorless behaviour
    (a library that verified the cofactored equation would turn it red) and the verdict of the primitive on it."""
    message = b"mixed-order R"
    a_pt = group_element_of(HONEST_PUB)
    for t in (t for t in TORSION if order_of(t) > 1):
        r_scalar = h512(b"mixed-order R nonce", message, bytes([order_of(t)])) % L
        r_pt = add(mul(r_scalar, BASE), t)
        r_enc = enc(r_pt)
        k = h512(r_enc, HONEST_PUB, message) % L
        s = (r_scalar + k * A_SCALAR) % L
        sig = r_enc + s.to_bytes(32, "little")
        lhs, rhs = mul(s, BASE), add(r_pt, mul(k, a_pt))
        assert enc(mul(8, lhs)) == enc(mul(8, rhs)), "precondition: the cofactored equation holds"
        assert enc(lhs) != enc(rhs), "precondition: the cofactorless equation does not"
        assert library(HONEST_PUB, sig, message) is False
        assert verify_ed25519(HONEST_PUB, sig, message) is False
        assert verify_ed25519_pinned(HONEST_PUB, sig, message) is False


def test_the_speccheck_corpus_all_twelve_vectors_are_refused():
    """novifinancial/ed25519-speccheck, vendored: the backing library accepts {0,1,2,3,11} (SPEC section 4a before this
    change); the profile refuses all twelve: small-order and mixed-order keys and R, S >= L (6, 7), non-canonical R
    (8, 9) and non-canonical A (10, 11)."""
    cases = json.loads(SPECCHECK.read_bytes())
    assert [library(bytes.fromhex(c["pub_key"]), bytes.fromhex(c["signature"]), bytes.fromhex(c["message"]))
            for c in cases] == [True, True, True, True, False, False, False, False, False, False, False, True]
    for i, c in enumerate(cases):
        got = verify_ed25519(bytes.fromhex(c["pub_key"]), bytes.fromhex(c["signature"]), bytes.fromhex(c["message"]))
        assert got is False, f"speccheck case {i}"


# ---- the mixed-order key: draft -14, Section 3.2 step 3, "multiplying it by L MUST give the identity point" -----
MIXED = [(t, mixed_key(t)) for t in TORSION if order_of(t) > 1]


@pytest.mark.parametrize("t, key", MIXED, ids=[f"T{order_of(t)}-{k[:2].hex()}" for t, k in MIXED])
def test_a_mixed_order_key_verifies_nothing_though_its_holder_signed(t, key):
    message = b"signed by the holder of the secret under a mixed-order key"
    sig = holder_signs_under_mixed_key(key, t, message)
    assert library(key, sig, message), "the holder signature must be live against the backing library"
    assert not is_id(mul(L, group_element_of(key))), "precondition: the key is not of order L"
    assert verify_ed25519(key, sig, message) is False
    assert verify_ed25519_pinned(key, sig, message) is False


def test_dsse_the_decision_crypto_step_and_the_bundle_signature_check_refuse_a_mixed_order_key_and_pass_the_ordinary_key():
    """Three checks, each read by what it answers: `dsse.verify_envelope`, the crypto step of a decision receipt
    (`crypto_ok`) and the `ed25519-signature` check of a bundle. It claims neither every carrier nor the verdict of a whole
    decision receipt or a whole bundle."""
    t, key = MIXED[0]
    body = b'{"_type":"https://in-toto.io/Statement/v1","subject":[]}'
    message = dsse.pae(INTOTO, body)
    ordinary = honest_sign(message)
    mixed_sig = holder_signs_under_mixed_key(key, t, message)

    def envelope(sig):
        return {"payloadType": INTOTO, "payload": base64.b64encode(body).decode(),
                "signatures": [{"sig": base64.b64encode(sig).decode()}]}

    assert library(key, mixed_sig, message)
    assert dsse.verify_envelope(envelope(ordinary), HONEST_PUB, payload_type=INTOTO) is True
    assert dsse.verify_envelope(envelope(mixed_sig), key, payload_type=INTOTO) is False
    assert verify_decision_receipt(envelope(ordinary), HONEST_PUB)["crypto_ok"] is True
    assert verify_decision_receipt(envelope(mixed_sig), key)["crypto_ok"] is False

    example = json.loads((REPO / "examples" / "example_bundle.json").read_text(encoding="utf-8"))
    payload = base64.b64decode(example["payload_b64"])
    bundle_mixed = json.loads(json.dumps(example))
    bundle_mixed.pop("sd_jwt_vc", None)
    bundle_mixed["signature"]["public_key_b64"] = base64.b64encode(key).decode()
    bundle_mixed["signature"]["sig_b64"] = base64.b64encode(holder_signs_under_mixed_key(key, t, payload)).decode()
    assert library(key, base64.b64decode(bundle_mixed["signature"]["sig_b64"]), payload)
    check = next(c for c in verify_bundle(bundle_mixed).checks if c.name == "ed25519-signature")
    assert check.ok is False

    bundle_ok = json.loads(json.dumps(example))
    bundle_ok.pop("sd_jwt_vc", None)
    bundle_ok["signature"]["public_key_b64"] = base64.b64encode(HONEST_PUB).decode()
    bundle_ok["signature"]["sig_b64"] = base64.b64encode(honest_sign(payload)).decode()
    assert next(c for c in verify_bundle(bundle_ok).checks if c.name == "ed25519-signature").ok is True


# ---- the fixtures of the earlier fix (6.6.1) are forgeries the bare primitive no longer accepts ----------------
def test_the_fourteen_inband_forgery_bundles_are_refused_by_the_bare_primitive_too():
    paths = sorted(INBAND.glob("ord*_bundle.json"))
    assert len(paths) == 14
    for path in paths:
        b = json.loads(path.read_text(encoding="utf-8"))
        key = base64.b64decode(b["signature"]["public_key_b64"])
        sig = base64.b64decode(b["signature"]["sig_b64"])
        payload = base64.b64decode(b["payload_b64"])
        assert library(key, sig, payload), f"{path.name}: the forgery must be live against the backing library"
        assert verify_ed25519(key, sig, payload) is False, path.name


# ---- the normal case ------------------------------------------------------------------------------------------
def test_normal_signatures_verify_and_a_changed_message_or_signature_does_not():
    for i in range(24):
        sk = Ed25519PrivateKey.generate()
        pub, message = sk.public_key().public_bytes_raw(), b"normal message %d" % i
        sig = sk.sign(message)
        assert verify_ed25519(pub, sig, message) is True
        assert verify_ed25519_pinned(pub, sig, message) is True
        assert verify_ed25519(pub, sig, message + b".") is False
        flipped = bytes([sig[0] ^ 1]) + sig[1:]
        assert verify_ed25519(pub, flipped, message) is False
    assert verify_ed25519(HONEST_PUB, honest_sign(b"oracle"), b"oracle") is True


def test_the_primitive_never_raises_and_repeats_its_answer_for_a_key_it_has_seen():
    assert verify_ed25519(b"short", bytes(64), b"m") is False
    assert verify_ed25519(HONEST_PUB, bytes(63), b"m") is False
    assert verify_ed25519(None, None, None) is False                  # type: ignore[arg-type]
    good = honest_sign(b"cache")
    for _ in range(3):
        assert verify_ed25519(HONEST_PUB, good, b"cache") is True


# ---- the Rust verifier answers the same ------------------------------------------------------------------------
def test_pb_verify_rs_refuses_what_python_refuses_on_dsse():
    binary = binary_or_skip()
    t, key = MIXED[0]
    body = b'{"probe":"rust parity"}'
    message = dsse.pae(INTOTO, body)
    mixed_sig = holder_signs_under_mixed_key(key, t, message)
    cases = [("honest", HONEST_PUB, honest_sign(message), 0), ("mixed-order key", key, mixed_sig, 1),
             ("identity key", IDENTITY_PUB, UNIVERSAL, 1),
             ("small-order ground forgery", SMALL_ORDER_KEYS[2], forge_without_a_key(SMALL_ORDER_KEYS[2], message), 1)]
    with tempfile.TemporaryDirectory() as tmp:
        for label, k, sig, want in cases:
            env = {"payloadType": INTOTO, "payload": base64.b64encode(body).decode(),
                   "signatures": [{"sig": base64.b64encode(sig).decode()}]}
            f = Path(tmp) / "env.json"
            f.write_text(json.dumps(env))
            run = subprocess.run([str(binary), "verify-dsse", str(f), base64.b64encode(k).decode()],
                                 capture_output=True, text=True, timeout=60)
            assert run.returncode == want, (label, run.returncode, run.stdout, run.stderr)
            assert (dsse.verify_envelope(env, k, payload_type=INTOTO) is True) == (want == 0), label


# ---- PIN TIME: a mixed-order key is refused where a key is PINNED (the choice of 2026-12-18, SPEC 4b) -----------
# Before it, `ed25519_trust_anchor_weakness` named no mixed-order key and a pin of one was accepted and then verified
# nothing. The reason is the quorum: the holder of the secret under A signs under each of the eight variants A + T, so a
# threshold that counts distinct key bytes counts one party several times. Each test below is red on the code of the
# first patch (the trust-anchor rule returned None for these keys, and four callers named a fixed list of classes).
def mixed_keys_of_other_scalars():
    out = []
    for a in (11, 1 << 100, 2 ** 200 + 12345, L - 1):
        for t in TORSION:
            if order_of(t) > 1:
                out.append((a, t, enc(add(mul(a, BASE), t))))
    return out


@pytest.mark.parametrize("t, key", MIXED, ids=[f"T{order_of(t)}-{k[:2].hex()}" for t, k in MIXED])
def test_the_trust_anchor_rule_names_a_mixed_order_key(t, key):
    assert not is_id(mul(L, group_element_of(key))), "precondition: the key is not of order L"
    assert ed25519_trust_anchor_weakness(key) == "mixed-order"
    assert ed25519_trust_anchor_weakness(bytearray(key)) == "mixed-order"


def test_the_trust_anchor_rule_names_the_mixed_order_variants_of_other_keys_and_passes_the_honest_ones():
    for a, t, key in mixed_keys_of_other_scalars():
        assert ed25519_trust_anchor_weakness(key) == "mixed-order", (a, order_of(t))
        assert ed25519_trust_anchor_weakness(enc(mul(a, BASE))) is None, "the key of order L itself passes"
    assert ed25519_trust_anchor_weakness(HONEST_PUB) is None


def test_the_trust_anchor_rule_keeps_its_other_answers():
    for key in SMALL_ORDER_KEYS:
        y = int.from_bytes(key, "little") & ((1 << 255) - 1)
        assert ed25519_trust_anchor_weakness(key) == ("non-canonical" if y >= P else "low-order"), key.hex()
    assert ed25519_trust_anchor_weakness(b"\x01" * 31) == "malformed"
    assert ed25519_trust_anchor_weakness(None) == "malformed"


# ---- PIN TIME: a key that is no point of the curve is refused where it is PINNED (since 7.0.1) -------------------------
# Review of the 7.0.1 candidate, round 1, finding 1: the rule named no such key, so a pin of 02 followed by 31 zero bytes
# (y = 2, no point) was loaded by the policy and by pb_verify_rs and then verified nothing. Each test below is red on the
# code before the fix, where the rule answered None for these keys.
def keys_that_are_no_point() -> list:
    """Keys with y < p that decode to no point, with the x-sign bit clear and set."""
    ys = [y for y in range(2, 400) if with_y(y) is None][:6]
    out = [y.to_bytes(32, "little") for y in ys]
    return out + [(y | (1 << 255)).to_bytes(32, "little") for y in ys[:2]]


def test_the_trust_anchor_rule_names_a_key_that_is_no_point():
    keys = keys_that_are_no_point()
    assert len(keys) == 8 and (2).to_bytes(32, "little") in keys
    for key in keys:
        assert signature._ed25519_decode_point(key) is None, "precondition: the key is no point"
        assert signature._ed25519_y_class(key) is None, "precondition: the cheap rule names nothing"
        assert ed25519_trust_anchor_weakness(key) == "non-point", key.hex()
        assert ed25519_trust_anchor_weakness(bytearray(key)) == "non-point", key.hex()
        assert verify_ed25519(key, bytes(64), b"m") is False, "and it verifies nothing"


def test_the_reason_of_a_key_that_is_no_point_names_the_decoding_and_no_forgery():
    reason = TRUST_ANCHOR_REFUSAL["non-point"]
    assert "no point of the curve" in reason and "order L" in reason and "no private key" not in reason


def test_the_policy_loader_refuses_a_pinned_key_that_is_no_point():
    from proofbundle.policy import PolicyError, _validate_pinned_ed25519_pubkey, load_policy
    key = (2).to_bytes(32, "little")
    b64 = base64.b64encode(key).decode()
    with pytest.raises(PolicyError) as refused:
        _validate_pinned_ed25519_pubkey(b64, "pin")
    assert "is no point of the Ed25519 curve" in str(refused.value), str(refused.value)
    assert TRUST_ANCHOR_REFUSAL["non-point"] in str(refused.value)
    assert "low-order" not in str(refused.value), "the loader says what it measured"
    for policy in ({"schema": "proofbundle/trust-policy/v0.1", "policy_id": "x", "allowed_issuers": [{"public_key_b64": b64}]},
                   {"schema": "proofbundle/trust-policy/v0.2", "policy_id": "x",
                    "decision_receipt": {"trusted_decision_makers": [{"public_key_b64": b64}]}}):
        with pytest.raises(PolicyError):
            load_policy(policy)
    load_policy({"schema": "proofbundle/trust-policy/v0.1", "policy_id": "x",
                 "allowed_issuers": [{"public_key_b64": base64.b64encode(HONEST_PUB).decode()}]})   # negative control


# Audit before 7.0.1, run 1, L2-I1-01: two fields of a trust policy took a key of every refused class at load.
def refused_keys() -> dict:
    return {"low-order": IDENTITY_PUB, "non-canonical": (P + 3).to_bytes(32, "little"), "mixed-order": MIXED[0][1],
            "non-point": (2).to_bytes(32, "little")}


def log_vkey(key: bytes, name: str = "example.com/log") -> str:
    """A log vkey written by hand, with the key ID its name and key give: `checkpoint.vkey` refuses to write these."""
    kid = hashlib.sha256(name.encode() + b"\n\x01" + key).digest()[:4]
    return f"{name}+{kid.hex()}+" + base64.b64encode(b"\x01" + key).decode()


def policy_with(field: str, key: bytes) -> dict:
    checkpoint = {"origin": "example.com/log", "root": base64.b64encode(bytes(32)).decode(), "treeSize": 1,
                  "hashAlg": "sha256-rfc6962", "checkpointSigner": log_vkey(key), "signature": base64.b64encode(bytes(68)).decode()}
    section = {"sd_jwt.issuer_key_pin": {"sd_jwt": {"issuer_key_pin": "ed25519:" + base64.b64encode(key).decode()}},
               "checkpointSigner": {"merkle": {"trusted_checkpoints": [checkpoint]}}}[field]
    return {"schema": "proofbundle/trust-policy/v0.1", "policy_id": "x", **section}


@pytest.mark.parametrize("field", ["sd_jwt.issuer_key_pin", "checkpointSigner"])
@pytest.mark.parametrize("name", ["low-order", "non-canonical", "mixed-order", "non-point"])
def test_the_policy_loader_judges_the_issuer_pin_and_the_checkpoint_signer_like_every_other_pin(field, name):
    from proofbundle import checkpoint as cp
    from proofbundle.errors import BundleFormatError
    from proofbundle.policy import PolicyError, load_policy
    key = refused_keys()[name]
    assert ed25519_trust_anchor_weakness(key) == name, "precondition: the class of the key"
    with pytest.raises(PolicyError) as refused:
        load_policy(policy_with(field, key))
    assert field in str(refused.value), str(refused.value)
    assert TRUST_ANCHOR_REFUSAL[name] in str(refused.value), str(refused.value)
    with pytest.raises(BundleFormatError) as parsed:                          # the vkey is refused for its key and nothing else
        cp._parse_vkey(log_vkey(key))
    assert name in str(parsed.value), str(parsed.value)
    load_policy(policy_with(field, HONEST_PUB))                               # negative control: the ordinary key loads


def test_the_loader_leaves_a_signer_that_names_no_ed25519_key_and_an_es256_pin_to_the_check_that_uses_them():
    from proofbundle.policy import load_policy
    for vkey in ("log+00000000+" + base64.b64encode(b"\x04" + IDENTITY_PUB).decode(), "log+00000000+%%", "log+00000000+AAAA"):
        policy = policy_with("checkpointSigner", HONEST_PUB)
        policy["merkle"]["trusted_checkpoints"][0]["checkpointSigner"] = vkey
        load_policy(policy)
    load_policy({**policy_with("sd_jwt.issuer_key_pin", HONEST_PUB),
                 "sd_jwt": {"issuer_key_pin": "es256:" + base64.b64encode(b"\x04" + bytes(64)).decode()}})


def test_a_cached_key_that_is_not_of_order_l_is_decoded_again_and_an_ordinary_key_is_not(monkeypatch):
    """What the docstring of `ed25519_trust_anchor_weakness` and the CHANGELOG say a repeated call costs (L1-I1-01)."""
    keys = {"ordinary": HONEST_PUB, "mixed-order": MIXED[0][1], "non-point": (2).to_bytes(32, "little")}
    for key in keys.values():
        ed25519_trust_anchor_weakness(key)
    calls, real = [], signature._ed25519_decode_point
    monkeypatch.setattr(signature, "_ed25519_decode_point", lambda enc: calls.append(enc) or real(enc))
    counts = {}
    for name, key in keys.items():
        calls.clear()
        for _ in range(5):
            ed25519_trust_anchor_weakness(key)
        counts[name] = len(calls)
    assert counts == {"ordinary": 0, "mixed-order": 5, "non-point": 5}
    doc = " ".join(signature.ed25519_trust_anchor_weakness.__doc__.split())
    assert "a key of mixed order or one that does not decode is decoded again on every call" in doc


@pytest.mark.skipif(not (Path(__file__).resolve().parents[1] / "CHANGELOG.md").exists(),
                    reason="CHANGELOG.md is not shipped in the sdist")
def test_the_changelog_states_what_a_repeated_call_costs():
    changelog = (Path(__file__).resolve().parents[1] / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "a key of mixed order or one that is no point is decoded again each time" in changelog


def test_a_checkpoint_vkey_is_neither_written_nor_read_a_trust_pack_is_refused_and_the_agt_adapter_names_a_key_that_is_no_point():
    from proofbundle import checkpoint as cp
    from proofbundle.adapters import agt_receipt
    from proofbundle.errors import BundleFormatError
    from proofbundle.trust_pack import validate_trust_pack_predicate
    key = (2).to_bytes(32, "little")
    for write in (lambda: cp.vkey("log", key), lambda: cp.cosign_vkey("wit", key)):
        with pytest.raises(BundleFormatError) as refused:
            write()
        assert "non-point" in str(refused.value)
    kid = f"{int.from_bytes(cp.cosign_key_id('wit', key), 'big'):08x}"
    by_hand = f"wit+{kid}+" + base64.b64encode(bytes([0x04]) + key).decode()
    note = cp.sign_checkpoint("example.com/log", 5, b"\x11" * 32, Ed25519PrivateKey.generate(), "log")
    with pytest.raises(BundleFormatError) as read:
        cp.verify_witnessed_checkpoint(note, cp.vkey("log", HONEST_PUB), [by_hand], threshold=1)
    assert "non-point" in str(read.value), str(read.value)
    keys = {"a": key, "b": HONEST_PUB}
    pred = {"schemaVersion": "0.1.0", "trustPackId": "tp", "version": 1, "expires": "2099-01-01T00:00:00Z",
            "prevVersionDigest": None, "roles": {"root": {"keyIds": list(keys), "threshold": 1}},
            "keys": {k: {"publicKey": base64.b64encode(v).decode()} for k, v in keys.items()},
            "nonClaims": ["does not assert the key holders are honest"]}
    errors = validate_trust_pack_predicate(pred)
    assert any("keys['a']" in e and "non-point" in e for e in errors), errors
    assert not any("keys['b']" in e for e in errors), errors
    assert agt_receipt._schwaeche(key) == "non-point"
    assert agt_receipt._schwaeche(HONEST_PUB) is None


def test_the_trust_anchor_rule_keeps_its_answer_for_a_key_of_order_l_and_for_a_mixed_order_key():
    """Negative control of the non-point answer: the decoding asked after the order-L test changes no other answer."""
    assert ed25519_trust_anchor_weakness(HONEST_PUB) is None
    for t, key in MIXED:
        assert ed25519_trust_anchor_weakness(key) == "mixed-order"


def test_the_reason_of_a_mixed_order_key_names_the_quorum_and_no_forgery():
    reason = TRUST_ANCHOR_REFUSAL["mixed-order"]
    assert "order L" in reason and "eight" in reason and "no private key" not in reason


def test_a_policy_refuses_a_pinned_mixed_order_key_and_still_names_a_low_order_one_as_before():
    from proofbundle.policy import PolicyError, _validate_pinned_ed25519_pubkey
    t, key = MIXED[0]
    with pytest.raises(PolicyError) as mixed:
        _validate_pinned_ed25519_pubkey(base64.b64encode(key).decode(), "pin")
    assert "mixed-order Ed25519 point" in str(mixed.value) and TRUST_ANCHOR_REFUSAL["mixed-order"] in str(mixed.value)
    with pytest.raises(PolicyError) as low:
        _validate_pinned_ed25519_pubkey(base64.b64encode(IDENTITY_PUB).decode(), "pin")
    assert "low-order Ed25519 point" in str(low.value)
    _validate_pinned_ed25519_pubkey(base64.b64encode(HONEST_PUB).decode(), "pin")   # the honest key passes


def test_a_checkpoint_vkey_of_a_mixed_order_key_is_neither_written_nor_read():
    from proofbundle import checkpoint as cp
    from proofbundle.errors import BundleFormatError
    t, key = MIXED[0]
    for write in (lambda: cp.vkey("log", key), lambda: cp.cosign_vkey("wit", key)):
        with pytest.raises(BundleFormatError) as refused:
            write()
        assert "mixed-order" in str(refused.value)
    cp.vkey("log", HONEST_PUB)
    cp.cosign_vkey("wit", HONEST_PUB)
    kid = f"{int.from_bytes(cp.cosign_key_id('wit', key), 'big'):08x}"
    by_hand = f"wit+{kid}+" + base64.b64encode(bytes([0x04]) + key).decode()
    note = cp.sign_checkpoint("example.com/log", 5, b"\x11" * 32, Ed25519PrivateKey.generate(), "log")
    with pytest.raises(BundleFormatError):
        cp.verify_witnessed_checkpoint(note, cp.vkey("log", HONEST_PUB), [by_hand], threshold=1)


def test_a_bundle_whose_own_key_is_of_mixed_order_says_why_it_was_refused():
    t, key = MIXED[0]
    example = json.loads((REPO / "examples" / "example_bundle.json").read_text(encoding="utf-8"))
    payload = base64.b64decode(example["payload_b64"])
    bundle = json.loads(json.dumps(example))
    bundle.pop("sd_jwt_vc", None)
    bundle["signature"]["public_key_b64"] = base64.b64encode(key).decode()
    bundle["signature"]["sig_b64"] = base64.b64encode(holder_signs_under_mixed_key(key, t, payload)).decode()
    check = next(c for c in verify_bundle(bundle).checks if c.name == "ed25519-signature")
    assert check.ok is False and "public key refused (mixed-order)" in check.detail, check.detail


def test_the_agt_adapter_names_a_mixed_order_key_like_the_other_classes():
    from proofbundle.adapters import agt_receipt
    t, key = MIXED[0]
    assert agt_receipt._schwaeche(key) == "mixed-order"
    assert agt_receipt._schwaeche(IDENTITY_PUB) == "low-order"
    assert agt_receipt._schwaeche(HONEST_PUB) is None
    assert agt_receipt._schwaeche(b"short") is None, "an entry that names no 32-byte key is named by the signature check"


def test_a_trust_pack_whose_key_is_of_mixed_order_is_refused_with_the_class():
    from proofbundle.trust_pack import validate_trust_pack_predicate
    t, key = MIXED[0]
    keys = {"a": key, "b": HONEST_PUB}
    pred = {"schemaVersion": "0.1.0", "trustPackId": "tp", "version": 1, "expires": "2099-01-01T00:00:00Z",
            "prevVersionDigest": None, "roles": {"root": {"keyIds": list(keys), "threshold": 1}},
            "keys": {k: {"publicKey": base64.b64encode(v).decode()} for k, v in keys.items()},
            "nonClaims": ["does not assert the key holders are honest"]}
    errors = validate_trust_pack_predicate(pred)
    assert any("keys['a']" in e and "mixed-order" in e for e in errors), errors
    assert not any("keys['b']" in e for e in errors), errors


def _class_lists(source: str) -> list:
    """The container literals of a module that spell a fixed list of weakness classes, as line numbers: a tuple, list or set
    of two or more elements, at least one of them a class name of the trust-anchor rule, and none of them `None`; and a dict
    with two or more of the class names as keys. A container that holds `None` (`(None, "malformed")`) is a judgement of the
    answer, not a list of classes, and a class named alone (`weakness == "non-canonical"`) is a single case, not a list. The
    container is flagged wherever it stands (an operand of `in`, an assignment such as `BAD = (...)` read later, a call
    argument) and whatever else it holds: round 4, finding 2, found that a sweep of the operands of `in` alone passed `BAD = (...)`
    followed by `weakness in BAD`, and round 5 that a tuple of class names and a non-string (`("low-order", "non-canonical", 0)`)
    passed a rule that wanted every element to be a string."""
    import ast
    import warnings
    names = {"low-order", "non-canonical", "mixed-order", "non-point"}
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        tree = ast.parse(source)
    found = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)) and len(node.elts) >= 2:
            consts = [e.value for e in node.elts if isinstance(e, ast.Constant)]
            if any(isinstance(c, str) and c in names for c in consts) and not any(c is None for c in consts):
                found.append(node.lineno)
        elif isinstance(node, ast.Dict):
            keys = [k.value for k in node.keys if isinstance(k, ast.Constant) and isinstance(k.value, str)]
            if len([k for k in keys if k in names]) >= 2:
                found.append(node.lineno)
    return found


def test_no_module_judges_a_weakness_by_a_fixed_list_of_classes():
    """THE CLASS BEHIND THE FOUR HARD-CODED LISTS. `ed25519_trust_anchor_weakness` answers a class, and a caller that
    tests the answer against a list of class names (``in ("low-order", "non-canonical")``) silently misses the next class
    added: the first patch of this change found four such callers (the policy loader, the bundle's own key, the AGT
    adapter, the CLI text). The answer is judged as `is None`, or by `not in (None, "malformed")` (a wrong length is
    never a weak key), or by one class named alone; a list of class names with no None in it is refused here, wherever the
    container stands (see `_class_lists`). The table of reasons itself lives in signature.py and is the one place it is
    spelled. What this cannot see: a list built at run time, a class name split over two strings, a comparison with
    `startswith` or a regular expression."""
    stray = []
    # the folders that hold code: the four named ones and every folder whose name begins with "plugin" (found, not named: a test that
    # names the plugin folder is a plugin test of the repository's environment guard)
    for root in ("src", "scripts", "tools", "examples", *sorted(p.name for p in REPO.glob("plugin*") if p.is_dir())):
        for path in sorted((REPO / root).rglob("*.py")):
            if path.name in ("signature.py", "mutation_check.py") or "/node_modules/" in str(path):
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            try:
                lines = _class_lists(text)
            except SyntaxError:
                continue
            stray += [f"{path.relative_to(REPO)}:{n}" for n in lines]
    assert stray == [], f"a weakness is tested against a fixed list of classes: {stray}"


@pytest.mark.parametrize("source, flagged", [
    ('BAD = ("low-order", "non-canonical")\nif w in BAD:\n    pass\n', True),
    ('if w in ("low-order", "non-canonical"):\n    pass\n', True),
    ('KINDS = ["mixed-order", "x"]\n', True),
    ('S = {"low-order", "non-canonical"}\n', True),
    ('S = frozenset(("low-order", "non-canonical"))\n', True),
    ('D = {"low-order": 1, "non-canonical": 2}\n', True),
    ('if w not in (None, "malformed"):\n    pass\n', False),
    ('if w == "non-canonical":\n    pass\n', False),
    ('TEXT = {"low-order": 1}\n', False),
    ('X = ("a", "b")\n', False),
    ('BAD = ("low-order", "non-canonical", 0)\nif w in BAD:\n    pass\n', True),
    ('BAD = ["low-order", other]\n', True),
    ('if w in (None, "low-order"):\n    pass\n', False),
    ('if w in ("low-order",):\n    pass\n', False),
], ids=["assigned-tuple", "in-tuple", "list", "set", "frozenset-call", "dict", "none-judgement", "single-class", "one-key-dict",
        "unrelated", "tuple-with-a-non-string", "list-with-a-name", "none-in-the-tuple", "one-element"])
def test_the_class_sweep_sees_a_list_wherever_it_stands_and_not_what_it_should_leave_alone(source, flagged):
    """The sweep itself falls and does not over-reach (round 4, finding 2)."""
    assert bool(_class_lists(source)) is flagged


# ---- THE PROFILE DOES NOT REST ON THE LIBRARY (round 4, finding 3) --------------------------------------------------
def test_a_key_that_is_no_point_is_refused_by_the_profile_with_a_library_that_says_yes():
    """`Ed25519PublicKey.from_public_bytes` builds a key object from the bytes of y = 2, which is no point of the curve, so
    the refusal of such a key is the profile's (the key must decode to a point of order L), not the library's."""
    no_point = [y.to_bytes(32, "little") for y in range(2, 60) if with_y(y) is None][:12]
    no_point += [bytes([k[0]]) + k[1:31] + bytes([k[31] | 0x80]) for k in no_point[:3]]
    assert len(no_point) >= 12
    for key in no_point:
        assert signature._ed25519_key_has_order_l(key) is False
        for sig in (bytes(64), honest_sign(b"m"), b"\x01" + bytes(31) + bytes(32)):
            assert signature._ed25519_profile_verdict(key, sig, lambda: True) is False, key.hex()
            assert verify_ed25519(key, sig, b"m") is False


def test_every_refused_class_stays_refused_with_a_library_that_says_yes_and_the_honest_case_passes():
    """The decision with an equation that always holds: only the profile is left to refuse. A key of small order (all
    fourteen spellings), of mixed order, a non-canonical key, S at or above L and a non-canonical R each give False; an honest
    key with a canonical R and S below L gives True, so the stand-in is not a function that says no."""
    good_sig = honest_sign(b"anything")
    yes = lambda: True   # noqa: E731
    for key in SMALL_ORDER_KEYS:
        assert signature._ed25519_profile_verdict(key, good_sig, yes) is False, key.hex()
    for t, key in MIXED:
        assert signature._ed25519_profile_verdict(key, good_sig, yes) is False
    assert signature._ed25519_profile_verdict(HONEST_PUB, good_sig[:32] + L.to_bytes(32, "little"), yes) is False   # S = L
    assert signature._ed25519_profile_verdict(HONEST_PUB, good_sig[:32] + (L + 5).to_bytes(32, "little"), yes) is False
    assert signature._ed25519_profile_verdict(HONEST_PUB, P.to_bytes(32, "little") + good_sig[32:], yes) is False      # R: y = p
    assert signature._ed25519_profile_verdict(HONEST_PUB, good_sig, yes) is True
    assert signature._ed25519_profile_verdict(HONEST_PUB, good_sig, lambda: False) is False
