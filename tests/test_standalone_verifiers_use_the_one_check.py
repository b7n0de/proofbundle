"""The standalone Ed25519 verifiers check a signature by the one profile of SPEC section 4a, not by the bare library.

WHERE THIS COMES FROM. The fix of the small-order class put one key-and-R check into `signature.verify_ed25519`
(S below L, a canonical key of order L, a canonical R, then the library's cofactorless equation). Six files outside
src/ verify Ed25519 signatures without importing the package and still asked the bare library: the SCITT statement
identification package's checker (docs/scitt/statement_identification/package/verify.py), the vCon example checker
(examples/vcon_ai_agent_receipts/check_example.py), the revocation receipt example
(examples/revocation_receipt/verify_revocation.py, which also carried a third copy of the point arithmetic), the
pilot's signer service (plugins/proofbundle/pilot/signer_service.py) and the two vector scripts of
tools/scitt_ccf_datahash_vector (nachrechnen.py, mint_indefinite.py). Under the identity point the fixed signature
R = identity, S = 0 verified for every message in each of them, and a key of mixed order verified the signature its
holder ground out. Each now carries the decision as a vendored copy that tests/test_vendored_ed25519_profile.py holds
equal to signature.py.

WHAT IS PINNED HERE. Per file, through the entry point the file really has, with the library's own acceptance shown as
a precondition (so the refusal can fall): (a) a signature made with no private key under the identity point, (b) the
signature the holder of a key of mixed order (A plus the point of order 2) makes by grinding its nonce, and (c) the
negative control, an honest signature under an honest key, which still verifies. The revocation example refused both
keys already when it LOADS a key (`load_pub`, `key_point_ok`); what it did not do is refuse them at the signature
check, which `open_envelope` shows with a key object that did not pass `load_pub`; its load rule is held against an
independent oracle on a corpus.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

cbor2 = pytest.importorskip("cbor2")
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import (  # noqa: E402
    Encoding, NoEncryption, PrivateFormat, PublicFormat)
from cryptography.x509.oid import NameOID  # noqa: E402

try:
    from _ed25519_library import library_accepts  # tests/_ed25519_library.py
except ModuleNotFoundError:  # `python -m unittest tests.<module>` and the driver processes put the root on sys.path
    from tests._ed25519_library import library_accepts  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
PACKAGE = REPO / "docs" / "scitt" / "statement_identification" / "package"
VCON = REPO / "examples" / "vcon_ai_agent_receipts"
REVOCATION = REPO / "examples" / "revocation_receipt"
SIGNER_SERVICE = REPO / "plugins" / "proofbundle" / "pilot" / "signer_service.py"
DATAHASH = REPO / "tools" / "scitt_ccf_datahash_vector"

# From an extracted source archive there is nothing to check here: MANIFEST.in ships none of the six files. Only that
# state is skipped, a PKG-INFO, no `.git` and all six absent; a tree that has one of them, or a checkout, runs every test.
if (REPO / "PKG-INFO").is_file() and not (REPO / ".git").exists() and not any(f.exists() for f in (
        PACKAGE / "verify.py", VCON / "check_example.py", REVOCATION / "verify_revocation.py", SIGNER_SERVICE,
        DATAHASH / "nachrechnen.py", DATAHASH / "mint_indefinite.py")):
    pytest.skip("the source archive ships none of the six standalone verifiers", allow_module_level=True)

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
IDENTITY_KEY = b"\x01" + bytes(31)               # the identity point, y = 1
IDENTITY_SIGNATURE = IDENTITY_KEY + bytes(32)    # R = identity, S = 0: valid for EVERY message under the identity point


def load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def clamped(seed: bytes) -> int:
    a = int.from_bytes(hashlib.sha512(seed).digest()[:32], "little")
    return (a & ((1 << 254) - 8)) | (1 << 254)


def plus_order_two(pub: bytes) -> bytes:
    """A + T2 for the order-2 point T2 = (0, -1): y becomes p - y and the x sign flips (x is never 0 for a key of order L)."""
    v = int.from_bytes(pub, "little")
    y, sign = v & ((1 << 255) - 1), v >> 255
    return ((P - y) | ((1 - sign) << 255)).to_bytes(32, "little")


class Honest:
    """A real key: signs honestly."""

    def __init__(self):
        self.sk = Ed25519PrivateKey.generate()
        self.public = self.sk.public_key().public_bytes_raw()

    def sign(self, message: bytes) -> bytes:
        return self.sk.sign(message)


class Forger:
    """Holds no key: every signature it makes is R = identity, S = 0, valid under the identity point."""
    public = IDENTITY_KEY

    @staticmethod
    def sign(_message: bytes) -> bytes:
        return IDENTITY_SIGNATURE


class MixedHolder:
    """The holder of the secret of A, signing under A + T2 (a key of mixed order). The nonce is ground until k is even, so
    [k]T2 is the neutral element and the library's cofactorless equation holds (one try in two)."""

    def __init__(self):
        sk = Ed25519PrivateKey.generate()
        self.a = clamped(sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
        self.public = plus_order_two(sk.public_key().public_bytes_raw())

    def sign(self, message: bytes) -> bytes:
        for _ in range(256):
            nonce = Ed25519PrivateKey.generate()
            seed_r = nonce.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
            big_r = nonce.public_key().public_bytes_raw()
            k = int.from_bytes(hashlib.sha512(big_r + self.public + message).digest(), "little") % L
            signature = big_r + ((clamped(seed_r) + k * self.a) % L).to_bytes(32, "little")
            if library_accepts(self.public, signature, message):
                return signature
        raise AssertionError("256 nonces without an even k")


def live(signer, message: bytes) -> bytes:
    """The signature of `signer` over `message`, after the precondition: the backing library accepts it."""
    signature = signer.sign(message)
    assert library_accepts(signer.public, signature, message), "the library must accept it, or the case proves nothing"
    return signature


def key_object(public: bytes) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(public)


ATTACKS = pytest.mark.parametrize("signer_class", [Forger, MixedHolder], ids=["identity-key", "mixed-order-key"])


# ---------------------------------------------------------------------------------------------------- N01
def _package_with(tmp_path: Path, signer) -> Path:
    """A copy of the package whose first statement is signed by `signer` and whose issuer key is the signer's key."""
    pkg = tmp_path / "package"
    shutil.copytree(PACKAGE, pkg)
    name = "01-original.cose.hex"
    raw = bytes.fromhex("".join((pkg / name).read_text(encoding="ascii").split()))
    assert raw[-66:-64] == b"\x58\x40", "the signature is the last element, a 64-byte string"
    protected, _unprotected, payload, _old = cbor2.loads(raw).value
    signature = live(signer, cbor2.dumps(["Signature1", protected, b"", payload]))
    (pkg / name).write_text((raw[:-64] + signature).hex() + "\n", encoding="ascii")
    pem = key_object(signer.public).public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    (pkg / "issuer.pub.pem").write_bytes(pem)
    return pkg


def _signature_line(pkg: Path) -> str:
    done = subprocess.run([sys.executable, str(pkg / "verify.py"), str(pkg)], capture_output=True, text=True, timeout=120)
    lines = [line for line in done.stdout.splitlines() if "01-original.cose.hex: signature verifies under" in line]
    assert len(lines) == 1, done.stdout
    return lines[0]


@ATTACKS
def test_n01_the_statement_checker_refuses_a_weak_key_signature(tmp_path, signer_class):
    assert _signature_line(_package_with(tmp_path, signer_class())).startswith("FAIL ")


def test_n01_an_honest_signature_under_an_honest_key_still_verifies(tmp_path):
    assert _signature_line(_package_with(tmp_path, Honest())).startswith("OK   ")
    done = subprocess.run([sys.executable, str(PACKAGE / "verify.py"), str(PACKAGE)], capture_output=True, text=True,
                          timeout=120)
    assert done.returncode == 0 and "ALL OK" in done.stdout, done.stdout


# ---------------------------------------------------------------------------------------------------- N02
def _certificate(public: bytes) -> bytes:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "standalone verifier test")])
    start = datetime.datetime(2026, 1, 1)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key_object(public))
            .serial_number(1).not_valid_before(start).not_valid_after(start + datetime.timedelta(days=3650))
            .sign(Ed25519PrivateKey.generate(), None).public_bytes(Encoding.DER))


@pytest.fixture(scope="module")
def vcon():
    return load_module(VCON / "check_example.py", "check_example_under_test")


def _first_detail(rep):
    return rep.first["detail"] if rep.first else None


@ATTACKS
def test_n02_the_gate_signature_of_a_receipt_is_refused_under_a_weak_key(vcon, signer_class):
    signer = signer_class()
    payload = vcon.vp.jcs({"predicateType": vcon.vp.PT_DECISION, "predicate": {"x": 1}})
    pae = b"DSSEv1 %d %s %d " % (len(vcon.vp.INTOTO), vcon.vp.INTOTO.encode(), len(payload)) + payload
    envelope = json.dumps({"payload": base64.b64encode(payload).decode(), "payloadType": vcon.vp.INTOTO,
                           "signatures": [{"sig": base64.b64encode(live(signer, pae)).decode()}]}).encode()
    rep = vcon.Report()
    with pytest.raises(vcon.Stop):
        vcon.open_receipt(rep, "R1", "test", envelope, key_object(signer.public))
    assert _first_detail(rep).startswith("no DSSE signature of the gate")


def test_n02_an_honest_receipt_signature_still_verifies(vcon):
    signer = Honest()
    payload = vcon.vp.jcs({"predicateType": vcon.vp.PT_DECISION, "predicate": {"x": 1}})
    pae = b"DSSEv1 %d %s %d " % (len(vcon.vp.INTOTO), vcon.vp.INTOTO.encode(), len(payload)) + payload
    envelope = json.dumps({"payload": base64.b64encode(payload).decode(), "payloadType": vcon.vp.INTOTO,
                           "signatures": [{"sig": base64.b64encode(signer.sign(pae)).decode()}]}).encode()
    rep = vcon.Report()
    predicate, _root = vcon.open_receipt(rep, "R1", "test", envelope, key_object(signer.public))
    assert predicate == {"x": 1} and rep.first is None


@ATTACKS
def test_n02_the_jws_signature_of_the_vcon_is_refused_under_a_weak_key(vcon, signer_class):
    signer = signer_class()
    der = _certificate(signer.public)
    payload = vcon.vp.jcs({"uuid": "00000000-0000-4000-8000-000000000000"})
    # the signing input is protected "." payload; a weak signer ignores it, the holder of a mixed-order key signs it
    prot = vcon.vp.b64u(vcon.vp.jcs({"alg": "EdDSA"}))
    signing_input = (prot + "." + vcon.vp.b64u(payload)).encode("ascii")
    signed = {"payload": vcon.vp.b64u(payload),
              "signatures": [{"header": {"x5c": [base64.b64encode(der).decode()]}, "protected": prot,
                              "signature": vcon.vp.b64u(live(signer, signing_input))}]}
    rep = vcon.Report()
    try:
        vcon.check_jws(rep, json.dumps(signed).encode(), {vcon.vp.sha256(der)})
    except vcon.Stop:
        pass
    assert not [c for c in rep.checks if c["detail"].startswith("JWS signature verifies")], rep.checks
    assert _first_detail(rep).startswith("JWS signature does not verify")


def test_n02_an_honest_jws_signature_still_verifies(vcon):
    signer = Honest()
    der = _certificate(signer.public)
    signed = vcon.vp.jws_sign(vcon.vp.jcs({"uuid": "00000000-0000-4000-8000-000000000000"}), signer,
                              {"x5c": [base64.b64encode(der).decode()]})
    rep = vcon.Report()
    vcon.check_jws(rep, json.dumps(signed).encode(), {vcon.vp.sha256(der)})
    assert [c for c in rep.checks if c["detail"].startswith("JWS signature verifies")]


@ATTACKS
def test_n02_the_cose_signature_of_the_vcon_is_refused_under_a_weak_key(vcon, tmp_path, signer_class):
    signer = signer_class()
    der = _certificate(signer.public)
    protected = {vcon.vp.COSE_ALG: -8, vcon.vp.COSE_CTY: vcon.vp.VCON_MEDIA,
                 vcon.vp.COSE_CWT: {1: "issuer", 2: "subject"}, vcon.vp.COSE_X5CHAIN: der}
    prot_b = vcon.vp.cbor_encode(protected)
    payload = b"payload of the conversation record"
    tbs = vcon.vp.cbor_encode(["Signature1", prot_b, b"", payload])

    class Fixed:    # vcon_profile.cose_sign1 asks its signer for the signature over the Sig_structure it builds
        @staticmethod
        def sign(message):
            assert message == tbs
            return live(signer, message)

    (tmp_path / "vcon.cose").write_bytes(vcon.vp.cose_sign1(payload, Fixed, protected, {}))
    rep = vcon.Report()
    try:
        vcon.check_cose(rep, tmp_path, {"sessions": [{"agent_session_id": "s1"}]}, payload, {}, {vcon.vp.sha256(der)})
    except (vcon.Stop, KeyError, TypeError, ValueError):
        pass
    assert not [c for c in rep.checks if c["detail"].startswith("COSE_Sign1 signature verifies")], rep.checks
    assert _first_detail(rep) == "COSE_Sign1 signature does not verify"


def test_n02_an_honest_cose_signature_still_verifies(vcon, tmp_path):
    signer = Honest()
    der = _certificate(signer.public)
    protected = {vcon.vp.COSE_ALG: -8, vcon.vp.COSE_CTY: vcon.vp.VCON_MEDIA,
                 vcon.vp.COSE_CWT: {1: "issuer", 2: "subject"}, vcon.vp.COSE_X5CHAIN: der}
    payload = b"payload of the conversation record"
    (tmp_path / "vcon.cose").write_bytes(vcon.vp.cose_sign1(payload, signer, protected, {}))
    rep = vcon.Report()
    try:
        vcon.check_cose(rep, tmp_path, {"sessions": [{"agent_session_id": "s1"}]}, payload, {}, {vcon.vp.sha256(der)})
    except (vcon.Stop, KeyError, TypeError, ValueError):
        pass
    assert [c for c in rep.checks if c["detail"].startswith("COSE_Sign1 signature verifies")], rep.checks


# ---------------------------------------------------------------------------------------------------- N03
@pytest.fixture(scope="module")
def revocation():
    return load_module(REVOCATION / "verify_revocation.py", "verify_revocation_under_test")


def _envelope(revocation, payload: bytes, signature: bytes) -> dict:
    return {"payload": base64.b64encode(payload).decode(), "payloadType": revocation.PAYLOAD_TYPE,
            "signatures": [{"sig": base64.b64encode(signature).decode()}]}


@ATTACKS
def test_n03_the_envelope_signature_is_refused_under_a_weak_key_object(revocation, signer_class):
    """Reached with a key object that did not pass `load_pub` (the command line cannot reach it): the signature check
    must refuse it on its own, as the shared profile does."""
    signer = signer_class()
    payload = b'{"a":1}'
    results: list = []
    opened = revocation.open_envelope(
        _envelope(revocation, payload, live(signer, revocation.pae(revocation.PAYLOAD_TYPE, payload))),
        key_object(signer.public), results, "revocation.")
    assert opened is None and ("revocation.signature", "FAIL", "no signature verifies under the expected key") in results


def test_n03_an_honest_envelope_signature_still_verifies(revocation):
    signer = Honest()
    payload = b'{"a":1}'
    results: list = []
    opened = revocation.open_envelope(
        _envelope(revocation, payload, signer.sign(revocation.pae(revocation.PAYLOAD_TYPE, payload))),
        key_object(signer.public), results, "revocation.")
    assert opened is not None and ("revocation.signature", "PASS", "") in results


def _reference_key_ok(raw: bytes) -> bool:
    """An independent oracle: affine Edwards arithmetic with Python integers, RFC 8032 section 5.1."""
    d = -121665 * pow(121666, P - 2, P) % P
    if len(raw) != 32:
        return False
    v = int.from_bytes(raw, "little")
    y, sign = v & ((1 << 255) - 1), v >> 255
    if y >= P:
        return False
    x2 = (y * y - 1) * pow(d * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    if (x * x - x2) % P:
        return False
    if x == 0 and sign:
        return False
    if (x & 1) != sign:
        x = (P - x) % P

    def add(p, q):
        (x1, y1), (x2_, y2) = p, q
        t = d * x1 * x2_ * y1 * y2 % P
        return ((x1 * y2 + x2_ * y1) * pow(1 + t, P - 2, P) % P, (y1 * y2 + x1 * x2_) * pow(1 - t, P - 2, P) % P)

    acc, base, n = (0, 1), (x, y), L
    while n:
        if n & 1:
            acc = add(acc, base)
        base, n = add(base, base), n >> 1
    return (x, y) != (0, 1) and acc == (0, 1)


def _corpus() -> list:
    keys = [IDENTITY_KEY, b"\x01" + bytes(30) + b"\x80", (P - 1).to_bytes(32, "little"), bytes(32),
            (P).to_bytes(32, "little"), (P + 1).to_bytes(32, "little"), b"\xff" * 32, bytes(31)]
    keys += [(P + k).to_bytes(32, "little") for k in range(2, 19)]
    keys += [plus_order_two(Honest().public) for _ in range(6)]
    keys += [Honest().public for _ in range(6)] + [os.urandom(32) for _ in range(120)]
    return keys


def test_n03_the_key_rule_equals_an_independent_oracle_on_a_corpus(revocation):
    wrong = [k.hex() for k in _corpus() if revocation.key_point_ok(k) is not _reference_key_ok(k)]
    assert wrong == []
    assert revocation.key_point_ok(Honest().public) is True and revocation.key_point_ok(IDENTITY_KEY) is False
    assert revocation.key_point_ok(bytearray(Honest().public)) is False   # exact bytes only, as before


@ATTACKS
def test_n03_load_pub_still_refuses_a_weak_key(revocation, tmp_path, signer_class):
    pem = tmp_path / "key.pem"
    pem.write_bytes(key_object(signer_class().public).public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    with pytest.raises(revocation.Bad, match="not an Ed25519 point of prime order"):
        revocation.load_pub(str(pem))


def test_n03_the_file_holds_no_point_arithmetic_of_its_own(revocation):
    """The third copy is gone: the only point arithmetic left is the vendored region the pin test holds equal to
    signature.py."""
    for name in ("_point_add", "_point_mul", "_is_identity", "_P", "_L", "_D", "_SQRT_M1"):
        assert not hasattr(revocation, name), name
    assert hasattr(revocation, "_ed25519_profile_verdict")


def test_n03_the_selftest_still_passes_on_the_committed_cases():
    done = subprocess.run([sys.executable, "-I", str(REVOCATION / "verify_revocation.py"), "--selftest",
                           str(REVOCATION)], capture_output=True, text=True, timeout=120)
    assert done.returncode == 0 and "mismatches 0" in done.stdout, done.stdout[-600:]


# ---------------------------------------------------------------------------------------------------- N04
@pytest.fixture(scope="module")
def service():
    return load_module(SIGNER_SERVICE, "signer_service_under_test")


def _answer(service, tmp_path: Path, public: bytes, signature: bytes, body: bytes):
    """What `signed_by_the_key_signer` returns when the key signer's program answers with `signature`."""
    import time
    config = {"key_signer": [sys.executable, "-I", "-c", "import sys; print(sys.argv[1])",
                             base64.b64encode(signature).decode()]}
    return service.signed_by_the_key_signer(config, body, public.hex(), time.monotonic() + 60)


def _pae(service, body: bytes) -> bytes:
    return b"DSSEv1 %d %s %d %s" % (len(service.PAYLOAD_TYPE), service.PAYLOAD_TYPE, len(body), body)


@ATTACKS
def test_n04_the_answer_of_the_key_signer_is_refused_under_a_weak_gate_key(service, tmp_path, signer_class):
    signer, body = signer_class(), b'{"statement":"of the signer service"}'
    signature = live(signer, _pae(service, body))
    with pytest.raises(service.Refused, match="key_differs"):
        _answer(service, tmp_path, signer.public, signature, body)


def test_n04_an_honest_answer_under_an_honest_gate_key_is_passed_on(service, tmp_path):
    signer, body = Honest(), b'{"statement":"of the signer service"}'
    signature = signer.sign(_pae(service, body))
    assert _answer(service, tmp_path, signer.public, signature, body) == signature


def test_n04_a_key_that_is_not_hex_or_not_32_bytes_is_key_differs(service, tmp_path):
    for bad_public in ("zz", "00" * 31, "00" * 33):
        config = {"key_signer": [sys.executable, "-I", "-c", "import sys; print(sys.argv[1])",
                                 base64.b64encode(bytes(64)).decode()]}
        import time
        with pytest.raises(service.Refused, match="key_differs"):
            service.signed_by_the_key_signer(config, b"{}", bad_public, time.monotonic() + 60)


# ---------------------------------------------------------------------------------------------------- N05
@pytest.fixture(scope="module")
def nachrechnen():
    return load_module(DATAHASH / "nachrechnen.py", "nachrechnen_under_test")


@ATTACKS
def test_n05_nachrechnen_refuses_a_weak_key_signature(nachrechnen, signer_class):
    signer, message = signer_class(), b"a to-be-signed structure"
    assert nachrechnen._verifies(signer.public.hex(), live(signer, message), message) is False


def test_n05_nachrechnen_an_honest_signature_still_verifies(nachrechnen):
    signer, message = Honest(), b"a to-be-signed structure"
    signature = signer.sign(message)
    assert nachrechnen._verifies(signer.public.hex(), signature, message) is True
    assert nachrechnen._verifies(signer.public.hex(), signature, message + b"!") is False


def _bstr(data: bytes) -> bytes:
    return (bytes([0x40 + len(data)]) if len(data) < 24 else bytes([0x58, len(data)])) + data


def _mint(tmp_path: Path, signer) -> dict:
    """Run mint_indefinite.py on a synthetic vector: a COSE_Sign1 A signed by `signer`, its key as the test key."""
    work = tmp_path / "vector"
    work.mkdir()
    for name in ("mint_indefinite.py", "cbor_min.py", "json_strict.py"):
        shutil.copy(DATAHASH / name, work / name)
    protected, payload = b"\xa1\x01\x27", b"hello"
    signature = live(signer, cbor2.dumps(["Signature1", protected, b"", payload]))
    sign1 = bytes([0xD2, 0x84]) + _bstr(protected) + b"\xa0" + _bstr(payload) + _bstr(signature)
    (work / "data-hash-vector.json").write_text(json.dumps({
        "A_signed_statement_as_registered": {"bytes_hex": sign1.hex()},
        "test_key": {"public_key_hex": signer.public.hex()}}), encoding="utf-8")
    done = subprocess.run([sys.executable, str(work / "mint_indefinite.py")], capture_output=True, text=True,
                          timeout=120, cwd=str(work))
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


@ATTACKS
def test_n05_mint_indefinite_does_not_report_a_weak_key_signature_as_verifying(tmp_path, signer_class):
    assert _mint(tmp_path, signer_class())["signature_verifies_over_both"] is False


def test_n05_mint_indefinite_reports_an_honest_signature_as_verifying(tmp_path):
    assert _mint(tmp_path, Honest())["signature_verifies_over_both"] is True
