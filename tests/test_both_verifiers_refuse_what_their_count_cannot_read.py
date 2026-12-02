"""Both verifiers refuse a trust-pack key or a signature list that the count cannot read, with the same words.

Deep gate of 7.0.0 at bba68b11, two findings of one class: a value the count reads was skipped where it could not
be read, so the verdict spoke about signatures and keys that were never there.

C700-L2-03 (P1). The Rust `verify-trust-pack-threshold` skipped a key whose `publicKey` is no base64 or not 32
bytes. A pack whose root role names such a key beside a key that signs met its threshold there, `OK`, exit 0,
while Python's `validate_trust_pack_predicate` refused the pack. The same held for a key that is no object, a key
with an empty or non-text `publicKey`, an `alg` that is not one of the three, and a hybrid key without a valid
`publicKeyPq`. Rust now checks the form of every key as far as its count and its alias rule read it, in Python's
words and in Python's order within a key, and refuses the pack with Python's first error.

C700-L3-01 (P1). A DSSE envelope whose `signatures` hold no entry that is an object with a string `sig` was
judged by skipping every entry: `decision`, `outcome`, `relation-statement`, `svr` and `intoto` verify ended with
exit 1, a crypto failure, although no signature was checked, and both trust-pack verifiers reported the root
threshold unmet. Such a list is malformed now in `dsse._verify_body`, in `trust_pack.verify_trust_pack`, and in the
Rust `dsse_bestandteile` and trust-pack count, with the words of `dsse.NO_SIGNATURE_ENTRY`. A list with one such
entry is judged as before.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import random
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from proofbundle import dsse
from proofbundle import trust_pack as tp
from proofbundle.errors import BundleFormatError

try:
    import _pb_verify_rs  # tests/_pb_verify_rs.py, the one way to the binary
except ImportError:  # pragma: no cover - run as a package
    from tests import _pb_verify_rs

_NOW = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
# throwaway seeds written out in the source, the only form the sdist guard frees (test_sdist_ohne_signierwerkzeug)
_ROOT = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
_D = Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64)))


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


_D_PUB = _b64(_D.public_key().public_bytes_raw())
_PQ = _b64(b"\x5a" * 1952)


def _envelope(d_key, *, signatures=None) -> dict:
    """A pack with the root keys `r` (signs) and `d`, root threshold 1, and the given value as key `d`."""
    keys = {"r": {"publicKey": _b64(_ROOT.public_key().public_bytes_raw())}, "d": d_key}
    predicate = {"schemaVersion": "0.1.0", "trustPackId": "key-form-parity", "version": 1,
                 "expires": "2099-01-01T00:00:00Z", "prevVersionDigest": None,
                 "roles": {"root": {"keyIds": ["r", "d"], "threshold": 1}}, "keys": keys,
                 "nonClaims": ["names which keys hold which role, not that the holders are honest"]}
    statement = {"_type": tp.STATEMENT_TYPE,
                 "subject": [{"name": "trust-pack:key-form-parity:v1",
                              "digest": {"sha256": hashlib.sha256(tp._rfc8785_bytes(predicate)).hexdigest()}}],
                 "predicateType": tp.TRUST_PACK_PREDICATE_TYPE, "predicate": predicate}
    body = tp._rfc8785_bytes(statement)
    sig = _b64(_ROOT.sign(dsse.pae(tp.INTOTO_STATEMENT_PAYLOAD_TYPE, body)))
    return {"payload": _b64(body), "payloadType": tp.INTOTO_STATEMENT_PAYLOAD_TYPE,
            "signatures": [{"keyid": "r", "sig": sig}] if signatures is None else signatures}


#: C700-L2-03: the value of key `d` in a pack whose root `r` signs; Python refuses each pack
_KEY_FORMS = {
    "publicKey no base64 (the finding)": {"publicKey": "!!not-base64!!"},
    "publicKey of 31 bytes (the finding)": {"publicKey": _b64(b"\x01" * 31)},
    "a bare base64 text": _D_PUB,
    "null": None,
    "an empty publicKey": {"publicKey": ""},
    "a publicKey that is a number": {"publicKey": 5},
    "an alg not one of the three": {"alg": "rsa4096", "publicKey": _D_PUB},
    "an alg that is null": {"alg": None, "publicKey": _D_PUB},
    # review round 3 on the fix: Python elides a text past 256 characters (render_safe), Rust wrote it in full
    "an alg that is a text of 300 characters": {"alg": "x" * 300, "publicKey": _D_PUB},
    "an ML-DSA-65 key of 32 bytes": {"alg": "mldsa65", "publicKey": _D_PUB},
    "a hybrid key without publicKeyPq": {"alg": "hybrid-ed25519-mldsa65", "publicKey": _D_PUB},
    "a hybrid key whose publicKeyPq is no base64": {"alg": "hybrid-ed25519-mldsa65", "publicKey": _D_PUB,
                                                    "publicKeyPq": "%%"},
    "a hybrid key whose publicKeyPq is 32 bytes": {"alg": "hybrid-ed25519-mldsa65", "publicKey": _D_PUB,
                                                   "publicKeyPq": _D_PUB},
}

#: C700-L3-01: signature lists without one entry that is an object with a string `sig`
_NO_SIGNATURE = {"[1]": [1], "[{}]": [{}], "[{sig: 5}]": [{"sig": 5}], "[{sig: null}]": [{"sig": None}],
                 "[{keyid}, a bare text]": [{"keyid": "r"}, "AA=="]}


def _rust(binary: Path, envelope: dict) -> "tuple[int, str]":
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "pack.json"
        path.write_text(json.dumps(envelope), encoding="utf-8")
        done = subprocess.run([str(binary), "verify-trust-pack-threshold", str(path)],  # noqa: S603
                              capture_output=True, text=True, timeout=60)
    return done.returncode, done.stdout.strip()


class TheKeyFormInBothVerifiers(unittest.TestCase):

    def test_python_refuses_every_form(self):
        for name, d_key in _KEY_FORMS.items():
            with self.subTest(case=name):
                py = tp.verify_trust_pack(_envelope(d_key), now=_NOW)
                self.assertIs(py["ok"], False)
                self.assertIs(py["structure_ok"], False, py["errors"])

    def test_rust_refuses_every_form_with_pythons_first_error(self):
        binary = _pb_verify_rs.binary_or_skip()
        for name, d_key in _KEY_FORMS.items():
            with self.subTest(case=name):
                env = _envelope(d_key)
                py = tp.verify_trust_pack(env, now=_NOW)
                code, out = _rust(binary, env)
                self.assertEqual(code, 2, out)
                self.assertEqual(out, f"MALFORMED: {py['errors'][0]}")

    def test_a_weak_key_under_a_key_id_with_a_quote_is_named_alike(self):
        # Review round 2 on the fix: the keyId of the weak-key message is written as Python's repr writes it
        binary = _pb_verify_rs.binary_or_skip()
        null_punkt = _b64(bytes([1]) + bytes(31))               # the identity point, a low-order key
        env = _envelope({"publicKey": _D_PUB})
        body = json.loads(base64.b64decode(env["payload"]))
        body["predicate"]["keys"]["a'b"] = {"publicKey": null_punkt}
        body["predicate"]["roles"]["root"]["keyIds"].append("a'b")
        body["subject"][0]["digest"]["sha256"] = hashlib.sha256(tp._rfc8785_bytes(body["predicate"])).hexdigest()
        roh = tp._rfc8785_bytes(body)
        env = {"payload": _b64(roh), "payloadType": tp.INTOTO_STATEMENT_PAYLOAD_TYPE,
               "signatures": [{"keyid": "r", "sig": _b64(_ROOT.sign(dsse.pae(tp.INTOTO_STATEMENT_PAYLOAD_TYPE, roh)))}]}
        py = tp.verify_trust_pack(env, now=_NOW)
        fehler = [e for e in py["errors"] if "low-order" in e]
        self.assertEqual(len(fehler), 1, py["errors"])
        self.assertTrue(fehler[0].startswith("keys[\"a'b\"].publicKey"), fehler[0])
        code, out = _rust(binary, env)
        self.assertEqual(code, 2, out)
        self.assertEqual(out, f"MALFORMED: {fehler[0]}")

    def test_render_safe_alike_on_generated_values(self):
        # review round 4 on the fix (P1): render_safe also bounds lists and objects (8 wide, 4 deep) and the whole rendering
        # (512). Python is the oracle: every generated `alg` must be named in the same words by both verifiers. The values stay
        # inside the named limits of the Rust mirror (no floats, integers within 64 bits, characters through U+00FF).
        binary = _pb_verify_rs.binary_or_skip()
        rnd = random.Random(20261201)
        knoten = [0]       # at most 100 nodes per value: past the verification budget both sides refuse in other words

        def wert(tiefe):
            art = rnd.random()
            knoten[0] += 1
            if tiefe <= 0 or art < 0.3 or knoten[0] > 100:
                w = rnd.random()
                if w < 0.35:
                    return "".join(rnd.choice("xyzäöß'\"\\\n ") for _ in range(rnd.choice([0, 1, 5, 40, 255, 256, 257, 300])))
                if w < 0.55:
                    return rnd.randint(-10 ** 6, 10 ** 6)
                if w < 0.7:
                    return rnd.choice([True, False])
                return None
            breite = rnd.choice([0, 1, 3, 8, 9, 12])
            if art < 0.65:
                return [wert(tiefe - 1) for _ in range(breite)]
            return {"k%s%d" % (rnd.choice("abcäz"), i): wert(tiefe - 1) for i in range(breite)}

        def neu():
            knoten[0] = 0
            return wert(6)

        werte = [list(range(9)), {"k%d" % i: i for i in range(9)}, [[[[[1]]]]], {"a": {"b": {"c": {"d": {"e": 1}}}}},
                 ["x" * 200] * 4, [], {}, [[]], [{}]] + [neu() for _ in range(60)]
        gekuerzt = 0
        for i, alg in enumerate(werte):
            with self.subTest(i=i, alg=repr(alg)[:80]):
                env = _envelope({"alg": alg, "publicKey": _D_PUB})
                py = tp.verify_trust_pack(env, now=_NOW)
                self.assertIs(py["ok"], False)
                code, out = _rust(binary, env)
                self.assertEqual(code, 2, out)
                self.assertEqual(out, f"MALFORMED: {py['errors'][0]}")
                gekuerzt += "..." in py["errors"][0]
        self.assertGreater(gekuerzt, 10)            # the generator reaches the elisions it is written for

    def test_a_type_of_300_characters_is_named_alike(self):
        # review round 3 on the fix, the neighbour of the long alg: `_type` is shown through render_safe in Python too
        binary = _pb_verify_rs.binary_or_skip()
        env = _envelope({"publicKey": _D_PUB})
        body = json.loads(base64.b64decode(env["payload"]))
        body["_type"] = "t" * 300
        roh = tp._rfc8785_bytes(body)
        env = {"payload": _b64(roh), "payloadType": tp.INTOTO_STATEMENT_PAYLOAD_TYPE,
               "signatures": [{"keyid": "r", "sig": _b64(_ROOT.sign(dsse.pae(tp.INTOTO_STATEMENT_PAYLOAD_TYPE, roh)))}]}
        py = tp.verify_trust_pack(env, now=_NOW)
        self.assertIs(py["ok"], False)
        self.assertIn("...", py["errors"][0])                    # Python elides the long text
        code, out = _rust(binary, env)
        self.assertEqual(code, 2, out)
        # NAMED, NOT CLOSED HERE (measured 2026-12-01, the same for a short `_type`, so older than this fix): Python puts
        # "trust pack envelope is malformed or over-limit (fail-closed): " before the statement's own words, Rust does not.
        # The statement's own words, the rendered `_type` included, are the same on both sides.
        self.assertTrue(out.startswith("MALFORMED: DSSE payload is not an in-toto Statement v1: _type is "), out)
        self.assertTrue(py["errors"][0].endswith(out[len("MALFORMED: "):]), (py["errors"][0], out))

    def test_control_a_well_formed_key_meets_the_threshold_in_both(self):
        binary = _pb_verify_rs.binary_or_skip()
        for name, d_key in (("Ed25519", {"publicKey": _D_PUB}), ("ML-DSA-65", {"alg": "mldsa65", "publicKey": _PQ}),
                            ("hybrid", {"alg": "hybrid-ed25519-mldsa65", "publicKey": _D_PUB, "publicKeyPq": _PQ})):
            with self.subTest(case=name):
                env = _envelope(d_key)
                py = tp.verify_trust_pack(env, now=_NOW)
                code, out = _rust(binary, env)
                self.assertIs(py["ok"], True, py["errors"])
                self.assertEqual(code, 0, out)


class AListWithoutASignature(unittest.TestCase):

    def test_dsse_refuses_it_before_any_signature_is_checked(self):
        env = _envelope({"publicKey": _D_PUB})
        pub = _ROOT.public_key().public_bytes_raw()
        self.assertIs(dsse.verify_envelope(env, pub), True)
        for name, liste in _NO_SIGNATURE.items():
            with self.subTest(case=name):
                with self.assertRaisesRegex(BundleFormatError, "holds no entry with a string sig"):
                    dsse.verify_envelope(dict(env, signatures=liste), pub)
        self.assertIs(dsse.verify_envelope(dict(env, signatures=[1, {}, env["signatures"][0]]), pub), True)

    def test_a_payload_type_other_than_the_pinned_one_is_decided_first_as_before(self):
        # Review round 1 on the fix: the pin is read before every rule of the signature list, for an empty list as
        # for a list without a signature; the changelog keeps that case a verification failure.
        env = _envelope({"publicKey": _D_PUB})
        pub = _ROOT.public_key().public_bytes_raw()
        for liste in ([], [{}], [1], env["signatures"]):
            with self.subTest(liste=liste):
                self.assertIs(dsse.verify_envelope(dict(env, signatures=liste), pub,
                                                   payload_type="application/other+json"), False)

    def test_both_trust_pack_verifiers_refuse_it_with_the_same_words(self):
        binary = _pb_verify_rs.binary_or_skip()
        for name, liste in _NO_SIGNATURE.items():
            with self.subTest(case=name):
                env = _envelope({"publicKey": _D_PUB}, signatures=liste)
                py = tp.verify_trust_pack(env, now=_NOW)
                self.assertIs(py["structure_ok"], False, py["errors"])
                self.assertTrue(py["errors"][0].endswith(dsse.NO_SIGNATURE_ENTRY), py["errors"])
                code, out = _rust(binary, env)
                self.assertEqual((code, out), (2, f"MALFORMED: {dsse.NO_SIGNATURE_ENTRY}"))

    def test_control_one_signature_beside_entries_without_one_meets_the_threshold_in_both(self):
        binary = _pb_verify_rs.binary_or_skip()
        gut = _envelope({"publicKey": _D_PUB})
        env = dict(gut, signatures=[1, {"keyid": "d"}, gut["signatures"][0]])
        self.assertIs(tp.verify_trust_pack(env, now=_NOW)["ok"], True)
        self.assertEqual(_rust(binary, env)[0], 0)


class SvrAndIntotoVerify(unittest.TestCase):
    """The two in-toto exports end such an envelope with exit 2, as CHANGELOG 7.0.0 says of a malformed one."""

    def _cli(self, argv):
        from proofbundle.cli import main  # noqa: PLC0415
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try:
                rc = main(argv)
            except SystemExit as exc:
                rc = exc.code
        return rc, out.getvalue()

    def test_exit_2_for_every_form(self):
        from cryptography.hazmat.primitives import serialization  # noqa: PLC0415

        from proofbundle import generate_signer  # noqa: PLC0415
        from proofbundle.evalclaim import (build_eval_claim, decode_eval_claim, emit_eval_receipt,  # noqa: PLC0415
                                           issuer_fingerprint)
        from proofbundle.intoto import export_eval_result_dsse, export_svr_dsse  # noqa: PLC0415
        s = generate_signer()
        pub = base64.b64encode(s.public_key().public_bytes(serialization.Encoding.Raw,
                                                           serialization.PublicFormat.Raw)).decode()
        claim, _ = build_eval_claim(suite="s", suite_version="1", metric="m", comparator=">=", threshold="0.9",
                                    score="0.95", n=10, model_id="m", dataset_id="d", issuer=issuer_fingerprint(s),
                                    timestamp="2026-07-05T12:00:00Z", model_salt=b"\x11" * 16,
                                    dataset_salt=b"\x11" * 16)
        beleg = emit_eval_receipt(claim, s)
        umschlaege = {"svr": export_svr_dsse(beleg, s),
                      "intoto": export_eval_result_dsse(decode_eval_claim(beleg), s, root_b64=None)}
        with tempfile.TemporaryDirectory() as d:
            for befehl, env in umschlaege.items():
                pfad = Path(d) / f"{befehl}.json"
                pfad.write_text(json.dumps(env), encoding="utf-8")
                rc, out = self._cli([befehl, str(pfad), "--verify", "--pub", pub])
                self.assertEqual(rc, 0, (befehl, out))
                for name, liste in _NO_SIGNATURE.items():
                    with self.subTest(befehl=befehl, case=name):
                        pfad.write_text(json.dumps(dict(env, signatures=liste)), encoding="utf-8")
                        rc, out = self._cli([befehl, str(pfad), "--verify", "--pub", pub])
                        self.assertEqual(rc, 2, out)


if __name__ == "__main__":
    unittest.main()
