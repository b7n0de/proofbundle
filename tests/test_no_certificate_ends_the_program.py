"""A certificate nobody can read gets the verdict of the place that reads it; it never ends the program.

The libraries behind the timestamp anchor and the X.509 reader are written in Rust. Where they give up on their input
they panic, and Python sees that as an exception that derives from BaseException, past every ``except Exception``. Each
place that hands a certificate, a root, a chain or a token of somebody else to such a library is held here on its own:
once with bytes the installed library may give up on, and once with the panic itself put in the library's place, so the
second half does not depend on which library versions are installed. All keys and tokens are made in the tests.
"""
import argparse
import ast
import contextlib
import io
import json
import os
import pathlib
import tempfile
import unittest
from unittest import mock

import test_a_timestamp_signer_chains_to_a_root_of_the_relying_party as tsa
from cryptography import x509

from proofbundle import signature
from proofbundle.anchors import verify_anchors
from proofbundle.cli import _build_rp_trust, main
from proofbundle.policy import PolicyError, load_policy

SRC = pathlib.Path(signature.__file__).resolve().parent
_needs_tsa = unittest.skipUnless(tsa._HAS_TSA, "needs proofbundle[anchors] (rfc3161-client)")

#: The class as pyo3 makes it: every extension has a copy of its own, known only by these two names.
Panic = type("PanicException", (BaseException,), {"__module__": "pyo3_runtime"})


def with_name_tag(made, tag, text="Other"):
    """The DER of ``made`` with ``tag`` as the string type of the first name that says ``text``, the issuer's. The
    signature of ``made`` no longer fits, which nothing below asks."""
    raw = tsa.der(made)
    at = raw.index(tsa.tlv(0x0C, text.encode()))
    return raw[:at] + bytes([tag]) + raw[at + 1:]


def other(tag):
    """A certificate that has nothing to do with the token. 0x01 is no string type at all, and `cryptography` cannot
    read that name; 0x1A is VisibleString, which `cryptography` reads and the timestamp library does not."""
    return with_name_tag(tsa.root("Other", "other", 77), tag)


UNREADABLE = {"a name no reader takes": 0x01, "a name only one reader takes": 0x1A}


def honest():
    good = tsa.leaf()
    return tsa.token(good, tsa.key("tsa"), [good])


def judge(tok, roots, **frozen):
    entry = {"type": "rfc3161-tsa", "target": "receipt", "canonicalRoot": tsa.b64(tsa.TARGET), "proof": tsa.b64(tok),
             "frozen": frozen}
    return verify_anchors([entry], target_roots={"receipt": tsa.TARGET}, require="rfc3161-tsa",
                          rp_trust={"trusted_tsa_roots": [tsa.b64(r) for r in roots]})


def policy(*roots):
    return {"schema": "proofbundle/trust-policy/v0.2", "policy_id": "p",
            "anchors": {"require_anchor": "rfc3161-tsa", "trusted_tsa_roots": [tsa.b64(r) for r in roots]}}


class TestTheBoundary(unittest.TestCase):
    def test_a_panic_becomes_an_error(self):
        with self.assertRaisesRegex(ValueError, "a certificate or token the library cannot read"):
            with signature._panic_is_an_error():
                raise Panic("called `Result::unwrap()` on an `Err` value")

    def test_everything_else_leaves_it_unchanged(self):
        namesake = type("PanicException", (BaseException,), {"__module__": "somewhere"})
        for raised in (KeyboardInterrupt(), SystemExit(3), GeneratorExit(), namesake(), KeyError(1), ValueError("x")):
            with self.subTest(type(raised).__name__), self.assertRaises(type(raised)) as seen:
                with signature._panic_is_an_error():
                    raise raised
            self.assertIs(seen.exception, raised)
        with signature._panic_is_an_error():
            value = 1
        self.assertEqual(value, 1)

    def test_every_call_that_reads_a_foreign_certificate_stands_inside_it(self):
        readers = {"load_der_x509_certificate", "load_pem_x509_certificate", "decode_timestamp_response",
                   "verify_message", "verify_directly_issued_by", "tbs_precertificate_bytes",
                   "add_root_certificate", "add_intermediate_certificate", "tsa_certificate"}
        inside, outside = {}, []

        def walk(node, held, where):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                where, held = node.name, False
            if isinstance(node, ast.With):
                held = held or any(isinstance(i.context_expr, ast.Call)
                                   and getattr(i.context_expr.func, "id", None) == "_panic_is_an_error"
                                   for i in node.items)
            if isinstance(node, ast.Attribute) and node.attr in readers:
                site = (path.relative_to(SRC).as_posix(), where, node.attr)
                if held:
                    inside[site] = inside.get(site, 0) + 1
                else:
                    outside.append((*site, node.lineno))
            for child in ast.iter_child_nodes(node):
                walk(child, held, where)

        for path in sorted(SRC.rglob("*.py")):
            walk(ast.parse(path.read_text(encoding="utf-8")), False, "")
        self.assertEqual(outside, [])
        adapter = "adapters/sigstore_bundle.py"
        self.assertEqual(inside, {
            ("anchors_rfc3161.py", "_load_der_cert", "load_der_x509_certificate"): 1,
            ("anchors_rfc3161.py", "_require_signer_path", "load_der_x509_certificate"): 1,
            ("anchors_rfc3161.py", "_require_issued_by", "verify_directly_issued_by"): 1,
            ("anchors_rfc3161.py", "verify_rfc3161", "decode_timestamp_response"): 1,
            ("anchors_rfc3161.py", "verify_rfc3161", "verify_message"): 1,
            ("anchors_rfc3161.py", "verify_rfc3161", "add_root_certificate"): 1,
            ("anchors_rfc3161.py", "verify_rfc3161", "add_intermediate_certificate"): 1,
            ("anchors_rfc3161.py", "verify_rfc3161", "tsa_certificate"): 1,
            ("cli.py", "_build_rp_trust", "load_pem_x509_certificate"): 1,
            ("cli.py", "_build_rp_trust", "load_der_x509_certificate"): 1,
            ("policy.py", "_pinned_certificate_refusal", "load_der_x509_certificate"): 1,
            ("scitt_ccf.py", "_statement_key_selector", "load_der_x509_certificate"): 1,
            (adapter, "_read_leaf", "load_der_x509_certificate"): 1,
            (adapter, "_read_authorities", "load_der_x509_certificate"): 1,
            (adapter, "_chain_problem", "verify_directly_issued_by"): 1,
            (adapter, "_sct_problem", "tbs_precertificate_bytes"): 1,
            (adapter, "_verify_timestamp", "decode_timestamp_response"): 1,
            (adapter, "_verify_timestamp", "verify_message"): 1,
            (adapter, "_verify_timestamp", "add_root_certificate"): 1,
            (adapter, "_verify_timestamp", "add_intermediate_certificate"): 1,
            (adapter, "_verify_timestamp", "tsa_certificate"): 1,
        }, "a reader of a foreign certificate came or went: give it a case in this file")


@_needs_tsa
class TestTheAnchor(unittest.TestCase):
    def fails(self, res):
        self.assertEqual((res["status"], res["require_met"], res["results"][0]["ok"]), ("FAIL", False, False), res)
        return res["results"][0]["detail"]

    def test_a_frozen_certificate(self):
        control = judge(honest(), [tsa.der(tsa.root())], intermediateCertsDerB64=[tsa.b64(tsa.der(tsa.root("Other", "other")))])
        self.assertEqual(control["status"], "PASS", control)
        for why, tag in UNREADABLE.items():
            made = tsa.b64(other(tag))
            for frozen in ({"intermediateCertsDerB64": [made]}, {"tsaCertDerB64": made}):
                with self.subTest(why, field=next(iter(frozen))):
                    self.fails(judge(honest(), [tsa.der(tsa.root())], **frozen))

    def test_a_certificate_in_the_token(self):
        good = tsa.leaf()
        plain = tsa.root("Other", "other", 77)
        tok = tsa.token(good, tsa.key("tsa"), [good, plain])
        self.assertEqual(judge(tok, [tsa.der(tsa.root())])["status"], "PASS")
        for why, tag in UNREADABLE.items():
            with self.subTest(why):
                self.fails(judge(tok.replace(tsa.der(plain), other(tag)), [tsa.der(tsa.root())]))

    def test_a_root_of_the_relying_party(self):
        for why, tag in UNREADABLE.items():
            with self.subTest(why):
                self.fails(judge(honest(), [other(tag)]))
        with self.subTest("one the certificate library cannot read stands in the way of no other root"):
            res = judge(honest(), [other(0x01), tsa.der(tsa.root())])
            self.assertEqual(res["status"], "PASS", res)
        with self.subTest("one only the timestamp library cannot read fails the check, whatever stands beside it"):
            self.assertIn("the library cannot read", self.fails(judge(honest(), [tsa.der(tsa.root()), other(0x1A)])))

    def test_the_archive_time_stamp(self):
        from types import SimpleNamespace

        from proofbundle.renewal import _verify_ats_external_token
        stamp = SimpleNamespace(external_token_type="rfc3161-tsa", external_token=honest(), covered_digest=tsa.TARGET.hex(),
                                external_token_frozen={"intermediateCertsDerB64": [tsa.b64(other(0x01))]})
        trust = {"trusted_tsa_roots": [tsa.b64(tsa.der(tsa.root()))]}
        self.assertIs(_verify_ats_external_token(stamp, rp_trust=trust)["ok"], False)
        stamp.external_token_frozen = {}
        self.assertIs(_verify_ats_external_token(stamp, rp_trust=trust)["ok"], True)

    def test_each_call_of_a_library_on_its_own(self):
        import rfc3161_client
        roots = [tsa.der(tsa.root())]
        self.assertEqual(judge(honest(), roots)["status"], "PASS")
        tok = honest()
        verifier = type(rfc3161_client.VerifierBuilder().add_root_certificate(tsa.root()).build())
        from proofbundle import anchors_rfc3161
        builder = rfc3161_client.VerifierBuilder
        frozen = {"intermediateCertsDerB64": [tsa.b64(tsa.der(tsa.root("Other", "other")))],
                  "tsaCertDerB64": tsa.b64(tsa.der(tsa.leaf()))}
        trust = {"trusted_tsa_roots": [tsa.b64(roots[0])]}
        self.assertIs(anchors_rfc3161.verify_rfc3161(tok, tsa.TARGET, frozen=frozen, rp_trust=trust)["ok"], True)
        for holder, name in ((rfc3161_client, "decode_timestamp_response"), (verifier, "verify_message"),
                             (x509, "load_der_x509_certificate"), (builder, "add_root_certificate"),
                             (builder, "add_intermediate_certificate"), (builder, "tsa_certificate")):
            with self.subTest(name), mock.patch.object(holder, name, side_effect=Panic("x")):
                self.assertIn("the library cannot read", self.fails(judge(tok, roots, **frozen)))
                # Called directly, without the boundary `verify_anchors` puts around every registered verifier.
                res = anchors_rfc3161.verify_rfc3161(tok, tsa.TARGET, frozen=frozen, rp_trust=trust)
                self.assertIs(res["ok"], False)
                self.assertIn("the library cannot read", res["detail"])
        response = rfc3161_client.decode_timestamp_response(tok)
        with mock.patch.object(x509, "load_der_x509_certificate", side_effect=Panic("x")):
            with self.assertRaisesRegex(ValueError, "the library cannot read"):
                anchors_rfc3161._require_signer_path(response, roots=[tsa.root()], untrusted=[])
        child = mock.Mock(spec=["verify_directly_issued_by", "signature_algorithm_oid", "signature_hash_algorithm"])
        child.verify_directly_issued_by.side_effect = Panic("x")
        self.assertIn("the library cannot read",
                      anchors_rfc3161._issue_refusal(child, tsa.root(), 0, tsa.root().not_valid_before_utc, True))


class TestAVerifierOfTheCaller(unittest.TestCase):
    def test_a_registered_verifier_whose_library_panics_is_a_failed_anchor(self):
        from proofbundle import anchors

        def gives_up(proof, canonical_root, *, frozen, now=None, rp_trust=None):
            raise Panic("x")
        with mock.patch.dict(anchors._VERIFIERS, {"test-panics": gives_up}):
            res = verify_anchors([{"type": "test-panics", "target": "receipt", "canonicalRoot": tsa.b64(tsa.TARGET),
                                   "proof": "AA==", "frozen": {}}], target_roots={"receipt": tsa.TARGET}, require="any")
        self.assertEqual((res["status"], res["require_met"]), ("FAIL", False))


class TestThePins(unittest.TestCase):
    """A root the relying party names is refused where it is named, with the reason."""

    ROOTS = {"no certificate": b"no certificate", "a cut one": None, "a name nobody can read": None}

    @classmethod
    def setUpClass(cls):
        cls.ROOTS = {"no certificate": b"no certificate", "a cut one": tsa.der(tsa.root())[:-7],
                     "a name nobody can read": other(0x01)}

    def test_the_policy_loader(self):
        load_policy(policy(tsa.der(tsa.root())))
        for why, raw in self.ROOTS.items():
            with self.subTest(why), self.assertRaisesRegex(
                    PolicyError, r"trusted_tsa_roots\[1\] is refused as a trusted certificate: it"):
                load_policy(policy(tsa.der(tsa.root()), raw))
        with mock.patch.object(x509, "load_der_x509_certificate", side_effect=Panic("x")):
            with self.assertRaisesRegex(PolicyError, "it is no base64 DER X.509 certificate"):
                load_policy(policy(tsa.der(tsa.root())))

    def test_the_root_file_of_the_command(self):
        with tempfile.TemporaryDirectory() as d:
            file = os.path.join(d, "root.der")
            asked = argparse.Namespace(trusted_tsa_root=[file])

            def write(raw):
                with open(file, "wb") as fh:
                    fh.write(raw)
            write(tsa.der(tsa.root()))
            self.assertEqual(_build_rp_trust(asked)["trusted_tsa_roots"], [tsa.b64(tsa.der(tsa.root()))])
            for reader in ("load_der_x509_certificate", "load_pem_x509_certificate"):
                write(b"-----BEGIN" if "pem" in reader else b"0")
                with self.subTest(reader), mock.patch.object(x509, reader, side_effect=Panic("x")):
                    with self.assertRaisesRegex(ValueError, "not a valid certificate"):
                        _build_rp_trust(asked)
            for why, raw in self.ROOTS.items():
                write(raw)
                with self.subTest(why), self.assertRaisesRegex(ValueError, "not a valid certificate"):
                    _build_rp_trust(asked)

    def test_a_key_the_library_gives_up_on(self):
        made = mock.Mock(spec=["public_key"])
        made.public_key.side_effect = Panic("x")
        self.assertIn("key the installed cryptography cannot read", signature._certificate_key_refusal(made))


class TestSigstoreAndScitt(unittest.TestCase):
    def test_the_leaf_and_the_trusted_root(self):
        from proofbundle.adapters import sigstore_bundle as sb
        entry = [{"certChain": {"certificates": [{"rawBytes": tsa.b64(tsa.der(tsa.root()))}]},
                  "validFor": {"start": "2015-01-01T00:00:00Z"}}]
        self.assertEqual(len(sb._read_authorities(entry, "p")), 1)
        with mock.patch.object(x509, "load_der_x509_certificate", side_effect=Panic("x")):
            with self.assertRaisesRegex(sb._Unreadable, "does not parse"):
                sb._read_authorities(entry, "p")
            with self.assertRaisesRegex(sb._Fail, "not a well-formed X.509 certificate"):
                sb._read_leaf(tsa.der(tsa.leaf()))

    def test_the_chain_and_the_signed_certificate_timestamp(self):
        from types import SimpleNamespace

        from proofbundle.adapters import sigstore_bundle as sb
        ca = sb._Authority(uri="ca", chain=(tsa.root(),), start=0, end=None)
        leaf = mock.Mock(wraps=tsa.leaf())
        leaf.not_valid_before_utc, leaf.not_valid_after_utc = (tsa.leaf().not_valid_before_utc,
                                                               tsa.leaf().not_valid_after_utc)
        leaf.verify_directly_issued_by.side_effect = Panic("x")
        self.assertIn("is not issued by", sb._chain_problem(leaf, ca, 1451606400 * 10**9))

        class Cert:
            extensions = mock.Mock()

            @property
            def tbs_precertificate_bytes(self):
                raise Panic("x")
        self.assertIn("cannot be rebuilt", sb._sct_problem(SimpleNamespace(cert=Cert()), tsa.root(), ()))

    @_needs_tsa
    def test_the_timestamp(self):
        import rfc3161_client

        from proofbundle.adapters import sigstore_bundle as sb
        sub = tsa.cert("Sub", "Root", tsa.key("sub").public_key(), tsa.key("root"), ca=True, serial=2)
        signer = tsa.leaf("Sub", "sub")
        tok = tsa.token(signer, tsa.key("tsa"), [signer])

        def verify(*chain):
            return sb._verify_timestamp(tok, tsa.TARGET, [sb._Authority(uri="tsa", chain=chain, start=0, end=None)])
        self.assertEqual(verify(signer, sub, tsa.root()), 1451606400 * 10**9)
        for why, tag in UNREADABLE.items():
            broken = x509.load_der_x509_certificate(other(tag))
            with self.subTest(why), self.assertRaisesRegex(sb._Fail, "verifies under no trusted TSA"):
                verify(signer, sub, broken, tsa.root())
        for name in ("add_root_certificate", "add_intermediate_certificate", "tsa_certificate"):
            with self.subTest(name), mock.patch.object(rfc3161_client.VerifierBuilder, name, side_effect=Panic("x")):
                with self.assertRaisesRegex(sb._Fail, "verifies under no trusted TSA"):
                    verify(signer, sub, tsa.root())
        with mock.patch.object(rfc3161_client, "decode_timestamp_response", side_effect=Panic("x")):
            with self.assertRaisesRegex(sb._Fail, "does not parse"):
                verify(signer, sub, tsa.root())

    def test_the_certificate_of_a_signed_statement(self):
        from types import SimpleNamespace

        from proofbundle import scitt_ccf
        statement = SimpleNamespace(protected={scitt_ccf._X5CHAIN: tsa.der(tsa.leaf())}, unprotected={})
        self.assertEqual(scitt_ccf._statement_key_selector(statement)[0], "x5chain")
        with mock.patch.object(x509, "load_der_x509_certificate", side_effect=Panic("x")):
            with self.assertRaisesRegex(scitt_ccf.ScittFormatError, "is not DER X.509"):
                scitt_ccf._statement_key_selector(statement)


class TestTheCommand(unittest.TestCase):
    def run_verify(self, receipt, *more):
        with tempfile.TemporaryDirectory() as d:
            paths = []
            for i, content in enumerate((json.dumps(receipt).encode(), *[m for m in more if isinstance(m, bytes)])):
                paths.append(os.path.join(d, f"{i}"))
                with open(paths[-1], "wb") as fh:
                    fh.write(content)
            files = iter(paths[1:])
            argv = ["verify", paths[0], *(next(files) if isinstance(m, bytes) else m for m in more)]
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(argv)
        return code, out.getvalue(), err.getvalue()

    @staticmethod
    def receipt(**frozen):
        from proofbundle import generate_signer
        from proofbundle.evalclaim import build_eval_claim, emit_eval_receipt
        claim, _ = build_eval_claim(suite="s", suite_version="1", metric="acc", comparator=">=", threshold="0.8",
                                    score="0.9", n=10, model_id="m", dataset_id="d", issuer="Lab",
                                    timestamp="2026-07-02T00:00:00Z", prereg_sha256=tsa.TARGET.hex())
        made = emit_eval_receipt(claim, generate_signer())
        made["anchors"] = [{"type": "rfc3161-tsa", "target": "preRegistration", "canonicalRoot": tsa.b64(tsa.TARGET),
                            "proof": tsa.b64(honest()), "frozen": frozen, "anchoredAt": None}]
        return made

    @_needs_tsa
    def test_a_frozen_certificate_leaves_the_requirement_unmet(self):
        good = tsa.der(tsa.root())
        needs = ("--anchor-type", "rfc3161-tsa", "--trusted-tsa-root", good)
        self.assertEqual(self.run_verify(self.receipt(), *needs)[0], 0)
        for why, tag in UNREADABLE.items():
            broken = tsa.b64(other(tag))
            for frozen in ({"intermediateCertsDerB64": [broken]}, {"tsaCertDerB64": broken}):
                with self.subTest(why, field=next(iter(frozen))):
                    code, out, _ = self.run_verify(self.receipt(**frozen), *needs)
                    self.assertEqual(code, 3)
                    self.assertIn("ANCHOR: REQUIRED_NOT_MET", out)

    @_needs_tsa
    def test_a_root_file_and_a_policy(self):
        for why, raw, code in (("nobody can read", other(0x01), 2), ("only one reader takes", other(0x1A), 3)):
            with self.subTest(why, by="--trusted-tsa-root"):
                got, _, err = self.run_verify(self.receipt(), "--anchor-type", "rfc3161-tsa", "--trusted-tsa-root", raw)
                self.assertEqual(got, code)
                self.assertEqual("not a valid certificate" in err, code == 2)
            with self.subTest(why, by="--policy"):
                self.assertEqual(self.run_verify(self.receipt(), "--policy", json.dumps(policy(raw)).encode())[0], code)

    def test_the_floor(self):
        def run(raised):
            with mock.patch("proofbundle.cli.build_parser") as made:
                made.return_value.parse_args.return_value = argparse.Namespace(func=mock.Mock(side_effect=raised))
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    return main([]), err.getvalue()
        code, err = run(Panic("x"))
        self.assertEqual(code, 2)
        self.assertIn("treated as malformed input", err)
        for raised in (KeyboardInterrupt, SystemExit):
            with self.subTest(raised.__name__), self.assertRaises(raised):
                run(raised())


if __name__ == "__main__":
    unittest.main()
