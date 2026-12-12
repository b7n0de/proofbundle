"""`svr --verify` answers a validly signed payload that is no SVR statement as `intoto --verify` does: exit 1.

Deep gate E of 7.0.0, cloud lens L2, finding C700E-L2-02: `_cmd_svr` took any JSON object as a statement
(`isinstance(statement, dict)`), so a validly signed `{}`, which has no `_type`, and a statement of a foreign
predicateType each ended with exit 2 ("SVR predicate malformed"), while `intoto --verify` answers 1 for both and the
changelog of 7.0.0 promises exit 1 for "a signed payload that is no JSON statement". Malformed input, exit 2, stays
the one case the changelog names: a validly signed statement of the SVR type whose predicate has the wrong shape.

The oracle for every payload that is no SVR statement is `intoto --verify` over the same envelope, a separate code
path; the matrix is generated from the forms of a non-statement (no object, an object without `_type`, a wrong
`_type`) and of a foreign type (another URI, another version, another case, a trailing slash).
"""
import base64
import contextlib
import io
import json
import os
import tempfile
import unittest

from proofbundle import dsse
from proofbundle.cli import main
from proofbundle.emit import generate_signer

SVR = "https://in-toto.io/attestation/svr/v0.1"
STATEMENT = "https://in-toto.io/Statement/v1"
SUBJECT = [{"digest": {"sha256": "a" * 64}, "name": "x"}]


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def _statement(predicate_type, predicate, **override):
    st = {"_type": STATEMENT, "predicate": predicate, "predicateType": predicate_type, "subject": SUBJECT}
    st.update(override)
    return _canonical({k: v for k, v in st.items() if v is not _ABSENT})


_ABSENT = object()

NO_STATEMENT = {
    "empty object": b"{}",
    "null": b"null",
    "list": b"[1]",
    "empty list": b"[]",
    "string": b'"s"',
    "number": b"0",
    "true": b"true",
    "no json": b"x",
    "nested object": b'{"a":{}}',
    "svr type without _type": _statement(SVR, "no object", _type=_ABSENT),
    "svr type with a wrong _type": _statement(SVR, "no object", _type="https://in-toto.io/Statement/v0.9"),
    "svr type without subject": _statement(SVR, "no object", subject=_ABSENT),
}
FOREIGN_TYPE = {
    "another uri": _statement("https://example/x", {}),
    "another svr version": _statement("https://in-toto.io/attestation/svr/v0.2", "no object"),
    "another case": _statement(SVR.upper(), "no object"),
    "a trailing slash": _statement(SVR + "/", "no object"),
}


class _Envelopes:

    def __init__(self):
        self.signer, self.other = generate_signer(), generate_signer()
        self.pub = base64.b64encode(self.signer.public_key().public_bytes_raw()).decode()
        self.dir = tempfile.mkdtemp()

    def write(self, body: bytes, signer=None) -> str:
        path = os.path.join(self.dir, "e%d.json" % len(os.listdir(self.dir)))
        envelope = dsse.sign_envelope(body, signer or self.signer, payload_type="application/vnd.in-toto+json")
        with open(path, "w") as f:
            json.dump(envelope, f)
        return path

    def exit(self, command: str, path: str) -> int:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return main([command, path, "--verify", "--pub", self.pub])


class SvrAnswersANonSvrPayloadAsIntotoDoes(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.env = _Envelopes()

    def test_a_payload_that_is_no_statement_is_a_failed_check(self):
        for name, body in NO_STATEMENT.items():
            with self.subTest(payload=name):
                path = self.env.write(body)
                self.assertEqual(self.env.exit("svr", path), 1)
                self.assertEqual(self.env.exit("svr", path), self.env.exit("intoto", path), "the oracle disagrees")

    def test_a_statement_of_a_foreign_type_is_a_failed_check(self):
        for name, body in FOREIGN_TYPE.items():
            with self.subTest(payload=name):
                path = self.env.write(body)
                self.assertEqual(self.env.exit("svr", path), 1)
                self.assertEqual(self.env.exit("svr", path), self.env.exit("intoto", path), "the oracle disagrees")

    def test_a_signed_svr_statement_with_a_predicate_of_the_wrong_shape_stays_malformed_input(self):
        for name, predicate in (("string", "no object"), ("list", [1]), ("properties no list", {"properties": 1})):
            with self.subTest(predicate=name):
                self.assertEqual(self.env.exit("svr", self.env.write(_statement(SVR, predicate))), 2)

    def test_a_signature_that_does_not_verify_is_a_failed_check_whatever_the_payload(self):
        for name, body in (("svr type, wrong shape", _statement(SVR, "no object")), ("empty object", b"{}"),
                           ("foreign type", FOREIGN_TYPE["another uri"])):
            with self.subTest(payload=name):
                self.assertEqual(self.env.exit("svr", self.env.write(body, self.env.other)), 1)


if __name__ == "__main__":
    unittest.main()
