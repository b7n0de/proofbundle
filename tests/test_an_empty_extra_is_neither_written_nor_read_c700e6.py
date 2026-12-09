"""An empty extra is neither written nor read in a tlog-proof.

Sixth delta reading of deep gate E for 7.0.0, finding L6E6-05 (P3). The module docstring of `tlogproof` gives the byte rule
of line 2: "Omitted when absent — never an empty ``extra``". `format_tlog_proof` wrote the line for every extra that is not
None, so `extra=b""` wrote the line `extra `, also through `tlog_proof_for_bundle`, and `parse_tlog_proof` read that line
back as `b""`. C2SP tlog-proof says "If no extra data is present, this line is omitted", and the reference implementation
of the format (transparency-dev/formats, `proof/tlog_proof.go`, read on 5 December 2026) writes the line only for extra
data of non-zero length and refuses an extra line without data when it reads ("tlog proof empty extra data").

THE CLASS: a producer of this package writes a line that a reader of the format refuses. THE RULES HELD HERE: no producer
writes an extra line for `None` or for `b""`, and every extra line it writes is one the reference reader takes; the parser
refuses an extra line without data, as the reference reader does. The oracle is the two rules of the reference
implementation, written below in the standard library; neither calls code of this package.
"""
import base64
import unittest

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from proofbundle import checkpoint as cp
from proofbundle import emit_bundle, generate_signer, tlogproof
from proofbundle.errors import ProofBundleError
from proofbundle.tlogproof import MAGIC, format_tlog_proof, parse_tlog_proof, tlog_proof_for_bundle, verify_tlog_proof

ORIGIN = "log.example/l1"
EXTRAS = (None, b"", b"\x00", b"a", b"\xff" * 3, bytes(range(256)))


def _ref_writes_extra_line(extra):
    """tlog_proof.go line 45: `if len(p.ExtraData) > 0` writes the extra line."""
    return extra is not None and len(extra) > 0


def _ref_reads_extra_line(line):
    """tlog_proof.go lines 78 to 85: the data after `extra ` must not be empty and must be strict standard base64."""
    assert line.startswith("extra ")
    daten = line[len("extra "):]
    if len(daten) == 0:
        return False
    try:
        return base64.b64encode(base64.b64decode(daten, validate=True)).decode() == daten
    except (ValueError, TypeError):
        return False


def _setup():
    key = generate_signer()
    pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    payload = b'{"result": 42}'
    bundle = emit_bundle(payload, key, prior_leaves=[b"a", b"b", b"c"])
    note = cp.sign_checkpoint(ORIGIN, bundle["merkle"]["tree_size"], base64.b64decode(bundle["merkle"]["root_b64"]),
                              key, ORIGIN)
    return pub, payload, bundle, note


class AnEmptyExtraIsNeitherWrittenNorRead(unittest.TestCase):

    def test_RED_no_producer_writes_an_extra_line_the_reference_reader_refuses(self):
        _pub, _payload, bundle, note = _setup()
        hashes = [base64.b64decode(h) for h in bundle["merkle"]["inclusion_proof_b64"]]
        for extra in EXTRAS:
            for name, build in (("format_tlog_proof",
                                 lambda e=extra: format_tlog_proof(bundle["merkle"]["leaf_index"], hashes, note, extra=e)),
                                ("tlog_proof_for_bundle", lambda e=extra: tlog_proof_for_bundle(bundle, note, extra=e))):
                with self.subTest(producer=name, extra=repr(extra)[:20]):
                    zeile = build().split("\n")[1]
                    geschrieben = zeile.startswith("extra ")
                    self.assertEqual(geschrieben, _ref_writes_extra_line(extra),
                                     f"line 2 is {zeile!r}, the reference writes an extra line: {_ref_writes_extra_line(extra)}")
                    if geschrieben:
                        self.assertTrue(_ref_reads_extra_line(zeile), f"the reference reader refuses {zeile!r}")

    def test_RED_the_parser_refuses_an_extra_line_without_data_as_the_reference_reader_does(self):
        pub, payload, _bundle, note = _setup()
        for zeile in ("extra ", "extra AA==", "extra YQ=="):
            text = f"{MAGIC}\n{zeile}\nindex 0\n\n{note}"
            with self.subTest(line=zeile):
                if _ref_reads_extra_line(zeile):
                    self.assertEqual(parse_tlog_proof(text)["extra"], base64.b64decode(zeile[len("extra "):]))
                    continue
                with self.assertRaises(ProofBundleError):
                    parse_tlog_proof(text)
                res = verify_tlog_proof(text, payload, cp.vkey(ORIGIN, pub))
                self.assertIs(res["ok"], False)
                self.assertIn("extra line carries no data", res["detail"])

    def test_control_extra_data_survives_the_round_trip_and_no_data_reads_as_none(self):
        _pub, _payload, bundle, note = _setup()
        for extra in EXTRAS:
            with self.subTest(extra=repr(extra)[:20]):
                proof = tlog_proof_for_bundle(bundle, note, extra=extra)
                self.assertEqual(parse_tlog_proof(proof)["extra"], extra if extra else None)

    def test_the_module_states_the_rule_for_both_sides(self):
        doc = " ".join(tlogproof.__doc__.split())
        self.assertIn("never an empty ``extra``", doc)
        self.assertIn("the producers here write no extra line for ``None`` or for ``b\"\"``", doc)
        self.assertIn("the parser refuses an extra line that carries no data", doc)


if __name__ == "__main__":
    unittest.main()
