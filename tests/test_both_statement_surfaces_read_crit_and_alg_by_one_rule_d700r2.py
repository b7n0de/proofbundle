"""Both statement surfaces of scitt-ccf/v1 give one statement status on every crit and alg form, in both verifiers.

Deep gate D for 7.0.0, C700R2-L1-06 (P2), measured at 2023dcba and again at 72207f43. `verify_statement_signature`
confirmed a statement whose crit listed a label v1 does not process, listed a label absent from the protected header,
or stood in the unprotected header, and `pb_verify_rs verify-scitt-statement-signature` did the same. On the same
statement `verify_transparent_statement` reported the statement outside_profile, as ADR 0009, Decision 7 requires.

THE CLASS. A rule that decides whether a statement's signature check means anything at all is a rule of both statement
surfaces, not of the profile alone. RFC 9052 has a recipient that does not process a critical label reject the message.
The algorithm rule of Decision 6 was the first instance (finding B53-6 of the CCF_7021 interop delivery: PS512 was
statement_signature_invalid on one surface and outside_profile on the other); crit is the second. The profile rules
that do not decide this stay with the profile: an untagged statement and a payload of 5 bytes are still confirmed by
the signature surface (vectors s23 and s24), so this test holds the crit and alg forms only, not every profile rule.

THE PROPERTY. For each form below, on a statement that is otherwise a v1 hash envelope, four readers give one
statement status: Python's `verify_statement_signature`, the `statement_status` of Python's
`verify_transparent_statement`, and the two matching subcommands of `pb_verify_rs`. The statement carries no receipt,
so the transparent verdict itself is malformed; its statement status is computed all the same and is the one compared.

THE ABSENT RULE ON ITS OWN (witness of the fix, CLOUD-Z01-B4, P3). Every absent form in FORMS lists 99, which v1 does not
process either, so mutant R03, a Rust `crit_ok` without the presence check, kept this test green. FORMS_WITHOUT_258
lists 258, which v1 processes, on a protected header without 258. There the profile surface refuses the statement for
the missing 258 already, so the signature surface is the one that isolates the rule: it confirms the header without
crit and must refuse it with crit [258] or crit [1, 258].
"""
from __future__ import annotations

import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

try:
    import _pb_verify_rs  # tests/_pb_verify_rs.py, the one way to the binary
except ModuleNotFoundError:  # `python -m unittest tests.<module>` puts the root on sys.path
    from tests import _pb_verify_rs

REPO = Path(__file__).resolve().parents[1]
HAS_CBOR2 = importlib.util.find_spec("cbor2") is not None
PAYLOAD = b"\x11" * 32
CRIT, LABEL_99, LABEL_A = b"\x02", b"\x18\x63", b"\x61a"
ES256, EDDSA, PS512 = b"\x26", b"\x27", b"\x38\x26"

#: (name, alg as CBOR or None, extra protected pairs, the unprotected map, the statement status of every reader)
FORMS = (
    ("CONTROL no crit", ES256, [], b"\xa0", "confirmed"),
    ("CONTROL crit lists alg", ES256, [(CRIT, b"\x81\x01")], b"\xa0", "confirmed"),
    ("CONTROL crit lists alg and 258", ES256, [(CRIT, b"\x82\x01\x19\x01\x02")], b"\xa0", "confirmed"),
    ("crit lists 99, absent", ES256, [(CRIT, b"\x81" + LABEL_99)], b"\xa0", "outside_profile"),
    ("crit lists 99, present", ES256, [(CRIT, b"\x81" + LABEL_99), (LABEL_99, b"\x00")], b"\xa0", "outside_profile"),
    ("crit lists x5chain", ES256, [(CRIT, b"\x81\x18\x21")], b"\xa0", "outside_profile"),
    ("crit lists the text label a, present", ES256, [(CRIT, b"\x81" + LABEL_A), (LABEL_A, b"\x00")], b"\xa0",
     "outside_profile"),
    ("crit lists alg and 99, absent", ES256, [(CRIT, b"\x82\x01" + LABEL_99)], b"\xa0", "outside_profile"),
    ("crit [1] in the unprotected header", ES256, [], b"\xa1" + CRIT + b"\x81\x01", "outside_profile"),
    ("alg EdDSA", EDDSA, [], b"\xa0", "outside_profile"),
    ("alg PS512", PS512, [], b"\xa0", "outside_profile"),
    ("alg absent", None, [], b"\xa0", "outside_profile"),
)

#: (name, extra protected pairs, status of the signature surface, statement status of the profile surface), on a
#: protected header without label 258
FORMS_WITHOUT_258 = (
    ("CONTROL no 258, no crit", [], "confirmed", "outside_profile"),
    ("crit lists 258, absent", [(CRIT, b"\x81\x19\x01\x02")], "outside_profile", "outside_profile"),
    ("crit lists alg and 258, 258 absent", [(CRIT, b"\x82\x01\x19\x01\x02")], "outside_profile", "outside_profile"),
)


def _generator():
    """The vector generator of this surface, for its CBOR, certificate and SPKI helpers. It makes no key at import."""
    path = REPO / "tools" / "scitt_ccf_external" / "statement_signature_vectors.py"
    spec = importlib.util.spec_from_file_location("statement_signature_vectors", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _statements() -> tuple[list, bytes]:
    """[(name, statement, status of the signature surface, statement status of the profile surface)] under one
    throwaway P-256 key, and that key's SPKI. Made at run time, never stored."""
    from cryptography.hazmat.primitives import hashes  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric import ec, utils  # noqa: PLC0415

    from proofbundle.scitt_ccf import _sig_structure  # noqa: PLC0415
    gen = _generator()
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = gen.bstr(gen.certificate(key))
    # CWT claims with a text iss and sub in the protected header (RFC 9943 section 6), so that crit and alg are the
    # only rules a form can break
    cwt = (b"\x0f", b"\xa2\x01\x61i\x02\x61s")
    out = []

    def statement(pairs: list, unprot: bytes) -> bytes:
        prot = gen.Builder.cbor_map(pairs)
        r, s = utils.decode_dss_signature(key.sign(_sig_structure(prot, PAYLOAD), ec.ECDSA(hashes.SHA256())))
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return b"\xd2\x84" + gen.bstr(prot) + unprot + gen.bstr(PAYLOAD) + gen.bstr(sig)

    for name, alg, extra, unprot, want in FORMS:
        pairs = ([(b"\x01", alg)] if alg is not None else []) + [(gen.uint(258), gen.uint(-16)), (gen.uint(33), leaf),
                                                                  cwt] + list(extra)
        out.append((name, statement(pairs, unprot), want, want))
    for name, extra, want_signature, want_profile in FORMS_WITHOUT_258:
        pairs = [(b"\x01", ES256), (gen.uint(33), leaf), cwt] + list(extra)
        out.append((name, statement(pairs, b"\xa0"), want_signature, want_profile))
    return out, gen.spki(key)


@unittest.skipUnless(HAS_CBOR2, "the [scitt] extra is not installed")
class BothStatementSurfacesGiveOneStatus(unittest.TestCase):

    def test_python_both_surfaces(self) -> None:
        from proofbundle.scitt_ccf import verify_statement_signature, verify_transparent_statement  # noqa: PLC0415
        statements, spki = _statements()
        for name, statement, want, want_profile in statements:
            with self.subTest(name):
                signature = verify_statement_signature(statement, statement_keys=[spki])
                profile = verify_transparent_statement(statement, canonical_root=PAYLOAD,
                                                       rp_trust={"scitt_statement_keys": [spki]})
                self.assertEqual((signature[0], profile.statement_status), (want, want_profile))
                self.assertEqual(signature[1], True if want == "confirmed" else None)

    def test_rust_both_subcommands(self) -> None:
        binary = _pb_verify_rs.binary_or_skip()
        statements, spki = _statements()
        with tempfile.TemporaryDirectory() as tmp:
            path, trust = Path(tmp) / "statement.cbor", Path(tmp) / "trust.json"
            trust.write_text(json.dumps({"scitt_statement_keys": [spki.hex()]}), encoding="utf-8")
            for name, statement, want, want_profile in statements:
                with self.subTest(name):
                    path.write_bytes(statement)
                    sig = subprocess.run([str(binary), "verify-scitt-statement-signature", str(path), spki.hex()],
                                         capture_output=True, text=True, timeout=60)
                    tr = subprocess.run([str(binary), "verify-scitt-transparent-statement", str(path), PAYLOAD.hex(),
                                         str(trust)], capture_output=True, text=True, timeout=60)
                    shown = "true" if want == "confirmed" else "none"
                    self.assertEqual(sig.stdout.split(), [want, shown], sig.stderr)
                    self.assertEqual(json.loads(tr.stdout)["statement_status"], want_profile, tr.stderr)


if __name__ == "__main__":
    unittest.main()
