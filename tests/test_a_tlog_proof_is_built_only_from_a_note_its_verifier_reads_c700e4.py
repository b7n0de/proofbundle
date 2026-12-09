"""A tlog-proof is built only from a note its own verifier reads.

Fourth delta reading of deep gate E for 7.0.0, finding L6E4-05 (P3, at the edge of P2): `tlog_proof_for_bundle` compared
the size line of the signed checkpoint with `render_text` of the bundle's `tree_size`. For a tree size past 8192 bits that
text is a bounded description, `<int, 8193 bits>`, a form outside the contract of `budget.render_safe`, and a note whose
size line was that text built a proof that `verify_checkpoint` refuses as malformed, while the docstring promised refusal
at build time. The same three lines held neighbours: a size of 2**64, a root line that is no standard base64 (compared only
as text with the bundle's `root_b64`) and an origin the verifier refuses.

THE CLASS: a producer reads a field by another rule than its own verifier does. THE RULE HELD HERE: every proof the
builder returns from a note within the verifier's budget on signature lines carries a checkpoint that `verify_checkpoint`
reads without refusing it as malformed, and a root of 32 bytes. The producers do not apply that budget (sixth delta
reading, finding L6E6-01, named in the docstring of `tlogproof`): a note with more signature lines is packaged, and
`verify_checkpoint` refuses it; `test_a_tlog_proof_is_built_from_a_bundle_read_like_its_verifier_c700e5.py` holds that
limit. The cases mutate the three lines of a valid note and set the bundle's field to the mutated value, so that a
comparison of texts alone would agree. The oracle is `verify_checkpoint`, the verifier of this library, which the builder
does not call; a fixed case for a root of 31 bytes stands apart, because the verifier reads that root and only the
inclusion proof can never bind it.
"""
import base64
import random
import unittest

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from proofbundle import checkpoint as cp
from proofbundle import emit_bundle, generate_signer, tlogproof
from proofbundle.errors import BundleFormatError
from proofbundle.tlogproof import parse_tlog_proof, tlog_proof_for_bundle, verify_tlog_proof

ORIGIN = "log.example/l1"
SEEDS = (20261205, 7, 404)


def _raw(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _setup():
    log_key = generate_signer()
    payload = b'{"result": 42}'
    bundle = emit_bundle(payload, log_key, prior_leaves=[b"a", b"b", b"c"])
    root = base64.b64decode(bundle["merkle"]["root_b64"])
    note = cp.sign_checkpoint(ORIGIN, bundle["merkle"]["tree_size"], root, log_key, ORIGIN)
    return bundle, note, payload, cp.vkey(ORIGIN, _raw(log_key))


def _mutated(bundle, note, line, text, field=None, value=None):
    """The note with line `line` (0 origin, 1 size, 2 root) replaced by `text`, and a copy of the bundle whose merkle field
    `field` holds `value`, so that a comparison of texts alone would agree."""
    body, sigs = note.split("\n\n", 1)
    lines = body.split("\n")
    lines[line] = text
    b = {**bundle, "merkle": dict(bundle["merkle"])}
    if field is not None:
        b["merkle"][field] = value
    return b, "\n".join(lines) + "\n\n" + sigs


def _verifier_refuses(note, vkey):
    try:
        cp.verify_checkpoint(note, vkey)
    except BundleFormatError:
        return True
    return False


ROOT_31 = base64.b64encode(b"\x01" * 31).decode()

#: (what, line, text, field, value): notes the verifier refuses as malformed, each with the bundle field set to agree as text.
REFUSED_BY_THE_VERIFIER = (
    ("a size past 8192 bits, as its bounded text", 1, "<int, 8193 bits>", "tree_size", 2 ** 8192),
    ("a size of 2**64", 1, str(2 ** 64), "tree_size", 2 ** 64),
    ("a size with a leading zero", 1, "04", "tree_size", 4),
    ("a root that is no standard base64", 2, "!!!!", "root_b64", "!!!!"),
    ("an origin with a trailing space", 0, ORIGIN + " ", None, None),
    ("an origin with a zero-width space", 0, "log.example​/l1", None, None),
)


class TheBuilderReadsTheNoteByTheRulesOfItsVerifier(unittest.TestCase):

    def test_RED_each_note_the_verifier_refuses_is_refused_at_build(self):
        bundle, note, _payload, vkey = _setup()
        for what, line, text, field, value in REFUSED_BY_THE_VERIFIER:
            with self.subTest(what=what):
                b, n = _mutated(bundle, note, line, text, field, value)
                self.assertTrue(_verifier_refuses(n, vkey), "the oracle refuses this note")
                with self.assertRaises(BundleFormatError):
                    tlog_proof_for_bundle(b, n)

    def test_RED_a_root_of_31_bytes_is_refused_at_build(self):
        """The verifier reads such a root, but the inclusion proof binds a SHA-256 root, so the proof could never verify."""
        bundle, note, _payload, _vkey = _setup()
        b, n = _mutated(bundle, note, 2, ROOT_31, "root_b64", ROOT_31)
        with self.assertRaises(BundleFormatError):
            tlog_proof_for_bundle(b, n)

    def test_every_proof_built_carries_a_checkpoint_its_verifier_reads(self):
        """Generated edits of the three lines over three seeds: the builder refuses, or the verifier reads what it built."""
        bundle, note, _payload, vkey = _setup()
        zeichen = "0123456789+/=ab ​٣<>-"
        gebaut = abgelehnt = 0
        for seed in SEEDS:
            rng = random.Random(seed)
            for _ in range(300):
                line = rng.choice((0, 1, 2))
                alt = note.split("\n\n", 1)[0].split("\n")[line]
                pos = rng.randrange(len(alt) + 1)
                art = rng.choice(("insert", "delete", "replace"))
                c = rng.choice(zeichen)
                if art == "insert":
                    text = alt[:pos] + c + alt[pos:]
                elif art == "delete":
                    text = alt[:pos] + alt[pos + 1:]
                else:
                    text = alt[:pos] + c + alt[pos + 1:]
                field, value = None, None
                if line == 1 and text.isascii() and text.isdigit() and len(text) < 40:
                    field, value = "tree_size", int(text)
                elif line == 2:
                    field, value = "root_b64", text
                b, n = _mutated(bundle, note, line, text, field, value)
                try:
                    proof = tlog_proof_for_bundle(b, n)
                except BundleFormatError:
                    abgelehnt += 1
                    continue
                gebaut += 1
                with self.subTest(seed=seed, line=line, text=text[:40]):
                    eingebettet = parse_tlog_proof(proof)["checkpoint"]
                    self.assertFalse(_verifier_refuses(eingebettet, vkey), "a proof was built whose note the verifier refuses")
                    root = base64.b64decode(eingebettet.split("\n")[2])
                    self.assertEqual(len(root), 32)
        self.assertGreater(gebaut, 0, "the generator built no proof at all")
        self.assertGreater(abgelehnt, 100, "the generator reached too few refusals")

    def test_control_a_valid_note_builds_and_verifies(self):
        bundle, note, payload, vkey = _setup()
        res = verify_tlog_proof(tlog_proof_for_bundle(bundle, note), payload, vkey)
        self.assertTrue(res["ok"], res)

    def test_the_docstring_says_a_note_its_verifier_refuses_is_refused_at_build(self):
        doc = " ".join(tlogproof.tlog_proof_for_bundle.__doc__.split())
        self.assertIn("whose origin, size or root line its verifier would refuse as malformed", doc)
        self.assertIn("refused at build time", doc)


if __name__ == "__main__":
    unittest.main()
