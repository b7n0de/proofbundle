"""A tlog-proof is built from a bundle read by the rules of its verifier.

Fifth delta reading of deep gate E for 7.0.0, findings L6E5-01, C700ED5-L1-01 and C700ED5-L1-02 (P3). After the fourth
reading `tlog_proof_for_bundle` read the three lines of the note by the rules of `verify_checkpoint` (see
`test_a_tlog_proof_is_built_only_from_a_note_its_verifier_reads_c700e4.py`), but not the bundle: the root line was compared
with `merkle.root_b64` as a text, so a note the verifier reads, whose root is the bundle's 32 bytes written with a pad bit
set, was refused, and a bundle whose `root_b64` `verify_bundle` refuses for such a pad bit was built from. A missing
`leaf_index` raised KeyError and an `inclusion_proof_b64` that is no list raised TypeError, both past `ProofBundleError`.
The sweep found a neighbour of the same class: both producers wrote a proof of more steps than `parse_tlog_proof` reads.

THE CLASS: a producer reads a field by another rule than its own verifier does. THE RULES HELD HERE, each in both
directions where it has two:
- for a note within the verifier's budget on signature lines, the builder refuses the pair (bundle, note) when the note's
  verifier does not read the note, when the note's tree size is not the bundle's `tree_size`, when the bundle's root is
  not canonical standard base64 or not the note's root as bytes, or when a step of the inclusion proof is not 32 bytes
  (sixth delta reading, finding C700ED6-L1-01: `verify_bundle` takes a step of another length, the builder does not);
  these are not all its refusals, and two more are measured here: a root that is not 32 bytes, which the verifier of
  the note reads, and a `leaf_index` below 0 or past 2**64 - 1, which the index line of the format cannot carry (eighth
  delta reading, finding L6E8-01); over the four spellings of one root measured here, a pair builds exactly when the
  bundle's root is canonical;
- the builder does not verify the bundle, so a proof it builds verifies only where the inclusion proof binds the payload
  at the bundle's `leaf_index`: a `leaf_index` equal to `tree_size` builds a proof that does not verify (seventh delta
  reading, finding L6E7-03, named rather than changed);
- every refusal is a `ProofBundleError`, and a field the bundle's verifier cannot read is refused;
- no producer writes a proof of more steps than the parser reads;
- the producers do not apply the verifier's budget on signature lines (sixth delta reading, finding L6E6-01): a note
  with more signature lines than that budget builds a proof the parser of this library refuses, and each docstring that
  states the rules of the builder names that limit.
The oracles are the standard library (`base64` with `validate=True`, and the re-encoding that makes a spelling canonical, RFC
4648 section 3.5) and `verify_checkpoint`, which the builder does not call; none of them is a helper the builder uses.
"""
import ast
import base64
import hashlib
import inspect
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from proofbundle import checkpoint as cp
from proofbundle import emit_bundle, generate_signer, tlogproof
from proofbundle.budget import DEFAULT_BUDGET
from proofbundle.errors import ProofBundleError
from proofbundle.tlogproof import format_tlog_proof, parse_tlog_proof, tlog_proof_for_bundle, verify_tlog_proof

ORIGIN = "log.example/l1"
ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
ABSENT = object()


def _setup():
    key = generate_signer()
    pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    payload = b'{"result": 42}'
    bundle = emit_bundle(payload, key, prior_leaves=[b"a", b"b", b"c"])
    return key, pub, payload, bundle


def _signed_note(key, pub, size, root_line):
    """A note signed by the log over exactly these lines, the root written as given (the library's signer writes it canonical)."""
    body = f"{ORIGIN}\n{size}\n{root_line}\n"
    blob = cp.key_id(ORIGIN, pub) + key.sign(body.encode("utf-8"))
    return body + "\n— " + ORIGIN + " " + base64.b64encode(blob).decode() + "\n"


def _spellings(canonical):
    """The four spellings of the same 32 bytes: 43 characters and one pad, the last character carries two pad bits."""
    assert canonical.endswith("=") and not canonical.endswith("==")
    i = ALPHA.index(canonical[-2]) & ~3
    return [canonical[:-2] + ALPHA[i + k] + "=" for k in range(4)]


def _oracle_canonical(text):
    try:
        return base64.b64encode(base64.b64decode(text, validate=True)).decode() == text
    except (ValueError, TypeError):
        return False


def _with(bundle, field, value):
    b = {**bundle, "merkle": dict(bundle["merkle"])}
    if value is ABSENT:
        del b["merkle"][field]
    else:
        b["merkle"][field] = value
    return b


class TheBuilderReadsTheBundleByTheRulesOfItsVerifier(unittest.TestCase):

    def test_RED_a_pair_builds_exactly_when_both_readers_take_it_and_the_roots_are_the_same_bytes(self):
        key, pub, payload, bundle = _setup()
        vkey = cp.vkey(ORIGIN, pub)
        size = bundle["merkle"]["tree_size"]
        spellings = _spellings(bundle["merkle"]["root_b64"])
        self.assertEqual(len({base64.b64decode(s, validate=True) for s in spellings}), 1, "oracle: one root, four spellings")
        gebaut = 0
        for note_root in spellings:
            note = _signed_note(key, pub, size, note_root)
            self.assertTrue(cp.verify_checkpoint(note, vkey)["ok"], "oracle: the verifier reads every spelling of the note")
            for bundle_root in spellings:
                b = _with(bundle, "root_b64", bundle_root)
                expected = _oracle_canonical(bundle_root)
                with self.subTest(note=note_root[-3:], bundle=bundle_root[-3:]):
                    try:
                        proof = tlog_proof_for_bundle(b, note)
                    except ProofBundleError as exc:
                        self.assertFalse(expected, f"refused although both readers take the pair: {exc}")
                        continue
                    self.assertTrue(expected, "built from a bundle whose root its verifier refuses")
                    gebaut += 1
                    self.assertTrue(verify_tlog_proof(proof, payload, vkey)["ok"])
        self.assertEqual(gebaut, 4, "each of the four note spellings builds with the canonical bundle")

    def test_RED_every_refusal_is_a_ProofBundleError_and_an_unreadable_field_is_refused(self):
        key, pub, _payload, bundle = _setup()
        note = cp.sign_checkpoint(ORIGIN, bundle["merkle"]["tree_size"], base64.b64decode(bundle["merkle"]["root_b64"]),
                                  key, ORIGIN)
        h = base64.b64encode(b"\x01" * 32).decode()
        variants = {
            "leaf_index": (ABSENT, None, True, 1.0, "1", [], {}),
            "tree_size": (ABSENT, None, True, 4.0, "4", [4]),
            "root_b64": (ABSENT, None, 5, [], b"x", bundle["merkle"]["root_b64"].rstrip("=")),
            "inclusion_proof_b64": (ABSENT, None, 5, h, {"a": h}, [5], ["!!!!"], [h + " "], [None]),
        }
        for field, values in variants.items():
            for value in values:
                with self.subTest(field=field, value=repr(value)[:30]):
                    try:
                        tlog_proof_for_bundle(_with(bundle, field, value), note)
                    except ProofBundleError:
                        continue
                    except Exception as exc:  # noqa: BLE001 - the rule under test is the type of every refusal
                        self.fail(f"{type(exc).__name__} escaped past ProofBundleError: {exc}")
                    self.fail("a field the bundle's verifier cannot read was not refused")

    def test_RED_no_producer_writes_more_steps_than_the_parser_reads(self):
        key, _pub, _payload, bundle = _setup()
        note = cp.sign_checkpoint(ORIGIN, bundle["merkle"]["tree_size"], base64.b64decode(bundle["merkle"]["root_b64"]),
                                  key, ORIGIN)
        h = base64.b64encode(b"\x01" * 32).decode()
        cap = DEFAULT_BUDGET.merkle_path
        for n in (cap, cap + 1):
            with self.subTest(steps=n):
                for build in (lambda: tlog_proof_for_bundle(_with(bundle, "inclusion_proof_b64", [h] * n), note),
                              lambda: format_tlog_proof(0, [b"\x01" * 32] * n, note)):
                    try:
                        proof = build()
                    except ProofBundleError:
                        self.assertGreater(n, cap, "refused a proof the parser reads")
                        continue
                    self.assertLessEqual(n, cap, "wrote a proof the parser refuses")
                    self.assertEqual(len(parse_tlog_proof(proof)["proof"]), n)

    def test_RED_the_budget_on_signature_lines_the_producers_do_not_apply_is_named_where_the_rules_are_stated(self):
        """L6E6-01: the limit as it stands (the producers package an operator's note past the verifier's budget, the parser
        refuses the proof), and every docstring that states the rules of the builder names it."""
        key, pub, payload, bundle = _setup()
        vkey = cp.vkey(ORIGIN, pub)
        note = cp.sign_checkpoint(ORIGIN, bundle["merkle"]["tree_size"], base64.b64decode(bundle["merkle"]["root_b64"]),
                                  key, ORIGIN)
        filler = base64.b64encode(b"\x00" * 68).decode()
        cap = DEFAULT_BUDGET.signatures
        hashes = [base64.b64decode(h) for h in bundle["merkle"]["inclusion_proof_b64"]]
        for lines in (cap, cap + 1):
            n = note + "".join(f"— w{i} {filler}\n" for i in range(lines - 1))
            with self.subTest(signature_lines=lines):
                for build in (lambda: tlog_proof_for_bundle(bundle, n),
                              lambda: format_tlog_proof(bundle["merkle"]["leaf_index"], hashes, n)):
                    proof = build()
                    if lines <= cap:
                        self.assertTrue(cp.verify_checkpoint(n, vkey)["ok"])
                        self.assertTrue(verify_tlog_proof(proof, payload, vkey)["ok"])
                        continue
                    with self.assertRaises(ProofBundleError):
                        cp.verify_checkpoint(n, vkey)
                    with self.assertRaises(ProofBundleError):
                        parse_tlog_proof(proof)
        nachbar = Path(__file__).with_name("test_a_tlog_proof_is_built_only_from_a_note_its_verifier_reads_c700e4.py")
        docs = {"tlogproof": tlogproof.__doc__, "format_tlog_proof": tlogproof.format_tlog_proof.__doc__,
                "tlog_proof_for_bundle": tlogproof.tlog_proof_for_bundle.__doc__,
                "c700e4": ast.get_docstring(ast.parse(nachbar.read_text(encoding="utf-8"))),
                "c700e5": ast.get_docstring(ast.parse(Path(__file__).read_text(encoding="utf-8")))}
        for name, doc in docs.items():
            with self.subTest(docstring=name):
                self.assertIn("budget on signature lines", " ".join(doc.split()))
        e4 = " ".join(docs["c700e4"].split())
        e5 = " ".join(docs["c700e5"].split())
        self.assertNotIn("THE RULE HELD HERE: every proof the builder returns carries a checkpoint", e4)
        self.assertNotIn("- the pair (bundle, note) builds exactly when", e5)

    def test_RED_a_step_of_another_length_than_32_bytes_is_refused_and_the_rules_say_so(self):
        """C700ED6-L1-01: `verify_bundle` takes a step of 31 or 33 bytes, the builder refuses it, as the format writes one
        SHA-256 hash per line, and the docstrings name the difference. The root is computed here with hashlib by RFC 6962
        section 2.1, not by the package."""
        from proofbundle import verify_bundle
        key, pub, payload, _bundle = _setup()
        vkey = cp.vkey(ORIGIN, pub)
        for laenge in (31, 32, 33):
            leaf = hashlib.sha256(b"\x00" + payload).digest()
            schritt = bytes([7]) * laenge
            root = hashlib.sha256(b"\x01" + leaf + schritt).digest()
            b = emit_bundle(payload, key)
            b["merkle"].update(tree_size=2, leaf_index=0, root_b64=base64.b64encode(root).decode(),
                               inclusion_proof_b64=[base64.b64encode(schritt).decode()])
            note = _signed_note(key, pub, 2, base64.b64encode(root).decode())
            with self.subTest(step_bytes=laenge):
                self.assertTrue(verify_bundle(b).ok)
                self.assertTrue(cp.verify_checkpoint(note, vkey)["ok"])
                if laenge == 32:
                    self.assertTrue(verify_tlog_proof(tlog_proof_for_bundle(b, note), payload, vkey)["ok"])
                    continue
                with self.assertRaises(ProofBundleError):
                    tlog_proof_for_bundle(b, note)
        doc = " ".join(tlogproof.tlog_proof_for_bundle.__doc__.split())
        self.assertIn("Each step of the inclusion proof must also be the 32 bytes of one SHA-256 hash", doc)
        eigen = " ".join(ast.get_docstring(ast.parse(Path(__file__).read_text(encoding="utf-8"))).split())
        self.assertIn("when a step of the inclusion proof is not 32 bytes", eigen)

    def test_RED_a_note_over_another_tree_size_is_refused_and_a_leaf_outside_the_tree_builds_a_proof_that_does_not_verify(self):
        """L6E7-03: the sentence of this file named four conditions under which the pair builds "exactly when" and said
        "what is built verifies". The builder also refuses a note whose tree size is another than the bundle's, and it
        builds a proof from a `leaf_index` equal to `tree_size`, which does not verify. Oracles: `verify_checkpoint`
        reads the note over the other size (the verifier, not the builder); RFC 9162 section 2.1.3.2, step 1: an index
        not below the tree size fails the inclusion proof."""
        key, pub, payload, bundle = _setup()
        vkey = cp.vkey(ORIGIN, pub)
        size = bundle["merkle"]["tree_size"]
        root = base64.b64decode(bundle["merkle"]["root_b64"])
        anders = cp.sign_checkpoint(ORIGIN, size + 1, root, key, ORIGIN)
        self.assertTrue(cp.verify_checkpoint(anders, vkey)["ok"], "oracle: the verifier reads the note over the other size")
        with self.assertRaises(ProofBundleError):
            tlog_proof_for_bundle(bundle, anders)
        note = cp.sign_checkpoint(ORIGIN, size, root, key, ORIGIN)
        aussen = _with(bundle, "leaf_index", size)
        self.assertFalse(aussen["merkle"]["leaf_index"] < size, "oracle: RFC 9162 2.1.3.2 step 1 fails this index")
        ergebnis = verify_tlog_proof(tlog_proof_for_bundle(aussen, note), payload, vkey)
        self.assertFalse(ergebnis["ok"])
        self.assertFalse(ergebnis["inclusion_ok"])
        eigen = " ".join(ast.get_docstring(ast.parse(Path(__file__).read_text(encoding="utf-8"))).split())
        self.assertIn("when the note's tree size is not the bundle's `tree_size`", eigen)
        self.assertIn("a `leaf_index` equal to `tree_size` builds a proof that does not verify", eigen)
        self.assertNotIn("what is built verifies", eigen)

    def test_RED_the_refusals_named_are_not_all_and_two_more_are_measured(self):
        """L6E8-01: the first rule above named the builder's refusals as if they were all of them. The builder also refuses a
        root that is not 32 bytes, which the verifier of the note reads, and a `leaf_index` below 0 or past 2**64 - 1, which
        the index line of the format cannot carry. Oracles: `verify_checkpoint` reads the note with a root of 31 bytes (the
        verifier, not the builder); RFC 4648 section 3.5 for the canonical spelling; C2SP tlog-proof writes the index as a
        uint64. The docstrings that state the rules of the producers name both refusals."""
        key, pub, _payload, bundle = _setup()
        vkey = cp.vkey(ORIGIN, pub)
        size = bundle["merkle"]["tree_size"]
        r31 = base64.b64encode(b"\x01" * 31).decode()
        n31 = _signed_note(key, pub, size, r31)
        self.assertTrue(cp.verify_checkpoint(n31, vkey)["ok"], "oracle: the verifier reads a note with a root of 31 bytes")
        self.assertTrue(_oracle_canonical(r31), "oracle: the bundle's root of 31 bytes is canonical")
        with self.assertRaises(ProofBundleError):
            tlog_proof_for_bundle(_with(bundle, "root_b64", r31), n31)
        note = cp.sign_checkpoint(ORIGIN, size, base64.b64decode(bundle["merkle"]["root_b64"]), key, ORIGIN)
        for index in (-1, 2 ** 64):
            with self.subTest(leaf_index=index), self.assertRaises(ProofBundleError):
                tlog_proof_for_bundle(_with(bundle, "leaf_index", index), note)
        for index in (0, 2 ** 64 - 1):     # control: an index inside the bounds builds
            with self.subTest(leaf_index=index):
                self.assertIsInstance(tlog_proof_for_bundle(_with(bundle, "leaf_index", index), note), str)
        eigen = " ".join(ast.get_docstring(ast.parse(Path(__file__).read_text(encoding="utf-8"))).split())
        for words in ("these are not all its refusals", "a root that is not 32 bytes", "a `leaf_index` below 0 or past 2**64 - 1"):
            with self.subTest(words=words):
                self.assertIn(words, eigen)
        for name, doc in (("format_tlog_proof", tlogproof.format_tlog_proof.__doc__),
                          ("tlog_proof_for_bundle", tlogproof.tlog_proof_for_bundle.__doc__)):
            with self.subTest(docstring=name):
                self.assertIn("below 0 or past 2**64 - 1", " ".join(doc.split()))
                self.assertIn("32 bytes", " ".join(doc.split()))

    def test_RED_every_public_producer_that_lists_refusals_says_they_are_not_all(self):
        """K35 (ninth delta reading of deep gate E for 7.0.0, finding L6E9-02): a list of a producer's refusals says whether it
        names all of them. Read over every public function of the module that is no reader (`parse_`, `verify_`) and whose
        docstring names a refusal; and over the entry of the CHANGELOG that names the rules of the builder."""
        gelesen = 0
        for name, f in inspect.getmembers(tlogproof, inspect.isfunction):
            if name.startswith(("_", "parse_", "verify_")) or f.__module__ != tlogproof.__name__:
                continue
            doc = " ".join((f.__doc__ or "").split())
            if "refus" not in doc:
                continue
            gelesen += 1
            with self.subTest(funktion=name):
                self.assertIn("not all its refusals", doc)
        self.assertGreaterEqual(gelesen, 2, "the guard reads both producers")
        text = (Path(__file__).resolve().parent.parent / "CHANGELOG.md").read_text(encoding="utf-8")
        start = text.index("\n## [7.0.0]")
        entry = next(z for z in text[start:text.index("\n## [", start + 1)].splitlines()
                     if z.startswith("- **Every reader of a checkpoint note reads its size line by one rule.**"))
        self.assertIn("The rules named here are not all the builder's refusals.", entry)

    def test_RED_the_changelog_names_what_a_built_proof_does_not_promise(self):
        """L6E8-02: the 7.0.0 entry on the readers of a checkpoint note names the rules of the builder; it names now that the
        builder does not verify the bundle, so a `leaf_index` equal to `tree_size` builds a proof that does not verify. The
        notes are rendered from this entry, so they say it too."""
        text = (Path(__file__).resolve().parent.parent / "CHANGELOG.md").read_text(encoding="utf-8")
        start = text.index("\n## [7.0.0]")
        section = text[start:text.index("\n## [", start + 1)]
        entry = next(z for z in section.splitlines()
                     if z.startswith("- **Every reader of a checkpoint note reads its size line by one rule.**"))
        for words in ("The builder does not verify the bundle", "a `leaf_index` equal to `tree_size` builds a proof that does not verify",
                      "one below 0 or past 2**64 - 1 is refused"):
            with self.subTest(words=words):
                self.assertIn(words, entry)

    def test_control_the_bundle_as_emitted_builds_and_verifies(self):
        key, pub, payload, bundle = _setup()
        note = cp.sign_checkpoint(ORIGIN, bundle["merkle"]["tree_size"], base64.b64decode(bundle["merkle"]["root_b64"]),
                                  key, ORIGIN)
        self.assertTrue(verify_tlog_proof(tlog_proof_for_bundle(bundle, note), payload, cp.vkey(ORIGIN, pub))["ok"])

    def test_the_docstring_says_what_is_read_and_what_is_left_to_verify_bundle(self):
        doc = " ".join(tlogproof.tlog_proof_for_bundle.__doc__.split())
        self.assertIn("are read by the rules `verify_bundle` reads them with", doc)
        self.assertIn("compared as the bytes they decode to, not as texts", doc)
        self.assertIn("Every refusal is a `ProofBundleError`", doc)
        self.assertIn("The builder does not verify the bundle", doc)


if __name__ == "__main__":
    unittest.main()
