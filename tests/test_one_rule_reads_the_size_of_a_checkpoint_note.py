"""One rule reads the size line of a checkpoint note, in every reader of this package.

Deep gate D for 7.0.0, C700R2-L2-04 and C700R2-L2-06 (P2 each, measured at 2023dcba and again at 72207f43): five
places read the second line of a C2SP checkpoint note by four rules. The signer and `_note_body_and_sigs` bounded it
below 2**64; `verify_checkpoint` and `verify_cosignature` only by 20 characters; `public_transparency` read it with
`int()`, which takes "+7", " 7", "07" and the Arabic-Indic digit seven. So a note the checkpoint verifier refused as
malformed got CONSISTENCY and TREE_CONTEXT_AUTHENTICITY PASS, and a log-signed size of 2**64 or more verified with ok
True. The sweep for neighbours found a fifth reader with a rule of its own: `anchors_rootcommit.parse_checkpoint_head`
split the body with `splitlines()` and took the lines as they stood.

The oracle is C2SP tlog-checkpoint ("the tree size as an ASCII decimal number" on the second line, the empty tree
"0") and this package's own signer, which refuses a size of 2**64 or more before it signs. Every reader below must give
the same answer for each form: the same number for a valid one, a refusal for every other.

Witness of these fixes, CLOUD-PB-700-P2-ZEUGE-01 (P3 each, measured at 0eed4843 and e0144ce6). B3: the index line of
a C2SP tlog-proof is a uint64 of the same family and was bounded by 20 characters only, so `parse_tlog_proof` read an
index of 2**64 and `format_tlog_proof` wrote one; both lines are read by `_uint64_decimal` now. B2: mutant M16 put the
old framing back into `evaluate_public_transparency` and no test noticed; the bodies below tell the two framings apart.
"""
from __future__ import annotations

import ast
import base64
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "src") not in sys.path:
    sys.path.insert(0, str(REPO / "src"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from proofbundle import anchors_rootcommit, checkpoint as cp, tlogproof  # noqa: E402
from proofbundle.errors import BundleFormatError  # noqa: E402
from proofbundle.public_transparency import evaluate_public_transparency  # noqa: E402

_LOG = Ed25519PrivateKey.from_private_bytes(b"\x11" * 32)
_ZEUGE = Ed25519PrivateKey.from_private_bytes(b"\x22" * 32)
_ORIGIN = "log.example/one"
_WURZEL = base64.b64encode(b"\x33" * 32).decode()

#: (form of the size line, the number every reader must give, or None where every reader must refuse)
_FORMEN = (
    ("0", 0),
    ("7", 7),
    ("18446744073709551615", 2 ** 64 - 1),          # the largest uint64
    ("18446744073709551616", None),                 # 2**64 (C700R2-L2-06)
    ("99999999999999999999", None),                 # 20 digits, past the uint64 (C700R2-L2-06)
    ("+7", None), (" 7", None), ("7 ", None), ("07", None), ("00", None),     # C700R2-L2-04
    ("٧", None), ("７", None), ("7​", None),                # non-ASCII digits and a zero width
    ("-1", None), ("1e3", None), ("7 ", None),
)


def _signierte_note(groessenzeile: str) -> str:
    """A note with this size line, signed by the log key exactly as `sign_checkpoint` signs (which refuses an invalid
    size itself, so the signature is computed here over the raw note text)."""
    text = f"{_ORIGIN}\n{groessenzeile}\n{_WURZEL}\n"
    pub = _LOG.public_key().public_bytes_raw()
    kid = cp.key_id("log.example", pub)
    zeile = f"{cp.EM_DASH} log.example {base64.b64encode(kid + _LOG.sign(text.encode())).decode()}\n"
    return text + "\n" + zeile


def _mit_kosignatur(note: str, gueltig: bool) -> str:
    """The note with one witness line: a real cosignature where the body is valid, a well-formed line otherwise (the
    body is refused before any line is read)."""
    if gueltig:
        return cp.cosign_checkpoint(note, _ZEUGE, "witness.example", 1_700_000_000)
    return note + f"{cp.EM_DASH} witness.example {base64.b64encode(b'x' * 76).decode()}\n"


def _log_vkey() -> str:
    return cp.vkey("log.example", _LOG.public_key().public_bytes_raw())


def _zeugen_vkey() -> str:
    return cp.cosign_vkey("witness.example", _ZEUGE.public_key().public_bytes_raw())


def _antworten(form: str, erwartet: "int | None") -> dict:
    """What each reader of this package answers for a note with this size line."""
    note = _signierte_note(form)
    aus: dict = {}
    try:
        r = cp.verify_checkpoint(note, _log_vkey())
        aus["verify_checkpoint"] = r["tree_size"] if r["ok"] else ("not ok", r["tree_size"])
    except BundleFormatError:
        aus["verify_checkpoint"] = None
    try:
        r = cp.verify_cosignature(_mit_kosignatur(note, erwartet is not None), _zeugen_vkey())
        aus["verify_cosignature"] = r["tree_size"] if r["ok"] else ("not ok", r["tree_size"])
    except BundleFormatError:
        aus["verify_cosignature"] = None
    r = evaluate_public_transparency(note, {"requireSignedCheckpoint": True}, log_vkey=_log_vkey(),
                                     expected_tree_size=7)
    aus["evaluate_public_transparency"] = r["tree_size"]
    kopf = anchors_rootcommit.parse_checkpoint_head(note)
    aus["anchors_rootcommit.parse_checkpoint_head"] = None if kopf is None else kopf[1]
    return aus


class EveryReaderGivesTheSameAnswer(unittest.TestCase):

    def test_a_valid_size_reads_as_the_same_number_everywhere(self) -> None:
        for form, erwartet in _FORMEN:
            if erwartet is None:
                continue
            with self.subTest(form=form):
                self.assertEqual(_antworten(form, erwartet), {
                    "verify_checkpoint": erwartet, "verify_cosignature": erwartet,
                    "evaluate_public_transparency": erwartet,
                    "anchors_rootcommit.parse_checkpoint_head": form})

    def test_every_other_form_is_refused_by_every_reader(self) -> None:
        for form, erwartet in _FORMEN:
            if erwartet is not None:
                continue
            with self.subTest(form=repr(form)):
                antworten = _antworten(form, erwartet)
                self.assertEqual({k: v for k, v in antworten.items() if v is not None}, {},
                                 "a reader read a size line the C2SP rule refuses")

    def test_a_refused_size_is_never_a_pass_of_the_aggregate(self) -> None:
        """The surface of C700R2-L2-04: TREE_CONTEXT_AUTHENTICITY may never pass on a note the checkpoint verifier
        refuses, and neither may the aggregate."""
        for form in ("+7", " 7", "07", "٧"):
            with self.subTest(form=repr(form)):
                r = evaluate_public_transparency(_signierte_note(form), {"requireSignedCheckpoint": True},
                                                 log_vkey=_log_vkey(), expected_tree_size=7)
                self.assertEqual((r["statuses"]["TREE_CONTEXT_AUTHENTICITY"], r["PUBLIC_TRANSPARENCY"]),
                                 ("FAIL", "FAIL"))

    def test_CONTROL_the_valid_note_passes_where_the_refused_ones_fail(self) -> None:
        r = evaluate_public_transparency(_signierte_note("7"), {"requireSignedCheckpoint": True},
                                         log_vkey=_log_vkey(), expected_tree_size=7)
        self.assertEqual((r["statuses"]["CHECKPOINT_SIGNATURE"], r["statuses"]["TREE_CONTEXT_AUTHENTICITY"],
                          r["PUBLIC_TRANSPARENCY"]), ("PASS", "PASS", "PASS"))


class TheRuleIsOneFunction(unittest.TestCase):

    def test_the_rule_reads_each_form_as_the_readers_do(self) -> None:
        for form, erwartet in _FORMEN:
            with self.subTest(form=repr(form)):
                if erwartet is None:
                    with self.assertRaises(BundleFormatError):
                        cp._baumgroesse_der_note(form)
                else:
                    self.assertEqual(cp._baumgroesse_der_note(form), erwartet)

    def test_the_signer_refuses_what_the_rule_refuses_at_the_bound(self) -> None:
        self.assertIsInstance(cp.checkpoint_note(_ORIGIN, 2 ** 64 - 1, b"\x33" * 32), str)
        with self.assertRaises(BundleFormatError):
            cp.checkpoint_note(_ORIGIN, 2 ** 64, b"\x33" * 32)

    def test_no_reader_of_the_package_parses_the_size_line_itself(self) -> None:
        """The class, not the instance: every `int()` over a name or a subscript that holds a uint64 line, the size
        line of a note or the index line of a tlog-proof, stands in `_uint64_decimal`. The Sigstore adapter reads the
        checkpoint of a Rekor entry by a rule of its own, which refuses at least what this one refuses (see the test
        below); it is named here, not skipped. The scan knows the names below and no others (CLOUD-Z01, P3)."""
        eigene_regel = {("adapters/sigstore_bundle.py", "size_text")}
        funde = []
        for datei in sorted((REPO / "src" / "proofbundle").rglob("*.py")):
            rel = datei.relative_to(REPO / "src" / "proofbundle").as_posix()
            baum = ast.parse(datei.read_text(encoding="utf-8"))
            for fn in ast.walk(baum):
                if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or fn.name == "_uint64_decimal":
                    continue
                for knoten in ast.walk(fn):
                    if not (isinstance(knoten, ast.Call) and isinstance(knoten.func, ast.Name)
                            and knoten.func.id == "int" and knoten.args):
                        continue
                    arg = ast.unparse(knoten.args[0])
                    if (arg in ("size_s", "size_text", "lines[1]", "note_text[1]", "index_s")
                            and (rel, arg) not in eigene_regel):
                        funde.append(f"{rel}:{knoten.lineno} int({arg}) in {fn.name}")
        self.assertEqual(funde, [])

    def test_the_index_of_a_tlog_proof_is_read_by_the_same_rule(self) -> None:
        """CLOUD-Z01-B3: every form gives the parser of a tlog-proof the answer the size line gives the note readers."""
        note = cp.sign_checkpoint("log.example/one", 1, b"\x33" * 32, _LOG, "log.example")
        for form, erwartet in _FORMEN:
            with self.subTest(form=repr(form)):
                beweis = f"{tlogproof.MAGIC}\nindex {form}\n{base64.b64encode(b'x' * 32).decode()}\n\n{note}"
                if erwartet is None:
                    with self.assertRaises(BundleFormatError):
                        tlogproof.parse_tlog_proof(beweis)
                else:
                    self.assertEqual(tlogproof.parse_tlog_proof(beweis)["index"], erwartet)

    def test_the_writer_of_a_tlog_proof_refuses_what_its_parser_refuses_at_the_bound(self) -> None:
        note = cp.sign_checkpoint("log.example/one", 1, b"\x33" * 32, _LOG, "log.example")
        geschrieben = tlogproof.format_tlog_proof(2 ** 64 - 1, [b"x" * 32], note)
        self.assertEqual(tlogproof.parse_tlog_proof(geschrieben)["index"], 2 ** 64 - 1)
        with self.assertRaises(BundleFormatError):
            tlogproof.format_tlog_proof(2 ** 64, [b"x" * 32], note)

    def test_the_sigstore_adapter_refuses_at_least_what_the_rule_refuses(self) -> None:
        from proofbundle.adapters import sigstore_bundle as sb
        for form, erwartet in _FORMEN:
            if erwartet is None:
                with self.subTest(form=repr(form)):
                    self.assertIsNone(sb._DECIMAL.match(form))


def _note_mit_rumpf(rumpf: str) -> str:
    """A note with this body, signed by the log key over exactly these bytes."""
    kid = cp.key_id("log.example", _LOG.public_key().public_bytes_raw())
    return rumpf + "\n" + f"{cp.EM_DASH} log.example {base64.b64encode(kid + _LOG.sign(rumpf.encode())).decode()}\n"


def _urteil(rumpf: str) -> tuple:
    r = evaluate_public_transparency(_note_mit_rumpf(rumpf), {"requireSignedCheckpoint": True}, log_vkey=_log_vkey(),
                                     expected_tree_size=7)
    return r["tree_size"], r["statuses"]["TREE_CONTEXT_AUTHENTICITY"], r["PUBLIC_TRANSPARENCY"]


class TheBodyIsReadByTheCheckedFraming(unittest.TestCase):
    """CLOUD-Z01-B2: `evaluate_public_transparency` reads the body of a note by `_note_body_and_sigs`, the framing the
    checkpoint module checks. Under the old framing (mutant M16) each body below gave tree size 7 and
    TREE_CONTEXT_AUTHENTICITY PASS, although the checkpoint module refuses it."""

    def test_CONTROL_a_valid_note_passes(self) -> None:
        self.assertEqual(_urteil(f"{_ORIGIN}\n7\n{_WURZEL}\n"), (7, "PASS", "PASS"))

    def test_a_body_the_checkpoint_module_refuses_gives_no_tree_context(self) -> None:
        for name, rumpf in (("root not base64", f"{_ORIGIN}\n7\n!!!!\n"),
                            ("root unpadded", f"{_ORIGIN}\n7\n{_WURZEL.rstrip('=')}\n"),
                            ("origin with a leading space", f" {_ORIGIN}\n7\n{_WURZEL}\n")):
            with self.subTest(name):
                self.assertEqual(_urteil(rumpf), (None, "FAIL", "FAIL"))


if __name__ == "__main__":
    unittest.main()
