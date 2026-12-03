"""A DSSE envelope this package signs fits the bytes its readers take, in the text this package writes.

Deep gate D for 7.0.0, C700R2-L1-07 (P2, measured at 2023dcba and again at 72207f43): `dsse.sign_envelope` checked its
envelope by characters and structure, while `loads_strict` and `pb_verify_rs verify-dsse` refuse an envelope whose
written text is over `input_bytes`. RFC 8259 forces an escape for every control character (U+0001 is written as six
bytes), so `sign_envelope` signed an envelope with a payload type and a keyid of a million U+0001 each, whose JSON
form takes 12,000,069 bytes, and both readers refused it. The refusal text of the producer promises that nothing over
the budget of `verify_envelope` is signed.

Witness of the P2 fixes, CLOUD-Z01-B1 (P3, measured at 0eed4843 and e0144ce6): the first fix bounded the SHORTEST text
a conforming writer can produce, while the CLI writes every envelope it signs indented and with every character outside
ASCII escaped. An envelope at the bound in its shortest text was signed and its CLI file of 8,388,651 bytes refused, and
a keyid and a payload type of 999,000 x U+00E9 each, about 4 MB in the shortest text, were signed and written by
`json.dumps` as 11,988,190 bytes.

THE PROPERTY. What `sign_envelope` signs, every writer of this package and Python's default writer hand to both readers:
the text the package writes (`dsse._written_text`, the one writer of the CLI), the default `json.dumps` and the shortest
text. At the bound of the written text the envelope is signed and read in each of them; one byte over it nothing is
signed. It is held for three classes of characters, because the writers differ by class: a control character (six
bytes in every writer), a character outside ASCII (two bytes in UTF-8, six as an escape) and one outside the Basic
Multilingual Plane (four bytes in UTF-8, twelve as two escapes).
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
for _p in (str(REPO / "src"), str(REPO / "tests")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from proofbundle import dsse  # noqa: E402
from proofbundle._strict_json import loads_strict  # noqa: E402
from proofbundle.budget import DEFAULT_BUDGET  # noqa: E402
from proofbundle.errors import BundleFormatError, ProofBundleError  # noqa: E402

_SK = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
_PUB = _SK.public_key().public_bytes_raw()
_GRENZE = DEFAULT_BUDGET.input_bytes

#: (name, the character, the bytes the written text gives it)
_KLASSEN = (
    ("control character U+0001", "\x01", 6),
    ("outside ASCII U+00E9", "é", 6),
    ("outside the BMP U+1F600", "\U0001F600", 12),
)


def _kuerzeste(envelope: dict) -> bytes:
    return json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _jede_schreibweise(envelope: dict) -> dict:
    """The text of every writer named in the module docstring, as bytes."""
    return {"written": dsse._written_text(envelope), "default json.dumps": json.dumps(envelope).encode("utf-8"),
            "shortest": _kuerzeste(envelope)}


def _signiert(payload_type: str, keyid: str) -> dict:
    return dsse.sign_envelope(b'{"a":1}', _SK, payload_type=payload_type, keyid=keyid)


def _typ(zeichen: str, breite: int) -> str:
    """A payload type of about 3.6 MB in the written text, made of the character."""
    return "application/x" + zeichen * (3_600_000 // breite)


def _keyid_fuer(laenge_in_bytes: int, payload_type: str, zeichen: str, breite: int) -> str:
    """A keyid of the character padded with ASCII, so that the written text of the whole envelope takes exactly
    ``laenge_in_bytes``."""
    grund = len(dsse._written_text({"payload": base64.b64encode(b'{"a":1}').decode(), "payloadType": payload_type,
                                    "signatures": [{"keyid": "", "sig": base64.b64encode(bytes(64)).decode()}]}))
    rest = laenge_in_bytes - grund
    anzahl = min(rest // breite, DEFAULT_BUDGET.string_len - breite)
    return zeichen * anzahl + "k" * (rest - breite * anzahl)


class TheWrittenEnvelopeFitsItsReaders(unittest.TestCase):

    def test_the_envelope_of_the_finding_is_not_signed(self) -> None:
        with self.assertRaises(BundleFormatError) as fall:
            _signiert("application/x" + "\x01" * 999_980, "\x01" * 1_000_000)
        self.assertIn("input_bytes", str(fall.exception))

    def test_the_envelope_of_the_witness_is_not_signed(self) -> None:
        """CLOUD-Z01-B1, second case: half the budget in the shortest text, past it in the text the package writes."""
        typ, kid = "application/x-" + "é" * 999_000, "é" * 999_000
        probe = {"payload": base64.b64encode(b'{"a":1}').decode(), "payloadType": typ,
                 "signatures": [{"keyid": kid, "sig": base64.b64encode(bytes(64)).decode()}]}
        self.assertLess(len(_kuerzeste(probe)), _GRENZE // 2 + 100_000, "CONTROL: about half the budget, shortest")
        with self.assertRaises(BundleFormatError) as fall:
            _signiert(typ, kid)
        self.assertIn("input_bytes", str(fall.exception))

    def test_at_the_bound_every_writer_is_read_and_one_byte_over_it_nothing_is_signed(self) -> None:
        for name, zeichen, breite in _KLASSEN:
            with self.subTest(name):
                typ = _typ(zeichen, breite)
                an_der_grenze = _signiert(typ, _keyid_fuer(_GRENZE, typ, zeichen, breite))
                texte = _jede_schreibweise(an_der_grenze)
                self.assertEqual(len(texte["written"]), _GRENZE, "CONTROL: the written text sits exactly at the bound")
                for schreiber, text in texte.items():
                    self.assertLessEqual(len(text), _GRENZE, schreiber)
                    self.assertIs(dsse.verify_envelope(loads_strict(text.decode("utf-8")), _PUB), True, schreiber)
                with self.assertRaises(BundleFormatError):
                    _signiert(typ, _keyid_fuer(_GRENZE + 1, typ, zeichen, breite))

    def test_what_is_signed_is_taken_by_both_readers_at_the_bound(self) -> None:
        """The Rust reader, where it is built: the written text at the bound is read, the hand-built one a byte over it
        is refused for `input_bytes`, as Python's reader refuses it."""
        from _pb_verify_rs import binary_or_skip
        binary = binary_or_skip()
        typ = _typ("\x01", 6)
        umschlag = _signiert(typ, _keyid_fuer(_GRENZE, typ, "\x01", 6))
        an_der_grenze = dsse._written_text(umschlag)
        umschlag["signatures"][0]["keyid"] += "k"
        darueber = dsse._written_text(umschlag)
        self.assertEqual(len(darueber), _GRENZE + 1)
        with self.assertRaises(ProofBundleError):
            loads_strict(darueber.decode("utf-8"))
        ergebnisse = []
        for daten in (an_der_grenze, darueber):
            fd = os.memfd_create("umschlag")
            try:
                os.write(fd, daten)
                lauf = subprocess.run([str(binary), "verify-dsse", f"/proc/self/fd/{fd}",
                                       base64.b64encode(_PUB).decode()], capture_output=True, pass_fds=(fd,),
                                      timeout=120, check=False)
            finally:
                os.close(fd)
            ergebnisse.append((lauf.returncode, b"input_bytes" in lauf.stdout + lauf.stderr))
        self.assertEqual(ergebnisse, [(0, False), (2, True)])

    def test_CONTROL_an_ordinary_envelope_is_signed_and_verifies(self) -> None:
        umschlag = _signiert("application/vnd.in-toto+json", "k")
        self.assertIs(dsse.verify_envelope(loads_strict(dsse._written_text(umschlag).decode("utf-8")), _PUB), True)


def _eigene_schreiber(quelle: str) -> list:
    """'line json.dump(name)' for every `json.dump` or `json.dumps` whose first argument is named like an envelope."""
    import ast
    funde = []
    for knoten in ast.walk(ast.parse(quelle)):
        if (isinstance(knoten, ast.Call) and isinstance(knoten.func, ast.Attribute)
                and knoten.func.attr in ("dump", "dumps") and knoten.args
                and isinstance(knoten.args[0], ast.Name) and knoten.args[0].id in ("env", "envelope")):
            funde.append(f"{knoten.lineno} json.{knoten.func.attr}({knoten.args[0].id})")
    return sorted(funde)


class TheCliWritesTheMeasuredBytes(unittest.TestCase):
    """The class, not the instance: the bound holds only while the CLI writes the text that was measured. The five
    commands that sign an envelope each had their own `json.dump`; they go through `_write_envelope` now, and no other
    `json.dump` of a value named like an envelope stands in the CLI."""

    def test_the_cli_writes_the_bytes_of_the_one_writer(self) -> None:
        from proofbundle import cli
        umschlag = _signiert("application/vnd.in-toto+json", "ék")
        with tempfile.TemporaryDirectory() as d:
            pfad = Path(d) / "env.json"
            cli._write_envelope(str(pfad), umschlag)
            self.assertEqual(pfad.read_bytes(), dsse._written_text(umschlag))

    def test_no_other_writer_of_an_envelope_stands_in_the_cli(self) -> None:
        quelle = (REPO / "src" / "proofbundle" / "cli.py").read_text(encoding="utf-8")
        self.assertEqual(_eigene_schreiber(quelle), [])

    def test_meta_the_scan_catches_a_planted_writer(self) -> None:
        gepflanzt = ("def f(env, envelope, handle):\n    json.dump(env, handle, indent=2)\n"
                     "    handle.write(json.dumps(envelope))\n")
        self.assertEqual(_eigene_schreiber(gepflanzt), ["2 json.dump(env)", "3 json.dumps(envelope)"])


if __name__ == "__main__":
    unittest.main()
