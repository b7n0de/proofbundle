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
from proofbundle import intoto  # noqa: E402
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


class _Zaehler:
    """A signer that counts its calls: a refusal must come before anything is signed (Codex reading, round 5, P1: a
    producer that signed first and raised afterwards would have passed a test that only expects the error)."""

    def __init__(self) -> None:
        self.aufrufe = 0

    def sign(self, nachricht: bytes) -> bytes:
        self.aufrufe += 1
        return _SK.sign(nachricht)

    def public_key(self):
        return _SK.public_key()


def _signiert(payload_type: str, keyid: str, signer=None) -> dict:
    return dsse.sign_envelope(b'{"a":1}', signer if signer is not None else _SK, payload_type=payload_type, keyid=keyid)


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
        zaehler = _Zaehler()
        with self.assertRaises(BundleFormatError) as fall:
            _signiert("application/x" + "\x01" * 999_980, "\x01" * 1_000_000, zaehler)
        self.assertIn("input_bytes", str(fall.exception))
        self.assertEqual(zaehler.aufrufe, 0, "nothing is signed")

    def test_the_envelope_of_the_witness_is_not_signed(self) -> None:
        """CLOUD-Z01-B1, second case: half the budget in the shortest text, past it in the text the package writes."""
        typ, kid = "application/x-" + "é" * 999_000, "é" * 999_000
        probe = {"payload": base64.b64encode(b'{"a":1}').decode(), "payloadType": typ,
                 "signatures": [{"keyid": kid, "sig": base64.b64encode(bytes(64)).decode()}]}
        self.assertLess(len(_kuerzeste(probe)), _GRENZE // 2 + 100_000, "CONTROL: about half the budget, shortest")
        zaehler = _Zaehler()
        with self.assertRaises(BundleFormatError) as fall:
            _signiert(typ, kid, zaehler)
        self.assertIn("input_bytes", str(fall.exception))
        self.assertEqual(zaehler.aufrufe, 0, "nothing is signed")

    def test_at_the_bound_every_writer_is_read_and_one_byte_over_it_nothing_is_signed(self) -> None:
        for name, zeichen, breite in _KLASSEN:
            with self.subTest(name):
                typ = _typ(zeichen, breite)
                zaehler = _Zaehler()
                an_der_grenze = _signiert(typ, _keyid_fuer(_GRENZE, typ, zeichen, breite), zaehler)
                self.assertEqual(zaehler.aufrufe, 1, "CONTROL: the envelope at the bound is signed")
                texte = _jede_schreibweise(an_der_grenze)
                self.assertEqual(len(texte["written"]), _GRENZE, "CONTROL: the written text sits exactly at the bound")
                for schreiber, text in texte.items():
                    self.assertLessEqual(len(text), _GRENZE, schreiber)
                    self.assertIs(dsse.verify_envelope(loads_strict(text.decode("utf-8")), _PUB), True, schreiber)
                with self.assertRaises(BundleFormatError):
                    _signiert(typ, _keyid_fuer(_GRENZE + 1, typ, zeichen, breite), zaehler)
                self.assertEqual(zaehler.aufrufe, 1, "one byte over the bound nothing is signed")

    def test_a_lone_surrogate_is_counted_as_it_is_written(self) -> None:
        """Codex reading of this fix, round 1: the readings take a keyid with a lone surrogate as an ordinary character
        (`dsse._messkopie`), while the written text holds it as a six-byte escape. An envelope whose keyid holds such
        characters and whose written text sits at the bound is signed; one byte over it nothing is signed. Such an
        envelope is malformed for its readers anyway; the bound holds for what is signed all the same."""
        typ = _typ("\x01", 6)
        zaehler = _Zaehler()
        an_der_grenze = _signiert(typ, _keyid_fuer(_GRENZE, typ, "\ud800", 6), zaehler)
        self.assertEqual(zaehler.aufrufe, 1, "CONTROL: the envelope at the bound is signed")
        self.assertEqual(len(dsse._written_text(an_der_grenze)), _GRENZE)
        with self.assertRaises(BundleFormatError):
            _signiert(typ, _keyid_fuer(_GRENZE + 1, typ, "\ud800", 6), zaehler)
        self.assertEqual(zaehler.aufrufe, 1, "one byte over the bound nothing is signed")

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


def _aufgerufen(call) -> str:
    f = call.func
    return f.attr if hasattr(f, "attr") else getattr(f, "id", "")


def _ruft_und_gibt_zurueck(fn, namen: set) -> bool:
    """Whether the function calls a producer in ``namen`` anywhere in its body and returns a value. An over-approximation
    on purpose: Codex reading, rounds 3 and 4 (P1 each), found a producer that forwarded the envelope through a local
    name, then through a tuple it unpacked; a scan that follows the data inside a function finds the next form each
    round. This rule follows no data: whatever a function does with the envelope, if it calls a producer and returns
    something, it counts. Measured on the library sources of d91f118c: this rule and the scan of rounds 3 and 4 give the
    same 13 producers, and no CLI function beyond the five calls one."""
    import ast
    ruft = any(isinstance(c, ast.Call) and _aufgerufen(c) in namen for c in ast.walk(fn))
    return ruft and any(isinstance(r, ast.Return) and r.value is not None
                        and not (isinstance(r.value, ast.Constant) and r.value.value is None) for r in ast.walk(fn))


def _erzeuger_von_umschlaegen(zusatz: tuple = ()) -> set:
    """The functions of the package that return a signed DSSE envelope, `sign_envelope` itself included: the primitive,
    every public function that runs the shared preflight of the signed bytes (`_read_entries_as_the_verifier_reads`,
    `sign_trust_pack` among them), and every library function that calls one of these and returns a value, to the
    fixpoint (`_ruft_und_gibt_zurueck`). The CLI is the consumer and is not read here. Derived from the source, so a new
    producer is in the set without an edit here; ``zusatz`` adds sources for the planted cases. Codex reading, round 2
    (P1): the first form left `sign_envelope` out, so a command that signed directly was not held.

    THE LIMIT, named: a producer is found by a call BY NAME (a plain name or an attribute). A call through `getattr`, a
    stored function object or a callback is not followed; such a CLI command would be found by none of these scans."""
    import ast
    quellen = [f.read_text(encoding="utf-8") for f in sorted((REPO / "src" / "proofbundle").rglob("*.py"))
               if f.name != "cli.py"]
    baeume = [ast.parse(q) for q in [*quellen, *zusatz]]
    namen = {"sign_envelope"}
    for baum in baeume:
        for fn in ast.walk(baum):
            if (isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and not fn.name.startswith("_")
                    and any(isinstance(c, ast.Call) and _aufgerufen(c) == "_read_entries_as_the_verifier_reads"
                            for c in ast.walk(fn))):
                namen.add(fn.name)
    geaendert = True
    while geaendert:
        geaendert = False
        for baum in baeume:
            for fn in ast.walk(baum):
                if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or fn.name in namen:
                    continue
                if _ruft_und_gibt_zurueck(fn, namen):
                    namen.add(fn.name)
                    geaendert = True
    return namen


def _cli_funktionen_mit_umschlag(quelle: str, erzeuger: set) -> dict:
    """{function: (calls `_write_envelope`, calls `json.dump` or `json.dumps`)} for every function of the CLI source that
    calls a producer of a signed envelope."""
    import ast
    aus = {}
    for fn in ast.walk(ast.parse(quelle)):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        rufe = {_aufgerufen(c) for c in ast.walk(fn) if isinstance(c, ast.Call)}
        if rufe & erzeuger:
            aus[fn.name] = ("_write_envelope" in rufe, bool(rufe & {"dump", "dumps"}))
    return aus


#: The five commands that sign an envelope, with the arguments that make each write one. `<receipt>`, `<key>` and the
#: predicates are filled in by the test.
_BEFEHLE = {
    "_cmd_intoto": ["intoto", "<receipt>", "--key", "<key>"],
    "_cmd_svr": ["svr", "<receipt>", "--key", "<key>"],
    "_cmd_decision_emit": ["decision", "emit", "<decision>", "--key", "<key>"],
    "_cmd_outcome_emit": ["outcome", "emit", "<outcome>", "--key", "<key>"],
    "_cmd_relation_statement_emit": ["relation-statement", "emit", "<relation>", "--key", "<key>"],
}


#: Every other leaf subcommand of the CLI, with why it writes no DSSE envelope. Classified on 2026-12-03 from its name,
#: its help text and the reach of its function in cli.py (no producer of a signed envelope is called by name, which
#: `test_no_command_named_here_reaches_a_producer` measures), not from a full reading of each body. A new subcommand is in
#: neither list, and the test fails until someone classifies it.
_KEIN_UMSCHLAG = {
    "verify": "verifies a receipt bundle",
    "emit": "writes a receipt bundle from emit_bundle",
    "emit-eval": "writes an eval-claim bundle, or the bytes of a signed evaluation receipt",
    "show-eval": "shows a decoded eval claim",
    "verify-proof": "verifies a tlog-proof",
    "hf-token": "packs a receipt bundle into a token",
    "audit-challenge": "derives the sample challenge of an audit",
    "verify-opening": "verifies a sample opening",
    "verify-enclave": "verifies an enclave attestation",
    "verify-trace": "verifies a trace under trusted public keys",
    "verify-sigstore": "verifies a Sigstore bundle",
    "demo": "runs the demonstration",
    "policy explain": "explains a policy",
    "policy lint": "lints a policy",
    "policy list-profiles": "lists the policy profiles",
    "policy instantiate": "instantiates a policy profile",
    "prereg": "works with a preregistration",
    "evalcard": "renders an eval card",
    "decision init": "writes a template predicate",
    "decision verify": "verifies a decision receipt",
    "decision inspect": "shows a decision receipt",
    "outcome init": "writes a template predicate",
    "outcome verify": "verifies an outcome receipt",
    "outcome inspect": "shows an outcome receipt",
    "relation-statement init": "writes a template predicate",
    "relation-statement verify": "verifies a relation statement",
    "relation-statement inspect": "shows a relation statement",
    "scitt match": "matches SCITT receipts",
    "anchor upgrade": "writes an evidence pack, which is not signed",
    "anchor verify-pack": "verifies an evidence pack",
    "anchor inspect": "shows an anchor proof",
}


def _blaetter(parser) -> dict:
    """{'sub command': name of the function it dispatches to} for every leaf subcommand of the parser."""
    import argparse
    aus: dict = {}

    def gehe(p, pfad: tuple) -> None:
        unter = [a for a in p._actions if isinstance(a, argparse._SubParsersAction)]
        if not unter and pfad:
            aus[" ".join(pfad)] = getattr(p.get_default("func"), "__name__", None)
        for a in unter:
            for name, u in a.choices.items():
                gehe(u, pfad + (name,))

    gehe(parser, ())
    return aus


def _pfad(argv: list) -> str:
    return " ".join(a for a in argv if not a.startswith(("<", "-")))


def _unklassifiziert(blaetter: dict) -> set:
    return set(blaetter) - {_pfad(argv) for argv in _BEFEHLE.values()} - set(_KEIN_UMSCHLAG)


def _erreichte_aufrufe(quelle: str, funktion: str) -> set:
    """The names every function of the source reached from ``funktion`` calls by name, through the functions of the
    same source, to the fixpoint."""
    import ast
    funktionen = {f.name: f for f in ast.walk(ast.parse(quelle)) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))}
    gesehen: set = set()
    offen = [funktion]
    rufe: set = set()
    while offen:
        name = offen.pop()
        if name in gesehen or name not in funktionen:
            continue
        gesehen.add(name)
        hier = {_aufgerufen(c) for c in ast.walk(funktionen[name]) if isinstance(c, ast.Call)}
        rufe |= hier
        offen.extend(hier & set(funktionen))
    return rufe


def _cli(*argv) -> int:
    import contextlib
    import io
    from proofbundle.cli import main
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return main([str(a) for a in argv])


class TheCliWritesTheMeasuredBytes(unittest.TestCase):
    """The class, not the instance: the bound holds only while the CLI writes the text that was measured. The five
    commands that sign an envelope each had their own `json.dump`; they go through `_write_envelope` now.

    Codex reading of this fix, round 1 (P1): the first form of this test called the shared writer directly, so a command
    that no longer wrote, or wrote by another name, left it green. Each command now runs and its file is compared byte
    for byte, and every CLI function that obtains an envelope from a producer is held to the one writer."""

    def test_each_command_that_signs_an_envelope_writes_the_measured_bytes(self) -> None:
        """Codex reading, rounds 2 and 3 (P1 each): the oracle hung on the code under test. The file was compared with a
        new serialization of its own content, then with the recorded envelope, a mutable object the writer received,
        through the writer's own function. The oracle is independent now: the expected envelope is what the library
        producer signs for the same input under the same key (Ed25519 signs deterministically, which the test checks),
        and the expected bytes are the format the CLI wrote before this change, spelled out here. The envelope
        `sign_envelope` returns during the command is copied at the moment it returns and must equal the expected one,
        signed exactly once."""
        import copy
        from unittest import mock

        from proofbundle.bundle import load_bundle, recompute_merkle_root_b64
        from proofbundle.decision import emit_decision_receipt
        from proofbundle.evalclaim import build_eval_claim, decode_eval_claim, emit_eval_receipt, issuer_fingerprint
        from proofbundle.intoto import export_eval_result_dsse, export_svr_dsse
        from proofbundle.outcome import emit_outcome_receipt
        from proofbundle.relation_statement import emit_relation_statement
        echt = dsse.sign_envelope
        signiert: list = []

        def aufzeichnen(*args, **kwargs):
            umschlag = echt(*args, **kwargs)
            signiert.append(copy.deepcopy(umschlag))
            return umschlag

        def im_format_der_cli(umschlag: dict) -> bytes:
            return (json.dumps(umschlag, indent=2) + "\n").encode("ascii")

        def praedikat(pfad: Path) -> dict:
            return loads_strict(pfad.read_text(encoding="utf-8"))

        def eval_export(pfad: Path) -> dict:
            bundle = load_bundle(str(pfad))
            return export_eval_result_dsse(decode_eval_claim(bundle), _SK, subject_profile="receipt", subject_name=None,
                                           subject_sha256=None,
                                           root_b64=recompute_merkle_root_b64(bundle).get("stated_b64"))

        erwartet = {
            "_cmd_intoto": lambda f: eval_export(f["<receipt>"]),
            "_cmd_svr": lambda f: export_svr_dsse(load_bundle(str(f["<receipt>"])), _SK, policy=None),
            "_cmd_decision_emit": lambda f: emit_decision_receipt(praedikat(f["<decision>"]), _SK, strict=True),
            "_cmd_outcome_emit": lambda f: emit_outcome_receipt(praedikat(f["<outcome>"]), _SK, strict=True),
            "_cmd_relation_statement_emit": lambda f: emit_relation_statement(praedikat(f["<relation>"]), _SK),
        }
        self.assertEqual(set(erwartet), set(_BEFEHLE))
        with tempfile.TemporaryDirectory() as d:
            ort = Path(d)
            claim, _ = build_eval_claim(suite="s", suite_version="1", metric="m", comparator=">=", threshold="0.5",
                                        score="0.9", n=10, model_id="x", dataset_id="y",
                                        issuer=issuer_fingerprint(_SK), timestamp="2026-07-05T12:00:00Z",
                                        model_salt=b"\x11" * 16, dataset_salt=b"\x11" * 16)
            felder = {"<receipt>": ort / "receipt.json", "<key>": ort / "key.bin"}
            felder["<receipt>"].write_text(json.dumps(emit_eval_receipt(claim, _SK)), encoding="utf-8")
            felder["<key>"].write_bytes(bytes(range(32)))
            for art, befehl in (("<decision>", "decision"), ("<outcome>", "outcome"), ("<relation>", "relation-statement")):
                felder[art] = ort / f"{befehl}.json"
                self.assertEqual(_cli(befehl, "init", "--out", felder[art]), 0, f"CONTROL: {befehl} init")
            # DIE UHR STEHT (CI von Hand an 76bc0511, Lauf 47747027549, crypto-floor 1 von 5): `svr` schreibt `timeCreated` von
            # der Uhr (`intoto._now_rfc3339z`), und das Orakel bildete seine Erwartung in einer anderen Sekunde als der Befehl:
            # gemessen 3:57Z gegen 3:58Z im Rumpf. Beide lesen jetzt dieselbe stehende Zeit; jeder andere Unterschied bleibt rot.
            with mock.patch.object(intoto, "_now_rfc3339z", return_value="2026-07-05T12:00:00Z"):
                for name, argv in _BEFEHLE.items():
                    with self.subTest(name):
                        soll = erwartet[name](felder)
                        self.assertEqual(soll, erwartet[name](felder), "CONTROL: the producer signs deterministically")
                        ziel = ort / f"{name}.json"
                        signiert.clear()
                        with mock.patch.object(dsse, "sign_envelope", aufzeichnen):
                            rc = _cli(*[felder.get(a, a) for a in argv], "--out", ziel)
                        self.assertEqual(rc, 0, "the command wrote")
                        self.assertEqual(signiert, [soll], "the command signed exactly the envelope of its input, once")
                        geschrieben = ziel.read_bytes()
                        self.assertEqual(geschrieben, im_format_der_cli(soll))
                        self.assertIs(dsse.verify_envelope(loads_strict(geschrieben.decode("ascii")), _PUB), True)

    def test_every_cli_function_that_obtains_an_envelope_writes_it_through_the_one_writer(self) -> None:
        quelle = (REPO / "src" / "proofbundle" / "cli.py").read_text(encoding="utf-8")
        funktionen = _cli_funktionen_mit_umschlag(quelle, _erzeuger_von_umschlaegen())
        self.assertEqual(set(funktionen), set(_BEFEHLE), "a command that signs an envelope is missing from the run above")
        self.assertEqual({n: v for n, v in funktionen.items() if v != (True, False)}, {})

    def test_every_leaf_subcommand_is_run_above_or_named_as_writing_no_envelope(self) -> None:
        """Codex reading, rounds 5 and 6 (P1 each): the producer scan has a named limit, and a second safeguard that
        keyed on the option names --key and --new-key missed a key under another name. The CLI surface is finite, so it
        is enumerated: every leaf subcommand is one of the five run against the byte oracle above, or is named in
        `_KEIN_UMSCHLAG`. A new subcommand fails here, whatever its options are called and however it obtains an
        envelope."""
        from proofbundle.cli import build_parser
        blaetter = _blaetter(build_parser())
        self.assertEqual(_unklassifiziert(blaetter), set(), "a subcommand nobody has classified")
        self.assertEqual(set(_KEIN_UMSCHLAG) - set(blaetter), set(), "a classified subcommand that no longer exists")
        for befehl, argv in _BEFEHLE.items():
            self.assertEqual(blaetter[_pfad(argv)], befehl)

    def test_no_command_named_here_reaches_a_producer(self) -> None:
        """The mechanical support of `_KEIN_UMSCHLAG`: no function such a command dispatches to reaches a producer of a
        signed envelope by name, through the functions of cli.py; each of the five does."""
        from proofbundle.cli import build_parser
        quelle = (REPO / "src" / "proofbundle" / "cli.py").read_text(encoding="utf-8")
        erzeuger = _erzeuger_von_umschlaegen()
        blaetter = _blaetter(build_parser())
        reicht = {befehl: sorted(_erreichte_aufrufe(quelle, blaetter[befehl]) & erzeuger) for befehl in _KEIN_UMSCHLAG}
        self.assertEqual({b: r for b, r in reicht.items() if r}, {})
        for befehl, argv in _BEFEHLE.items():
            self.assertTrue(_erreichte_aufrufe(quelle, befehl) & erzeuger, befehl)

    def test_meta_a_planted_subcommand_is_unclassified(self) -> None:
        """A planted subcommand that takes its key as a positional argument under another name is unclassified."""
        import argparse
        parser = argparse.ArgumentParser()
        unter = parser.add_subparsers().add_parser("sign-anew")
        unter.add_argument("seed_file")
        unter.set_defaults(func=_cli)
        self.assertEqual(_unklassifiziert(_blaetter(parser)), {"sign-anew"})

    def test_no_other_writer_of_an_envelope_stands_in_the_cli(self) -> None:
        quelle = (REPO / "src" / "proofbundle" / "cli.py").read_text(encoding="utf-8")
        self.assertEqual(_eigene_schreiber(quelle), [])

    def test_meta_the_scans_catch_a_planted_writer(self) -> None:
        gepflanzt = ("def f(env, envelope, handle):\n    json.dump(env, handle, indent=2)\n"
                     "    handle.write(json.dumps(envelope))\n")
        self.assertEqual(_eigene_schreiber(gepflanzt), ["2 json.dump(env)", "3 json.dumps(envelope)"])
        cli = ("def eigener(a, out):\n    x = emit_decision_receipt(a, s)\n    json.dump(x, out)\n"
               "def ohne(a):\n    x = emit_outcome_receipt(a, s)\n"
               "def gut(a, out):\n    x = export_svr_dsse(a, s)\n    _write_envelope(out, x)\n"
               "def direkt(b, out):\n    beleg = _dsse.sign_envelope(b, s, payload_type='t')\n    json.dump(beleg, out)\n"
               "def paket(p, out):\n    beleg = sign_trust_pack(p, [s])\n    out.write(json.dumps(beleg))\n")
        self.assertEqual(_cli_funktionen_mit_umschlag(cli, _erzeuger_von_umschlaegen()),
                         {"eigener": (False, True), "ohne": (False, False), "gut": (True, False),
                          "direkt": (False, True), "paket": (False, True)})
        # Codex rounds 3 and 4 (P1): producers that forward the envelope through local names, through a tuple they
        # unpack, and through a container; a command that writes what one of them returned on its own is caught
        weiter = ("def weiterreichen(b, s):\n    umschlag = sign_envelope(b, s, payload_type='t')\n"
                  "    ergebnis: dict = umschlag\n    return ergebnis\n"
                  "def auspacken(b, s):\n    (umschlag,) = (sign_envelope(b, s, payload_type='t'),)\n"
                  "    zweiter, = (umschlag,)\n    return zweiter\n"
                  "def im_behaelter(b, s):\n    kiste = {'u': emit_decision_receipt(b, s)}\n    return kiste['u']\n"
                  "def nur_pruefen(b, s):\n    sign_envelope(b, s, payload_type='t')\n    return None\n")
        erzeuger = _erzeuger_von_umschlaegen((weiter,))
        self.assertLessEqual({"weiterreichen", "auspacken", "im_behaelter"}, erzeuger)
        self.assertNotIn("nur_pruefen", erzeuger, "CONTROL: a function that returns nothing is no producer")
        self.assertNotIn("weiterreichen", _erzeuger_von_umschlaegen())
        # THE NAMED LIMIT, held: a producer reached by a call that is not by name is not followed
        grenze = "def ueber_getattr(b, s):\n    f = getattr(_dsse, 'sign_envelope')\n    return f(b, s, payload_type='t')\n"
        self.assertNotIn("ueber_getattr", _erzeuger_von_umschlaegen((grenze,)), "the limit the docstring names")
        neu = ("def neu(b, out):\n    beleg = weiterreichen(b, s)\n    json.dump(beleg, out)\n"
               "def neu2(b, out):\n    (x, y) = (auspacken(b, s), 1)\n    out.write(json.dumps(x))\n")
        self.assertEqual(_cli_funktionen_mit_umschlag(neu, erzeuger), {"neu": (False, True), "neu2": (False, True)})


if __name__ == "__main__":
    unittest.main()
