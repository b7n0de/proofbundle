"""`pb_verify_rs verify-bundle` gives every form of a bundle the exit `proofbundle verify` gives it.

THE FINDING (deep gate D for 7.0.0, C700R3-L6-05, P1 from all three jurors, measured at 2023dcba). Python's
`bundle._verify_bundle` refuses an unknown field at the top level, in `signature`, in `merkle` and in `sd_jwt_vc`
(SPEC.md section 3: the schema is `additionalProperties: false`, "Such a rejection is malformed (exit 2)"), and an
`anchors` that is no list, an entry that is no object or a `target` other than `receipt` or `preRegistration`.
The Rust second verifier read only the fields it names and answered exit 0 for each of those bundles whose
signature and inclusion held. CROSS_IMPLEMENTATION_REPORT.md promises the same exit code (0/1/2) for
`verify-bundle` as the Python CLI.

THE GENERATOR, NOT A LIST OF POINTS. The cases are made from what Python itself allows: for every object level
an unknown field next to the allowed ones (`bundle._TOP_KEYS`, `_SIG_KEYS`, `_MERKLE_KEYS`, `_SD_KEYS`), a near
miss of each allowed name (one letter in upper case), and the forms of `anchors`, each with the signature as it is
and with one that does not verify, because Python refuses a form wherever it meets it, after a failed signature
too. A field Python allows from tomorrow on brings its near miss with it. The oracle is Python's own exit on the
same file, never a number written here; a sanity floor checks that the structural forms are exit 2 in Python, so
an oracle that answered 0 for everything could not make this pass. The counter-direction (forms Python accepts)
must keep their verdict on both sides.
"""
from __future__ import annotations

import base64
import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[1]
for _p in (str(REPO / "src"), str(REPO / "tests")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from _pb_verify_rs import binary_or_skip  # noqa: E402
from proofbundle import bundle as _bundle  # noqa: E402

BEISPIEL = REPO / "examples" / "example_bundle.json"


def _python_exit(pfad: pathlib.Path) -> int:
    from proofbundle.cli import main
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return main(["verify", str(pfad)])


def _falsche_signatur(b: dict) -> None:
    s = bytearray(base64.b64decode(b["signature"]["sig_b64"]))
    s[0] ^= 1
    b["signature"]["sig_b64"] = base64.b64encode(bytes(s)).decode()


def _beinahe(name: str) -> str:
    """A near miss of an allowed field name: its first letter in upper case (`Schema`, `Alg`)."""
    return name[:1].upper() + name[1:]


def _sd_block(b: dict) -> None:
    """An `sd_jwt_vc` block whose field set is the allowed one; its content is never judged before its fields."""
    b["sd_jwt_vc"] = {"compact": "x", "issuer_public_key_b64": ""}


def _faelle() -> "dict[str, tuple]":
    """(change, Python must refuse it) per case name. A change is a function of the bundle dict."""
    ebenen = (("bundle", _bundle._TOP_KEYS, None), ("signature", _bundle._SIG_KEYS, None),
              ("merkle", _bundle._MERKLE_KEYS, None), ("sd_jwt_vc", _bundle._SD_KEYS, _sd_block))
    faelle: dict = {}
    for ebene, erlaubt, vorher in ebenen:
        fremde = ["x"] + [_beinahe(n) for n in sorted(erlaubt) if _beinahe(n) not in erlaubt]

        def setze(b, name, ebene=ebene, vorher=vorher):
            if vorher is not None:
                vorher(b)
            (b if ebene == "bundle" else b[ebene])[name] = 1
        for name in fremde:
            faelle[f"{ebene}: unknown field {name!r}"] = (lambda b, name=name, setze=setze: setze(b, name), True)
    anker_falsch = {"no list": 5, "a text": "receipt", "an object": {}, "an entry that is no object": [5],
                    "an entry that is a list": [[]], "the target statement": [{"target": "statement"}],
                    "no target": [{}], "a target of null": [{"target": None}], "an empty target": [{"target": ""}],
                    "a target that is a list": [{"target": ["receipt"]}], "a target in upper case": [{"target": "Receipt"}],
                    "a second entry with another target": [{"target": "receipt"}, {"target": "other"}]}
    for name, wert in anker_falsch.items():
        faelle[f"anchors: {name}"] = (lambda b, wert=wert: b.__setitem__("anchors", wert), True)
    anker_gut = {"null": None, "an empty list": [], "the receipt": [{"target": "receipt", "type": "t"}],
                 "the preregistration": [{"target": "preRegistration"}]}
    for name, wert in anker_gut.items():
        faelle[f"anchors, accepted: {name}"] = (lambda b, wert=wert: b.__setitem__("anchors", wert), False)
    faelle["sd_jwt_vc, accepted: null"] = (lambda b: b.__setitem__("sd_jwt_vc", None), False)
    return faelle


class RustGivesTheExitPythonGives(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.basis = json.loads(BEISPIEL.read_text(encoding="utf-8"))
        cls.dateien: dict = {}
        for name, (aendern, verweigert) in _faelle().items():
            for falsch in (False, True):
                b = json.loads(json.dumps(cls.basis))
                aendern(b)
                if falsch:
                    _falsche_signatur(b)
                pfad = pathlib.Path(cls.tmp.name) / f"{len(cls.dateien)}.json"
                pfad.write_text(json.dumps(b), encoding="utf-8")
                cls.dateien[(name, falsch)] = (pfad, verweigert)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_CONTROL_the_oracle_refuses_what_it_must_and_keeps_the_rest(self):
        """Python's exit is the oracle, so it is held first: every structural form is exit 2 with either signature;
        every accepted form is 0 with the signature as it is and 1 with a wrong one."""
        for (name, falsch), (pfad, verweigert) in self.dateien.items():
            with self.subTest(case=name, wrong_signature=falsch):
                erwartet = 2 if verweigert else (1 if falsch else 0)
                self.assertEqual(_python_exit(pfad), erwartet)

    def test_CONTROL_the_generator_covers_every_level_and_the_anchors(self):
        namen = {name for name, _ in self.dateien}
        for ebene in ("bundle", "signature", "merkle", "sd_jwt_vc"):
            self.assertTrue(any(n.startswith(f"{ebene}: unknown field") for n in namen), ebene)
        self.assertGreaterEqual(sum(n.startswith("anchors: ") for n in namen), 10)
        self.assertGreaterEqual(len(self.dateien), 60)

    def test_rust_gives_python_s_exit_for_every_case(self):
        binary = binary_or_skip()
        abweichend = []
        for (name, falsch), (pfad, _verweigert) in self.dateien.items():
            python = _python_exit(pfad)
            p = subprocess.run([str(binary), "verify-bundle", str(pfad)], capture_output=True, text=True,
                               timeout=120)
            if p.returncode != python:
                abweichend.append(f"{name} (wrong signature: {falsch}): python={python} rust={p.returncode} "
                                  f"{p.stdout.strip()[:120]}")
        print(f"\nVERIFY-BUNDLE FORMS: {len(self.dateien)} files; exits that differ ({len(abweichend)}): {abweichend}")
        self.assertEqual(abweichend, [], f"{len(abweichend)} files get two exits")


if __name__ == "__main__":
    unittest.main()
