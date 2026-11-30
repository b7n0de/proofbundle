"""The proof harness formal/z381_pruefentscheidung is audited like the verifier it builds.

The harness carries the same dependency lines as tools/pb_verify_rs and a lock held to the same versions
(tests/lock_parity.rs), so the same RustSec advisories reach it: RUSTSEC-2023-0071 (rsa) and RUSTSEC-2026-0620
(curve25519-dalek, AVX-512 backend). Until this change no workflow audited its lock. decision-proof.yml now runs
scripts/rust_audit_premise.py on the harness right after its release build, and cargo-audit with
scripts/cargo_audit_gate.py next to its own .cargo/audit.toml as the job's last step.

These cases hold that wiring: the harness lists exactly the exceptions the verifier lists, each under the same
review date, in a file the gate accepts; the workflow runs the premise after the build and the audit last, with no
--ignore flag; and the harness's toolchain and lock pass the premise's own checks. Each structural rule is a
function over text, and a planted text that breaks it must fail, so no case here holds by construction. The last
case runs the premise on a real build of the harness where one exists, and skips elsewhere.
"""
from __future__ import annotations

import datetime as dt
import importlib.util
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
HARNESS = REPO / "formal" / "z381_pruefentscheidung"
VERIFIER = REPO / "tools" / "pb_verify_rs"
WORKFLOW = REPO / ".github" / "workflows" / "decision-proof.yml"


def _laden(name: str, datei: str):
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / datei)
    modul = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modul)
    return modul


premise = _laden("_rust_audit_premise_z381", "rust_audit_premise.py")
gate = _laden("_cargo_audit_gate_z381", "cargo_audit_gate.py")

#: Whole lines of decision-proof.yml, compared after stripping their indentation, never as substrings: the gate
#: line without --self-test is a prefix of the one with it, and `cd formal/z381_pruefentscheidung` opens three steps.
BUILD_LINE = "cargo test --release --locked -- --nocapture"
PREMISE_LINE = "run: python3 scripts/rust_audit_premise.py --dir formal/z381_pruefentscheidung"
MUTANTS_NAME = "- name: The five enumeration mutants, each must build and turn D3/D4 red"
AUDIT_LINES = ("- name: Rust dependency audit of the proof harness (cargo audit, deny warnings, every unlisted warning)",
               "cd formal/z381_pruefentscheidung",
               "cargo install --locked cargo-audit --version 0.22.2",
               "cargo audit --file Cargo.lock --deny warnings",
               "python3 ../../scripts/cargo_audit_gate.py --dir . --no-fetch",
               "python3 ../../scripts/cargo_audit_gate.py --dir . --no-fetch --self-test")


def _text(pfad: Path) -> str:
    return pfad.read_text(encoding="utf-8")


def _review_dates(audit_toml: str) -> dict:
    """{advisory ID: review date} of every entry in an audit.toml comment block, read from the line that opens the
    entry (`# RUSTSEC-YYYY-NNNN, ...`) to the next such line."""
    daten = {}
    teile = re.split(r"^# (RUSTSEC-\d{4}-\d{4}),", audit_toml, flags=re.M)
    for kennung, rumpf in zip(teile[1::2], teile[2::2]):
        treffer = re.search(r"Review by (\d{4}-\d{2}-\d{2})", rumpf)
        daten[kennung] = treffer.group(1) if treffer else None
    return daten


def wiring_problems(workflow: str) -> list:
    """The reasons decision-proof.yml does not audit the harness as required; empty when it does."""
    zeilen = [z.strip() for z in workflow.splitlines()]
    gruende = []
    for zeile in (BUILD_LINE, PREMISE_LINE, MUTANTS_NAME, AUDIT_LINES[0]):
        if zeilen.count(zeile) != 1:
            gruende.append(f"{zeile!r} stands {zeilen.count(zeile)} times, expected once")
    if gruende:
        return gruende
    if not zeilen.index(BUILD_LINE) < zeilen.index(PREMISE_LINE) < zeilen.index(MUTANTS_NAME):
        gruende.append("the premise does not stand between the harness build and the mutants")
    anfang = zeilen.index(AUDIT_LINES[0])
    if anfang < zeilen.index(MUTANTS_NAME):
        gruende.append("the audit step does not come after the mutants")
    schritt = zeilen[anfang:]
    ende = next((i for i, z in enumerate(schritt[1:], 1) if z.startswith("- name:") or z.startswith("- uses:")),
                len(schritt))
    schritt = schritt[:ende]
    stellen = [schritt.index(z) if z in schritt else -1 for z in AUDIT_LINES]
    if -1 in stellen:
        gruende.append(f"the audit step lacks {AUDIT_LINES[stellen.index(-1)]!r}")
    elif stellen != sorted(stellen):
        gruende.append("the lines of the audit step are out of order")
    if "--ignore" in workflow:
        gruende.append("decision-proof.yml carries an --ignore flag; exceptions belong in audit.toml only")
    return gruende


def listing_problems(harness_toml: str, verifier_toml: str) -> list:
    """The reasons the harness's audit.toml does not list what the verifier's lists, as the gate reads it."""
    ids, verweigert = gate.audit_toml_ignore(harness_toml)
    gruende = [f"the gate refuses the harness audit.toml: {g}" for g in verweigert]
    erwartet, _ = gate.audit_toml_ignore(verifier_toml)
    if sorted(ids) != sorted(erwartet):
        gruende.append(f"the harness lists {sorted(ids)}, the verifier {sorted(erwartet)}")
    eigene, fremde = _review_dates(harness_toml), _review_dates(verifier_toml)
    for kennung in ids:
        if eigene.get(kennung) is None or eigene.get(kennung) != fremde.get(kennung):
            gruende.append(f"{kennung}: review date {eigene.get(kennung)} in the harness, "
                           f"{fremde.get(kennung)} in the verifier")
    if eigene.get(premise.ADVISORY) != premise.REVIEW_BY.isoformat():
        gruende.append(f"{premise.ADVISORY}: review date {eigene.get(premise.ADVISORY)}, the premise check holds "
                       f"{premise.REVIEW_BY.isoformat()}")
    return gruende


class TheWorkflowAuditsTheHarness(unittest.TestCase):
    def test_decision_proof_runs_the_premise_after_the_build_and_the_audit_last(self):
        self.assertEqual(wiring_problems(_text(WORKFLOW)), [])

    def test_a_planted_workflow_fails(self):
        echt = _text(WORKFLOW)
        gepflanzt = {
            "premise removed": echt.replace(PREMISE_LINE, "run: true"),
            "audit removed": echt.replace("cargo audit --file Cargo.lock --deny warnings", "true"),
            "self-test removed": echt.replace(" --no-fetch --self-test", " --no-fetch"),
            "an ignore flag": echt.replace("--deny warnings", "--deny warnings --ignore RUSTSEC-2099-0001"),
            "premise before the build": echt.replace(PREMISE_LINE, "run: true").replace(
                "      - name: D1 to D6, real_binary, closed list, lock parity",
                "      - name: premise too early\n        " + PREMISE_LINE +
                "\n      - name: D1 to D6, real_binary, closed list, lock parity"),
        }
        for name, text in gepflanzt.items():
            with self.subTest(name=name):
                self.assertNotEqual(text, echt, "the planting did not apply")
                self.assertNotEqual(wiring_problems(text), [])


class TheHarnessListsWhatTheVerifierLists(unittest.TestCase):
    def test_same_ids_same_review_dates_and_nothing_else(self):
        self.assertEqual(listing_problems(_text(HARNESS / ".cargo" / "audit.toml"),
                                          _text(VERIFIER / ".cargo" / "audit.toml")), [])

    def test_a_planted_listing_fails(self):
        echt = _text(HARNESS / ".cargo" / "audit.toml")
        verifier = _text(VERIFIER / ".cargo" / "audit.toml")
        gepflanzt = {
            "one ID missing": echt.replace('"RUSTSEC-2023-0071", ', ""),
            "a table that hides advisories": echt + '\n[target]\nos = ["linux"]\n',
            "another review date": echt.replace("Review by 2026-12-29", "Review by 2027-03-01"),
        }
        for name, text in gepflanzt.items():
            with self.subTest(name=name):
                self.assertNotEqual(text, echt, "the planting did not apply")
                self.assertNotEqual(listing_problems(text, verifier), [])

    def test_the_review_date_of_the_premise_is_at_most_30_days_out(self):
        self.assertLessEqual(premise.REVIEW_BY - dt.date(2026, 11, 30), dt.timedelta(days=30))


class TheHarnessPassesThePremiseChecks(unittest.TestCase):
    def test_toolchain_and_lock(self):
        self.assertIsNone(premise.toolchain_problem(_text(HARNESS / "rust-toolchain.toml")))
        self.assertIsNone(premise.lock_problem(_text(HARNESS / "Cargo.lock")))

    def test_on_a_real_build(self):
        deps = HARNESS / "target" / "release" / "deps"
        if not list(deps.glob("libcurve25519_dalek-*.rlib")) or premise.shutil.which("nm") is None:
            self.skipTest("no release build of the harness here, or no nm; decision-proof.yml runs it")
        self.assertEqual(premise.check(HARNESS, premise.REVIEW_BY - dt.timedelta(days=1)), [])


if __name__ == "__main__":
    unittest.main()
