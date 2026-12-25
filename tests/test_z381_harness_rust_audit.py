"""The proof harness formal/z381_pruefentscheidung is audited like the verifier it builds.

The harness carries the same dependency lines as tools/pb_verify_rs and a lock held to the same versions
(tests/lock_parity.rs), so the same RustSec advisories reach it. decision-proof.yml runs cargo-audit with
scripts/cargo_audit_gate.py next to the harness's own .cargo/audit.toml as the job's last step.

These cases hold that wiring: the harness lists exactly the exceptions the verifier lists, each under the same review
date, which has not passed, in a file the gate accepts; the workflow runs when a pull request to main is opened,
reopened or gets a new head, with the audit last and no --ignore flag; and the two advisories named in FIXED stand in no
list, while both locks carry their crates with the fix. Each structural rule is a function over text, and a planted text
that breaks it must fail, so no case here holds by construction.

IN 7.0.0 the two files listed RUSTSEC-2023-0071 (rsa) and RUSTSEC-2026-0620 (curve25519-dalek), and
scripts/rust_audit_premise.py, run after the builds in ci.yml and decision-proof.yml, checked why the second did not apply.
The versions with the fix ended both entries, and that script went with them. It also refused an entry whose review date had
passed, and one whose crate the lock carried with the fix or did not carry at all. Both rules stand here now. The rest of
it, the toolchain and the symbols in the build, was the reason of that one entry and is measured no longer. The two named
advisories cannot be listed, regardless of the locked version. Any other exception requires a manually maintained `FIXED`
entry and review date.
"""
from __future__ import annotations

import datetime as dt
import importlib.util
import re
import unittest
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - the [test] extra carries PyYAML
    yaml = None

REPO = Path(__file__).resolve().parents[1]
HARNESS = REPO / "formal" / "z381_pruefentscheidung"
VERIFIER = REPO / "tools" / "pb_verify_rs"
WORKFLOW = REPO / ".github" / "workflows" / "decision-proof.yml"


def _laden(name: str, datei: str):
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / datei)
    modul = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modul)
    return modul


gate = _laden("_cargo_audit_gate_z381", "cargo_audit_gate.py")

#: The build of the harness, one whole line of one step's script.
BUILD_LINE = "cargo test --release --locked -- --nocapture"
MUTANTS_NAME = "The five enumeration mutants, each must build and turn D3/D4 red"
#: The audit step as the parsed workflow gives it, compared whole: one key more (`if`, `continue-on-error`) is another step.
AUDIT_STEP = {
    "name": "Rust dependency audit of the proof harness (cargo audit, deny warnings, every unlisted warning)",
    "run": "set -euo pipefail\n"
           "cd formal/z381_pruefentscheidung\n"
           "cargo install --locked cargo-audit --version 0.22.2\n"
           "cargo audit --file Cargo.lock --deny warnings\n"
           "python3 ../../scripts/cargo_audit_gate.py --dir . --no-fetch\n"
           "python3 ../../scripts/cargo_audit_gate.py --dir . --no-fetch --self-test\n"}
#: The keys the workflow, its job and its steps may carry. PyYAML reads the key `on` as the boolean True.
WORKFLOW_KEYS = {"name", True, "concurrency", "permissions", "jobs"}
#: When it runs, compared whole: a pull request to main opened, reopened or with a new head, without a filter on paths, or a
#: manual dispatch.
TRIGGERS = {"pull_request": {"branches": ["main"], "types": ["opened", "synchronize", "reopened"]}, "workflow_dispatch": None}
JOB_KEYS = {"runs-on", "timeout-minutes", "steps"}
STEP_KEYS = ({"uses"}, {"name", "run"})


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
    """The reasons decision-proof.yml does not audit the harness as required; empty when it does. The rule reads the parsed
    workflow: another way to write the same YAML changes nothing, and a key nobody named here fails."""
    doc = yaml.safe_load(workflow)
    gruende = []
    if set(doc) != WORKFLOW_KEYS:
        gruende.append(f"the workflow carries other keys than expected: {sorted(map(str, set(doc) ^ WORKFLOW_KEYS))}")
    if doc.get(True) != TRIGGERS:
        gruende.append(f"the workflow runs on {doc.get(True)}, expected {TRIGGERS}")
    if list(doc["jobs"]) != ["decision-proof"]:
        return gruende + [f"the jobs are {list(doc['jobs'])}, expected decision-proof alone"]
    job = doc["jobs"]["decision-proof"]
    if set(job) != JOB_KEYS:
        gruende.append(f"the job carries other keys than expected: {sorted(set(job) ^ JOB_KEYS)}")
    schritte = job["steps"]
    if any(set(s) not in STEP_KEYS for s in schritte):
        gruende.append("a step carries another key than uses, or name and run")
    if schritte[-1] != AUDIT_STEP:
        gruende.append("the last step is not the audit step")
    # `run: true` without quotes is a boolean to YAML, and the runner reads it as the text all the same.
    bau = [i for i, s in enumerate(schritte) if BUILD_LINE in str(s.get("run", "")).splitlines()]
    mutanten = [i for i, s in enumerate(schritte) if s.get("name") == MUTANTS_NAME]
    if len(bau) != 1 or len(mutanten) != 1:
        gruende.append(f"{len(bau)} steps build the harness and {len(mutanten)} run the mutants, expected one each")
    elif bau[0] >= mutanten[0]:
        gruende.append("the harness build does not stand before the mutants")
    if "--ignore" in workflow:
        gruende.append("decision-proof.yml carries an --ignore flag; exceptions belong in audit.toml only")
    return gruende


def _date_problem(kennung: str, datum: str | None, heute: dt.date) -> str | None:
    """Why the review date of an exception does not hold: there is none, it is no date, or it has passed."""
    try:
        bis = dt.date.fromisoformat(datum or "")
    except ValueError:
        return f"{kennung}: {datum!r} is no review date"
    return f"{kennung}: the review date {bis} has passed: measure again or remove the entry" if heute > bis else None


def listing_problems(harness_toml: str, verifier_toml: str, heute: dt.date | None = None) -> list:
    """The reasons the harness's audit.toml does not list what the verifier's lists, as the gate reads it, or lists it
    longer than its review date allows."""
    heute = heute or dt.datetime.now(dt.timezone.utc).date()
    ids, verweigert = gate.audit_toml_ignore(harness_toml)
    gruende = [f"the gate refuses the harness audit.toml: {g}" for g in verweigert]
    erwartet, _ = gate.audit_toml_ignore(verifier_toml)
    if sorted(ids) != sorted(erwartet):
        gruende.append(f"the harness lists {sorted(ids)}, the verifier {sorted(erwartet)}")
    eigene, fremde = _review_dates(harness_toml), _review_dates(verifier_toml)
    for kennung in ids:
        if eigene.get(kennung) != fremde.get(kennung):
            gruende.append(f"{kennung}: review date {eigene.get(kennung)} in the harness, "
                           f"{fremde.get(kennung)} in the verifier")
        gruende += filter(None, [_date_problem(kennung, eigene.get(kennung), heute)])
    return gruende


#: Per advisory the crate and the first version with the fix, None while there is none. The two here are the ones the
#: comments of both audit.toml files name. An exception without a line here fails, so a new one brings its crate along.
FIXED = {"RUSTSEC-2023-0071": ("rsa", (0, 10, 0)), "RUSTSEC-2026-0620": ("curve25519-dalek", (5, 1, 0))}


def _is_below(version: str, behoben: tuple) -> bool:
    """A pre-release of the version with the fix (0.10.0-rc.18) stands below it, as in semantic versioning."""
    treffer = re.match(r"(\d+)\.(\d+)\.(\d+)(-?)", version)
    zahlen = tuple(int(x) for x in treffer.groups()[:3])
    return zahlen < behoben or (zahlen == behoben and treffer.group(4) == "-")


def exceptions_against_the_lock(audit_toml: str, lock: str, fixed: dict | None = None) -> list:
    """The reasons an audit.toml, a Cargo.lock and the fixed mapping do not fit: a mapped crate is absent from the lock; a
    listed advisory has a mapped fix version and its mapped crate is present in the lock; a mapped advisory is not listed
    although the lock carries a version below its mapped fix, or any version when no fix is mapped; or a listed advisory
    has no mapping. The mapping defaults to FIXED."""
    fixed = FIXED if fixed is None else fixed
    gelistet = gate.audit_toml_ignore(audit_toml)[0]
    gruende = [f"{k} is listed and has no line in FIXED: name its crate and the first version with the fix"
               for k in gelistet if k not in fixed]
    for kennung, (name, behoben) in fixed.items():
        versionen = [p["version"] for p in gate.lock_packages(lock) if p["name"] == name]
        betroffen = [v for v in versionen if behoben is None or _is_below(v, behoben)]
        if not versionen:
            gruende.append(f"{kennung}: {name} is not in the lock, so nothing about it may stand in audit.toml or FIXED")
        elif kennung in gelistet and behoben is not None:
            gruende.append(f"{kennung}: {name} {'.'.join(map(str, behoben))} carries the fix, take it: the exception goes")
        elif kennung not in gelistet:
            gruende += [f"{kennung}: {name} {v} is without the fix and not listed" for v in betroffen]
    return gruende


@unittest.skipIf(yaml is None, "PyYAML is not installed; the [test] extra carries it")
class TheWorkflowAuditsTheHarness(unittest.TestCase):
    def test_decision_proof_runs_the_audit_last(self):
        self.assertEqual(wiring_problems(_text(WORKFLOW)), [])

    def test_the_same_yaml_written_differently_passes(self):
        echt = _text(WORKFLOW)
        for a, b in (("  decision-proof:\n", '  "decision-proof":\n'),
                     ("      - name: Rust dependency audit", "      -\n        name: Rust dependency audit")):
            with self.subTest(written=b):
                self.assertEqual(echt.count(a), 1)
                self.assertEqual(wiring_problems(echt.replace(a, b)), [])

    def test_a_planted_workflow_fails(self):
        """Each planted text fails for the reason named beside it."""
        echt = _text(WORKFLOW)
        schritt, job, neuer_job = "the last step", "the jobs are", "\n    runs-on: ubuntu-24.04\n    steps: []\n"
        audit, wann = "      - name: Rust dependency audit", "the workflow runs on"
        pr = "  pull_request:\n    branches: [main]\n    types: [opened, synchronize, reopened]\n"
        gepflanzt = {
            "audit removed": (echt.replace("cargo audit --file Cargo.lock --deny warnings", "true"), schritt),
            "self-test removed": (echt.replace(" --no-fetch --self-test", " --no-fetch"), schritt),
            "an ignore flag": (echt.replace("--deny warnings", "--deny warnings --ignore RUSTSEC-2099-0001"), "--ignore"),
            "build removed": (echt.replace(BUILD_LINE, "true"), "0 steps build"),
            "mutants removed": (echt.replace(MUTANTS_NAME, "Mutants"), "0 run the mutants"),
            "a named step after the audit": (echt + "      - name: Another step\n        run: true\n", schritt),
            "an unnamed step after the audit": (echt + "      - run: true\n", schritt),
            "a step after the audit, its dash alone": (echt + "      -\n        run: true\n", schritt),
            "a job after the audit": (echt + "  another:" + neuer_job, job),
            "a job with a quoted key": (echt + '  "another":' + neuer_job, job),
            "a job before it": (echt.replace("\njobs:\n", "\njobs:\n  another:" + neuer_job), job),
            "an audit that may fail": (echt.replace(audit, audit.replace("name", "continue-on-error: true\n        name")),
                                       "another key than uses"),
            "a build that may be skipped": (echt.replace("      - name: D1 to D6", "      - if: false\n        name: D1 to D6"),
                                            "another key than uses"),
            "a job that may be skipped": (echt.replace("    timeout-minutes: 60\n", "    timeout-minutes: 60\n    if: false\n"),
                                          "the job carries"),
            "no run on a pull request": (echt.replace(pr, ""), wann),
            "a run on some paths alone": (echt.replace(pr, pr + "    paths: [docs/**]\n"), wann),
            "a run on another branch": (echt.replace("branches: [main]", "branches: [release]"), wann),
            "no run on a new head": (echt.replace("[opened, synchronize, reopened]", "[opened]"), wann),
            "another shell for every step": (echt.replace("\njobs:\n", "\ndefaults:\n  run:\n    shell: sh\njobs:\n"),
                                             "the workflow carries"),
        }
        for name, (text, grund) in gepflanzt.items():
            with self.subTest(name=name):
                self.assertNotEqual(text, echt, "the planting did not apply")
                self.assertTrue([g for g in wiring_problems(text) if grund in g], wiring_problems(text))


class TheHarnessListsWhatTheVerifierLists(unittest.TestCase):
    def test_same_ids_same_review_dates_and_nothing_else(self):
        self.assertEqual(listing_problems(_text(HARNESS / ".cargo" / "audit.toml"),
                                          _text(VERIFIER / ".cargo" / "audit.toml")), [])

    def test_a_planted_listing_fails(self):
        """The rule on files that do list an exception, since the checked-in ones list none."""
        echt = _text(HARNESS / ".cargo" / "audit.toml")

        def mit(datum, zusatz=""):
            return (f"# RUSTSEC-2099-0001, a crate, \"a title\".\n#   Review by {datum}.\n[advisories]\n"
                    f'ignore = ["RUSTSEC-2099-0001"]\n{zusatz}')

        self.assertEqual(listing_problems(mit("2099-01-31"), mit("2099-01-31")), [])
        gepflanzt = {
            "an ID only the harness lists": (mit("2099-01-31"), echt),
            "an ID only the verifier lists": (echt, mit("2099-01-31")),
            "a table that hides advisories": (mit("2099-01-31", '\n[target]\nos = ["linux"]\n'), mit("2099-01-31")),
            "another review date": (mit("2099-03-01"), mit("2099-01-31")),
            "no review date": (mit("a later day"), mit("a later day")),
        }
        for name, (harness, verifier) in gepflanzt.items():
            with self.subTest(name=name):
                self.assertNotEqual(listing_problems(harness, verifier), [])

    def test_an_exception_ends_the_day_after_its_review_date(self):
        text = _text(HARNESS / ".cargo" / "audit.toml").split("[advisories]")[0]
        text += ('# RUSTSEC-2099-0001, a crate, "a title".\n#   Review by 2099-01-31.\n[advisories]\n'
                 'ignore = ["RUSTSEC-2099-0001"]\n')
        self.assertEqual(listing_problems(text, text, dt.date(2099, 1, 31)), [])
        gruende = listing_problems(text, text, dt.date(2099, 2, 1))
        self.assertEqual(len(gruende), 1)
        self.assertIn("2099-01-31 has passed", gruende[0])


class EachExceptionFitsTheLock(unittest.TestCase):
    """The two named advisories cannot be listed, whatever the lock carries; any other exception needs its line in FIXED."""

    def test_the_two_locks(self):
        for ort in (VERIFIER, HARNESS):
            with self.subTest(lock=ort.name):
                self.assertEqual(exceptions_against_the_lock(_text(ort / ".cargo" / "audit.toml"),
                                                             _text(ort / "Cargo.lock")), [])

    def _mit(self, *kennungen):
        """The checked-in audit.toml of the verifier with these exceptions listed."""
        text = _text(VERIFIER / ".cargo" / "audit.toml")
        self.assertEqual(text.count("\nignore = []\n"), 1)
        return text.replace("\nignore = []\n", "\nignore = [" + ", ".join(f'"{k}"' for k in kennungen) + "]\n")

    def _lock(self, name, version):
        echt = _text(VERIFIER / "Cargo.lock")
        text = re.sub(rf'(name = "{name}"\nversion = ")[^"]+', rf"\g<1>{version}", echt)
        self.assertNotEqual(text, echt, "the planting did not apply")
        return text

    def test_an_exception_the_lock_does_not_need_fails(self):
        """Each of the two entries of 7.0.0 brought back, whatever its review date."""
        lock = _text(VERIFIER / "Cargo.lock")
        for kennung in FIXED:
            with self.subTest(listed=kennung):
                gruende = exceptions_against_the_lock(self._mit(kennung), lock)
                self.assertEqual(len(gruende), 1, gruende)
                self.assertIn(f"{kennung}: {FIXED[kennung][0]} ", gruende[0])
                self.assertIn("the exception goes", gruende[0])

    def test_an_exception_nobody_named_the_crate_of_fails(self):
        gruende = exceptions_against_the_lock(self._mit("RUSTSEC-2099-0001"), _text(VERIFIER / "Cargo.lock"))
        self.assertEqual(len(gruende), 1, gruende)
        self.assertIn("RUSTSEC-2099-0001 is listed and has no line in FIXED", gruende[0])

    def test_a_version_without_the_fix_fails_and_its_exception_does_not_help(self):
        """Until 7.0.0 an exception made the older version pass. What it rested on is measured no longer."""
        for kennung, name, version in (("RUSTSEC-2023-0071", "rsa", "0.9.10"),
                                       ("RUSTSEC-2026-0620", "curve25519-dalek", "4.1.3"),
                                       ("RUSTSEC-2023-0071", "rsa", "0.10.0-rc.18"),
                                       ("RUSTSEC-2026-0620", "curve25519-dalek", "5.1.0-rc.1")):
            with self.subTest(name=name, version=version):
                lock = self._lock(name, version)
                gruende = exceptions_against_the_lock(self._mit(), lock)
                self.assertEqual(gruende, [f"{kennung}: {name} {version} is without the fix and not listed"])
                gruende = exceptions_against_the_lock(self._mit(kennung), lock)
                self.assertEqual(len(gruende), 1, gruende)
                self.assertIn("the exception goes", gruende[0])

    def test_an_advisory_without_a_fix_and_a_crate_that_is_gone(self):
        lock, ohne = _text(VERIFIER / "Cargo.lock"), {"RUSTSEC-2099-0001": ("rsa", None)}
        self.assertEqual(exceptions_against_the_lock(self._mit("RUSTSEC-2099-0001"), lock, ohne), [])
        self.assertEqual(len(exceptions_against_the_lock(self._mit(), lock, ohne)), 1)
        gruende = exceptions_against_the_lock(self._mit(), "version = 4\n")
        self.assertEqual(len(gruende), 2, gruende)
        self.assertTrue(all("is not in the lock" in g for g in gruende), gruende)

    def test_a_later_version_passes(self):
        """The other direction: the rule asks for the fix or later, not for the two versions of today."""
        for version in ("0.10.0", "0.10.1", "0.11.0-rc.1", "1.0.0"):
            with self.subTest(version=version):
                self.assertFalse(_is_below(version, (0, 10, 0)))


if __name__ == "__main__":
    unittest.main()
