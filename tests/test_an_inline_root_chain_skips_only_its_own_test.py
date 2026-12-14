"""An inline chain from __file__ to a pruned path skips the test that reads it, and only that test.

WHERE THIS COMES FROM. hermetic-cleanroom on main d7d3db49 failed with 2 tests of
test_a_tlog_proof_is_built_from_a_bundle_read_like_its_verifier_c700e5.py. Each reads
`(Path(__file__).resolve().parent.parent / "CHANGELOG.md")`, the sdist does not ship CHANGELOG.md, and the derived
skip in tests/conftest.py saw a root only as a name, so the inline chain was invisible and the tests failed instead
of skipping as repo-context. Shipping CHANGELOG.md was measured too and made it worse: 15 failed, because two
modules that were skipped only for its absence then ran and failed on other pruned files, and the shipped-docs
link check found dead links in the file. Letting the MODULE rule see inline chains was measured as well: green, but
23 tests that pass from the sdist were skipped with the two. So the rule is per function, `inline_pfade_je_testfunktion`.

WHAT IS PINNED. The rule on throwaway trees: the test whose own body reads the pruned path is named, its siblings are
not; a chain one step short (the tests directory) is no root; a promised absence is not a skip; a present file is
not named; a chain in a helper is not attributed (named limit). And the effect in a real pytest run of a tree
without repo markers: the two reading tests skip with the reason, the rest pass, rc 0. Without the rule the same
run fails, which is the gate-meta case.
"""
from __future__ import annotations

import importlib.util
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[1]
CONFTEST = REPO / "tests" / "conftest.py"
_SPEC = importlib.util.spec_from_file_location("_cf_inline", CONFTEST)
cf = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(cf)

MODUL = '''from pathlib import Path


def test_reads_inline():
    return (Path(__file__).resolve().parent.parent / "CHANGELOG.md").read_text(encoding="utf-8")


def test_reads_nothing():
    return 1


class TestAClass:
    def test_method_reads_inline(self):
        return (Path(__file__).resolve().parent.parent / "docs" / "GONE.md").read_text(encoding="utf-8")

    def test_the_tests_directory_is_no_root(self):
        return Path(__file__).resolve().parent / "fixtures" / "a.json"


def test_promised():
    return Path(__file__).resolve().parent.parent / "examples" / "a.json"


def helper():
    return Path(__file__).resolve().parent.parent / "SPEC.md"


def test_calls_a_helper():
    return helper()
'''


# Codex on pull request 593, P2: one body reads a promised, absent asset through a named root and a pruned file
# through an inline chain. The promised absence must stay loud; the first version skipped the test.
GEMISCHT = '''from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def test_mixed_reads():
    (REPO / "examples" / "a.json").read_text(encoding="utf-8")
    return (Path(__file__).resolve().parent.parent / "CHANGELOG.md").read_text(encoding="utf-8")
'''


def _tree(root: pathlib.Path, *, with_conftest: bool, modul: str = MODUL) -> pathlib.Path:
    (root / "tests").mkdir(parents=True)
    (root / "tests" / "test_x.py").write_text(modul, encoding="utf-8")
    (root / "MANIFEST.in").write_text("graft examples\n", encoding="utf-8")
    if with_conftest:
        shutil.copy2(CONFTEST, root / "tests" / "conftest.py")
    assert not any((root / m).exists() for m in cf._REPO_ONLY_MARKERS), "the tree must carry no repo marker"
    return root


class TheRuleNamesTheReadingTestOnly(unittest.TestCase):

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        _tree(self.tmp, with_conftest=False)

    def test_the_two_reading_tests_and_nothing_else(self):
        self.assertEqual(cf.inline_pfade_je_testfunktion(self.tmp / "tests" / "test_x.py", wurzel=self.tmp),
                         {"test_reads_inline": ["CHANGELOG.md"], "test_method_reads_inline": ["docs/GONE.md"]})

    def test_the_module_rule_is_unchanged_by_it(self):
        """The module rule still sees no root here, so no sibling is skipped with the two."""
        self.assertIs(cf.modul_ist_repo_kontext(self.tmp / "tests" / "test_x.py", wurzel=self.tmp), False)

    def test_a_present_file_is_not_named(self):
        (self.tmp / "CHANGELOG.md").write_text("x\n", encoding="utf-8")
        self.assertNotIn("test_reads_inline",
                         cf.inline_pfade_je_testfunktion(self.tmp / "tests" / "test_x.py", wurzel=self.tmp))

    def test_a_promised_absence_is_no_skip(self):
        self.assertIs(cf._manifest_verspricht("examples/a.json", self.tmp), True)
        self.assertNotIn("test_promised",
                         cf.inline_pfade_je_testfunktion(self.tmp / "tests" / "test_x.py", wurzel=self.tmp))

    def test_a_promised_absence_in_the_module_vetoes_every_skip(self):
        anderer = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, anderer, True)
        _tree(anderer, with_conftest=False, modul=GEMISCHT)
        self.assertEqual(cf.inline_pfade_je_testfunktion(anderer / "tests" / "test_x.py", wurzel=anderer), {})
        self.assertIs(cf.modul_ist_repo_kontext(anderer / "tests" / "test_x.py", wurzel=anderer), False)

    def test_a_module_outside_the_root_names_nothing(self):
        anderswo = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, anderswo, True)
        self.assertEqual(cf.inline_pfade_je_testfunktion(self.tmp / "tests" / "test_x.py", wurzel=anderswo), {})


class InARealRun(unittest.TestCase):
    """The rule where it acts: pytest_collection_modifyitems in a tree without repo markers, as an extracted sdist."""

    def _run(self, with_conftest: bool, modul: str = MODUL) -> subprocess.CompletedProcess:
        root = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        _tree(root, with_conftest=with_conftest, modul=modul)
        return subprocess.run(
            [sys.executable, "-m", "pytest", "tests/", "-q", "-rs", "-p", "no:cacheprovider", "-p", "no:randomly"],
            cwd=str(root), capture_output=True, text=True, timeout=600,
            env={"PYTHONPATH": str(REPO / "src"), "PATH": "/usr/bin:/bin:/usr/local/bin", "HOME": str(pathlib.Path.home())})

    def test_the_reading_tests_skip_and_the_rest_pass(self):
        r = self._run(with_conftest=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("4 passed, 2 skipped", r.stdout)
        self.assertEqual(r.stdout.count("through an inline chain from __file__"), 2, r.stdout)

    def test_a_promised_absence_stays_loud_in_a_mixed_body(self):
        r = self._run(with_conftest=True, modul=GEMISCHT)
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn("1 failed", r.stdout)
        self.assertNotIn("through an inline chain from __file__", r.stdout)

    def test_GATE_META_without_the_rule_the_same_run_fails(self):
        """The same tree without conftest.py: nothing skips, and the two reads fail. Without this case the one above
        would also pass if the rule did nothing and the reads somehow succeeded."""
        r = self._run(with_conftest=False)
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn("2 failed", r.stdout)


if __name__ == "__main__":
    unittest.main()
