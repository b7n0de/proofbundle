"""The audit exception for RUSTSEC-2026-0620 does not justify itself: its premise is checked on the build.

`tools/pb_verify_rs/.cargo/audit.toml` lists RUSTSEC-2026-0620 (AVX-512 backend of curve25519-dalek before
5.1.0) because the upgrade needs a major version change of ed25519-dalek and the AVX-512 backend is not
compiled on a stable toolchain. `scripts/rust_audit_premise.py` checks that premise on the rlib the
rust-parity job builds. These cases plant each way the premise can break and require the check to fail on
it, and they hold the entry and the check to the same advisory ID and review date. The last case runs the
check on a real build where one exists, and skips elsewhere.
"""
from __future__ import annotations

import datetime as dt
import importlib.util
import re
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location("_rust_audit_premise", REPO / "scripts" / "rust_audit_premise.py")
premise = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(premise)

GUT_TOOLCHAIN = '[toolchain]\nchannel = "1.95.0"\ncomponents = ["rustfmt", "clippy"]\n'
GUT_LOCK = ('version = 4\n\n[[package]]\nname = "curve25519-dalek"\nversion = "4.1.3"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n')
GUT_NM = ("0000000000000000 T curve25519_dalek::backend::vector::avx2::field::FieldElement2625x4::mul\n"
          "0000000000000000 T curve25519_dalek::backend::vector::scalar_mul::straus::spec_avx2::Straus::multiscalar\n")
VOR_DEM_DATUM = premise.REVIEW_BY - dt.timedelta(days=1)


def _baum(tmp: Path, toolchain=GUT_TOOLCHAIN, lock=GUT_LOCK, rlib=True) -> Path:
    (tmp / "rust-toolchain.toml").write_text(toolchain, encoding="utf-8")
    (tmp / "Cargo.lock").write_text(lock, encoding="utf-8")
    if rlib:
        d = tmp / "target" / "release" / "deps"
        d.mkdir(parents=True)
        (d / "libcurve25519_dalek-0123456789abcdef.rlib").write_bytes(b"")
    return tmp


class ThePremiseHolds(unittest.TestCase):
    def test_the_good_state_passes(self):
        with tempfile.TemporaryDirectory() as t:
            self.assertEqual(premise.check(_baum(Path(t)), VOR_DEM_DATUM, nm=lambda p: GUT_NM), [])


class EachBreakOfThePremiseFails(unittest.TestCase):
    """One planted defect per case; the check must name it."""

    def _gruende(self, today=VOR_DEM_DATUM, nm_text=GUT_NM, **baum):
        with tempfile.TemporaryDirectory() as t:
            return premise.check(_baum(Path(t), **baum), today, nm=lambda p: nm_text)

    def test_a_nightly_or_floating_channel_fails(self):
        for kanal in ("nightly", "nightly-2026-11-01", "beta", "stable", "1.95"):
            with self.subTest(kanal=kanal):
                g = self._gruende(toolchain=f'[toolchain]\nchannel = "{kanal}"\n')
                self.assertTrue(any("not an exact stable release" in x for x in g), g)

    def test_two_channels_or_none_fail(self):
        for text in ('[toolchain]\n', '[toolchain]\nchannel = "1.95.0"\nchannel = "nightly"\n'):
            with self.subTest(text=text):
                self.assertTrue(any("channels, expected exactly one" in x for x in self._gruende(toolchain=text)))

    def test_a_built_avx512_symbol_fails(self):
        nm = GUT_NM + "0000000000000000 T curve25519_dalek::backend::vector::ifma::spec_avx512ifma_avx512vl::x\n"
        self.assertTrue(any("naming avx512ifma are built" in x for x in self._gruende(nm_text=nm)))

    def test_no_avx2_symbol_measures_nothing_and_fails(self):
        g = self._gruende(nm_text="0000000000000000 T curve25519_dalek::scalar::Scalar::from_bytes_mod_order\n")
        self.assertTrue(any("measures nothing" in x for x in g), g)

    def test_a_patched_or_missing_crate_means_the_entry_goes(self):
        for lock, text in ((GUT_LOCK.replace('"4.1.3"', '"5.1.0"'), "patched for"),
                           ('version = 4\n', "carries no curve25519-dalek")):
            with self.subTest(text=text):
                self.assertTrue(any(text in x for x in self._gruende(lock=lock)))

    def test_a_passed_review_date_fails(self):
        g = self._gruende(today=premise.REVIEW_BY + dt.timedelta(days=1))
        self.assertTrue(any("review date" in x for x in g), g)

    def test_no_built_rlib_is_not_measurable(self):
        with tempfile.TemporaryDirectory() as t:
            with self.assertRaises(premise.Unmessbar):
                premise.check(_baum(Path(t), rlib=False), VOR_DEM_DATUM, nm=lambda p: GUT_NM)

    def test_the_command_line_never_answers_0_on_a_broken_premise(self):
        """A nightly channel is 1, or 2 when the real nm cannot read the planted empty rlib; never 0."""
        with tempfile.TemporaryDirectory() as t:
            ort = _baum(Path(t), toolchain='[toolchain]\nchannel = "nightly"\n')
            self.assertIn(premise.main(["--dir", str(ort), "--today", VOR_DEM_DATUM.isoformat()]), (1, 2))
        with tempfile.TemporaryDirectory() as t:
            self.assertEqual(premise.main(["--dir", str(_baum(Path(t), rlib=False))]), 2)


class TheEntryAndTheCheckAgree(unittest.TestCase):
    def test_audit_toml_lists_the_advisory_with_the_same_review_date(self):
        text = (REPO / "tools" / "pb_verify_rs" / ".cargo" / "audit.toml").read_text(encoding="utf-8")
        liste = re.search(r'^ignore = \[(.*)\]$', text, re.M)
        self.assertIsNotNone(liste)
        self.assertIn(f'"{premise.ADVISORY}"', liste.group(1))
        abschnitt = text[text.index(f"# {premise.ADVISORY},"):text.index("[advisories]")]
        self.assertIn(f"Review by {premise.REVIEW_BY.isoformat()}", abschnitt)
        self.assertLessEqual(premise.REVIEW_BY - dt.date(2026, 11, 30), dt.timedelta(days=30))

    def test_the_ci_job_runs_the_check_before_the_audit(self):
        ci = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        schritt = ci.index("python scripts/rust_audit_premise.py --dir tools/pb_verify_rs")
        self.assertLess(ci.index("cd tools/pb_verify_rs && cargo build --release"), schritt)
        self.assertLess(schritt, ci.index("cargo audit --file Cargo.lock --deny warnings"))


class OnARealBuild(unittest.TestCase):
    def test_the_premise_holds_where_the_crate_is_built(self):
        ort = REPO / "tools" / "pb_verify_rs"
        if not list((ort / "target" / "release" / "deps").glob("libcurve25519_dalek-*.rlib")) or \
                premise.shutil.which("nm") is None:
            self.skipTest("no release build of tools/pb_verify_rs here, or no nm; the rust-parity job runs it")
        self.assertEqual(premise.check(ort, VOR_DEM_DATUM), [])


if __name__ == "__main__":
    unittest.main()
