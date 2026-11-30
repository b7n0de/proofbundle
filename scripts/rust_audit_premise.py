#!/usr/bin/env python3
# BETRIEBSART: ci · .github/workflows/ci.yml runs it in the job rust-parity, after the release build and before the audit
"""Check the premise of the audit exception for RUSTSEC-2026-0620 on the built crate, so the exception
does not justify itself.

THE EXCEPTION. `tools/pb_verify_rs/.cargo/audit.toml` lists RUSTSEC-2026-0620 ("Scalar Multiplication
Arithmetic Bug in AVX-512 Backend", curve25519-dalek, patched in 5.1.0). The upgrade is not open to us
without a major version change: ed25519-dalek 2.2.0 requires curve25519-dalek ^4, and only
ed25519-dalek 3.0.0 accepts 5.x (measured 2026-11-30 with `cargo update -p curve25519-dalek --precise
5.1.0`, rc 101). The exception rests on one fact: the AVX-512 backend is not compiled into our build.

THE PREMISE, read from curve25519-dalek 4.1.3. Its build.rs sets `cfg(nightly)` only when rustc is a
nightly. The module `backend::vector::ifma` stands under `#[cfg(nightly)]`, and every dispatch to it
under `cfg(all(curve25519_dalek_backend = "simd", nightly))`. On a stable toolchain only the AVX2 part of
the vector backend is built.

WHAT THIS SCRIPT CHECKS, and each is exit 1 with its reason:
- the crate's `rust-toolchain.toml` pins an exact stable release (`channel = "X.Y.Z"`), never a nightly,
  a beta or a floating `stable`;
- the lock still carries a curve25519-dalek below 5.1.0; at 5.1.0 or later the exception is no longer
  needed and goes;
- the review date has not passed;
- in every built `libcurve25519_dalek-*.rlib` under `target/release/deps`, `nm -C` finds no symbol
  naming `avx512ifma`, and at least one naming `spec_avx2`. The AVX2 symbols are the counter-check: they
  show that the search sees the vector backend when it is built, so an empty result is not read as an
  absent backend.

Exit 2 when it cannot measure: no rlib, `nm` missing or failing, files unreadable.

Usage: rust_audit_premise.py --dir tools/pb_verify_rs [--today YYYY-MM-DD]"""
from __future__ import annotations

import argparse
import datetime as dt
import re
import shutil
import subprocess
import sys
from pathlib import Path

ADVISORY = "RUSTSEC-2026-0620"
#: At most 30 days after the measurement of 2026-11-30; the entry in audit.toml names the same date.
REVIEW_BY = dt.date(2026, 12, 29)
PATCHED = (5, 1, 0)
_KANAL = re.compile(r'^\s*channel\s*=\s*"([^"]*)"\s*$', re.M)
_GENAU = re.compile(r"\d+\.\d+\.\d+")
_PAKET = re.compile(r'\[\[package\]\]\s*\nname = "([^"]+)"\s*\nversion = "([^"]+)"')


class Unmessbar(Exception):
    """The premise could not be measured: exit 2, never a pass."""


def toolchain_problem(toml_text: str) -> str | None:
    """None when the toolchain is an exact stable release, else the reason."""
    kanaele = _KANAL.findall(toml_text)
    if len(kanaele) != 1:
        return f"rust-toolchain.toml names {len(kanaele)} channels, expected exactly one"
    kanal = kanaele[0]
    if not _GENAU.fullmatch(kanal):
        return (f"rust-toolchain.toml channel {kanal!r} is not an exact stable release (X.Y.Z); on a nightly "
                f"curve25519-dalek builds its AVX-512 backend and {ADVISORY} applies")
    return None


def lock_problem(lock_text: str) -> str | None:
    """None when the lock carries curve25519-dalek below the patched version, else the reason."""
    versionen = [v for name, v in _PAKET.findall(lock_text) if name == "curve25519-dalek"]
    if not versionen:
        return f"Cargo.lock carries no curve25519-dalek: the exception for {ADVISORY} is not needed and goes"
    betroffen = []
    for v in versionen:
        teile = re.match(r"(\d+)\.(\d+)\.(\d+)", v)
        if not teile:
            return f"Cargo.lock carries curve25519-dalek {v!r}, which this check cannot read"
        if tuple(int(x) for x in teile.groups()) < PATCHED:
            betroffen.append(v)
    if not betroffen:
        return (f"Cargo.lock carries curve25519-dalek {', '.join(versionen)}, patched for {ADVISORY}: "
                "the exception is not needed and goes")
    return None


def date_problem(today: dt.date) -> str | None:
    if today > REVIEW_BY:
        return (f"the review date {REVIEW_BY.isoformat()} of the exception for {ADVISORY} has passed: measure "
                "again and set a new date, or remove the entry")
    return None


def symbol_problem(nm_text: str, name: str) -> str | None:
    """None when the nm output of one rlib has no AVX-512 IFMA symbol and at least one AVX2 symbol."""
    zeilen = nm_text.splitlines()
    avx512 = sum(1 for z in zeilen if "avx512ifma" in z.lower())
    avx2 = sum(1 for z in zeilen if "spec_avx2" in z.lower())
    if avx512:
        return f"{name}: {avx512} symbol(s) naming avx512ifma are built; {ADVISORY} applies to this build"
    if not avx2:
        return (f"{name}: no symbol naming spec_avx2 either, so the search did not see the vector backend; "
                "an empty result here measures nothing")
    return None


def _nm(pfad: Path) -> str:
    nm = shutil.which("nm")
    if not nm:
        raise Unmessbar("nm is not installed")
    r = subprocess.run([nm, "-C", str(pfad)], capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        raise Unmessbar(f"nm -C {pfad.name} exited {r.returncode}")
    return r.stdout


def check(directory: Path, today: dt.date, nm=_nm) -> list[str]:
    """The reasons the premise does not hold; empty when it holds. Raises Unmessbar when it cannot measure."""
    try:
        toolchain = (directory / "rust-toolchain.toml").read_text(encoding="utf-8")
        lock = (directory / "Cargo.lock").read_text(encoding="utf-8")
    except OSError as exc:
        raise Unmessbar(f"cannot read {exc.filename}") from exc
    gruende = [g for g in (toolchain_problem(toolchain), lock_problem(lock), date_problem(today)) if g]
    rlibs = sorted((directory / "target" / "release" / "deps").glob("libcurve25519_dalek-*.rlib"))
    if not rlibs:
        raise Unmessbar("no built libcurve25519_dalek-*.rlib under target/release/deps; build with "
                        "`cargo build --release` first")
    gruende += [g for g in (symbol_problem(nm(p), p.name) for p in rlibs) if g]
    return gruende


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dir", type=Path, required=True)
    ap.add_argument("--today", type=dt.date.fromisoformat, default=None)
    a = ap.parse_args(argv)
    today = a.today or dt.datetime.now(dt.timezone.utc).date()
    try:
        gruende = check(a.dir, today)
    except Unmessbar as exc:
        print(f"PREMISE NOT MEASURABLE for {ADVISORY}: {exc}")
        return 2
    if gruende:
        for g in gruende:
            print(f"PREMISE FAILS for {ADVISORY}: {g}")
        return 1
    print(f"OK premise of the {ADVISORY} exception holds: exact stable toolchain, curve25519-dalek below 5.1.0, "
          f"review by {REVIEW_BY.isoformat()}, no avx512ifma symbol and AVX2 present in every built rlib")
    return 0


if __name__ == "__main__":
    sys.exit(main())
