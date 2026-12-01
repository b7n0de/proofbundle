"""An integer that cannot be written in decimal never escapes a surface that promises a result.

THE CLASS. CPython writes an integer as decimal text only up to ``sys.get_int_max_str_digits()`` digits, 4300 by
default, and a host may lower the limit down to ``sys.int_info.str_digits_check_threshold`` (640). A message that
writes an untrusted integer with a plain f-string, ``str()`` or ``repr()`` then raises a raw ``ValueError``
("... for integer string conversion") out of a surface whose contract is a result: a verdict, a refusal of this
package's own type, or the bytes it writes. 6.6.1 closed this for ``verify_bundle``
(tests/test_verify_bundle_returns_a_verdict_under_the_lowest_int_str_limit.py). A re-reading of that fix found the
same class at four more surfaces (docs/residual_risk/RESTRISIKO_661.md lines 61 to 66), and by the owner's choice of
2026-11-22 they are the first item of 7.0.0, as one property over every surface that returns a result.

THE PROPERTY. Every base case of tests/test_a_verdict_surface_holds_its_verdict_at_every_argument.py, a public
verdict surface called on a legitimate input built from this package's own emitters and fixtures, is called again
with each leaf of each argument, and with each whole argument, replaced by an integer that cannot be written:
``10**700`` under the lowest limit, and ``10**5000``, past the integer budget, under the default limit. The call may
answer, be refused with this package's typed error, or raise any other exception its contract names; the int-to-str
``ValueError`` must not escape it, neither from the call nor from reading the result as a caller reads it. Each
escape is named with the surface, the argument and the leaf.

MEASURED ON MAIN AT 746c68db, before the fix: 4176 calls over 176 base cases, 17 escapes, from
``policy.evaluate_policy`` (the bundle's ``schema``, ``signature.alg`` and ``merkle.hash_alg``),
``public_transparency.evaluate_public_transparency`` (the witness-quorum threshold), ``evalclaim.check_freshness``
(``max_age_seconds``), ``evidence_pack.verify_evidence_pack`` (``type`` and ``packVersion``), and one surface the
re-reading had not named, ``sdjwt_issue.present_with_key_binding`` (``iat``, ``aud`` and ``nonce``), a producer
whose own refusals are ValueErrors that name what they refuse.

THREE OF THE FOUR MEASURED CASES are held one by one as well; the property reaches ``evaluate_policy`` and
``evaluate_public_transparency`` on their base cases. The property reaches a message only where a legitimate base
case leads to it, and the replay guard of ``persample.verify_sample_opening`` is reached only through an inclusion
that holds under an index of 663 digits, which no change of one leaf builds.

The limit is process-wide, so each call sets it and restores the previous value.
"""
from __future__ import annotations

import base64
import functools
import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
for _p in (str(REPO / "src"), str(REPO / "tests")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import test_a_verdict_surface_holds_its_verdict_at_every_argument as _teil2  # noqa: E402

_HAT_GRENZE = hasattr(sys, "set_int_max_str_digits")
_UNTEN = sys.int_info.str_digits_check_threshold if _HAT_GRENZE else 0
_VORGABE = sys.int_info.default_max_str_digits if _HAT_GRENZE else 0
#: (the integer, its name, the limit under which it is written): 701 digits under the lowest limit, within the
#: integer budget of 8192 bits; and 5001 digits under the default limit, past that budget.
_PROBEN = ((10 ** 700, "10**700", _UNTEN), (10 ** 5000, "10**5000", _VORGABE))
#: The text CPython gives the int-to-str error; the detector names exactly this family.
_MARKE = "integer string conversion"


class _Entkommen(Exception):
    """The int-to-str ValueError, seen leaving a surface."""


def _unter_grenze(grenze: int, aufruf):
    vorher = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(grenze)
    try:
        return aufruf()
    finally:
        sys.set_int_max_str_digits(vorher)


def _bewacht(fn):
    """``fn`` with the same signature (``functools.wraps``, which `inspect.signature` follows): an int-to-str
    ValueError out of the call, or out of reading its result as a caller reads it (`_teil2._urteil`), becomes
    `_Entkommen`; every other outcome passes through unchanged."""
    @functools.wraps(fn)
    def huelle(*args, **kwargs):
        try:
            ergebnis = fn(*args, **kwargs)
            _teil2._urteil(ergebnis)
        except ValueError as exc:
            if _MARKE in str(exc):
                raise _Entkommen(str(exc)) from exc
            raise
        return ergebnis
    return huelle


def _entkommt(fn, argumente: dict, grenze: int) -> bool:
    """Whether the int-to-str ValueError leaves ``fn`` called as `_teil2._rufe` calls it, under ``grenze``."""
    return _unter_grenze(grenze, lambda: _teil2._rufe(_bewacht(fn), argumente)) == ("raised", "_Entkommen")


@unittest.skipUnless(_HAT_GRENZE, "this interpreter has no int-to-str limit to lower")
class TheLimitBinds(unittest.TestCase):

    def test_CONTROL_each_probe_cannot_be_written_under_its_limit(self) -> None:
        """Without this the cases below would pass for a reason that has nothing to do with the surfaces."""
        for wert, _name, grenze in _PROBEN:
            with self.assertRaises(ValueError):
                _unter_grenze(grenze, lambda w=wert: str(w))

    def test_CONTROL_the_detector_sees_a_planted_escape_and_nothing_else(self) -> None:
        """A surface that writes its integer with a plain f-string is caught; one that writes it through the bounded
        renderer, one that raises another ValueError and one that raises a typed refusal are not."""
        from proofbundle.budget import render_safe
        from proofbundle.errors import BundleFormatError

        def roh(n):
            return {"ok": False, "detail": f"bound {n}"}

        def begrenzt(n):
            return {"ok": False, "detail": f"bound {render_safe(n)}"}

        def anderer_fehler(n):
            raise ValueError("a contract of its own")

        def typisiert(n):
            raise BundleFormatError(f"refused {render_safe(n)}")
        self.assertTrue(_entkommt(roh, {"n": 10 ** 700}, _UNTEN))
        for fn in (begrenzt, anderer_fehler, typisiert):
            self.assertFalse(_entkommt(fn, {"n": 10 ** 700}, _UNTEN), fn.__name__)


@unittest.skipUnless(_HAT_GRENZE, "this interpreter has no int-to-str limit to lower")
class ThreeOfTheFourMeasuredCasesGetAResult(unittest.TestCase):
    """Three of the four cases of docs/residual_risk/RESTRISIKO_661.md lines 63 to 66, each as the re-reading measured
    it; the property below reaches the fourth, the witness-quorum threshold of evaluate_public_transparency."""

    def test_persample_replay_guard_under_an_index_of_663_digits(self) -> None:
        from proofbundle.persample import verify_sample_opening
        letzter = 2 ** 2200                                    # the last leaf of a tree of 2**2200 + 1 entries
        satz = {"idx": 0, "id": "a"}                           # trips the guard: its idx is not the proven index
        salz = base64.urlsafe_b64encode(b"\x11" * 16).decode().rstrip("=")
        offenlegung = base64.urlsafe_b64encode(json.dumps([salz, satz]).encode()).decode().rstrip("=")
        blatt = hashlib.sha256(b"\x00" + offenlegung.encode("ascii")).digest()
        links = bytes([7]) * 32
        wurzel = hashlib.sha256(b"\x01" + links + blatt).digest()
        oeffnung = {"index": letzter, "disclosure": offenlegung, "proof_b64": [base64.b64encode(links).decode()]}
        ergebnis = _unter_grenze(_UNTEN, lambda: verify_sample_opening(
            oeffnung, base64.b64encode(wurzel).decode(), letzter + 1))
        self.assertIs(ergebnis["ok"], False)
        self.assertIn("replay guard", ergebnis["detail"])

    def test_check_freshness_with_a_bound_that_cannot_be_written(self) -> None:
        from datetime import datetime, timezone

        from proofbundle.evalclaim import check_freshness
        jetzt = datetime(2026, 11, 29, tzinfo=timezone.utc)
        for wert, _name, grenze in _PROBEN:
            ergebnis = _unter_grenze(grenze, lambda w=wert: check_freshness(
                {"timestamp": "2026-11-28T00:00:00Z"}, max_age_seconds=w, now=jetzt))
            self.assertIs(ergebnis["parsed"], True)
            self.assertIs(ergebnis["fresh"], True)

    def test_evidence_pack_with_a_type_or_version_that_cannot_be_written(self) -> None:
        from proofbundle.evidence_pack import _PACK_TYPE, verify_evidence_pack
        for pack in ({"type": 10 ** 700}, {"type": _PACK_TYPE, "packVersion": 10 ** 700}):
            ergebnis = _unter_grenze(_UNTEN, lambda p=pack: verify_evidence_pack(p))
            self.assertIs(ergebnis["ok"], False)
            self.assertEqual(ergebnis["status"], "malformed_pack")


@unittest.skipUnless(_HAT_GRENZE, "this interpreter has no int-to-str limit to lower")
class EverySurfaceGetsAResultAtEveryLeaf(_teil2._Mit):

    def test_no_int_to_str_error_escapes_any_base_case_at_any_leaf(self) -> None:
        entkommen: "list[str]" = []
        gerufen = 0
        for fall in self.faelle:
            for p, wert in fall.argumente.items():
                blaetter = _teil2._blaetter(wert)
                # the whole argument as one more leaf, unless the argument is a leaf itself
                for pfad, _blatt in blaetter + ([] if any(not q for q, _ in blaetter) else [((), wert)]):
                    for zahl, name, grenze in _PROBEN:
                        argumente = {k: _teil2._kopie(v) for k, v in fall.argumente.items()}
                        argumente[p] = _teil2._ersetzt(_teil2._kopie(wert), pfad, zahl) if pfad else zahl
                        gerufen += 1
                        if _entkommt(fall.fn, argumente, grenze):
                            entkommen.append(f"{fall.name}({p}) at {list(pfad)} with {name}")
        print(f"\nUNWRITABLE INTEGER: {gerufen} calls over {len(self.faelle)} base cases; escapes ({len(entkommen)}): "
              f"{entkommen}")
        self.assertGreater(gerufen, 2000)
        self.assertEqual(entkommen, [], f"{len(entkommen)} calls let the int-to-str ValueError escape")


if __name__ == "__main__":
    unittest.main()
