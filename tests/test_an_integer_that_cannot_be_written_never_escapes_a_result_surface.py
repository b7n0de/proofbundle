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

THE GENERATOR, HARDENED AFTER THE DEEP GATE D FOR 7.0.0 (findings C700R3-L6-01, -02, -03 and -06, measured at
2023dcba). Four escapes passed this property, because it could not reach them: part two's walk (`_teil2._blaetter`)
does not descend into a dataclass, so the ``old_tree_size`` of a ``ConsistencyProof`` and the ``time`` of an
``ArchiveTimeStamp`` were never replaced, and no base case called ``evaluate_public_transparency`` with a consistency
proof, the renewal producers with a signature, or ``build_eval_claim``. This file now walks with its own
`_blaetter_tief`, which descends into every field a dataclass takes at construction, and adds those surfaces as base
cases of its own (`_grundfaelle_der_klasse`). Part two keeps its walk, so its exact denominators do not move.
"""
from __future__ import annotations

import base64
import dataclasses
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


def _ist_dataclass(wert) -> bool:
    return dataclasses.is_dataclass(wert) and not isinstance(wert, type)


def _blaetter_tief(wert, pfad: tuple = (), tiefe: int = 0) -> "list[tuple[tuple, object]]":
    """The leaves of an argument, as `_teil2._blaetter` finds them, and the fields of a dataclass besides: each field
    its constructor takes is a step ``("@", name)``. A field the constructor does not take cannot be replaced, so it
    is not walked."""
    if tiefe > 12:
        return []
    if type(wert) is dict:
        out: list = []
        for k, v in wert.items():
            out += _blaetter_tief(v, pfad + (k,), tiefe + 1)
        return out
    if type(wert) in (list, tuple):
        out = []
        for i, v in enumerate(wert):
            out += _blaetter_tief(v, pfad + (i,), tiefe + 1)
        return out
    if _ist_dataclass(wert):
        out = []
        for feld in dataclasses.fields(wert):
            if feld.init:
                out += _blaetter_tief(getattr(wert, feld.name), pfad + (("@", feld.name),), tiefe + 1)
        return out
    return [(pfad, wert)]


def _ersetzt_tief(wert, pfad: tuple, neu):
    """A copy of ``wert`` with the leaf at ``pfad`` (`_blaetter_tief`) replaced by ``neu``; a dataclass is rebuilt with
    ``dataclasses.replace``, a frozen one included."""
    if not pfad:
        return neu
    kopf, *rest = pfad
    if _ist_dataclass(wert) and type(kopf) is tuple and kopf[:1] == ("@",):
        return dataclasses.replace(wert, **{kopf[1]: _ersetzt_tief(getattr(wert, kopf[1]), tuple(rest), neu)})
    if type(wert) is dict:
        k = dict(wert)
        k[kopf] = _ersetzt_tief(wert[kopf], tuple(rest), neu)
        return k
    if type(wert) in (list, tuple):
        k = list(wert)
        k[kopf] = _ersetzt_tief(wert[kopf], tuple(rest), neu)
        return type(wert)(k)
    return wert


def _grundfaelle_der_klasse() -> "list":
    """Base cases for the surfaces of the deep gate D for 7.0.0 that part two does not call this way: the evaluation
    with a consistency proof (C700R3-L6-01), the renewal producers that sign (L6-02, L6-06) and the digest over an
    ArchiveTimeStamp, and `build_eval_claim` with samples (L6-03). Each on a legitimate input built by this package's
    own producers, and each must answer the same twice, as part two asks of its base cases."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from proofbundle import checkpoint as cp, merkle, renewal as rn
    from proofbundle.evalclaim import build_eval_claim
    from proofbundle.public_transparency import ConsistencyProof, evaluate_public_transparency

    t = Ed25519PrivateKey.from_private_bytes(b"\x07" * 32)
    origin = "example.org/log"
    blaetter = [bytes([i]) for i in range(7)]
    note = cp.sign_checkpoint(origin, 7, merkle.merkle_tree_hash(blaetter), t, origin)
    beweis = ConsistencyProof(
        old_origin=origin, old_tree_size=4, old_root_b64=base64.b64encode(merkle.merkle_tree_hash(blaetter[:4])).decode(),
        proof_b64=[base64.b64encode(h).decode() for h in merkle.consistency_proof(blaetter, 4)])
    signiert = {"sig_alg": "ed25519", "signers": {"ed25519": t}}
    folge = rn.build_initial_sequence(["ab" * 32], hash_alg="sha256", time=10, **signiert)
    wurzel = base64.b64encode(hashlib.sha256(b"samples").digest()).decode()
    roh = [
        ("public_transparency.evaluate_public_transparency", evaluate_public_transparency,
         {"signed_note": note, "policy": {"requireSignedCheckpoint": True, "requireConsistencyProof": True},
          "log_vkey": cp.vkey(origin, t.public_key().public_bytes_raw()), "consistency_proof": beweis}),
        ("renewal.build_initial_sequence", rn.build_initial_sequence,
         {"data_digests": ["ab" * 32], "hash_alg": "sha256", "time": 10, **signiert}),
        ("renewal.renew_timestamp", rn.renew_timestamp, {"sequence": folge, "time": 20, **signiert}),
        ("renewal.renew_hashtree", rn.renew_hashtree,
         {"sequence": folge, "data_digests": ["ab" * 32], "new_hash_alg": "sha512", "time": 20, **signiert}),
        ("renewal.anchor_proof_digest", rn.anchor_proof_digest, {"ats": folge[0][0]}),
        ("evalclaim.build_eval_claim", build_eval_claim,
         {"suite": "s", "suite_version": "1", "metric": "acc", "comparator": ">=", "threshold": "0.8", "score": "0.9",
          "n": 5, "model_id": "m", "dataset_id": "d", "issuer": "", "timestamp": "2026-07-11T00:00:00Z",
          "samples": {"root_b64": wurzel, "n": 5, "leaf_alg": "sha256-rfc6962-sdjwt-v1"},
          "model_salt": b"\x01" * 16, "dataset_salt": b"\x02" * 16}),
    ]
    faelle = []
    for name, fn, argumente in roh:
        erstes = _teil2._rufe(fn, {k: _teil2._kopie(v) for k, v in argumente.items()})
        zweites = _teil2._rufe(fn, {k: _teil2._kopie(v) for k, v in argumente.items()})
        assert erstes == zweites and erstes[0] == "answered", f"{name}: no valid base case: {erstes}"
        faelle.append(_teil2._Grundfall(name, fn, argumente, erstes))
    return faelle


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
class TheOriginTokenIsTotalUnderEveryLimit(unittest.TestCase):
    """The one root of the 36 escapes the hardened walk found at the fix tree of 7.0.0: `errors._tag_part` wrote a
    token part of another type than None, bytes and str with ``str()``, so a check name or detail of 701 digits
    raised out of ``policy.evaluate_policy`` and ``intoto.svr_properties``. The encoding is promised total."""

    def _ergebnis(self, name):
        from proofbundle.errors import VerificationResult
        r = VerificationResult()
        r.add("ed25519-signature", True, "payload signed by stated key")
        r.checks[0].name = name
        return r

    def test_a_token_stamped_under_the_default_limit_is_authentic_under_the_lowest(self) -> None:
        r = self._ergebnis(10 ** 700)
        _unter_grenze(_VORGABE, r.stamp_origin)
        self.assertIs(_unter_grenze(_UNTEN, r.origin_authentic), True)

    def test_an_unwritable_value_gets_a_token_and_another_value_another_one(self) -> None:
        for name in (10 ** 700, 10 ** 5000, [10 ** 700]):
            with self.subTest(name=type(name).__name__):
                r = self._ergebnis(name)
                _unter_grenze(_UNTEN, r.stamp_origin)
                self.assertIsInstance(r.verified_origin, str)
        a, b = self._ergebnis(10 ** 700), self._ergebnis(10 ** 700 + 1)
        _unter_grenze(_UNTEN, a.stamp_origin)
        _unter_grenze(_UNTEN, b.stamp_origin)
        self.assertNotEqual(a.verified_origin, b.verified_origin, "two integers share a token part")
        c, d = self._ergebnis(1), self._ergebnis("1")
        c.stamp_origin()
        d.stamp_origin()
        self.assertNotEqual(c.verified_origin, d.verified_origin, "an int and a str share a token part")


@unittest.skipUnless(_HAT_GRENZE, "this interpreter has no int-to-str limit to lower")
class EverySurfaceGetsAResultAtEveryLeaf(_teil2._Mit):

    def test_no_int_to_str_error_escapes_any_base_case_at_any_leaf(self) -> None:
        entkommen: "list[str]" = []
        gerufen = 0
        faelle = list(self.faelle) + _grundfaelle_der_klasse()
        for fall in faelle:
            for p, wert in fall.argumente.items():
                blaetter = _blaetter_tief(wert)
                # the whole argument as one more leaf, unless the argument is a leaf itself
                for pfad, _blatt in blaetter + ([] if any(not q for q, _ in blaetter) else [((), wert)]):
                    for zahl, name, grenze in _PROBEN:
                        argumente = {k: _teil2._kopie(v) for k, v in fall.argumente.items()}
                        argumente[p] = _ersetzt_tief(_teil2._kopie(wert), pfad, zahl) if pfad else zahl
                        gerufen += 1
                        if _entkommt(fall.fn, argumente, grenze):
                            entkommen.append(f"{fall.name}({p}) at {list(pfad)} with {name}")
        print(f"\nUNWRITABLE INTEGER: {gerufen} calls over {len(faelle)} base cases; escapes ({len(entkommen)}): "
              f"{entkommen}")
        self.assertGreater(gerufen, 2000)
        self.assertEqual(entkommen, [], f"{len(entkommen)} calls let the int-to-str ValueError escape")

    def test_CONTROL_the_deeper_walk_reaches_the_four_leaves_of_the_deep_gate(self) -> None:
        """The leaves the deep gate D found are leaves of this walk: without this the property above could pass because
        the walk misses them again, as part two's walk does."""
        namen = {f.name: f for f in _grundfaelle_der_klasse()}
        erwartet = {
            "public_transparency.evaluate_public_transparency": ("consistency_proof", (("@", "old_tree_size"),)),
            "renewal.anchor_proof_digest": ("ats", (("@", "time"),)),
            "renewal.renew_timestamp": ("sequence", (0, 0, ("@", "time"))),
        }
        for name, (argument, pfad) in erwartet.items():
            with self.subTest(surface=name):
                wert = namen[name].argumente[argument]
                self.assertIn(pfad, [q for q, _ in _blaetter_tief(wert)])
                self.assertNotIn(pfad, [q for q, _ in _teil2._blaetter(wert)])


if __name__ == "__main__":
    unittest.main()
