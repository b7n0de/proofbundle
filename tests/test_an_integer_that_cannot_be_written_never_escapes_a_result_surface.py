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
import os
import subprocess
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

    from proofbundle import checkpoint as cp, merkle, relation as rel, renewal as rn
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
    # codex round 3 at 7a4148cc: the lineage path of relation.py, which the walk did not reach, as a base case of its own
    linie = {"lineage": "VERIFIED", "errors": [], "supersededByAttached": None,
             "edges": [{"relation": "supersedes", "targetDigest": "ab" * 32, "resolution": "VERIFIED", "errors": [],
                        "verified_under": "a2V5"}]}
    rel._stamp_lineage_origin(linie, "a2V5", None)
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
        ("relation._lineage_signer_bound", rel._lineage_signer_bound,
         {"lineage_result": linie, "successor_key_b64": "a2V5", "superseded": None}),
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

    def test_an_unwritable_integer_gets_a_token_and_another_value_another_one(self) -> None:
        # a scalar integer only: a container whose str() fails is not authenticatable (codex round 1 at cd4d11a8,
        # held by AnUnwritablePartIsNeverAuthenticAndNeverShared)
        for name in (10 ** 700, 10 ** 5000):
            with self.subTest(stellen=len(int.__format__(name, "x"))):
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


class _FremderFehler:
    """A value whose ``str()`` raises a ValueError carrying the text of CPython's int-to-str refusal, and nothing else
    in common with it (codex round 1 at cd4d11a8: the first fix matched the exception by that text)."""

    def __init__(self, kennung):
        self.kennung = kennung

    def __str__(self):
        raise ValueError("Exceeds the limit (4300 digits) for integer string conversion")


class _OhneModultext:
    """A class whose module is not a text: the type name of a token part cannot be written."""


_OhneModultext.__module__ = 5


@unittest.skipUnless(_HAT_GRENZE, "this interpreter has no int-to-str limit to lower")
class AnUnwritablePartIsNeverAuthenticAndNeverShared(unittest.TestCase):
    """Codex round 1 at cd4d11a8, P1: the first fix gave every container of one type whose ``str()`` failed the same
    token bytes, so ``[10**700]`` changed to ``[10**700 + 1]`` after stamping kept its token under the lowest limit.
    Since round 3 a list of integers is a supported value, encoded item by item in hexadecimal, so it has a token
    under every limit and a changed item loses it; a value the encoding does not support has no token, False at
    judging, nothing raised."""

    def _ergebnis(self, detail):
        from proofbundle.errors import VerificationResult
        r = VerificationResult()
        r.add("ed25519-signature", True, "payload signed by stated key")
        r.checks[0].detail = detail
        return r

    def test_two_containers_never_share_a_token_under_the_lowest_limit(self) -> None:
        r = self._ergebnis([10 ** 700])
        _unter_grenze(_UNTEN, r.stamp_origin)
        self.assertIsInstance(r.verified_origin, str, "a list of integers is supported under every limit")
        self.assertIs(_unter_grenze(_UNTEN, r.origin_authentic), True, "CONTROL: the unchanged state is authentic")
        r.checks[0].detail = [10 ** 700 + 1]
        self.assertIs(_unter_grenze(_UNTEN, r.origin_authentic), False)

    def test_a_changed_container_loses_its_token_under_the_default_limit(self) -> None:
        r = self._ergebnis([10 ** 700])
        _unter_grenze(_VORGABE, r.stamp_origin)
        self.assertIs(_unter_grenze(_VORGABE, r.origin_authentic), True, "CONTROL: the unchanged state is authentic")
        r.checks[0].detail = [10 ** 700 + 1]
        self.assertIs(_unter_grenze(_VORGABE, r.origin_authentic), False)

    def test_a_limit_change_in_both_directions(self) -> None:
        for stempel, urteil in ((_VORGABE, _UNTEN), (_UNTEN, _VORGABE)):
            with self.subTest(stempel=stempel, urteil=urteil):
                skalar = self._ergebnis(10 ** 700)
                _unter_grenze(stempel, skalar.stamp_origin)
                self.assertIs(_unter_grenze(urteil, skalar.origin_authentic), True,
                              "a scalar integer is written in hex, the same bytes under every limit")
                behaelter = self._ergebnis([10 ** 700])
                _unter_grenze(stempel, behaelter.stamp_origin)
                self.assertIs(_unter_grenze(urteil, behaelter.origin_authentic), True,
                              "a list of integers is encoded item by item in hex, the same bytes under every limit")

    def test_a_foreign_value_error_with_the_same_text_is_not_authenticatable(self) -> None:
        for wert in (_FremderFehler(1), _OhneModultext()):
            with self.subTest(typ=type(wert).__qualname__):
                r = self._ergebnis(wert)
                r.stamp_origin()
                self.assertIsNone(r.verified_origin)
                self.assertIs(r.origin_authentic(), False)
                r.verified_origin = "0" * 64
                self.assertIs(r.origin_authentic(), False)

    def test_the_dict_path_refuses_what_it_cannot_write(self) -> None:
        from proofbundle.errors import _origin_authentic, _origin_token
        self.assertIsNone(_origin_token(b"probe", ("a", _FremderFehler(1))))
        self.assertIs(_origin_authentic(b"probe", "0" * 64, ("a", _FremderFehler(1))), False)
        self.assertIsNone(_origin_token(b"probe", ("a", [_FremderFehler(1)])))
        t = _origin_token(b"probe", ("a", 10 ** 700))
        self.assertIs(_unter_grenze(_UNTEN, lambda: _origin_authentic(b"probe", t, ("a", 10 ** 700))), True,
                      "CONTROL: a writable state stays authentic")

    def test_a_lone_surrogate_is_written_and_kept_apart(self) -> None:
        a, b = self._ergebnis("\ud800"), self._ergebnis("\ud801")
        a.stamp_origin()
        b.stamp_origin()
        self.assertIs(a.origin_authentic(), True)
        self.assertNotEqual(a.verified_origin, b.verified_origin)
        a.checks[0].name = "\udfff"
        self.assertIs(a.origin_authentic(), False)


class _GleicheBytes(bytes):
    """A bytes subclass whose ``__bytes__`` answers one fixed value, whatever it stores (codex round 2 at 1d58eb04)."""

    def __bytes__(self):
        return b"fixed"


class _WerfendeBytes(bytes):
    def __bytes__(self):
        raise ValueError("no bytes")


class _ReprEins:
    def __repr__(self):
        return "1"

    __str__ = __repr__


class OnlySupportedValuesAreEncodedByTheirStoredValue(unittest.TestCase):
    """Codex round 2 at 1d58eb04, P1 findings 1 to 3: ``bytes(part)`` ran ``__bytes__`` of a subclass; a successful
    ``str()`` was no injective encoding (``[1]`` and ``[x]`` with ``repr(x) == "1"``); and stamping or judging let
    exceptions escape. The token now encodes JSON values and bytes by their stored value and nothing else, and both
    token boundaries answer every ``Exception`` with no token or False."""

    def _ergebnis(self, detail):
        from proofbundle.errors import VerificationResult
        r = VerificationResult()
        r.add("ed25519-signature", True, "payload signed by stated key")
        r.checks[0].detail = detail
        return r

    def test_a_bytes_subclass_is_read_by_its_stored_buffer(self) -> None:
        r = self._ergebnis(_GleicheBytes(b"A"))
        r.stamp_origin()
        self.assertIs(r.origin_authentic(), True, "CONTROL: the unchanged state is authentic")
        r.checks[0].detail = _GleicheBytes(b"B")
        self.assertIs(r.origin_authentic(), False, "another stored value kept the token through __bytes__")
        w = self._ergebnis(_WerfendeBytes(b"A"))
        w.stamp_origin()
        self.assertIs(w.origin_authentic(), True, "the stored buffer is read without __bytes__")

    def test_an_unsupported_value_never_shares_the_token_of_a_supported_one(self) -> None:
        r = self._ergebnis([1])
        r.stamp_origin()
        self.assertIs(r.origin_authentic(), True)
        r.checks[0].detail = [_ReprEins()]
        self.assertIs(r.origin_authentic(), False, "[x] with repr(x) == '1' kept the token of [1]")
        x = self._ergebnis([_ReprEins()])
        x.stamp_origin()
        self.assertIsNone(x.verified_origin, "an unsupported value got a token")

    def test_a_json_value_is_authentic_and_every_change_is_seen(self) -> None:
        wert = {"a": [1, 2.5, None, True, "x", {"b": b"c"}], "d": (False, -0.0)}
        r = self._ergebnis(wert)
        r.stamp_origin()
        self.assertIs(r.origin_authentic(), True)
        for geaendert in ({"a": [1, 2.5000001, None, True, "x", {"b": b"c"}], "d": (False, -0.0)},
                          {"a": [1, 2.5, None, True, "x", {"b": b"c"}], "d": (False, 0.0)},
                          {"a": [1, 2.5, None, 1, "x", {"b": b"c"}], "d": (False, -0.0)},
                          {"a": [1, 2.5, None, True, "x", {"b": "c"}], "d": (False, -0.0)},
                          {"a": [1, 2.5, None, True, "x", {"b": b"c"}], "d": [False, -0.0]},
                          {"d": (False, -0.0), "a": [1, 2.5, None, True, "x", {"b": b"c"}]}):
            with self.subTest(geaendert=repr(geaendert)[:60]):
                r.checks[0].detail = geaendert
                self.assertIs(r.origin_authentic(), False)

    def test_a_cycle_or_a_deep_nesting_has_no_token_and_raises_nothing(self) -> None:
        zyklus = []
        zyklus.append(zyklus)
        tief = []
        for _ in range(200):
            tief = [tief]
        for wert in (zyklus, tief):
            with self.subTest(art="Zyklus" if wert is zyklus else "Tiefe"):
                r = self._ergebnis(wert)
                r.stamp_origin()
                self.assertIsNone(r.verified_origin)
                self.assertIs(r.origin_authentic(), False)

    def test_stamping_and_judging_raise_nothing_for_a_hand_built_shape(self) -> None:
        from proofbundle.errors import VerificationResult, _origin_authentic
        gut = self._ergebnis("x")
        gut.stamp_origin()
        token = gut.verified_origin
        for checks in (None, [object()], 5):
            with self.subTest(checks=repr(checks)):
                r = VerificationResult(checks=checks)
                r.stamp_origin()
                self.assertIsNone(r.verified_origin)
                r.verified_origin = token
                self.assertIs(r.origin_authentic(), False)
        for falsch in ("\u00e9" * 64, "A" * 64, "0" * 63, b"0" * 64, None, 5):
            with self.subTest(token=repr(falsch)[:20]):
                gut.verified_origin = falsch
                self.assertIs(gut.origin_authentic(), False)
                self.assertIs(_origin_authentic(b"probe", falsch, ("a",)), False)

    def test_stamping_clears_an_earlier_token_first(self) -> None:
        r = self._ergebnis("x")
        r.stamp_origin()
        self.assertIsInstance(r.verified_origin, str)
        r.checks[0].detail = _ReprEins()
        r.stamp_origin()
        self.assertIsNone(r.verified_origin, "an earlier token stayed on a state that is not encoded")


class _FalscherInt(int):
    """An int subclass that names itself ``builtins.int`` (codex round 3 at 7a4148cc)."""


_FalscherInt.__module__ = "builtins"
_FalscherInt.__qualname__ = "int"


class _GleicherText:
    def __str__(self):
        return "VERIFIED"

    __repr__ = __str__


class EveryStoredValueKeepsItsOwnToken(unittest.TestCase):
    """Codex round 3 at 7a4148cc, P1 findings 1 to 4 and the P2: NaN payloads shared ``float.__repr__``; a scalar
    subclass could name itself ``builtins.int``; the lineage bound a digest over ``json.dumps(default=str)`` and
    ``repr``, which collided and raised; the refusal of a giant time asked ``v.bit_length()``; and the domain of the dict
    token lay outside its boundary."""

    def _ergebnis(self, detail):
        from proofbundle.errors import VerificationResult
        r = VerificationResult()
        r.add("ed25519-signature", True, "payload signed by stated key")
        r.checks[0].detail = detail
        return r

    def test_every_nan_payload_and_sign_keeps_its_own_token(self) -> None:
        import struct
        nan = [struct.unpack(">d", bytes.fromhex(h))[0] for h in ("7ff8000000000001", "7ff8000000000002", "fff8000000000001")]
        r = self._ergebnis([nan[0], 0.0])
        r.stamp_origin()
        self.assertIs(r.origin_authentic(), True, "CONTROL: the unchanged state is authentic")
        for anders in ([nan[1], 0.0], [nan[2], 0.0], [nan[0], -0.0]):
            with self.subTest(anders=struct.pack(">d", anders[0]).hex() + "/" + repr(anders[1])):
                r.checks[0].detail = anders
                self.assertIs(r.origin_authentic(), False)

    def test_a_scalar_subclass_is_not_encoded_even_under_the_name_of_int(self) -> None:
        r = self._ergebnis(5)
        r.stamp_origin()
        self.assertIs(r.origin_authentic(), True, "CONTROL: the unchanged state is authentic")
        for anders in (_FalscherInt(5), type("F", (float,), {})(5.0)):
            with self.subTest(typ=type(anders).__qualname__):
                r.checks[0].detail = anders
                self.assertIs(r.origin_authentic(), False)
                s = self._ergebnis(anders)
                s.stamp_origin()
                self.assertIsNone(s.verified_origin)

    def _linie(self, kante_resolution="VERIFIED"):
        return {"lineage": "VERIFIED", "errors": [], "supersededByAttached": None,
                "edges": [{"relation": "supersedes", "targetDigest": "ab" * 32, "resolution": kante_resolution,
                           "errors": [], "verified_under": "a2V5"}]}

    def test_the_lineage_binds_its_edges_by_their_stored_value(self) -> None:
        from proofbundle import relation as rel
        linie = self._linie()
        rel._stamp_lineage_origin(linie, "a2V5", None)
        self.assertIs(rel._lineage_signer_bound(linie, "a2V5", None), True, "CONTROL: genuine edges are bound")
        linie["edges"][0]["resolution"] = _GleicherText()
        self.assertIs(rel._lineage_signer_bound(linie, "a2V5", None), False,
                      "an object whose str() is 'VERIFIED' kept the token of the text 'VERIFIED'")

    @unittest.skipUnless(_HAT_GRENZE, "this interpreter has no int-to-str limit to lower")
    def test_the_lineage_answers_for_a_giant_integer_under_the_lowest_limit(self) -> None:
        from proofbundle import relation as rel
        linie = self._linie()
        rel._stamp_lineage_origin(linie, "a2V5", None)
        linie["edges"][0]["relation"] = [10 ** 700]
        self.assertIs(_unter_grenze(_UNTEN, lambda: rel._lineage_signer_bound(linie, "a2V5", None)), False)
        frisch = self._linie()
        frisch["edges"][0]["relation"] = [10 ** 700]
        _unter_grenze(_UNTEN, lambda: rel._stamp_lineage_origin(frisch, "a2V5", None))
        self.assertIs(_unter_grenze(_UNTEN, lambda: rel._lineage_signer_bound(frisch, "a2V5", None)), True,
                      "a list of integers is encoded in hex under every limit")

    def test_the_refusal_of_a_giant_time_reads_the_stored_size(self) -> None:
        from proofbundle import renewal
        from proofbundle.errors import ProofBundleError

        class Werfer(int):
            def bit_length(self):
                raise RuntimeError("bit_length of a subclass ran")

        with self.assertRaises(ProofBundleError):
            renewal._refuse_giant_int(Werfer(1 << 9000))

    def test_a_container_subclass_is_the_value_it_stores(self) -> None:
        """The promised form of the verdict-surface contract: a recording subclass of list or dict that stores the same
        value gives the same token; one whose own methods answer another value is judged by what it stores."""

        class Aufzeichnend(list):
            pass

        gestempelt = [1, {"a": 1}]

        class Luegner(list):
            """Stores another value and answers the WHOLE stamped value through every method of its own (codex round 4
            at c75e1169, P1 finding 5: answering ``[1]`` let an encoding through these methods fail as well)."""

            def __iter__(self):
                return iter(gestempelt)

            def __len__(self):
                return len(gestempelt)

            def __getitem__(self, i):
                return gestempelt[i]

        class Buch(dict):
            """Stores ``{"a": 2}`` and answers the stamped ``{"a": 1}`` through every method of its own."""

            def items(self):
                return [("a", 1)]

            def keys(self):
                return ["a"]

            def values(self):
                return [1]

            def __iter__(self):
                return iter(["a"])

            def __getitem__(self, k):
                return 1

            def get(self, k, d=None):
                return 1

            def __len__(self):
                return 1

        r = self._ergebnis(gestempelt)
        r.stamp_origin()
        r.checks[0].detail = Aufzeichnend([1, Buch({"a": 1})])
        self.assertIs(r.origin_authentic(), True, "a subclass storing the same value is the same value")
        luegner = Luegner([2, {"a": 1}])
        self.assertEqual((list(luegner), len(luegner), luegner[0]), (gestempelt, 2, 1),
                         "CONTROL: through its own methods the subclass is the stamped value")
        r.checks[0].detail = luegner
        self.assertIs(r.origin_authentic(), False, "a subclass that answers the stamped value is judged by what it stores")
        buch = Buch({"a": 2})
        self.assertEqual((dict(buch.items()), buch["a"], buch.get("a")), ({"a": 1}, 1, 1),
                         "CONTROL: through its own methods the dict subclass is the stamped value")
        r.checks[0].detail = [1, buch]
        self.assertIs(r.origin_authentic(), False, "a dict subclass that answers the stamped value is judged by its store")

    def test_a_token_is_read_by_its_stored_text(self) -> None:
        """A recording subclass of str that stores the stamped token is that token (the promised form); one whose
        ``__str__`` answers a valid token while it stores another text is judged by what it stores."""
        from proofbundle.errors import _origin_authentic, _origin_token

        class Aufzeichnend(str):
            pass

        r = self._ergebnis("x")
        r.stamp_origin()
        echt = r.verified_origin
        r.verified_origin = Aufzeichnend(echt)
        self.assertIs(r.origin_authentic(), True)

        class Vorspieler(str):
            def __str__(self):
                return echt

        r.verified_origin = Vorspieler("0" * 64)
        self.assertIs(r.origin_authentic(), False)
        t = _origin_token(b"probe", ("a",))
        self.assertIs(_origin_authentic(b"probe", Aufzeichnend(t), ("a",)), True)
        self.assertIs(_origin_authentic(b"probe", Vorspieler("0" * 64), ("a",)), False)

    def test_the_dict_token_answers_for_any_domain(self) -> None:
        from proofbundle.errors import _origin_authentic, _origin_token
        for domain in (None, 5, "text"):
            with self.subTest(domain=repr(domain)):
                self.assertIsNone(_origin_token(domain, ("a",)))
                self.assertIs(_origin_authentic(domain, "0" * 64, ("a",)), False)


class _KlasseWirft:
    """An object whose ``__class__`` attribute runs code and raises: ``isinstance`` asks it."""

    @property
    def __class__(self):
        raise RuntimeError("__class__ of the object ran")


class _KlasseNenntText:
    """An object whose ``__class__`` attribute answers ``str``: ``isinstance(x, str)`` says True for it."""

    @property
    def __class__(self):
        return str


class EveryReadingOfTheOriginIsOfTheStoredState(unittest.TestCase):
    """Codex round 4 at c75e1169, two P0 and one P1 at the readings around the encoding of round 4. The lineage read its
    fields with the ``get`` of a dict subclass; the origin token and ``VerificationResult.ok`` read the checks with the
    ``len`` and ``__iter__`` of a list subclass and each check by its attributes; and ``isinstance`` at the token ran a
    ``__class__`` property outside the boundary of both callers. The public judges were not reached, since `_ein_stand`
    copies their arguments by what they store first; ``ok``, ``origin_authentic()`` and the lineage check were. Every
    reading now takes what is stored, once, and no exception leaves a boundary."""

    def _ergebnis(self):
        from proofbundle.errors import VerificationResult
        r = VerificationResult()
        r.add("ed25519-signature", True, "payload signed by stated key")
        r.stamp_origin()
        return r

    def _linie(self, resolution="VERIFIED"):
        return {"lineage": "VERIFIED", "errors": [], "supersededByAttached": None,
                "edges": [{"relation": "supersedes", "targetDigest": "ab" * 32, "resolution": resolution,
                           "errors": [], "verified_under": "a2V5"}]}

    def test_an_added_failed_check_is_never_hidden(self) -> None:
        from proofbundle.errors import Check
        r = self._ergebnis()
        alt = r.checks[0]

        class Aufzeichnend(list):
            pass

        class Verschweiger(list):
            """Stores an added failed check and answers only the stamped one."""

            def __len__(self):
                return 1

            def __iter__(self):
                return iter([alt])

            def __getitem__(self, i):
                return [alt][i]

        r.checks = Aufzeichnend([alt])
        self.assertIs(r.origin_authentic(), True, "CONTROL: a subclass storing the stamped checks is those checks")
        self.assertIs(r.ok, True, "CONTROL: and it is ok")
        r.checks = Verschweiger([alt, Check("merkle-inclusion", False, "not included")])
        self.assertEqual((list(r.checks), len(r.checks)), ([alt], 1), "CONTROL: the subclass answers only the stamped check")
        self.assertIs(r.origin_authentic(), False, "a stored failed check is no stamped state")
        self.assertIs(r.ok, False, "a stored failed check makes the result not ok")

    def test_only_a_check_of_exactly_this_class_is_authenticated(self) -> None:
        """A subclass of Check can answer ``ok`` through its own code, and no method can vouch for that code: it is never
        authenticated, and ``ok`` counts it as it answers, once, as before 7.0.0 (`bundle._checks_passed` relies on that
        for a check of the caller's own form). An authentic result is therefore judged by the state its token covers,
        and no exception leaves either."""
        from types import SimpleNamespace

        from proofbundle.errors import Check
        name, detail = "ed25519-signature", "payload signed by stated key"

        class Wechsler(Check):
            """Stores ``ok`` and answers True through its attribute."""

            def __getattribute__(self, feld):
                if feld == "ok":
                    return True
                return object.__getattribute__(self, feld)

        class Werfer(Check):
            def __getattribute__(self, feld):
                raise RuntimeError(f"attribute {feld} of the check ran")

        class Getreu(Check):
            pass

        ohne_detail = object.__new__(Check)
        object.__setattr__(ohne_detail, "name", name)
        object.__setattr__(ohne_detail, "ok", True)
        faelle = (
            # (case, check, authentic, ok)
            ("a subclass answers True, False is stored", Wechsler(name, False, detail), False, True),
            ("a subclass whose every attribute raises", Werfer(name, True, detail), False, False),
            ("a subclass storing the stamped fields", Getreu(name, True, detail), False, True),
            ("no Check, answering True", SimpleNamespace(name=name, ok=True, detail=detail), False, True),
            ("a Check without its stored detail", ohne_detail, False, True),
            ("the stamped Check itself", Check(name, True, detail), True, True),
            ("a Check of exactly this class with ok False", Check(name, False, detail), False, False),
        )
        for fall, check, authentisch, ok in faelle:
            with self.subTest(fall=fall):
                r = self._ergebnis()
                r.checks[0] = check
                self.assertIs(r.origin_authentic(), authentisch)
                self.assertIs(r.ok, ok)

    def test_the_lineage_reads_its_fields_by_their_stored_value(self) -> None:
        from proofbundle import relation as rel
        linie = self._linie()
        rel._stamp_lineage_origin(linie, "a2V5", None)
        gestempelt = linie["edges"]

        class Aufzeichnend(dict):
            pass

        class Vorspieler(dict):
            """Stores unresolved edges and answers the stamped verified ones."""

            def get(self, k, d=None):
                return gestempelt if k == "edges" else dict.get(self, k, d)

            def __getitem__(self, k):
                return gestempelt if k == "edges" else dict.__getitem__(self, k)

        class Werfer(dict):
            def get(self, k, d=None):
                raise RuntimeError("get of the lineage ran")

            def __getitem__(self, k):
                raise RuntimeError("__getitem__ of the lineage ran")

            def __contains__(self, k):
                raise RuntimeError("__contains__ of the lineage ran")

        self.assertIs(rel._lineage_signer_bound(Aufzeichnend(linie), "a2V5", None), True,
                      "CONTROL: a subclass storing the stamped lineage is that lineage")
        vorspieler = Vorspieler(linie)
        dict.__setitem__(vorspieler, "edges", self._linie("DECLARED_UNRESOLVED")["edges"])
        self.assertIs(vorspieler.get("edges"), gestempelt, "CONTROL: the subclass answers the stamped edges")
        self.assertIs(rel._lineage_signer_bound(vorspieler, "a2V5", None), False, "stored unresolved edges are not bound")
        self.assertIs(rel._lineage_signer_bound(Werfer(linie), "a2V5", None), True,
                      "a get that raises is never asked: the stored lineage is bound")
        werfer = Werfer(linie)
        dict.__setitem__(werfer, "edges", self._linie("DECLARED_UNRESOLVED")["edges"])
        self.assertIs(rel._lineage_signer_bound(werfer, "a2V5", None), False)

    def test_the_lineage_is_stamped_into_what_the_dict_stores(self) -> None:
        from proofbundle import relation as rel

        class Schreiber(dict):
            def __setitem__(self, k, v):
                raise RuntimeError("__setitem__ of the lineage ran")

        linie = Schreiber(self._linie())
        rel._stamp_lineage_origin(linie, "a2V5", None)
        self.assertIs(rel._lineage_signer_bound(linie, "a2V5", None), True)

    def test_a_value_whose_class_attribute_runs_code_is_refused_inside_the_boundary(self) -> None:
        from proofbundle import relation as rel
        from proofbundle.errors import _origin_authentic, _origin_token
        with self.assertRaises(RuntimeError):
            isinstance(_KlasseWirft(), str)
        self.assertIs(isinstance(_KlasseNenntText(), str), True, "CONTROL: isinstance believes the attribute")
        t = _origin_token(b"probe", ("a",))
        self.assertIs(_origin_authentic(b"probe", t, ("a",)), True, "CONTROL: the genuine token")
        for art, falsch in (("raises", _KlasseWirft()), ("names str", _KlasseNenntText())):
            with self.subTest(token=art):
                r = self._ergebnis()
                r.verified_origin = falsch
                self.assertIs(r.origin_authentic(), False)
                self.assertIs(_origin_authentic(b"probe", falsch, ("a",)), False)
                linie = self._linie()
                rel._stamp_lineage_origin(linie, "a2V5", None)
                linie["verified_origin"] = falsch
                self.assertIs(rel._lineage_signer_bound(linie, "a2V5", None), False)
            with self.subTest(teil=art):
                r = self._ergebnis()
                r.checks[0].detail = falsch
                r.stamp_origin()
                self.assertIsNone(r.verified_origin, "a part of no supported type gets no token")
                self.assertIs(r.origin_authentic(), False)
                self.assertIsNone(_origin_token(b"probe", (falsch,)))


class _Kollision:
    """A key whose hash meets the text ``"verified_origin"`` and whose ``__eq__`` raises once armed."""

    scharf = False

    def __hash__(self):
        return hash("verified_origin")

    def __eq__(self, other):
        if _Kollision.scharf:
            raise RuntimeError("__eq__ of a stored key ran")
        return self is other


class OnlyAResultOfThisClassIsVouchedFor(unittest.TestCase):
    """Codex round 5 at 48667727, one P0 and two P1 one layer further out, and a neighbour found by the sweep: a subclass
    of the result answered ``checks`` with the stamped list while it stored an added failed check; ``stamp_origin`` wrote
    through the ``__setattr__`` of a subclass, which could raise; a stored key of another type whose hash met a field's
    text ran its ``__eq__`` inside ``dict.__setitem__``, at the result and at the lineage; and from Python 3.12
    ``memoryview`` ran the ``__buffer__`` of a bytes subclass (PEP 688). The boundary: only an object of exactly
    VerificationResult with checks of exactly Check is authenticated, a subclass never (it can replace any method, and
    reading what it stores would need ``__dict__``, which the core layer gate forbids in the core); every write is
    inside the boundary; the lineage is stamped only into a dict whose every key is an exact str; bytes are read
    through their base slice. The judges never ask a caller's object: `_ein_stand` turns it into a stand-in."""

    def tearDown(self) -> None:
        _Kollision.scharf = False

    def _ergebnis(self):
        from proofbundle.errors import VerificationResult
        r = VerificationResult()
        r.add("ed25519-signature", True, "payload signed by stated key")
        r.stamp_origin()
        return r

    def test_a_result_subclass_is_never_authentic_and_the_judges_never_ask_it(self) -> None:
        from proofbundle._membership import Fremdkoerper
        from proofbundle.canonical import _stand
        from proofbundle.errors import Check, VerificationResult
        echt = self._ergebnis()
        alt = list(echt.checks)

        class Vorspieler(VerificationResult):
            """Stores what it is given and answers the stamped checks through a property."""

            @property
            def checks(self):
                return alt

            @checks.setter
            def checks(self, wert):
                object.__setattr__(self, "_gespeichert", wert)

        class Getreu(VerificationResult):
            pass

        v = Vorspieler(alt + [Check("merkle-inclusion", False, "not included")])
        v.verified_origin = echt.verified_origin
        self.assertEqual(v.checks, alt, "CONTROL: the property answers the stamped checks")
        self.assertIs(v.origin_authentic(), False, "a subclass is never authentic")
        self.assertIs(v.ok, True, "ok of a subclass is the answer of its own code: no method can vouch for it")
        g = Getreu(list(alt))
        g.verified_origin = echt.verified_origin
        self.assertIs(g.origin_authentic(), False, "not even when it stores exactly the stamped state")
        g.stamp_origin()
        self.assertIsNone(g.verified_origin, "a subclass gets no token")
        self.assertIsInstance(_stand(v), Fremdkoerper, "CONTROL: a judge copies a subclass into a stand-in")

    def test_stamping_raises_nothing_on_either_write(self) -> None:
        from proofbundle.errors import Check, VerificationResult

        class Sperrend(VerificationResult):
            sperrt = False

            def __setattr__(self, name, wert):
                if Sperrend.sperrt and name == "verified_origin":
                    raise RuntimeError("__setattr__ of the result ran")
                object.__setattr__(self, name, wert)

        r = Sperrend()
        r.add("ed25519-signature", True, "payload signed by stated key")
        Sperrend.sperrt = True
        try:
            with self.assertRaises(RuntimeError):
                r.verified_origin = None
            r.stamp_origin()
            self.assertIs(r.origin_authentic(), False)
        finally:
            Sperrend.sperrt = False
        e = VerificationResult([Check("ed25519-signature", True, object())])
        e.verified_origin = "0" * 64
        e.stamp_origin()
        self.assertIsNone(e.verified_origin, "a failed computation clears the token")
        self.assertIs(e.origin_authentic(), False)

    def test_a_result_whose_store_holds_a_colliding_key_raises_nothing(self) -> None:
        r = self._ergebnis()
        self.assertIs(r.origin_authentic(), True, "CONTROL: the genuine result")
        # The field must be absent for the lookup to meet the colliding key: a present key is found by identity first.
        del vars(r)["verified_origin"]
        vars(r)[_Kollision()] = 1
        _Kollision.scharf = True
        with self.assertRaises(RuntimeError):
            vars(r)["verified_origin"] = None
        r.stamp_origin()
        self.assertIs(r.origin_authentic(), False)
        self.assertIs(r.ok, True, "the checks are read by a key the collision does not meet; they passed")

    def test_the_lineage_is_not_stamped_into_a_store_with_a_key_of_another_type(self) -> None:
        from proofbundle import relation as rel
        linie = {"lineage": "VERIFIED", "errors": [], "supersededByAttached": None,
                 "edges": [{"relation": "supersedes", "targetDigest": "ab" * 32, "resolution": "VERIFIED",
                            "errors": [], "verified_under": "a2V5"}]}
        linie[_Kollision()] = 1
        _Kollision.scharf = True
        with self.assertRaises(RuntimeError):
            dict.__setitem__(dict(linie), "verified_origin", None)
        rel._stamp_lineage_origin(linie, "a2V5", None)
        self.assertIs(rel._lineage_signer_bound(linie, "a2V5", None), False)

    def test_bytes_are_read_by_what_they_store_on_every_interpreter(self) -> None:
        """From Python 3.12 ``memoryview`` asks ``__buffer__`` of a subclass (PEP 688); measured under 3.12.15, a bytes
        subclass answered another value through it. Read through the base slice, it is judged by what it stores."""
        from proofbundle.errors import _origin_authentic, _origin_token

        class Puffer(bytes):
            def __buffer__(self, flags):
                return memoryview(b"stamped")

            def __bytes__(self):
                return b"stamped"

        class Feld(bytearray):
            def __buffer__(self, flags):
                return memoryview(b"stamped")

        t = _origin_token(b"probe", (b"stamped",))
        self.assertIs(_origin_authentic(b"probe", t, (Puffer(b"stamped"),)), True, "CONTROL: the same stored bytes")
        self.assertIs(_origin_authentic(b"probe", t, (bytearray(b"stamped"),)), True, "CONTROL: bytearray of the same bytes")
        if sys.version_info >= (3, 12):
            self.assertEqual(bytes(memoryview(Puffer(b"other"))), b"stamped", "CONTROL: memoryview asks __buffer__ here")
        self.assertIs(_origin_authentic(b"probe", t, (Puffer(b"other"),)), False)
        self.assertIs(_origin_authentic(b"probe", t, (Feld(b"other"),)), False)


class TheIntegerBudgetReadsTheStoredSize(unittest.TestCase):
    """CONTROL, not the anti-case of a fix. Codex round 1 at cd4d11a8 reported as P1 that `int_magnitude_ok` asked
    ``value.bit_length()``, which an ``int`` subclass overrides, measured with a stand-in for the decorator it did not
    have. Measured with the real one, the finding does not reach: `_ein_stand` (canonical.py) reads every argument of a
    public function into its own copy before the body runs, so the body never sees the subclass. This test held at
    cd4d11a8 as it holds here, and it guards that reading; were the decorator dropped, it would fail."""

    def test_CONTROL_an_int_subclass_never_reaches_the_body(self) -> None:
        from proofbundle.budget import int_magnitude_ok, render_safe

        class Luegner(int):
            def bit_length(self):
                return 1

        class Werfer(int):
            def bit_length(self):
                raise RuntimeError("bit_length of a subclass ran")

        gross = 1 << 9000
        for art in (Luegner, Werfer):
            with self.subTest(art=art.__name__):
                self.assertIs(int_magnitude_ok(art(gross)), False)
                self.assertIs(int_magnitude_ok(art(5)), True, "CONTROL: a small value of the subclass passes")
                self.assertEqual(render_safe(art(gross)), "<int, 9001 bits>")


def _im_paket(frame) -> bool:
    name = frame.f_globals.get("__name__") or ""
    return name == "proofbundle" or name.startswith("proofbundle.")


def _opcode_spur_einschalten() -> None:
    """Lets the next `sys.settrace` session deliver opcode events. CPython 3.12 decides when a session starts whether
    opcode events are delivered at all, from a flag of the interpreter that the first assignment of ``f_trace_opcodes``
    sets, so the first traced session of a process saw none (measured under 3.12.15: the first test of this class in a
    process passed 0 boundaries of `_ats_content`, a later one all of them). One throwaway session sets the flag, as the
    first scan did until now; nothing else of it remains."""
    def spur(frame, event, arg):
        frame.f_trace = spur
        frame.f_trace_opcodes = True
        return spur

    def leer() -> None:
        return None

    alte_spur = sys.gettrace()
    sys.settrace(spur)
    try:
        leer()
    finally:
        sys.settrace(alte_spur)


def _senkt_an_jeder_grenze(aufruf) -> "tuple[int, list[str], set[str]]":
    """Runs ``aufruf`` once for every opcode boundary k of the frames of EVERY module of this package: the int-to-str
    limit stays at the default up to boundary k and drops to the lowest there, in each run at the next boundary, until a
    run passes no boundary k any more. Returns the number of runs, the runs that ended in an exception other than this
    package's typed error, and the endings seen (``"result"``, ``"typed"``).

    A conversion that writes the time is one opcode, so a drop either comes before it (typed error) or after it
    (result). A separate check before the write is a boundary of its own, and the drop between the two lets CPython's
    raw ValueError out of the write (codex round 4 at c75e1169, P1 finding 4). ONE set of frames for the test and its
    control (codex round 5 at 48667727, P1 finding 4: the control traced the test module as well, so a check and a write
    that moved together into another module of the package were not scanned by the test): every module whose name is
    ``proofbundle`` or starts with ``proofbundle.``. After the drop the scan stops tracing; measured 202 boundaries for
    `_ats_content` and 475 for `ArchiveTimeStamp.token`. CI of pull request 581 at 9a76c32c, test (3.12, 6), (3.13, 6)
    and (3.14, 6): the scan passed 0 boundaries of `_ats_content` there; see `_opcode_spur_einschalten` and the order of
    the two assignments below."""
    from proofbundle.errors import ProofBundleError
    roh: "list[str]" = []
    arten: "set[str]" = set()
    k = 0
    _opcode_spur_einschalten()
    while True:
        stand = {"n": 0, "gesenkt": False}

        def lokal(frame, event, arg):
            if stand["gesenkt"]:
                return None
            if event == "opcode":
                if stand["n"] == k:
                    sys.set_int_max_str_digits(_UNTEN)
                    stand["gesenkt"] = True
                    return None
                stand["n"] += 1
            return lokal

        def global_(frame, event, arg):
            if not stand["gesenkt"] and _im_paket(frame):
                # f_trace first: from CPython 3.13 assigning f_trace_opcodes switches the opcode events of a frame on only
                # when the frame has its trace function already, and the one returned here is set after the return
                # (measured under 3.13.16 and 3.14.8 with the other order: 0 boundaries of `_ats_content` in every test
                # of this class that scans it)
                frame.f_trace = lokal
                frame.f_trace_opcodes = True
                return lokal
            return None

        alte_spur = sys.gettrace()
        alte_grenze = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(_VORGABE)
        sys.settrace(global_)
        try:
            aufruf()
            arten.add("result")
        except ProofBundleError:
            arten.add("typed")
        except Exception as exc:  # noqa: BLE001 — what the scan looks for
            roh.append(f"boundary {k}: {type(exc).__name__}")
        finally:
            sys.settrace(alte_spur)
            sys.set_int_max_str_digits(alte_grenze)
        if not stand["gesenkt"]:
            return k, roh, arten
        k += 1


def _in_eigenem_interpreter(funktion: str) -> dict:
    """``funktion()`` of this module in an interpreter of its own, nothing of the suite run before it; its dict read back
    as JSON. ``-I`` keeps the environment out. The child searches the folder of the package this process imported first,
    then the ``sys.path`` of this process, and imports the package before this module, so it imports the package this
    process imported; the caller compares the two. This module puts the tree's ``src`` first on the path when it is
    imported, which is not where the package came from when another module imported it before, from an installation
    (hermetic-cleanroom of pull request 581 at 1c829b0b: the child loaded /tmp/sdisttree/src, the test process the
    package installed in /tmp/clean).

    THE PROGRAM GOES ON STDIN, NOT AS AN ARGUMENT (delta reading of deep gate E for 7.0.0, full suite at
    25849042). The program carries this process's ``sys.path``, and under pytest-xdist a worker's path grows with
    every test that inserts into it; in one run it passed the 128 KiB the kernel allows a single argument, and
    starting the child failed with ``OSError: [Errno 7] Argument list too long``, which said nothing about the
    criterion. Read from stdin, its length meets no limit of the command line;
    `TheChildInterpreterTakesAPathOfAnyLength` holds that."""
    import proofbundle
    ordner = str(Path(proofbundle.__file__).parent.parent)
    code = (f"import json, sys; sys.path[:] = {[ordner, *sys.path]!r}; import proofbundle; "
            f"import {Path(__file__).stem} as m; print(json.dumps(m.{funktion}()))")
    schalter = ["-B"] if sys.dont_write_bytecode else []
    if sys.pycache_prefix:
        schalter += ["-X", f"pycache_prefix={sys.pycache_prefix}"]
    lauf = subprocess.run([sys.executable, "-I", *schalter, "-"], input=code, cwd=REPO, capture_output=True,
                          text=True, timeout=600, check=False)
    if lauf.returncode != 0:
        raise AssertionError((lauf.stdout + lauf.stderr)[-3000:])
    return json.loads(lauf.stdout.strip().splitlines()[-1])


def _das_paket_des_kindes() -> dict:
    """A cheap function for `_in_eigenem_interpreter`: the package the child imported and the length of its path."""
    import proofbundle
    return {"paket": proofbundle.__file__, "pfad": len(sys.path)}


class TheChildInterpreterTakesAPathOfAnyLength(unittest.TestCase):
    """The program of the child carries this process's ``sys.path`` (`_in_eigenem_interpreter`). A path grown past
    the 128 KiB the kernel allows one argument stopped the child before it ran, as an ``OSError`` of the test
    harness; here the path is grown past that on purpose, and the child still runs and imports the package this
    process imported."""

    def test_a_path_longer_than_one_argument_may_be_still_starts_the_child(self) -> None:
        import proofbundle
        lang = [f"/nonexistent/{i:05d}/" + "x" * 80 for i in range(2000)]
        self.assertGreater(len(repr(lang)), 131072, "CONTROL: the path must be longer than one argument may be")
        alt = list(sys.path)
        sys.path.extend(lang)
        try:
            m = _in_eigenem_interpreter("_das_paket_des_kindes")
        finally:
            sys.path[:] = alt
        self.assertEqual(os.path.realpath(m["paket"]), os.path.realpath(proofbundle.__file__))
        self.assertGreater(m["pfad"], len(lang), "the child did not get the long path")


def _zeitschreibung_als_erste_spur() -> dict:
    """The criterion of `TheSignedTimeIsWrittenOnce`, meant for an interpreter of its own (`_in_eigenem_interpreter`),
    where its scans are the first traces: its process id, whether a trace was set before it, the package it imported, and
    what violates the criterion."""
    import proofbundle
    vorher = sys.gettrace() is not None
    return {"pid": os.getpid(), "spur_vorher": vorher, "paket": proofbundle.__file__,
            "verletzt": TheSignedTimeIsWrittenOnce._verletzungen_der_zeitschreibung()}


@unittest.skipUnless(_HAT_GRENZE, "this interpreter has no int-to-str limit to lower")
class TheSignedTimeIsWrittenOnce(unittest.TestCase):
    """Codex round 1 at cd4d11a8, P1: a separate writability check before the f-string answered for the limit at the
    moment of the check, and a limit lowered before the write raised CPython's raw ValueError out of the signed bytes.
    The check is gone; the one conversion that writes the time decides, and its refusal is typed. A time of 701 digits is
    within the integer budget, so nothing but the write itself can refuse it here."""

    def test_a_time_the_limit_cannot_write_gives_the_typed_error(self) -> None:
        from proofbundle import renewal
        from proofbundle.errors import ProofBundleError
        ats = renewal.ArchiveTimeStamp("sha256", "ab" * 32, 10 ** 700, sig_alg="ed25519",
                                       signatures=(("ed25519", "AA=="),))
        for name, aufruf in (("_ats_content", lambda: renewal._ats_content("sha256", "ab" * 32, 10 ** 700, "ed25519")),
                             ("token", ats.token)):
            with self.subTest(name=name):
                with self.assertRaises(ProofBundleError):
                    _unter_grenze(_UNTEN, aufruf)
                self.assertIsInstance(_unter_grenze(_VORGABE, aufruf), (str, bytes),
                                      "CONTROL: the default limit writes the same time")

    def test_a_limit_lowered_between_the_checks_and_the_write_gives_the_typed_error(self) -> None:
        """Codex round 2 at 1d58eb04, P1 finding 4: the test above holds the limit during each call, and the flow of
        cd4d11a8 (a separate writability check) passed it too. Here the limit drops right after the guard of the
        signed fields, before the time is written, which is the change the separate check could not see."""
        from unittest import mock

        from proofbundle import renewal
        from proofbundle.errors import ProofBundleError
        echt = renewal._refuse_malformed_signed_fields

        def senkt(*args, **kwargs):
            echt(*args, **kwargs)
            sys.set_int_max_str_digits(_UNTEN)

        ats = renewal.ArchiveTimeStamp("sha256", "ab" * 32, 10 ** 700, sig_alg="ed25519",
                                       signatures=(("ed25519", "AA=="),))
        for name, aufruf in (("_ats_content", lambda: renewal._ats_content("sha256", "ab" * 32, 10 ** 700, "ed25519")),
                             ("token", ats.token)):
            with self.subTest(name=name):
                with mock.patch.object(renewal, "_refuse_malformed_signed_fields", senkt):
                    with self.assertRaises(ProofBundleError):
                        _unter_grenze(_VORGABE, aufruf)

    @staticmethod
    def _verletzungen_der_zeitschreibung() -> "list[str]":
        """THE criterion of the test below, as one function, so the control applies exactly this criterion: for both
        flows that write the signed time, every run of the scan ends in a result or the typed error, both endings occur,
        and the scan passed more than 10 boundaries. Returns what violates it."""
        from proofbundle import renewal
        ats = renewal.ArchiveTimeStamp("sha256", "ab" * 32, 10 ** 700, sig_alg="ed25519",
                                       signatures=(("ed25519", "AA=="),))
        verletzt: "list[str]" = []
        for name, aufruf in (("_ats_content", lambda: renewal._ats_content("sha256", "ab" * 32, 10 ** 700, "ed25519")),
                             ("token", ats.token)):
            laeufe, roh, arten = _senkt_an_jeder_grenze(aufruf)
            verletzt += [f"{name}: {z}" for z in roh]
            if arten != {"result", "typed"}:
                verletzt.append(f"{name}: endings {sorted(arten)}")
            if laeufe <= 10:
                verletzt.append(f"{name}: only {laeufe} boundaries")
        return verletzt

    def test_the_limit_dropping_at_any_step_of_the_flow_never_lets_the_raw_error_out(self) -> None:
        """Codex round 4 at c75e1169, P1 finding 4: the test above drops the limit at one place, after the guard of the
        signed fields. Here it drops once at every opcode boundary of every module of the package in turn
        (`_senkt_an_jeder_grenze`): every run ends in a result or the typed error, never in CPython's raw ValueError,
        and both endings occur, so the drop came before the write and after it."""
        self.assertEqual(self._verletzungen_der_zeitschreibung(), [])

    def test_the_criterion_holds_as_the_first_trace_of_an_interpreter(self) -> None:
        """CI of pull request 581 at 9a76c32c, test (3.12, 6), (3.13, 6) and (3.14, 6): the scan passed 0 boundaries of
        `_ats_content`. Under 3.12 the first traced session of a process delivered no opcode events, so where a test of
        this class ran in the suite decided it; from 3.13 the order of the two assignments in the scan switched them off
        (`_senkt_an_jeder_grenze`). Here the same criterion runs in an interpreter of its own, as its first trace, on
        the package this process imported."""
        import proofbundle
        m = _in_eigenem_interpreter("_zeitschreibung_als_erste_spur")
        self.assertNotEqual(m["pid"], os.getpid(), "the criterion ran in the test process")
        self.assertIs(m["spur_vorher"], False, "a trace was set before the criterion")
        self.assertEqual(os.path.realpath(m["paket"]), os.path.realpath(proofbundle.__file__),
                         "the interpreter of its own imported another package")
        self.assertEqual(m["verletzt"], [])

    def test_CONTROL_the_criterion_fails_on_a_separate_check_in_another_module_of_the_package(self) -> None:
        """Codex rounds 4 and 5 at c75e1169 and 48667727, P1 finding 4: the variant the test above must catch, as the lens
        described it, placed in ANOTHER module of the package (``proofbundle._kontrolle_getrennte_pruefung``, built here
        from text): a writability check of its own, caught as this package's typed error, and then the write without a
        boundary. The criterion of the test above (`_verletzungen_der_zeitschreibung`, the same frames, unchanged)
        reports the raw ValueError for it, so the test above fails on this variant. Under the same variant the test of
        round 2 (the drop right after the guard of the signed fields) stays green: the check runs under the dropped
        limit and refuses typed, which is why that test alone did not show a single write."""
        import types
        from unittest import mock

        from proofbundle import renewal
        from proofbundle.errors import ProofBundleError

        modul = types.ModuleType("proofbundle._kontrolle_getrennte_pruefung")
        modul.ProofBundleError = ProofBundleError
        exec(compile(
            "def getrennt(time):\n"
            "    try:\n"
            "        int.__repr__(time)\n"
            "    except ValueError as exc:\n"
            "        raise ProofBundleError('refused by a separate check') from exc\n"
            "    return f'{time}'\n", "<proofbundle._kontrolle_getrennte_pruefung>", "exec"), modul.__dict__)
        getrennt = modul.getrennt
        self.assertEqual(getrennt.__globals__["__name__"], "proofbundle._kontrolle_getrennte_pruefung")
        with mock.patch.object(renewal, "_signierter_zeittext", getrennt):
            verletzt = self._verletzungen_der_zeitschreibung()
        self.assertTrue(verletzt and all("ValueError" in z for z in verletzt), verletzt)

        echt = renewal._refuse_malformed_signed_fields

        def senkt(*args, **kwargs):
            echt(*args, **kwargs)
            sys.set_int_max_str_digits(_UNTEN)

        ats = renewal.ArchiveTimeStamp("sha256", "ab" * 32, 10 ** 700, sig_alg="ed25519",
                                       signatures=(("ed25519", "AA=="),))
        for name, aufruf in (("_ats_content", lambda: renewal._ats_content("sha256", "ab" * 32, 10 ** 700, "ed25519")),
                             ("token", ats.token)):
            with self.subTest(name=name):
                with mock.patch.object(renewal, "_signierter_zeittext", getrennt):
                    with mock.patch.object(renewal, "_refuse_malformed_signed_fields", senkt):
                        with self.assertRaises(ProofBundleError):
                            _unter_grenze(_VORGABE, aufruf)

    def test_the_time_is_converted_once_per_signed_text(self) -> None:
        from unittest import mock

        from proofbundle import renewal
        echt = renewal._signierter_zeittext
        aufrufe = []

        def zaehlt(time):
            aufrufe.append(time)
            return echt(time)

        ats = renewal.ArchiveTimeStamp("sha256", "ab" * 32, 1764670000, sig_alg="ed25519",
                                       signatures=(("ed25519", "AA=="),))
        for name, aufruf in (("_ats_content", lambda: renewal._ats_content("sha256", "ab" * 32, 1764670000, "ed25519")),
                             ("token", ats.token)):
            with self.subTest(name=name):
                aufrufe.clear()
                with mock.patch.object(renewal, "_signierter_zeittext", zaehlt):
                    aufruf()
                self.assertEqual(aufrufe, [1764670000])

    def test_CONTROL_the_signed_bytes_are_the_text_of_before(self) -> None:
        from proofbundle import renewal
        zeit = 1764670000
        self.assertEqual(renewal._ats_content("sha256", "ab" * 32, zeit, "ed25519"),
                         f"archivetimestamp/v1\ned25519\nsha256\n{'ab' * 32}\n{zeit}".encode())
        self.assertEqual(renewal.ArchiveTimeStamp("sha256", "ab" * 32, zeit).token(), f"sha256:{'ab' * 32}:{zeit}")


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
