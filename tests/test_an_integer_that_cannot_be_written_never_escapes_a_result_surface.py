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

        class Luegner(list):
            def __iter__(self):
                return iter([1])

            def __len__(self):
                return 1

        class Buch(dict):
            def items(self):
                return [("a", 1)]

        r = self._ergebnis([1, {"a": 1}])
        r.stamp_origin()
        r.checks[0].detail = Aufzeichnend([1, Buch({"a": 1})])
        self.assertIs(r.origin_authentic(), True, "a subclass storing the same value is the same value")
        r.checks[0].detail = Luegner([2, {"a": 1}])
        self.assertIs(r.origin_authentic(), False, "a subclass whose __iter__ answers [1] is judged by what it stores")
        r.checks[0].detail = [1, Buch({"a": 2})]
        self.assertIs(r.origin_authentic(), False, "a dict subclass whose items() answers the old value is judged by its store")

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

    def test_CONTROL_the_scenario_catches_a_separate_writability_check(self) -> None:
        """Codex round 3 at 7a4148cc, P1 finding 5: the counter-probe of the test above. A variant that checks
        writability on its own and writes afterwards, with the limit dropping in between, is what the round-1 flow
        did; under the same scenario it raises CPython's raw ValueError, not the typed error, so the test above would
        fail on it. That the production code converts the time exactly once is not observable from Python (CPython
        converts inside the f-string); the structure shows it: one write site, `_signierter_zeittext`."""
        from unittest import mock

        from proofbundle import renewal
        from proofbundle.errors import ProofBundleError

        def getrennt(time):
            int.__repr__(time)                     # a check that passes under the limit of now
            sys.set_int_max_str_digits(_UNTEN)     # the limit drops between the check and the write
            return f"{time}"

        ats = renewal.ArchiveTimeStamp("sha256", "ab" * 32, 10 ** 700, sig_alg="ed25519",
                                       signatures=(("ed25519", "AA=="),))
        for name, aufruf in (("_ats_content", lambda: renewal._ats_content("sha256", "ab" * 32, 10 ** 700, "ed25519")),
                             ("token", ats.token)):
            with self.subTest(name=name):
                with mock.patch.object(renewal, "_signierter_zeittext", getrennt):
                    with self.assertRaises(ValueError) as fang:
                        _unter_grenze(_VORGABE, aufruf)
                self.assertNotIsInstance(fang.exception, ProofBundleError)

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
