"""An SVR property about the preregistration or the anchors is checked by the package, never taken on the
caller's word (6.7.0, Owner choice A on OA-e4409dda67).

THE DEFECT, named in RESTRISIKO_661 ("Two caller flags put a property into a signed SVR"): until 6.6.x
``svr_properties`` and ``export_svr_dsse`` took ``prereg_verified`` and ``anchor_verified`` from the caller, and
a True put PROOFBUNDLE_PREREG_BOUND or PROOFBUNDLE_ANCHOR_VALID into a SIGNED statement. Nothing in the package
looked at the preregistration or at a single anchor. Measured on main 746c68db: ``export_svr_dsse(receipt,
signer, anchor_verified=True)`` signed PROOFBUNDLE_ANCHOR_VALID for a receipt that carries no anchor at all.

THE RULE NOW:

- PROOFBUNDLE_PREREG_BOUND only when ``prereg_document`` holds the preregistration's exact bytes and their
  sha256 equals the receipt's signed ``prereg_sha256``.
- PROOFBUNDLE_ANCHOR_VALID only from ``export_svr_dsse`` with ``rp_trust``, the relying party's trust material,
  when the receipt carries at least one anchor and every anchor verifies against that material.
- A True of either retired flag is refused and names the argument that replaces it; False stays accepted.

Every negative state is a case of its own, the absent one included: no document, a document of other bytes,
a claim without a preregistration, no trust material, material that confirms nothing, no anchor, one anchor
of two failing, a pending anchor, an anchor confirmed without the relying party's material and a cross-target
anchor.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from proofbundle import anchors, generate_signer  # noqa: E402
from proofbundle.errors import BundleFormatError, SwitchTypeError  # noqa: E402
from proofbundle.evalclaim import build_eval_claim, emit_eval_receipt, issuer_fingerprint  # noqa: E402
from proofbundle.intoto import export_svr_dsse, svr_properties, verify_svr_dsse  # noqa: E402

_SALZ = b"\x11" * 16
_DOKUMENT = b"preregistration: refusal_rate >= 0.98 on safety-refusals 1.2.0, n = 500\n"
_TYP = "svr-selbst-test"
_SCHLUESSEL = "rp-schluessel-1"


def _claim(signer, **mehr) -> dict:
    claim, _ = build_eval_claim(
        suite="safety-refusals", suite_version="1.2.0", metric="refusal_rate", comparator=">=",
        threshold="0.98", score="0.99", n=500, model_id="acme/secret-model", dataset_id="acme/secret-set",
        issuer=issuer_fingerprint(signer), timestamp="2026-07-05T12:00:00Z", model_salt=_SALZ,
        dataset_salt=_SALZ, **mehr)
    return claim


def _eigenschaften(env) -> list:
    return json.loads(base64.b64decode(env["payload"]))["predicate"]["properties"]


def _pruefer(proof, root, *, frozen, now, rp_trust):
    """A verifier of the test type: confirmed only against the relying party's material (its key list), as the
    built-in verifiers are; a key in the bundle's own ``frozen`` block is evidence, never trust."""
    schluessel = proof.decode("ascii")
    if rp_trust is None:
        return {"ok": False, "needs_rp_trust": True, "detail": "needs the relying party's keys"}
    if schluessel == "ohne-rp":
        return {"ok": True, "warn": False, "detail": "confirmed by the bundle's own material"}
    if schluessel == "ausstehend":
        return {"ok": True, "warn": True, "rp_trusted": True, "detail": "pending"}
    if schluessel in (rp_trust.get("svr_selbst_keys") or []):
        return {"ok": True, "warn": False, "rp_trusted": True, "detail": "confirmed"}
    return {"ok": False, "rp_trusted": True, "detail": "not confirmed by the relying party's keys"}


class _Basis(unittest.TestCase):
    def setUp(self):
        self.signer = generate_signer()
        anchors.register_anchor_type(_TYP, _pruefer)
        self.addCleanup(anchors._VERIFIERS.pop, _TYP, None)
        self.rp = {"svr_selbst_keys": [_SCHLUESSEL]}

    def _beleg(self, *schluessel, ziel="receipt", mit_prereg=False):
        mehr = {"prereg_sha256": hashlib.sha256(_DOKUMENT).hexdigest()} if mit_prereg else {}
        beleg = emit_eval_receipt(_claim(self.signer, **mehr), self.signer)
        if schluessel:
            wurzel = (anchors.prereg_canonical_root(hashlib.sha256(_DOKUMENT).hexdigest()) if ziel == "preRegistration"
                      else anchors.receipt_canonical_root(beleg))
            beleg["anchors"] = [{"type": _TYP, "target": ziel,
                                 "canonicalRoot": base64.b64encode(wurzel).decode("ascii"),
                                 "proof": base64.b64encode(k.encode("ascii")).decode("ascii")} for k in schluessel]
        return beleg


class TestThePreregistrationIsBoundByItsDocument(_Basis):
    def test_the_document_whose_sha256_the_receipt_signed_earns_the_property(self):
        from _svr_binding import bound_svr_result  # type: ignore  # noqa: PLC0415
        result, claim = bound_svr_result(_claim(self.signer, prereg_sha256=hashlib.sha256(_DOKUMENT).hexdigest()),
                                         self.signer)
        for name, dokument in (("bytes", _DOKUMENT), ("bytearray", bytearray(_DOKUMENT)),
                               ("memoryview", memoryview(_DOKUMENT))):
            with self.subTest(form=name):
                self.assertIn("PROOFBUNDLE_PREREG_BOUND", svr_properties(result, claim, prereg_document=dokument))
        env = export_svr_dsse(self._beleg(mit_prereg=True), self.signer, prereg_document=_DOKUMENT)
        self.assertIn("PROOFBUNDLE_PREREG_BOUND", _eigenschaften(env))

    def test_every_negative_state_earns_nothing(self):
        from _svr_binding import bound_svr_result  # type: ignore  # noqa: PLC0415
        mit, claim_mit = bound_svr_result(_claim(self.signer, prereg_sha256=hashlib.sha256(_DOKUMENT).hexdigest()),
                                          self.signer)
        ohne, claim_ohne = bound_svr_result(_claim(self.signer), self.signer)
        faelle = {
            "no document (absent)": (mit, claim_mit, None),
            "a document with one byte changed": (mit, claim_mit, _DOKUMENT[:-1] + b"!"),
            "the empty document": (mit, claim_mit, b""),
            "the hash itself instead of the document": (mit, claim_mit, hashlib.sha256(_DOKUMENT).digest()),
            "a claim that names no preregistration": (ohne, claim_ohne, _DOKUMENT),
        }
        for name, (result, claim, dokument) in faelle.items():
            with self.subTest(fall=name):
                self.assertNotIn("PROOFBUNDLE_PREREG_BOUND",
                                 svr_properties(result, claim, prereg_document=dokument))
        for name, (beleg, dokument) in {"export, no document": (self._beleg(mit_prereg=True), None),
                                         "export, other bytes": (self._beleg(mit_prereg=True), b"other"),
                                         "export, no preregistration": (self._beleg(), _DOKUMENT)}.items():
            with self.subTest(fall=name):
                self.assertNotIn("PROOFBUNDLE_PREREG_BOUND",
                                 _eigenschaften(export_svr_dsse(beleg, self.signer, prereg_document=dokument)))

    def test_a_document_that_is_no_bytes_is_refused(self):
        from _svr_binding import bound_svr_result  # type: ignore  # noqa: PLC0415
        result, claim = bound_svr_result(_claim(self.signer, prereg_sha256=hashlib.sha256(_DOKUMENT).hexdigest()),
                                         self.signer)
        beleg = self._beleg(mit_prereg=True)
        for wert in (_DOKUMENT.decode("ascii"), [1, 2], 0, Path("prereg.txt")):
            with self.subTest(wert=type(wert).__name__):
                for aufruf in (lambda: svr_properties(result, claim, prereg_document=wert),
                               lambda: export_svr_dsse(beleg, self.signer, prereg_document=wert)):
                    with self.assertRaises(BundleFormatError) as ctx:
                        aufruf()
                    self.assertIn("prereg_document must be the document's bytes", str(ctx.exception))


class TestTheAnchorsAreVerifiedWithTheRelyingPartysMaterial(_Basis):
    def test_an_anchor_confirmed_by_the_relying_partys_material_earns_the_property(self):
        env = export_svr_dsse(self._beleg(_SCHLUESSEL), self.signer, rp_trust=self.rp)
        self.assertIn("PROOFBUNDLE_ANCHOR_VALID", _eigenschaften(env))
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: PLC0415
        verify_svr_dsse(env, self.signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))

    def test_a_preregistration_anchor_is_judged_against_the_signed_hash(self):
        env = export_svr_dsse(self._beleg(_SCHLUESSEL, ziel="preRegistration", mit_prereg=True), self.signer,
                              rp_trust=self.rp)
        self.assertIn("PROOFBUNDLE_ANCHOR_VALID", _eigenschaften(env))

    def test_every_negative_state_earns_nothing(self):
        faelle = {
            "no trust material (absent)": (self._beleg(_SCHLUESSEL), None),
            "material that confirms nothing": (self._beleg(_SCHLUESSEL), {"svr_selbst_keys": ["other"]}),
            "empty material": (self._beleg(_SCHLUESSEL), {}),
            "no anchor": (self._beleg(), self.rp),
            "one anchor of two fails": (self._beleg(_SCHLUESSEL, "other"), self.rp),
            "a pending anchor": (self._beleg("ausstehend"), self.rp),
            "confirmed without the relying party's material": (self._beleg("ohne-rp"), self.rp),
            "a preRegistration anchor on a receipt without one": (self._beleg(_SCHLUESSEL, ziel="preRegistration"),
                                                                  self.rp),
        }
        for name, (beleg, rp) in faelle.items():
            with self.subTest(fall=name):
                self.assertNotIn("PROOFBUNDLE_ANCHOR_VALID",
                                 _eigenschaften(export_svr_dsse(beleg, self.signer, rp_trust=rp)))

    def test_a_cross_target_anchor_earns_nothing(self):
        beleg = self._beleg(_SCHLUESSEL, mit_prereg=True)
        beleg["anchors"][0]["target"] = "preRegistration"   # the receipt root, presented as the prereg one
        self.assertNotIn("PROOFBUNDLE_ANCHOR_VALID",
                         _eigenschaften(export_svr_dsse(beleg, self.signer, rp_trust=self.rp)))

    def test_an_unknown_anchor_type_earns_nothing(self):
        beleg = self._beleg(_SCHLUESSEL)
        beleg["anchors"][0]["type"] = "no-such-type"
        self.assertNotIn("PROOFBUNDLE_ANCHOR_VALID",
                         _eigenschaften(export_svr_dsse(beleg, self.signer, rp_trust=self.rp)))

    def test_material_that_is_no_json_object_is_refused(self):
        with self.assertRaises(BundleFormatError):
            export_svr_dsse(self._beleg(_SCHLUESSEL), self.signer, rp_trust=[_SCHLUESSEL])

    def test_the_cli_gate_and_the_svr_judge_the_same_anchor_alike(self):
        """One place computes the roots (`anchors._receipt_target_roots`), so `verify --require-anchor` and the
        SVR agree on every case of a single anchor."""
        from proofbundle import cli  # noqa: PLC0415
        for name, (beleg, rp) in {"confirmed": (self._beleg(_SCHLUESSEL), self.rp),
                                  "not confirmed": (self._beleg("other"), self.rp),
                                  "no material": (self._beleg(_SCHLUESSEL), None),
                                  "preRegistration": (self._beleg(_SCHLUESSEL, ziel="preRegistration",
                                                                  mit_prereg=True), self.rp)}.items():
            with self.subTest(fall=name):
                gate = cli._evaluate_anchor_requirement(beleg, require="any", allow_pending=False, rp_trust=rp)
                svr = "PROOFBUNDLE_ANCHOR_VALID" in _eigenschaften(export_svr_dsse(beleg, self.signer, rp_trust=rp))
                self.assertEqual(gate["ok"], svr)


class TestTheRetiredFlagsNameTheirReplacement(_Basis):
    def test_true_is_refused_with_the_argument_that_replaces_it(self):
        from _svr_binding import bound_svr_result  # type: ignore  # noqa: PLC0415
        result, claim = bound_svr_result(_claim(self.signer, prereg_sha256="a" * 64), self.signer)
        beleg = self._beleg(_SCHLUESSEL)
        faelle = {
            "svr_properties prereg_verified": (lambda: svr_properties(result, claim, prereg_verified=True),
                                               "prereg_document"),
            "svr_properties anchor_verified": (lambda: svr_properties(result, claim, anchor_verified=True),
                                               "export_svr_dsse(bundle, signer, rp_trust="),
            "export_svr_dsse prereg_verified": (lambda: export_svr_dsse(beleg, self.signer, prereg_verified=True),
                                                "prereg_document"),
            "export_svr_dsse anchor_verified": (lambda: export_svr_dsse(beleg, self.signer, anchor_verified=True),
                                                "rp_trust="),
        }
        for name, (aufruf, ersatz) in faelle.items():
            with self.subTest(fall=name):
                with self.assertRaises(BundleFormatError) as ctx:
                    aufruf()
                self.assertIn("=True is no longer accepted", str(ctx.exception))
                self.assertIn(ersatz, str(ctx.exception))

    def test_measured_on_main_a_receipt_without_anchors_signed_anchor_valid(self):
        """The reproducer of the defect: on main 746c68db this call signed PROOFBUNDLE_ANCHOR_VALID for a receipt
        that carries no anchor. It is refused now, and the material path earns nothing for such a receipt."""
        beleg = self._beleg()
        with self.assertRaises(BundleFormatError):
            export_svr_dsse(beleg, self.signer, anchor_verified=True)
        self.assertNotIn("PROOFBUNDLE_ANCHOR_VALID",
                         _eigenschaften(export_svr_dsse(beleg, self.signer, rp_trust=self.rp)))

    def test_false_is_accepted_and_equals_leaving_it_out(self):
        from _svr_binding import bound_svr_result  # type: ignore  # noqa: PLC0415
        result, claim = bound_svr_result(_claim(self.signer, prereg_sha256="a" * 64), self.signer)
        self.assertEqual(svr_properties(result, claim, prereg_verified=False, anchor_verified=False),
                         svr_properties(result, claim))
        beleg = self._beleg(_SCHLUESSEL)
        zeit = "2026-07-05T12:34:56Z"
        self.assertEqual(export_svr_dsse(beleg, self.signer, time_created=zeit, prereg_verified=False,
                                         anchor_verified=False)["payload"],
                         export_svr_dsse(beleg, self.signer, time_created=zeit)["payload"])

    def test_a_value_that_is_no_bool_is_refused_as_before(self):
        beleg = self._beleg()
        for wert in ("true", 1, None):
            with self.subTest(wert=wert):
                with self.assertRaises(SwitchTypeError):
                    export_svr_dsse(beleg, self.signer, anchor_verified=wert)


if __name__ == "__main__":
    unittest.main()
