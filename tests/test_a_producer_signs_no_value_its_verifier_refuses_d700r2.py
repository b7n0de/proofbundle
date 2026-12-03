"""A producer that writes JSON past `canonicalize_statement` signs no value its own verifier refuses.

Deep gate D for 7.0.0, C700R2-L1-03, -04 and -05 (P2 each), measured at 2023dcba and again at 72207f43, one class.
`canonicalize_statement` refuses every value I-JSON does not carry, and two producers write JSON past it with
`json.dumps`: the legacy content-root algorithm `legacy-sortkeys-json-v0` of the four in-toto exporters, and the
disclosure of a sample record. json.dumps writes an integer past +-(2**53 - 1) as its digits and a float inf or nan as
Infinity or NaN, and the verifiers read these bytes with `loads_strict`, which refuses them. So the exporters signed a
statement their own verifier answered with ok False, and a sample record became a leaf of a signed samples root whose
opening its own verifier refused. The sample verifier also reads an opening under the structural budget, which bounds
the disclosure, one string, by `string_len`; the producer did not.

THE PROPERTY. Each of the six producers either refuses a value I-JSON does not carry, before anything is signed or
committed, or writes what its verifier reads. The sweep of the lens (iteration 2) found no other producer on this path:
the other statement producers write through `canonicalize_statement`, and the binder of the receipt subject only hashes
values the claim rule checked.
"""
from __future__ import annotations

import base64
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "src") not in sys.path:
    sys.path.insert(0, str(REPO / "src"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from proofbundle import intoto as I  # noqa: E402
from proofbundle.budget import DEFAULT_BUDGET  # noqa: E402
from proofbundle.errors import BundleFormatError  # noqa: E402
from proofbundle.evalclaim import build_eval_claim, decode_eval_claim, emit_eval_receipt, issuer_fingerprint  # noqa: E402
from proofbundle.persample import build_sample_tree, make_disclosure, sample_opening, verify_sample_opening  # noqa: E402

try:
    from _lastdeckel import gedeckelt  # LAUF11-L3: a load built from a budget is capped
except ModuleNotFoundError:  # `python -m unittest tests.<module>` puts the root on sys.path
    from tests._lastdeckel import gedeckelt

_SIGNER = Ed25519PrivateKey.from_private_bytes(b"\x44" * 32)
_PUB = _SIGNER.public_key().public_bytes_raw()
_L = I.LEGACY_CONTENT_ROOT_ALG
#: Values I-JSON does not carry (RFC 7493: integers within +-(2**53 - 1), finite numbers), and one at the edge it does.
_NICHT_IJSON = (("2**53", 2 ** 53), ("2**60", 2 ** 60), ("-2**60", -(2 ** 60)), ("inf", float("inf")),
                ("-inf", float("-inf")), ("nan", float("nan")), ("nested 2**60", [{"y": 2 ** 60}]))
_IJSON = (("1", 1), ("2**53 - 1", 2 ** 53 - 1), ("-(2**53 - 1)", -(2 ** 53 - 1)), ("2.5", 2.5), ("2.0**53", 2.0 ** 53))


def _anspruch() -> dict:
    claim, _ = build_eval_claim(suite="s", suite_version="1", metric="m", comparator=">=", threshold="0.5",
                                score="0.9", n=10, model_id="x", dataset_id="y", issuer=issuer_fingerprint(_SIGNER),
                                timestamp="2026-07-05T12:00:00Z", model_salt=b"\x11" * 16, dataset_salt=b"\x11" * 16)
    return claim


_BELEG = emit_eval_receipt(_anspruch(), _SIGNER)
_DC = decode_eval_claim(_BELEG)
_V02 = I.EVAL_RESULT_V02_PREDICATE_TYPE

#: name -> (export with a free value v under the legacy algorithm, the verdict of its own verifier)
_EXPORTER = {
    "export_svr_dsse": (lambda v: I.export_svr_dsse(_BELEG, _SIGNER, policy={"a": v}, content_root_alg=_L),
                        lambda e: I.verify_svr_dsse(e, _PUB)["ok"]),
    "export_intoto_dsse": (lambda v: I.export_intoto_dsse(_DC, _SIGNER, harness={"name": "h", "version": "1", "x": v},
                                                          content_root_alg=_L),
                           lambda e: I.verify_intoto_dsse(e, _PUB)["ok"]),
    "export_eval_result_dsse": (lambda v: I.export_eval_result_dsse(
        _DC, _SIGNER, harness={"name": "h", "version": "1", "x": v}, content_root_alg=_L),
        lambda e: I.verify_eval_result_dsse(e, _PUB)["ok"]),
    "export_eval_result_v02_dsse": (lambda v: I.export_eval_result_v02_dsse(
        _DC, _SIGNER, evaluator_id="https://e.example/x", harness={"name": "h", "version": "1", "x": v},
        content_root_alg=_L),
        lambda e: I.verify_eval_result_dsse(e, _PUB, expected_predicate_type=_V02)["ok"]),
}


def _oeffnung_gilt(record: dict) -> bool:
    baum = build_sample_tree([record], b"\x22" * 32)
    return verify_sample_opening(sample_opening(baum["disclosures"], 0), baum["root_b64"], baum["n"])["ok"] is True


class EveryLegacyExporterSignsOnlyWhatItsVerifierReads(unittest.TestCase):

    def test_a_value_ijson_does_not_carry_is_refused_before_anything_is_signed(self) -> None:
        for name, (exportiere, _pruefe) in _EXPORTER.items():
            for wert_name, wert in _NICHT_IJSON:
                with self.subTest(exporter=name, wert=wert_name):
                    with self.assertRaises(BundleFormatError):
                        exportiere(wert)

    def test_a_string_past_the_budget_is_refused_as_the_documented_error(self) -> None:
        """Witness of the fix, CLOUD-Z01 mutant M26 (P3): `loads_strict` refuses a string past `string_len` with
        BudgetExceeded, which is no BundleFormatError, and the producer maps it to the error its refusal names. The
        mutant narrowed that catch to TypeError and survived, because every refusal above is a BundleFormatError
        already."""
        # capped by the memory a test may use (LAUF11-L3); the cap is 64 MiB of characters and cuts no legitimate value
        lang = "a" * (gedeckelt(DEFAULT_BUDGET.string_len, bytes_je_element=1) + 1)
        for name, (exportiere, _pruefe) in _EXPORTER.items():
            with self.subTest(exporter=name):
                with self.assertRaises(BundleFormatError) as fall:
                    exportiere(lang)
                self.assertIn("nothing is signed", str(fall.exception))

    def test_CONTROL_a_value_ijson_carries_is_signed_and_verifies(self) -> None:
        for name, (exportiere, pruefe) in _EXPORTER.items():
            for wert_name, wert in _IJSON:
                with self.subTest(exporter=name, wert=wert_name):
                    self.assertIs(pruefe(exportiere(wert)), True)


class ASampleRecordIsCommittedOnlyIfItsOpeningVerifies(unittest.TestCase):

    def test_a_value_ijson_does_not_carry_is_refused_before_it_is_committed(self) -> None:
        for wert_name, wert in _NICHT_IJSON:
            with self.subTest(wert=wert_name):
                with self.assertRaises(BundleFormatError):
                    build_sample_tree([{"id": "a", "x": wert}], b"\x22" * 32)
                with self.assertRaises(BundleFormatError):
                    make_disclosure({"idx": 0, "x": wert}, b"\x33" * 16)

    def test_CONTROL_a_value_ijson_carries_opens(self) -> None:
        for wert_name, wert in _IJSON:
            with self.subTest(wert=wert_name):
                self.assertIs(_oeffnung_gilt({"id": "a", "x": wert}), True)

    def test_the_disclosure_is_held_to_the_base64url_bound_its_verifier_reads(self) -> None:
        """At a disclosure of exactly `string_len` base64url characters the record is committed and its opening
        verifies; one JSON byte more (two base64url characters) and nothing is committed. The first form of the fix
        bounded the disclosure by `input_bytes`, and this test showed that the verifier reads the opening under the
        structural budget first, where the disclosure is one string bounded by `string_len`."""
        # capped by the memory a test may use (LAUF11-L3); the cap is 64 MiB of characters and cuts no legitimate value
        grenze = gedeckelt(DEFAULT_BUDGET.string_len, bytes_je_element=1)
        salz = base64.urlsafe_b64encode(b"\x33" * 16).rstrip(b"=").decode("ascii")

        def json_laenge(r: dict) -> int:
            return len(json.dumps([salz, r], sort_keys=True, separators=(",", ":")).encode("utf-8"))

        def record(laenge: int) -> dict:
            # one string of `a`, padded so the disclosure's JSON takes `laenge` bytes
            r = {"id": "a", "idx": 0, "s": [""]}
            r["s"][-1] = "a" * (laenge - json_laenge(r))
            return r

        # base64url writes n bytes as ceil(4n/3) characters: 750,000 JSON bytes are exactly string_len characters
        an = record(grenze * 3 // 4)
        self.assertEqual(len(make_disclosure(an, b"\x33" * 16)), grenze, "CONTROL: the disclosure sits at the bound")
        self.assertIs(_oeffnung_gilt({k: v for k, v in an.items() if k != "idx"}), True)
        with self.assertRaises(BundleFormatError):
            make_disclosure(record(grenze * 3 // 4 + 1), b"\x33" * 16)


if __name__ == "__main__":
    unittest.main()
