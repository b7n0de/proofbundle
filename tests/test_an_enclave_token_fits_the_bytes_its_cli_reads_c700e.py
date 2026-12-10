"""An enclave Attestation Result is issued and verified only within the bytes `proofbundle verify-enclave` reads.

Deep gate E of 7.0.0, cloud lens L1, finding C700E-L1-01: `issue_enclave_attestation` measured each JSON segment against
the verifier's budget, but not the compact token. A token of 8,388,737 characters was signed, `verify_enclave_attestation`
returned ok True, and `proofbundle verify-enclave` refused to read the same file with exit 2. The producer now refuses a
token over `input_bytes` before it signs, and the library verifier reads a token under the same budget as the command line.

The token length is predicted by an oracle that serializes the claims as the wire format defines them; every token the
producer does sign is checked against that prediction, so the oracle is measured, not assumed.

The load is built from the capped value (`tests/_lastdeckel.py`, LAUF11-L3), the assertions read the real one: under a
mutant that raises `input_bytes`, the window stays at most 64 MiB, every token in it is signed, and the test fails on
`test_the_window_reaches_both_sides_of_the_limit` instead of dying.
"""
import base64
import contextlib
import io
import json
import os
import tempfile
import unittest
import warnings

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from _lastdeckel import KOSTEN_JE_ELEMENT, gedeckelt  # noqa: E402  (LAUF11-L3: a load built from a budget is capped)
from proofbundle import emit_bundle, generate_signer
from proofbundle.budget import DEFAULT_BUDGET
from proofbundle.errors import BundleFormatError
from proofbundle.experimental.enclave import (EAT_TYP, enclave_binding_for, issue_enclave_attestation,
                                              verify_enclave_attestation)

LIMIT = DEFAULT_BUDGET.input_bytes
LOAD_LIMIT = gedeckelt(DEFAULT_BUDGET.input_bytes, bytes_je_element=KOSTEN_JE_ELEMENT["input_bytes"])
BULK = 999_000          # control characters in ueid: six bytes of JSON each, under string_len (asserted below)
SIGNATURE_CHARS = len(base64.urlsafe_b64encode(b"\0" * 64).rstrip(b"="))


def _raw(k):
    return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _claims(binding, profile, tier, ueid):
    return {"eat_nonce": binding, "eat_profile": profile, "tier": tier, "ueid": ueid}


def _segments(binding, profile, tier, ueid):
    header = _b64url(json.dumps({"alg": "EdDSA", "typ": EAT_TYP}).encode())
    return header, _b64url(json.dumps(_claims(binding, profile, tier, ueid)).encode())


def _predicted_length(binding, profile, tier, ueid):
    header, payload = _segments(binding, profile, tier, ueid)
    return len(header) + 1 + len(payload) + 1 + SIGNATURE_CHARS


def _near_the_limit(binding):
    """A profile length and a window of tier lengths whose tokens fall on both sides of input_bytes."""
    header, _ = _segments(binding, "", "", "")
    target_json = (LOAD_LIMIT - len(header) - 2 - SIGNATURE_CHARS) * 3 // 4
    base = len(json.dumps(_claims(binding, "", "", "\x01" * BULK)))
    profile_chars = (target_json - base - 40) // 6
    first = target_json - (base + 6 * profile_chars) - 6
    return "\x01" * profile_chars, range(max(first, 0), first + 12)


def _cli(eat_text, bundle, verifier):
    from proofbundle.cli import main
    d = tempfile.mkdtemp()
    receipt, eat = os.path.join(d, "receipt.json"), os.path.join(d, "att.eat")
    with open(receipt, "w") as f:
        json.dump(bundle, f)
    with open(eat, "w") as f:
        f.write(eat_text)
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return main(["verify-enclave", eat, "--receipt", receipt, "--verifier-key", base64.b64encode(_raw(verifier)).decode(),
                     "--json"])


class TheWholeTokenStaysWithinInputBytes(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.bundle = emit_bundle(b"enclave budget", generate_signer())
        cls.binding = enclave_binding_for(cls.bundle)
        cls.verifier = generate_signer()
        cls.profile, cls.window = _near_the_limit(cls.binding)
        cls.signed, cls.refused = {}, []
        for t in cls.window:
            predicted = _predicted_length(cls.binding, cls.profile, "a" * t, "\x01" * BULK)
            try:
                token = issue_enclave_attestation(cls.binding, cls.verifier, profile=cls.profile, tier="a" * t,
                                                  ueid="\x01" * BULK)
            except BundleFormatError as exc:
                cls.refused.append((predicted, str(exc)))
            else:
                cls.signed[predicted] = token

    def test_the_window_reaches_both_sides_of_the_limit(self):
        self.assertLess(BULK, DEFAULT_BUDGET.string_len)
        self.assertTrue(self.signed and self.refused, "the window must hold a signed and a refused token")
        self.assertGreaterEqual(max(self.signed), LIMIT - 1)
        self.assertLessEqual(min(p for p, _ in self.refused), LIMIT + 2)

    def test_the_producer_signs_exactly_the_tokens_within_input_bytes(self):
        for predicted, token in self.signed.items():
            self.assertEqual(len(token), predicted, "the oracle predicts the length of each signed token")
            self.assertLessEqual(len(token), LIMIT)
        for predicted, message in self.refused:
            self.assertGreater(predicted, LIMIT, "a token within input_bytes was refused")
            self.assertIn("input_bytes", message)

    def test_each_signed_token_is_accepted_by_the_library(self):
        for token in self.signed.values():
            res = verify_enclave_attestation(token, verifier_pubkey=_raw(self.verifier), expected_binding=self.binding)
            self.assertTrue(res["ok"], res["detail"])

    def test_the_largest_signed_token_is_read_by_the_command_line(self):
        self.assertEqual(_cli(self.signed[max(self.signed)], self.bundle, self.verifier), 0)

    def test_a_token_over_input_bytes_signed_elsewhere_is_refused_by_library_and_command_line_alike(self):
        # signed by hand, as a Verifier outside this package could, with the first refused tier length of the window
        t = next(t for t in self.window
                 if _predicted_length(self.binding, self.profile, "a" * t, "\x01" * BULK) > LIMIT)
        header, payload = _segments(self.binding, self.profile, "a" * t, "\x01" * BULK)
        token = header + "." + payload + "." + _b64url(self.verifier.sign((header + "." + payload).encode("ascii")))
        self.assertGreater(len(token), LIMIT)
        res = verify_enclave_attestation(token, verifier_pubkey=_raw(self.verifier), expected_binding=self.binding)
        self.assertFalse(res["ok"])
        self.assertIn("input_bytes", res["detail"])
        self.assertEqual(_cli(token, self.bundle, self.verifier), 2)


if __name__ == "__main__":
    unittest.main()
