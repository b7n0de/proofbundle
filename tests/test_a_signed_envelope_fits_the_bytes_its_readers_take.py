"""A DSSE envelope this package signs fits the bytes its readers take.

Deep gate D for 7.0.0, C700R2-L1-07 (P2, measured at 2023dcba and again at 72207f43): `dsse.sign_envelope` checked its
envelope by characters and structure, while `loads_strict` and `pb_verify_rs verify-dsse` refuse an envelope whose
written text is over `input_bytes`. RFC 8259 forces an escape for every control character (U+0001 is written as six
bytes), so `sign_envelope` signed an envelope with a payload type and a keyid of a million U+0001 each, whose JSON
form takes 12,000,069 bytes, and both readers refused it. The refusal text of the producer promises that nothing over
the budget of `verify_envelope` is signed.

The bound is the shortest text a conforming writer can produce: at the bound the envelope is signed and both readers
take it, one byte over it nothing is signed.
"""
from __future__ import annotations

import base64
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

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from proofbundle import dsse  # noqa: E402
from proofbundle._strict_json import loads_strict  # noqa: E402
from proofbundle.budget import DEFAULT_BUDGET  # noqa: E402
from proofbundle.errors import BundleFormatError, ProofBundleError  # noqa: E402

_SK = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
_PUB = _SK.public_key().public_bytes_raw()
_GRENZE = DEFAULT_BUDGET.input_bytes


def _kuerzeste(envelope: dict) -> bytes:
    return json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _signiert(payload_type: str, keyid: str) -> dict:
    return dsse.sign_envelope(b'{"a":1}', _SK, payload_type=payload_type, keyid=keyid)


def _keyid_fuer(laenge_in_bytes: int, payload_type: str) -> str:
    """A keyid of U+0001 characters (six bytes each when written) padded with ASCII, so that the shortest text of the
    whole envelope takes exactly ``laenge_in_bytes``."""
    grund = len(_kuerzeste({"payload": base64.b64encode(b'{"a":1}').decode(), "payloadType": payload_type,
                            "signatures": [{"keyid": "", "sig": base64.b64encode(bytes(64)).decode()}]}))
    rest = laenge_in_bytes - grund
    steuer = min(rest // 6, DEFAULT_BUDGET.string_len - 6)
    return "\x01" * steuer + "k" * (rest - 6 * steuer)


class TheWrittenEnvelopeFitsItsReaders(unittest.TestCase):

    def test_the_envelope_of_the_finding_is_not_signed(self) -> None:
        with self.assertRaises(BundleFormatError) as fall:
            _signiert("application/x" + "\x01" * 999_980, "\x01" * 1_000_000)
        self.assertIn("input_bytes", str(fall.exception))

    def test_at_the_bound_it_is_signed_and_one_byte_over_it_nothing_is(self) -> None:
        typ = "application/x" + "\x01" * 600_000
        an_der_grenze = _signiert(typ, _keyid_fuer(_GRENZE, typ))
        self.assertEqual(len(_kuerzeste(an_der_grenze)), _GRENZE, "CONTROL: the probe sits exactly at the bound")
        self.assertIs(dsse.verify_envelope(loads_strict(_kuerzeste(an_der_grenze).decode("utf-8")), _PUB), True)
        with self.assertRaises(BundleFormatError):
            _signiert(typ, _keyid_fuer(_GRENZE + 1, typ))

    def test_what_is_signed_is_taken_by_both_readers_at_the_bound(self) -> None:
        """The Rust reader, where it is built: the envelope at the bound is read, the hand-built one a byte over it is
        refused for `input_bytes`, as Python's reader refuses it."""
        from _pb_verify_rs import binary_or_skip
        binary = binary_or_skip()
        typ = "application/x" + "\x01" * 600_000
        an_der_grenze = _kuerzeste(_signiert(typ, _keyid_fuer(_GRENZE, typ)))
        umschlag = json.loads(an_der_grenze)
        umschlag["signatures"][0]["keyid"] += "k"
        darueber = _kuerzeste(umschlag)
        self.assertEqual(len(darueber), _GRENZE + 1)
        with self.assertRaises(ProofBundleError):
            loads_strict(darueber.decode("utf-8"))
        ergebnisse = []
        for daten in (an_der_grenze, darueber):
            fd = os.memfd_create("umschlag")
            try:
                os.write(fd, daten)
                lauf = subprocess.run([str(binary), "verify-dsse", f"/proc/self/fd/{fd}",
                                       base64.b64encode(_PUB).decode()], capture_output=True, pass_fds=(fd,),
                                      timeout=120, check=False)
            finally:
                os.close(fd)
            ergebnisse.append((lauf.returncode, b"input_bytes" in lauf.stdout + lauf.stderr))
        self.assertEqual(ergebnisse, [(0, False), (2, True)])

    def test_CONTROL_an_ordinary_envelope_is_signed_and_verifies(self) -> None:
        umschlag = _signiert("application/vnd.in-toto+json", "k")
        self.assertIs(dsse.verify_envelope(loads_strict(_kuerzeste(umschlag).decode("utf-8")), _PUB), True)


if __name__ == "__main__":
    unittest.main()
