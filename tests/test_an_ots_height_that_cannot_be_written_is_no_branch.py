"""An OpenTimestamps height that cannot be written is a branch no header confirms, never a raised error.

Deep gate of 7.0.0, finding C700-L1-01 (P1). The proof sets a Bitcoin attestation's height, a varuint
without an upper bound in the OpenTimestamps format. A proof of 2453 bytes with the height 10**5000 made
CPython's int-to-str conversion raise ValueError ("Exceeds the limit (4300 digits) for integer string
conversion") out of ``verify_opentimestamps``, ``verify_evidence_pack`` and ``verify_markovian``, three
surfaces whose contract is a verdict dict, and out of ``describe_proof`` through ``anchor inspect``.

The class, not the instance: every reader of a proof-controlled height either skips the height or writes
it through a check that it can be written. The generator below crosses both limits that decide it, the
integer budget (``budget.int_magnitude_ok``, 8192 bits) and the int-to-str limit, under the default
limit and under the lowest one CPython allows (640 digits), on every surface. Skipped without the
[anchors] extra (opentimestamps).
"""
import base64
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout

try:
    import opentimestamps  # noqa: F401
    _HAS_OTS = True
except ImportError:
    _HAS_OTS = False

_ROOT = hashlib.sha256(b"c700-l1-01").digest()


def _proof(heights) -> bytes:
    """One genuine branch per height, each at the end of its own op chain (append a nonce, then SHA-256);
    branch i attests sha256(root + bytes([i + 1]))."""
    from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
    from opentimestamps.core.op import OpAppend, OpSHA256
    from opentimestamps.core.serialize import BytesSerializationContext
    from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp
    ts = Timestamp(_ROOT)
    for i, h in enumerate(heights):
        leaf = ts.ops.add(OpAppend(bytes([i + 1]))).ops.add(OpSHA256())
        leaf.attestations.add(BitcoinBlockHeaderAttestation(h))
    ctx = BytesSerializationContext()
    DetachedTimestampFile(OpSHA256(), ts).serialize(ctx)
    return ctx.getbytes()


def _attested(i) -> bytes:
    return hashlib.sha256(_ROOT + bytes([i + 1])).digest()


@contextmanager
def _int_digits(limit):
    old = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(limit)
    try:
        yield
    finally:
        sys.set_int_max_str_digits(old)


def _pack(proof):
    from proofbundle.evidence_pack import build_evidence_pack
    pack = build_evidence_pack(_ROOT, _proof([800000]))
    pack["proof"] = base64.b64encode(proof).decode()
    return pack


def _markovian(proof, rp_trust=None):
    from proofbundle.anchors_markovian import verify_markovian
    salt, wallet, data_hash = "s", "w", _ROOT.hex()
    env = {"schema": "markovian-provenance/v1", "data_hash": data_hash, "salt": salt, "wallet": wallet,
           "merkle_root": hashlib.sha256(f"{data_hash}:{salt}:{wallet}".encode()).hexdigest(),
           "ots": base64.b64encode(proof).decode()}
    return verify_markovian(json.dumps(env).encode(), _ROOT, frozen={}, rp_trust=rp_trust)


def _surfaces(proof, rp_trust):
    """Every surface that returns a verdict dict for a proof, each called with and without RP headers."""
    from proofbundle.anchors_ots import verify_opentimestamps
    from proofbundle.evidence_pack import verify_evidence_pack
    yield "verify_opentimestamps", lambda: verify_opentimestamps(proof, _ROOT, frozen={}, rp_trust=rp_trust)
    yield "verify_evidence_pack", lambda: verify_evidence_pack(_pack(proof), rp_trust=rp_trust)
    yield "verify_markovian", lambda: _markovian(proof, rp_trust)


#: heights on both sides of both limits: the integer budget (8192 bits) and the int-to-str limit (640 at
#: the lowest, 4300 by default); a negative height is not producible by the format and is not listed
_HEIGHTS = (0, 1, 800000, 2 ** 64, 10 ** 639, 10 ** 640, 10 ** 700, 2 ** 8192 - 1, 2 ** 8192, 10 ** 4299,
            10 ** 4300, 10 ** 5000)


@unittest.skipUnless(_HAS_OTS, "needs proofbundle[anchors] (opentimestamps)")
class TheFindingsReproducer(unittest.TestCase):
    """The reproducer of C700-L1-01 as delivered, on the five calls it made: each now returns a verdict."""

    def test_every_surface_returns_a_verdict_for_the_probe(self):
        rp = {"bitcoin_block_headers": {"1": "00" * 32}}
        probe = _proof([10 ** 5000])
        self.assertEqual(len(probe), 2453)
        for rp_trust in (None, rp):
            for name, call in _surfaces(probe, rp_trust):
                with self.subTest(surface=name, rp=rp_trust is not None):
                    res = call()
                    self.assertIsInstance(res, dict)
                    self.assertFalse(res["ok"])
                    self.assertIn(res["status"], ("needs_rp_trust", "upgraded_unverified"))


@unittest.skipUnless(_HAS_OTS, "needs proofbundle[anchors] (opentimestamps)")
class TheGenerator(unittest.TestCase):
    """Every height of the table, under both limits, on every surface and on describe_proof: no raise, and
    every height that is reported can be written."""

    def test_no_surface_raises_and_every_reported_height_is_writable(self):
        from proofbundle.evidence_pack import describe_proof
        for limit in (640, 4300):
            with _int_digits(limit):
                for h in _HEIGHTS:
                    proof = _proof([h])
                    rp = {"bitcoin_block_headers": {"800000": "00" * 32}}
                    for rp_trust in (None, rp):
                        for name, call in _surfaces(proof, rp_trust):
                            with self.subTest(limit=limit, digits=len(repr(h)) if h < 10 ** 600 else "many",
                                              surface=name, rp=rp_trust is not None):
                                res = call()
                                self.assertIsInstance(res, dict)
                                json.dumps(res)
                    info = describe_proof(proof)
                    self.assertEqual(info["state"], "upgraded")
                    self.assertTrue(info["selfContained"])
                    json.dumps(info)
                    for reported in info["bitcoinHeights"]:
                        str(reported)
                    self.assertEqual(len(info["bitcoinHeights"]) + info.get("unwritableBitcoinHeights", 0), 1)


@unittest.skipUnless(_HAS_OTS, "needs proofbundle[anchors] (opentimestamps)")
class AnUnwritableBranchMasksNoGenuineOne(unittest.TestCase):
    """WP-A1.b holds next to the new branch kind: a genuine branch the relying party covers still confirms,
    in both orders, and the confirmed height is the genuine one."""

    def test_genuine_branch_confirms_in_both_orders(self):
        from proofbundle.anchors_ots import verify_opentimestamps
        for heights, genuine in (([10 ** 5000, 222], 1), ([222, 10 ** 5000], 0)):
            with self.subTest(order=heights.index(222)):
                rp = {"bitcoin_block_headers": {"222": _attested(genuine).hex()}}
                res = verify_opentimestamps(_proof(heights), _ROOT, frozen={}, rp_trust=rp)
                self.assertTrue(res["ok"], res["detail"])
                self.assertEqual(res["trustedTime"], {"source": "bitcoin_block", "height": 222})

    def test_unwritable_branch_alone_is_not_confirmed(self):
        from proofbundle.anchors_ots import verify_opentimestamps
        rp = {"bitcoin_block_headers": {"222": _attested(0).hex()}}
        res = verify_opentimestamps(_proof([10 ** 5000]), _ROOT, frozen={}, rp_trust=rp)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "upgraded_unverified")


@unittest.skipUnless(_HAS_OTS, "needs proofbundle[anchors] (opentimestamps)")
class AnOrdinaryMessageStaysAsItWas(unittest.TestCase):
    """Codex round 1 on the fix: the two messages naming `heights` must not change for a proof whose heights can all
    be written. `budget.render_safe` elides a list wider than eight, so the plain text stays; `_classify` has made it
    safe. Nine heights are named in full, without an elision."""

    def test_nine_writable_heights_are_named_in_full(self):
        from proofbundle.anchors_ots import verify_opentimestamps
        heights = [100 + i for i in range(9)]
        proof = _proof(heights)
        for rp_trust in (None, {"bitcoin_block_headers": {"1": "00" * 32}}):
            with self.subTest(rp=rp_trust is not None):
                detail = verify_opentimestamps(proof, _ROOT, frozen={}, rp_trust=rp_trust)["detail"]
                self.assertNotIn("...", detail)
                for h in heights:
                    self.assertIn(str(h), detail)


@unittest.skipUnless(_HAS_OTS, "needs proofbundle[anchors] (opentimestamps)")
class DescribeProofSaysHowManyHeightsItLeftOut(unittest.TestCase):

    def test_count_beside_the_writable_heights(self):
        from proofbundle.evidence_pack import describe_proof
        info = describe_proof(_proof([10 ** 5000, 222, 10 ** 4300]))
        self.assertEqual(info["bitcoinHeights"], [222])
        self.assertEqual(info["unwritableBitcoinHeights"], 2)

    def test_an_ordinary_proof_keeps_its_members(self):
        from proofbundle.evidence_pack import describe_proof
        info = describe_proof(_proof([800000]))
        self.assertEqual(set(info), {"state", "selfContained", "bitcoinHeights", "provenCalendars",
                                     "provenCalendarOperators", "operatorRedundancy"})


@unittest.skipUnless(_HAS_OTS, "needs proofbundle[anchors] (opentimestamps)")
class TheInspectCommand(unittest.TestCase):
    """`anchor inspect` on the raw proof and on a pack carrying it: exit 0 and a JSON report, text and
    --json, under both limits."""

    def _run(self, argv):
        from proofbundle import cli
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli.main(argv)
        return rc, out.getvalue()

    def test_raw_proof_and_pack(self):
        probe = _proof([10 ** 5000, 222])
        with tempfile.TemporaryDirectory() as d:
            raw = os.path.join(d, "probe.ots")
            with open(raw, "wb") as f:
                f.write(probe)
            packed = os.path.join(d, "probe.pack.json")
            with open(packed, "w", encoding="utf-8") as f:
                json.dump(_pack(probe), f)
            for limit in (640, 4300):
                with _int_digits(limit):
                    for path in (raw, packed):
                        with self.subTest(limit=limit, path=os.path.basename(path)):
                            rc, txt = self._run(["anchor", "inspect", path, "--json"])
                            self.assertEqual(rc, 0, txt)
                            info = json.loads(txt)
                            self.assertEqual(info["bitcoinHeights"], [222])
                            self.assertEqual(info["unwritableBitcoinHeights"], 1)
                            rc, txt = self._run(["anchor", "inspect", path])
                            self.assertEqual(rc, 0, txt)
                            self.assertIn("heights=[222]", txt)


if __name__ == "__main__":
    unittest.main()
