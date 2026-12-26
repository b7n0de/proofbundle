"""The two documented ways to obtain the Merkle root for --bitcoin-header give the same 32 bytes.

docs/ANCHORS.md ("Getting a trusted Bitcoin header for verification") names two routes from a
relying party's own node:

  1. the verbose JSON of `bitcoin-cli getblockheader <hash>`: its `merkleroot` is displayed in
     reverse byte order, so the verifier wants `bytes.fromhex(merkleroot)[::-1]`;
  2. the raw form `bitcoin-cli getblockheader <hash> false`: an 80 byte header whose bytes 36..68
     ARE the root in internal order, with no reversal.

A reviewer found that SPEC.md, docs/ANCHORS.md, docs/ANCHORS_MARKOVIAN.md and the CLI help said
bitcoind returns the internal order. It does not for the verbose RPC: passing that value unchanged
gives block_mismatch. The verifier was right; the text was wrong.

These tests pin the arithmetic to vendored data, with no network and no `opentimestamps` import:

  * Block 358391 (tests/fixtures/ots/block358391.json, the block that hello-world.txt.ots is
    attested in): the 80 byte header is rebuilt from the fixture's fields. It is accepted as the
    real header only because its double SHA-256 equals the fixture's block id. Then both routes
    must give the same bytes, and the unreversed display value must not.
  * Block 958761 (conformance/decision/crossimpl/schema-conformant/case.json): the case carries the
    display-order root from two independent explorers and the internal root that the OTS proof
    commits to, but no raw header. Only route 1 can be checked there: reversing the display value
    must give the stored internal value. Route 2 is not measurable from this fixture.
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BLOCK_358391 = ROOT / "tests" / "fixtures" / "ots" / "block358391.json"
CASE_958761 = ROOT / "conformance" / "decision" / "crossimpl" / "schema-conformant" / "case.json"


def _header_358391() -> tuple[bytes, dict]:
    block = json.loads(BLOCK_358391.read_text(encoding="utf-8"))
    header = (struct.pack("<I", block["version"])
              + bytes.fromhex(block["previousblockhash"])[::-1]
              + bytes.fromhex(block["merkle_root"])[::-1]
              + struct.pack("<I", block["timestamp"])
              + struct.pack("<I", block["bits"])
              + struct.pack("<I", block["nonce"]))
    return header, block


def test_the_rebuilt_header_of_block_358391_is_the_real_one():
    header, block = _header_358391()
    assert len(header) == 80
    block_hash = hashlib.sha256(hashlib.sha256(header).digest()).digest()[::-1].hex()
    assert block_hash == block["id"], "the fields do not rebuild the header this block id names"


def test_both_routes_give_the_same_root_for_block_358391():
    header, block = _header_358391()
    from_raw_header = header[36:68].hex()
    from_verbose_json = bytes.fromhex(block["merkle_root"])[::-1].hex()
    assert from_raw_header == from_verbose_json


def test_the_unreversed_display_root_is_not_the_header_root():
    header, block = _header_358391()
    assert block["merkle_root"] != header[36:68].hex(), (
        "a palindromic root would make the reversal untestable; this vector is not one")


def test_the_display_root_of_block_958761_reverses_to_the_internal_root():
    anchor = json.loads(CASE_958761.read_text(encoding="utf-8"))["expected"]["anchor"]
    height = str(anchor["height"])
    display = anchor["independent_source"]["merkle_root_display_be"]
    internal = anchor["rpTrust"]["bitcoinBlockHeaderMerkleRootsByHeight"][height]
    assert anchor["frozen"]["bitcoinBlockHeaderMerkleRootsByHeight"][height] == internal
    assert bytes.fromhex(display)[::-1].hex() == internal
    assert display != internal
