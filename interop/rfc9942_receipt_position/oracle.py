#!/usr/bin/env python3
"""Independent RFC 9162 oracle for the RFC 9942 receipt-position vectors, standard library only.

It does not reuse the bit loop of RFC 9162 Section 2.1.3.2 that proofbundle uses. It recurses over
the tree shape of RFC 9162 Section 2.1.1 instead: a tree of n > 1 leaves splits at k, the largest
power of two below n, and the last element of an audit path is the sibling at the top split
(Section 2.1.3.1). A path fits (index, size) only if its length equals the depth of the leaf in that
shape, so the size and the index decide which side each sibling is on.

For each folder under vectors/ the oracle reads receipt.cbor with a small CBOR reader of its own,
takes tree-size, leaf-index and the inclusion path from the unprotected header, and computes the
results that expected.json records. It does not verify the ES384 signature, which the standard
library cannot do. It compares the root the path gives with the signed root, the Merkle Tree Hash
of the tree entries in case.json. tests/test_interop_rfc9942_receipt_position.py verifies the
signature of every receipt over that root with the cryptography package, so a root equal to the
signed root is a root the signature covers, and any other root is not.

    python oracle.py --check    compare a fresh computation with expected.json (exit 1 if not equal)
    python oracle.py --write    write expected.json
"""
import argparse
import collections
import hashlib
import json
import re
import sys
from pathlib import Path

ATTRIBUTION = "proofbundle — RFC 9942 receipt position, synthetic test vector (2026-12-21)"

#: The vds a reader of the CCF receipt profile accepts (CCF_LEDGER_SHA256). These receipts carry
#: vds 1 (RFC9162_SHA256), so such a reader has to place each of them outside its profile.
CCF_LEDGER_SHA256 = 2


# ------------------------------------------------------------------------------------------------
# RFC 9162, by the tree shape
# ------------------------------------------------------------------------------------------------
def H(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def leaf_hash(d: bytes) -> bytes:          # RFC 9162 Section 2.1.1
    return H(b"\x00" + d)


def node_hash(left: bytes, right: bytes) -> bytes:
    return H(b"\x01" + left + right)


def split(n: int) -> int:
    """The largest power of two below n, for n > 1."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(entries):
    """MTH(D[n]) of RFC 9162 Section 2.1.1."""
    if len(entries) == 0:
        return H(b"")
    if len(entries) == 1:
        return leaf_hash(entries[0])
    k = split(len(entries))
    return node_hash(mth(entries[:k]), mth(entries[k:]))


def path(m: int, entries):                 # RFC 9162 Section 2.1.3.1, PATH(m, D[n])
    n = len(entries)
    if n == 1:
        return []
    k = split(n)
    if m < k:
        return path(m, entries[:k]) + [mth(entries[k:])]
    return path(m - k, entries[k:]) + [mth(entries[:k])]


def depth(m: int, n: int) -> int:
    """Length of PATH(m, D[n]) from the shape alone."""
    d = 0
    while n > 1:
        k = split(n)
        if m < k:
            n = k
        else:
            m, n = m - k, n - k
        d += 1
    return d


def root_from(m: int, n: int, lh: bytes, p):
    """The root a path gives for leaf hash lh at index m of a tree of n leaves, or None if the
    path does not fit that shape. Recursive over the shape, not the bit loop."""
    if not (isinstance(m, int) and isinstance(n, int)) or not 0 <= m < n:
        return None
    if len(p) != depth(m, n):
        return None

    def rec(m, n, p):
        if n == 1:
            return lh
        k = split(n)
        sib = p[-1]
        if m < k:
            return node_hash(rec(m, k, p[:-1]), sib)
        return node_hash(sib, rec(m - k, n - k, p[:-1]))
    return rec(m, n, list(p))


def shape(m: int, n: int):
    """The side of each sibling, leaf to root: 'R' sibling on the right, 'L' on the left."""
    out = []
    while n > 1:
        k = split(n)
        if m < k:
            out.append("R")
            n = k
        else:
            out.append("L")
            m, n = m - k, n - k
    return "".join(reversed(out))   # top split is the last element of the path


# ------------------------------------------------------------------------------------------------
# A small CBOR reader (RFC 8949) for the subset a receipt uses, and the Sig_structure of RFC 9052
# ------------------------------------------------------------------------------------------------
class NotWellFormed(ValueError):
    """The bytes are not one data item of the CBOR subset this reader takes."""


Tag = collections.namedtuple("Tag", "number value")


def _argument(data: bytes, pos: int):
    """(major type, argument, initial byte, position after the head). Definite lengths only."""
    if pos >= len(data):
        raise NotWellFormed("truncated")
    initial = data[pos]
    major, info = initial >> 5, initial & 0x1F
    pos += 1
    if info < 24:
        return major, info, initial, pos
    if info > 27:
        raise NotWellFormed("indefinite length or reserved additional information")
    width = 1 << (info - 24)
    if pos + width > len(data):
        raise NotWellFormed("truncated")
    return major, int.from_bytes(data[pos:pos + width], "big"), initial, pos + width


def _item(data: bytes, pos: int, nesting: int):
    if nesting > 16:
        raise NotWellFormed("nested too deeply")
    major, arg, initial, pos = _argument(data, pos)
    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos
    if major in (2, 3):
        end = pos + arg
        if end > len(data):
            raise NotWellFormed("truncated")
        raw = data[pos:end]
        if major == 2:
            return raw, end
        try:
            return raw.decode("utf-8"), end
        except UnicodeDecodeError:
            raise NotWellFormed("a text string that is not UTF-8") from None
    if major in (4, 5) and arg > len(data) - pos:
        raise NotWellFormed("more elements than bytes left")
    if major == 4:
        items = []
        for _ in range(arg):
            value, pos = _item(data, pos, nesting + 1)
            items.append(value)
        return items, pos
    if major == 5:
        entries = {}
        for _ in range(arg):
            key, pos = _item(data, pos, nesting + 1)
            if not isinstance(key, (int, str)) or key in entries:
                raise NotWellFormed("a map key that is not an integer or a text, or a repeated one")
            entries[key], pos = _item(data, pos, nesting + 1)
        return entries, pos
    if major == 6:
        value, pos = _item(data, pos, nesting + 1)
        return Tag(arg, value), pos
    if initial == 0xF6:
        return None, pos
    raise NotWellFormed(f"initial byte 0x{initial:02x} is outside the subset")


def decode(data: bytes):
    """Exactly one data item; trailing bytes are refused."""
    data = bytes(data)
    value, end = _item(data, 0, 0)
    if end != len(data):
        raise NotWellFormed("trailing bytes after the data item")
    return value


def _head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([major << 5 | n])
    for info, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * width):
            return bytes([major << 5 | info]) + n.to_bytes(width, "big")
    raise ValueError("argument too large")


def sig_structure(protected: bytes, payload: bytes) -> bytes:
    """The Sig_structure of RFC 9052 Section 4.4 for a COSE_Sign1 with an empty external_aad,
    ["Signature1", protected, h'', payload], in the shortest encoding."""
    context = b"Signature1"
    return (_head(4, 4) + _head(3, len(context)) + context + _head(2, len(protected)) + protected
            + _head(2, 0) + _head(2, len(payload)) + payload)


def read_receipt(raw: bytes) -> dict:
    """The parts of a Receipt of Inclusion for RFC9162_SHA256 (RFC 9942 Section 5.2.1) that this
    oracle reads. A receipt with other than exactly one inclusion proof is refused."""
    item = decode(raw)
    if not (isinstance(item, Tag) and item.number == 18 and isinstance(item.value, list)
            and len(item.value) == 4):
        raise NotWellFormed("not a COSE_Sign1 under tag 18")
    protected, unprotected, payload, signature = item.value
    if not (isinstance(protected, bytes) and isinstance(unprotected, dict)
            and isinstance(signature, bytes)):
        raise NotWellFormed("a COSE_Sign1 member has the wrong type")
    header = decode(protected)
    vdp = unprotected.get(396)
    proofs = vdp.get(-1) if isinstance(vdp, dict) else None
    if not (isinstance(header, dict) and isinstance(proofs, list) and len(proofs) == 1
            and isinstance(proofs[0], bytes)):
        raise NotWellFormed("no single inclusion proof under 396 / -1")
    content = decode(proofs[0])
    if not (isinstance(content, list) and len(content) == 3):
        raise NotWellFormed("the inclusion proof is not [tree-size, leaf-index, inclusion-path]")
    size, index, hashes = content
    if not (isinstance(size, int) and size >= 0 and isinstance(index, int) and index >= 0
            and isinstance(hashes, list) and all(isinstance(h, bytes) and len(h) == 32
                                                 for h in hashes)):
        raise NotWellFormed("the inclusion proof has a member of the wrong type")
    return {"protected": protected, "alg": header.get(1), "kid": header.get(4),
            "vds": header.get(395), "payload": payload, "signature": signature,
            "tree_size": size, "leaf_index": index, "path": hashes}


# ------------------------------------------------------------------------------------------------
# The expected results of one vector
# ------------------------------------------------------------------------------------------------
def expected_for(case_dir: Path) -> dict:
    case = json.loads((case_dir / "case.json").read_text(encoding="utf-8"))
    entries = [bytes.fromhex(x) for x in case["tree_entries_hex"]]
    entry = (case_dir / "entry.bin").read_bytes()
    receipt = read_receipt((case_dir / "receipt.cbor").read_bytes())
    if receipt["vds"] != 1:
        raise NotWellFormed("this oracle reads RFC9162_SHA256 (vds 1) receipts only")
    root = mth(entries)
    if root.hex() != case["signed_root_hex"]:
        raise ValueError("signed_root_hex is not the Merkle Tree Hash of tree_entries_hex")
    n = len(entries)
    # The leaf the receipt was issued for. An edited receipt no longer says which one it was, so
    # case.json records it; it must hold the entry, and its honest path must be the receipt's path.
    m = case["expected"]["true_leaf_index"]
    if not (isinstance(m, int) and 0 <= m < n and entries[m] == entry
            and path(m, entries) == receipt["path"]):
        raise ValueError("true_leaf_index is not a leaf whose honest receipt carries this path")
    s, i, p = receipt["tree_size"], receipt["leaf_index"], receipt["path"]
    lh = leaf_hash(entry)
    verifies = root_from(i, s, lh, p) == root
    at_true_size = root_from(i, n, lh, p) == root
    pairs = [[size, index] for size in range(1, 2 * n + 2) for index in range(size)
             if root_from(index, size, lh, p) == root]
    return {
        # RFC 9942 Section 5.2.1: the path, applied to the entry at the claimed values, gives the
        # signed root.
        "rfc9942_5_2_1_receipt_verifies": verifies,
        "claimed_tree_size": s,
        "true_tree_size": n,
        "claimed_leaf_index": i,
        "true_leaf_index": m,
        "claimed_values_equal_true": s == n and i == m,
        # the same path at the claimed index under a signed checkpoint of the true size and root
        "with_signed_checkpoint_of_true_size": at_true_size,
        # every (tree-size, leaf-index) with tree-size 1 to 2n + 1 under which the path gives the
        # signed root
        "accepted_pairs_size_index": pairs,
        # proofbundle verify on a bundle with the claimed values and the signed root
        "pb_cli_verify_exit": 0 if verifies else 1,
        # the same with --trusted-checkpoint for the true size and the signed root
        "pb_cli_verify_with_checkpoint_exit": 0 if verifies and s == n else 1,
        # proofbundle verify-proof: index and path from the receipt, size and root from the checkpoint
        "pb_cli_verify_proof_exit": 0 if at_true_size else 1,
        # the reader of the CCF receipt profile (vds CCF_LEDGER_SHA256) and a vds 1 receipt
        "pb_scitt_ccf_status": "outside_profile",
    }


def compute(folder: Path) -> dict:
    cases = sorted(p for p in (folder / "vectors").iterdir() if (p / "case.json").is_file())
    return {"attribution": ATTRIBUTION, "generated_by": "oracle.py --write",
            "cases": {c.name: expected_for(c) for c in cases}}


def render(data: dict) -> str:
    """Indented JSON, with each [tree-size, leaf-index] pair on one line."""
    text = json.dumps(data, indent=1, ensure_ascii=False)
    return re.sub(r"\[\s+(\d+),\s+(\d+)\s+\]", r"[\1, \2]", text) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="compare with expected.json")
    mode.add_argument("--write", action="store_true", help="write expected.json")
    parser.add_argument("--folder", type=Path, default=Path(__file__).resolve().parent,
                        help="the folder that holds vectors/ and expected.json")
    args = parser.parse_args(argv)
    target = args.folder / "expected.json"
    try:
        fresh = compute(args.folder)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"error: a vector cannot be read: {type(exc).__name__}: {exc}")
        return 2
    text = render(fresh)
    if args.write:
        target.write_text(text, encoding="utf-8")
        print(f"wrote {target.name} for {len(fresh['cases'])} cases")
        return 0
    try:
        recorded = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"error: {target.name} cannot be read: {exc}")
        return 2
    rec_cases = recorded.get("cases") if isinstance(recorded, dict) else None
    rec_cases = rec_cases if isinstance(rec_cases, dict) else {}
    names = sorted(set(fresh["cases"]) | set(rec_cases))
    differ = [n for n in names if fresh["cases"].get(n) != rec_cases.get(n)]
    print(f"{len(names) - len(differ)} of {len(names)} cases match {target.name}")
    if differ:
        print("mismatch: " + ", ".join(differ))
        return 1
    if target.read_text(encoding="utf-8") != text:
        print(f"{target.name} holds the same values in other bytes than a fresh --write")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
