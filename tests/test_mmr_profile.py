"""proofbundle.mmr_receipt against the python blocks of draft-ietf-scitt-receipts-mmr-profile at a115fac6.

THREE PARTS. Known answers: ``fixtures/mmr_profile/kat.json`` was written by the draft's own blocks
(``_mmr_profile_oracle``) for a tree of 128 leaves and 255 nodes; both the oracle and the module are held to
it. Equality: for every pair of node and complete size up to 255 nodes the module climbs to the peak the
oracle computes, and for every pair of complete sizes it proves the roots the oracle proves; every leaf of
every complete size and every pair of sizes is also verified as a signed receipt. Counter cases: one or more
for each MUST rule of the two lists of verification steps, each refused with its own status.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import _mmr_profile_oracle as oracle
import _mmr_receipt_builder as b
import pytest

from proofbundle import mmr_receipt as m

KAT = json.loads((Path(__file__).parent / "fixtures" / "mmr_profile" / "kat.json").read_text(encoding="utf-8"))
DB = b.DB(bytes.fromhex(h) for h in KAT["nodes_hex"])
SIZES = KAT["complete_sizes"]
KEY = b.Key()
OTHER = b.Key()


def _incl(receipt, k=0, **kw):
    args = {"trusted_keys": [KEY.spki], "vds_mmr_sha256": b.VDS, "entry": b.entry(k)}
    args.update(kw)
    return m.verify_inclusion_receipt(receipt, **args)


def _cons(receipt, size, **kw):
    args = {"trusted_keys": [KEY.spki], "vds_mmr_sha256": b.VDS, "trusted_size": size,
            "trusted_accumulator": b.accumulator(DB, size), "trusted_vds": b.VDS if size else None}
    args.update(kw)
    return m.verify_consistency_receipt(receipt, **args)


LEAF = {i: k for k, i in enumerate(i for i in range(255) if oracle.index_height(i) == 0)}


# --- known answers ---------------------------------------------------------------------------------

def test_leaf_value_examples_of_the_draft_appendix():
    """The values printed in the appendix "Leaf value examples", copied from the text at a115fac6."""
    d = hashlib.sha256(b"content-1").digest()
    assert d.hex() == "1ef0ae7bbe4ce6c99ab744fe8c27582178d69c660538ef6a4b201cf5a944e17a"
    ts = bytes.fromhex("010102030405060708")
    want = {(0, b""): "60221d6ea9c3744053e7d4d82925dfef8c95e2dc23b89a19000b83a020a34823",
            (7, b""): "3c3d7e81366a85002245413041b304e7fa4e9f4b2b1909bed538b85484848293",
            (0, ts): "a6e76b79ceb889049edbc78abd0b144c9b414759e7d36a6fca6bce9a0a6d7176",
            (7, ts): "ce6e7a53b94b5a566fc8c006a352b8a3afa69b97d56fd25f4486bd99de18714b"}
    for (i, t), hx in want.items():
        assert oracle.leaf_value(i, t, d).hex() == hx
        assert m._leaf_value(i, t, d).hex() == hx


def test_the_oracle_still_writes_the_known_answers():
    db, _ = b.grow(128)
    assert [v.hex() for v in db] == KAT["nodes_hex"]
    assert [oracle.index_height(i) for i in range(300)] == KAT["index_height_0_299"]
    assert b.complete_sizes(255) == SIZES and len(SIZES) == 128
    for s in SIZES:
        assert hashlib.sha256(b"".join(b.accumulator(db, s))).hexdigest() == KAT["accumulator_sha256"][str(s)]


def test_module_meets_the_known_answers():
    assert [m._index_height(i) for i in range(300)] == KAT["index_height_0_299"]
    assert [s for s in range(1, 256) if m._is_complete(s)] == SIZES
    for s in SIZES:
        acc = [DB[p] for p, _h in m._peaks_of(s)]
        assert hashlib.sha256(b"".join(acc)).hexdigest() == KAT["accumulator_sha256"][str(s)]
    # every leaf value of the known tree, from its entry
    for i, k in LEAF.items():
        assert m._leaf_value(i, b"", hashlib.sha256(b.entry(k)).digest()) == DB[i]
    # every interior node from its children, by position
    for i in range(255):
        g = m._index_height(i)
        if g:
            assert m._hash_pospair(i + 1, DB[i - (2 << (g - 1))], DB[i - 1]) == DB[i]


def test_inclusion_known_answer_over_every_pair():
    h = hashlib.sha256()
    pairs = 0
    for s in SIZES:
        for i in range(s):
            path = [DB[j] for j in oracle.inclusion_proof_path(i, s - 1)]
            top, root = m._climb(i, DB[i], path)
            assert oracle.included_root(i, DB[i], path) == root, (i, s)
            assert top in [p for p, _h in m._peaks_of(s)] and DB[top] == root, (i, s)
            h.update(i.to_bytes(8, "big") + s.to_bytes(8, "big") + len(path).to_bytes(8, "big") + root)
            pairs += 1
    assert pairs == KAT["inclusion_pairs"] == 16063
    assert h.hexdigest() == KAT["inclusion_sha256"]


def test_consistency_known_answer_over_every_pair():
    h = hashlib.sha256()
    pairs = 0
    for a in [0] + SIZES:
        for c in SIZES:
            if c <= a:
                continue
            s1, s2, paths, right = b.consistency_content(DB, a, c)
            acc1 = b.accumulator(DB, a)
            roots, nright = m._consistency_roots(a, c, acc1, paths)
            assert (roots, nright) == tuple(oracle.consistent_roots(a, c, acc1, paths)), (a, c)
            assert roots + right == b.accumulator(DB, c)
            h.update(a.to_bytes(8, "big") + c.to_bytes(8, "big") + len(right).to_bytes(8, "big") + b"".join(right))
            pairs += 1
    assert pairs == KAT["consistency_pairs"] == 8256
    assert h.hexdigest() == KAT["consistency_sha256"]


def test_heights_and_peaks_agree_with_the_oracle_beyond_the_tree():
    for i in range(1 << 12):
        assert m._index_height(i) == oracle.index_height(i)
    for s in range(1, 1 << 12):
        mine = m._peaks_of(s)
        assert (mine is not None) == (oracle.index_height(s) == 0)
        if mine is not None:
            assert [p for p, _h in mine] == oracle.peaks(s - 1)
            assert oracle.mmr_size_for_leaf_count(oracle.leaf_count(s - 1)) == s
    for i in (2**62 - 2, 2**63 - 2, 2**64 - 3, 2**64 - 2):
        assert m._index_height(i) == oracle.index_height(i)


# --- signed receipts, every leaf and every pair --------------------------------------------------

def test_every_leaf_of_every_complete_size_verifies_as_a_receipt():
    n = 0
    for s in SIZES:
        for i in range(s):
            if i not in LEAF:
                continue
            r = _incl(b.inclusion_receipt(KEY, DB, i, s), LEAF[i])
            assert r.ok and r.status == "confirmed" and r.index == i, (i, s, r)
            assert r.peak == DB[r.peak_index]
            n += 1
    assert n == sum(len([i for i in range(s) if i in LEAF]) for s in SIZES) == 8256


def test_every_pair_of_sizes_verifies_as_a_receipt():
    n = 0
    for a in [0] + SIZES:
        for c in SIZES:
            if c > a:
                r = _cons(b.consistency_receipt(KEY, DB, [a, c]), a)
                assert r.ok and r.tree_size == c and list(r.accumulator) == b.accumulator(DB, c), (a, c, r)
                n += 1
    assert n == 8256


def test_a_chain_of_proofs_and_the_receipt_untagged():
    r = _cons(b.consistency_receipt(KEY, DB, [0, 1, 4, 10, 11, 26, 255], tag=False), 0)
    assert r.ok and r.tree_size == 255 and r.vds == b.VDS
    r = _cons(b.consistency_receipt(KEY, DB, [10, 11, 255]), 10)
    assert r.ok


def test_ts_leaf_data_is_hashed_into_the_leaf():
    ts = bytes.fromhex("010102030405060708")
    db, idx = b.grow(8, ts=lambda k: ts if k % 2 else b"")
    assert idx[5] == 8
    r = m.verify_inclusion_receipt(b.inclusion_receipt(KEY, db, 8, 15, ts), trusted_keys=[KEY.spki],
                                   vds_mmr_sha256=b.VDS, entry=b.entry(5))
    assert r.ok, r
    r = m.verify_inclusion_receipt(b.inclusion_receipt(KEY, db, 8, 15, b""), trusted_keys=[KEY.spki],
                                   vds_mmr_sha256=b.VDS, entry=b.entry(5))
    assert r.status == "signature_invalid"


def test_entry_digest_from_the_caller_and_trusted_accumulator():
    r = _incl(b.inclusion_receipt(KEY, DB, 3, 26), 2, entry=None, entry_digest=hashlib.sha256(b.entry(2)).digest())
    assert r.ok
    r = _incl(b.inclusion_receipt(KEY, DB, 3, 26), 2, trusted_size=26, trusted_accumulator=b.accumulator(DB, 26),
              trusted_vds=b.VDS)
    assert r.ok and r.peak_index == 14


def test_unknown_labels_are_ignored_whatever_their_value():
    prot = {1: -7, 395: b.VDS, 99: b.Raw(b"\xf9\x3c\x00"), "x": b.CTag(1, 0), -70000: [1, {2: b"a"}]}
    assert _incl(b.inclusion_receipt(KEY, DB, 0, 1, prot=prot), 0).ok
    prot = {1: -7, 395: b.VDS, b.TS2: 4, 7: b.Raw(b"\xf9\x3c\x00")}
    assert _cons(b.consistency_receipt(KEY, DB, [1, 4], prot=prot), 1).ok


def test_es384_key():
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    k = b.Key(ec.SECP384R1, -35, hashes.SHA384, 48)
    assert _incl(b.inclusion_receipt(k, DB, 0, 4), 0, trusted_keys=[k.spki]).ok


# --- counter cases, one per MUST rule of the verification steps ----------------------------------

R_INCL = b.inclusion_receipt(KEY, DB, 0, 26)
R_CONS = b.consistency_receipt(KEY, DB, [4, 26])

NOT_DETERMINISTIC = {
    "unsorted keys": b"\xa2\x19\x01\x8b\x03\x01\x26",                    # {395: 3, 1: -7}
    "non-shortest head": b"\xa2\x18\x01\x26\x19\x01\x8b\x03",            # key 1 as 0x18 0x01
    "indefinite map": b"\xbf\x01\x26\x19\x01\x8b\x03\xff",
    "duplicate label": b"\xa3\x01\x26\x01\x26\x19\x01\x8b\x03",
    "bytes after the map": b"\xa2\x01\x26\x19\x01\x8b\x03\x00",
    "float not shortest": b"\xa3\x01\x26\x18\x63\xfa\x3f\x80\x00\x00\x19\x01\x8b\x03",
}


@pytest.mark.parametrize("name", sorted(NOT_DETERMINISTIC))
def test_inclusion_step1_header_must_be_deterministic(name):
    raw = NOT_DETERMINISTIC[name]
    r = _incl(b.inclusion_receipt(KEY, DB, 0, 1, prot_raw=raw), 0)
    assert not r.ok and r.status == "header_not_deterministic", r


@pytest.mark.parametrize("name", sorted(NOT_DETERMINISTIC))
def test_consistency_step1_header_must_be_deterministic(name):
    raw = NOT_DETERMINISTIC[name]
    # the decoding check comes first, so tree-size-2, absent from these headers, is never read
    r = _cons(b.consistency_receipt(KEY, DB, [1, 4], prot_raw=raw), 1)
    assert not r.ok and r.status == "header_not_deterministic", r


def test_inclusion_step1_vds_must_be_supported():
    r = _incl(b.inclusion_receipt(KEY, DB, 0, 1, prot={1: -7, 395: 2}), 0)
    assert r.status == "vds_unsupported"
    r = _incl(b.inclusion_receipt(KEY, DB, 0, 1, prot={1: -7}), 0)
    assert r.status == "vds_unsupported"


def test_crit_label_not_processed_is_refused():
    r = _incl(b.inclusion_receipt(KEY, DB, 0, 1, prot={1: -7, 2: [99], 99: 0, 395: b.VDS}), 0)
    assert r.status == "crit_not_processed"
    r = _incl(b.inclusion_receipt(KEY, DB, 0, 1, prot={1: -7, 2: [395], 395: b.VDS}), 0)
    assert r.ok
    r = _cons(b.consistency_receipt(KEY, DB, [1, 4], prot={1: -7, 2: [b.TS2], 395: b.VDS, b.TS2: 4}), 1)
    assert r.ok


def test_inclusion_step2_path_over_62_is_refused_before_hashing():
    # a leaf: height 0 plus 63 path elements
    r = _incl(b.inclusion_receipt(KEY, DB, 0, 1, contents=[[0, [b"\x00" * 32] * 63]]), 0)
    assert r.status == "path_too_long"
    # an interior node of height 1 plus 62
    r = _incl(b.inclusion_receipt(KEY, DB, 2, 3, contents=[[2, [b"\x00" * 32] * 62]]), 0)
    assert r.status == "path_too_long"
    # exactly 62 is not refused by the bound; it fails at the signature
    r = _incl(b.inclusion_receipt(KEY, DB, 0, 1, contents=[[0, [b"\x00" * 32] * 62]]), 0)
    assert r.status == "signature_invalid"


def test_inclusion_step3_wrong_entry_index_or_sibling_fail():
    assert _incl(R_INCL, 1).status == "signature_invalid"                 # another entry
    c = b.inclusion_content(DB, 0, 26)
    bad = [c[0], [c[1][0][:-1] + bytes([c[1][0][-1] ^ 1])] + c[1][1:]]
    assert _incl(b.inclusion_receipt(KEY, DB, 0, 26, contents=[bad]), 0).status == "signature_invalid"
    moved = [1, c[1]]
    assert _incl(b.inclusion_receipt(KEY, DB, 0, 26, contents=[moved]), 0).status == "signature_invalid"


def test_inclusion_step4_signature_and_key():
    assert _incl(R_INCL, 0, trusted_keys=[OTHER.spki]).status == "signature_invalid"
    sig = bytearray(b.inclusion_receipt(KEY, DB, 0, 26))
    sig[-1] ^= 1
    assert _incl(bytes(sig), 0).status == "signature_invalid"


def test_entry_digest_is_never_taken_from_the_receipt():
    # a fourth element offering an entry digest is outside the CDDL and refused
    c = b.inclusion_content(DB, 0, 26) + [hashlib.sha256(b.entry(0)).digest()]
    assert _incl(b.inclusion_receipt(KEY, DB, 0, 26, contents=[[c[0], c[1], b"x", c[2]]]), 0).status == "malformed"
    r = m.verify_inclusion_receipt(R_INCL, trusted_keys=[KEY.spki], vds_mmr_sha256=b.VDS)
    assert not r.ok and r.status == "input_invalid"


def test_node_size_is_fixed_by_vds():
    c = b.inclusion_content(DB, 0, 26)
    assert _incl(b.inclusion_receipt(KEY, DB, 0, 26, contents=[[0, [c[1][0][:31]] + c[1][1:]]]), 0).status \
        == "node_size_invalid"
    s1, s2, paths, right = b.consistency_content(DB, 4, 26)
    bad = [s1, s2, paths, [right[0] + b"\x00"] + right[1:]]
    assert _cons(b.consistency_receipt(KEY, DB, [4, 26], contents=[bad]), 4).status == "node_size_invalid"
    bad = [s1, s2, [[paths[0][0][:16]] + paths[0][1:]] + paths[1:], right]
    assert _cons(b.consistency_receipt(KEY, DB, [4, 26], contents=[bad]), 4).status == "node_size_invalid"


def test_payload_must_be_detached():
    peak = oracle.included_root(0, DB[0], b.inclusion_content(DB, 0, 26)[1])
    assert _incl(b.inclusion_receipt(KEY, DB, 0, 26, carried_payload=peak), 0).status == "payload_attached"
    acc = b"".join(b.accumulator(DB, 26))
    assert _cons(b.consistency_receipt(KEY, DB, [4, 26], carried_payload=acc), 4).status == "payload_attached"


def test_empty_ts_leaf_data_must_be_omitted():
    c = b.inclusion_content(DB, 0, 26)
    assert _incl(b.inclusion_receipt(KEY, DB, 0, 26, contents=[c + [b""]]), 0).status == "ts_leaf_data_not_canonical"


def test_inclusion_peak_not_in_trusted_accumulator():
    # node 0 under MMR(26) lies under peak 14; the trusted accumulator of 26 with peak 14 replaced
    acc = b.accumulator(DB, 26)
    acc[0] = DB[13]
    r = _incl(R_INCL, 0, trusted_size=26, trusted_accumulator=acc, trusted_vds=b.VDS)
    assert r.status == "not_in_trusted_accumulator"
    # a peak of MMR(4) at index 2 is no peak of MMR(26)
    r = _incl(b.inclusion_receipt(KEY, DB, 0, 4), 0, trusted_size=26, trusted_accumulator=b.accumulator(DB, 26),
              trusted_vds=b.VDS)
    assert r.status == "not_in_trusted_accumulator"


def test_inclusion_protected_vds_must_equal_trusted_vds():
    r = _incl(R_INCL, 0, trusted_size=26, trusted_accumulator=b.accumulator(DB, 26), trusted_vds=b.VDS + 1)
    assert r.status == "vds_mismatch"


def test_consistency_tree_size_2_must_be_present_and_uint():
    assert _cons(b.consistency_receipt(KEY, DB, [4, 26], prot={1: -7, 395: b.VDS}), 4).status == "tree_size_2_missing"
    assert _cons(b.consistency_receipt(KEY, DB, [4, 26], prot={1: -7, 395: b.VDS, b.TS2: -26}), 4).status \
        == "tree_size_2_missing"
    assert _cons(b.consistency_receipt(KEY, DB, [4, 26], prot={1: -7, 395: b.VDS, b.TS2: "26"}), 4).status \
        == "tree_size_2_missing"


def test_consistency_step2_vds_must_equal_trusted_vds():
    assert _cons(R_CONS, 4, trusted_vds=b.VDS + 1).status == "vds_mismatch"
    prot = {1: -7, 395: 2, b.TS2: 26}
    assert _cons(b.consistency_receipt(KEY, DB, [4, 26], prot=prot), 4).status == "vds_unsupported"


def test_consistency_step3_protected_size_must_equal_last_proof():
    prot = {1: -7, 395: b.VDS, b.TS2: 25}
    assert _cons(b.consistency_receipt(KEY, DB, [4, 26], prot=prot), 4).status == "tree_size_2_mismatch"
    # the same paths and right-peaks complete MMR(26) and, by shape, any size with as many new peaks
    s1, s2, paths, right = b.consistency_content(DB, 4, 26)
    prot = {1: -7, 395: b.VDS, b.TS2: 22}
    assert _cons(b.consistency_receipt(KEY, DB, [4, 26], prot=prot, contents=[[4, 26, paths, right]]), 4).status \
        == "tree_size_2_mismatch"


def test_consistency_step4_first_size_must_equal_trusted_size():
    assert _cons(R_CONS, 7).status == "tree_size_1_mismatch"
    assert _cons(b.consistency_receipt(KEY, DB, [0, 26]), 4).status == "tree_size_1_mismatch"


def test_consistency_step6_chain_must_not_break():
    c1 = b.consistency_content(DB, 4, 10)
    c2 = b.consistency_content(DB, 11, 26)
    r = _cons(b.consistency_receipt(KEY, DB, [4, 26], contents=[c1, c2]), 4)
    assert r.status == "tree_size_1_mismatch"


def test_consistency_sizes_must_be_complete_and_increasing():
    s1, s2, paths, right = b.consistency_content(DB, 4, 26)
    for size2 in (27, 4, 3):
        prot = {1: -7, 395: b.VDS, b.TS2: size2}
        r = _cons(b.consistency_receipt(KEY, DB, [4, 26], prot=prot, contents=[[4, size2, paths, right]]), 4)
        assert r.status == "tree_size_not_complete", (size2, r)


def test_consistency_paths_must_have_the_implied_shape():
    s1, s2, paths, right = b.consistency_content(DB, 18, 26)           # origin peaks 14 (h3) and 17 (h1)
    assert [len(p) for p in paths] == [0, 1] and len(right) == 2
    for bad in ([paths[0]],                                   # fewer paths than origin peaks
                paths + [[]],                                 # more
                [[DB[0]]] + paths[1:],                        # a path above the split that is not empty
                [paths[0], paths[1][:0]],                     # a path shorter than split - h
                [paths[0], paths[1] + [DB[0]]]):              # longer
        r = _cons(b.consistency_receipt(KEY, DB, [18, 26], contents=[[18, 26, bad, right]]), 18)
        assert r.status == "proof_shape_invalid", (bad, r)
    # the trusted accumulator of the wrong length
    r = _cons(R_CONS, 4, trusted_accumulator=b.accumulator(DB, 4) + [DB[0]])
    assert r.status == "proof_shape_invalid"


def test_consistency_paths_to_one_peak_must_agree():
    s1, s2, paths, right = b.consistency_content(DB, 11, 26)        # origin peaks of height 2, 1, 0 under 14
    assert [len(p) for p in paths] == [1, 2, 3]
    bad = [paths[0], [paths[1][0], DB[0]], paths[2]]
    r = _cons(b.consistency_receipt(KEY, DB, [11, 26], contents=[[11, 26, bad, right]]), 11)
    assert r.status == "peaks_differ"


def test_consistency_right_peaks_must_match_nright():
    s1, s2, paths, right = b.consistency_content(DB, 4, 26)
    for bad in (right[:-1], right + [DB[0]]):
        r = _cons(b.consistency_receipt(KEY, DB, [4, 26], contents=[[4, 26, paths, bad]]), 4)
        assert r.status == "right_peaks_count", r


def test_consistency_step7_signature_over_the_accumulator():
    assert _cons(R_CONS, 4, trusted_keys=[OTHER.spki]).status == "signature_invalid"
    s1, s2, paths, right = b.consistency_content(DB, 4, 26)
    swapped = [4, 26, paths, [DB[0]] * len(right)]
    r = _cons(b.consistency_receipt(KEY, DB, [4, 26], contents=[swapped]), 4)
    assert r.status == "signature_invalid"
    # a trusted accumulator that differs from the one the proof starts from: with one origin peak only the
    # signature can tell; with two under the same target peak the paths already disagree
    assert _cons(b.consistency_receipt(KEY, DB, [7, 26]), 7, trusted_accumulator=[DB[0]]).status \
        == "signature_invalid"
    acc = b.accumulator(DB, 4)
    acc[-1] = DB[0]
    assert _cons(R_CONS, 4, trusted_accumulator=acc).status == "peaks_differ"


def test_consistency_from_the_empty_tree_takes_vds_from_the_receipt():
    r = _cons(b.consistency_receipt(KEY, DB, [0, 26]), 0, trusted_vds=None)
    assert r.ok and r.vds == b.VDS
    assert _cons(R_CONS, 4, trusted_vds=None).status == "input_invalid"


def test_proof_missing_and_malformed_envelopes():
    assert _incl(b.sign1(KEY, {1: -7, 395: b.VDS}, {}, DB[0]), 0).status == "proof_missing"
    assert _incl(b.sign1(KEY, {1: -7, 395: b.VDS}, {396: {-1: []}}, DB[0]), 0).status == "proof_missing"
    assert _cons(b.sign1(KEY, {1: -7, 395: b.VDS, b.TS2: 4}, {396: {-1: [b.enc([0, []])]}}, b""), 0,
                 trusted_vds=None).status == "proof_missing"
    assert _incl(b"\xd2\x83\x40\xa0\xf6", 0).status == "malformed"
    assert _incl(R_INCL + b"\x00", 0).status == "malformed"
    assert _incl(b.enc(b.CTag(17, [b"\xa0", {}, None, b""])), 0).status == "malformed"


# --- proofbundle's own rules and reading, beyond the text (named in the module docstring) -----------

def test_own_rule_3_limits_on_the_input_are_malformed():
    big = {1: -7, 395: b.VDS, 99: b"\x00" * m.MAX_RECEIPT_BYTES}
    assert _incl(b.inclusion_receipt(KEY, DB, 0, 1, prot=big), 0).status == "malformed"
    c = b.inclusion_content(DB, 0, 26)
    assert _incl(b.inclusion_receipt(KEY, DB, 0, 26, contents=[c] * (m.MAX_PROOFS + 1)), 0).status == "malformed"
    assert _incl(b.inclusion_receipt(KEY, DB, 0, 26, contents=[c] * m.MAX_PROOFS), 0).ok
    deep = 0
    for _ in range(m.MAX_DEPTH + 1):
        deep = [deep]
    assert _incl(b.inclusion_receipt(KEY, DB, 0, 1, prot={1: -7, 99: deep, 395: b.VDS}), 0).status == "malformed"


def test_reading_the_first_proof_whose_peak_is_signed_confirms():
    c = b.inclusion_content(DB, 0, 26)
    r = _incl(b.inclusion_receipt(KEY, DB, 0, 26, contents=[[1, c[1]], c]), 0)
    assert r.ok and r.index == 0, r
    # a proof that fails a check before the signature refuses the receipt, even beside a good one
    r = _incl(b.inclusion_receipt(KEY, DB, 0, 26, contents=[c, [0, [c[1][0][:31]] + c[1][1:]]]), 0)
    assert r.status == "node_size_invalid", r


def test_alg_must_be_es256_or_es384():
    assert _incl(b.inclusion_receipt(KEY, DB, 0, 1, prot={1: -8, 395: b.VDS}), 0).status == "alg_unsupported"


def test_an_index_at_the_end_of_uint64_is_a_status_not_an_exception():
    i = 2**64 - 3
    for path in ([], [b"\x00" * 32], [b"\x00" * 32] * 2):
        r = _incl(b.inclusion_receipt(KEY, DB, 0, 1, contents=[[i, path]]), 0)
        assert not r.ok and r.status in ("malformed", "signature_invalid", "path_too_long"), r
    r = _incl(b.inclusion_receipt(KEY, DB, 0, 1, contents=[[2**64 - 1, []]]), 0)
    assert r.status == "malformed"


@pytest.mark.parametrize("bad", [None, "x", 1.5, [b"k"], {"a": 1}, b"\x00" * 3])
def test_no_argument_makes_an_entry_point_raise(bad):
    for kw in ({"trusted_keys": bad}, {"vds_mmr_sha256": bad}, {"entry": bad}, {"trusted_size": bad}):
        if kw == {"trusted_size": None}:
            continue      # None is the default: no trusted state
        assert not _incl(R_INCL, 0, **kw).ok, kw
    for kw in ({"trusted_keys": bad}, {"vds_mmr_sha256": bad}, {"trusted_size": bad},
               {"trusted_accumulator": bad}, {"trusted_vds": bad}):
        assert not _cons(R_CONS, 4, **kw).ok
    assert m.verify_inclusion_receipt(bad).status in ("input_invalid", "malformed")
    assert m.verify_consistency_receipt(bad).status in ("input_invalid", "malformed")


# --- review of pull request 572 by Codex (two findings of the class: read outside the CDDL as inside) -----

def test_labels_are_int_or_text_and_nothing_else():
    """A float or boolean key equals an int label in Python; it is refused before any lookup."""
    import struct
    c = b.inclusion_content(DB, 0, 26)
    peak = oracle.included_root(0, DB[0], c[1])
    minus_one = b.Raw(b"\xf9" + struct.pack(">e", -1.0))
    r = _incl(b.sign1(KEY, {1: -7, 395: b.VDS}, {396: {minus_one: [b.enc(c)]}}, peak), 0)
    assert not r.ok and r.status == "malformed", r
    r = _incl(b.inclusion_receipt(KEY, DB, 0, 26, prot={True: -7, 395: b.VDS}), 0)
    assert not r.ok and r.status == "malformed", r
    vds_float = b.Raw(b"\xf9" + struct.pack(">e", 395.0))
    r = _incl(b.inclusion_receipt(KEY, DB, 0, 26, prot={1: -7, vds_float: b.VDS}), 0)
    assert not r.ok and r.status == "malformed", r
    r = _incl(b.sign1(KEY, {1: -7, 395: b.VDS}, {b.Raw(b"\xf9" + struct.pack(">e", 396.0)): {-1: [b.enc(c)]}}, peak), 0)
    assert not r.ok and r.status == "malformed", r
    minus_two = b.Raw(b"\xf9" + struct.pack(">e", -2.0))
    content = b.consistency_content(DB, 4, 26)
    r = _cons(b.sign1(KEY, {1: -7, 395: b.VDS, b.TS2: 26}, {396: {minus_two: [b.enc(content)]}},
                      b"".join(b.accumulator(DB, 26))), 4)
    assert not r.ok and r.status == "malformed", r
    # the same receipts with int labels are confirmed, so the refusal is the key type and nothing else
    assert _incl(b.sign1(KEY, {1: -7, 395: b.VDS}, {396: {-1: [b.enc(c)]}}, peak), 0).ok
    assert _cons(b.sign1(KEY, {1: -7, 395: b.VDS, b.TS2: 26}, {396: {-2: [b.enc(content)]}},
                         b"".join(b.accumulator(DB, 26))), 4).ok


def test_consistency_sizes_hold_the_bound_62():
    """A size with a peak above height 62 is outside the profile, also from the empty tree, where no path is
    climbed; the greatest size within the bound, one peak of each height 62 .. 0, is still confirmed."""
    top = 2**64 - 1                                     # one peak of height 63
    r = _cons(b.consistency_receipt(KEY, DB, [0, top], contents=[[0, top, [], [b"\x00" * 32]]],
                                    payload=b"\x00" * 32), 0)
    assert not r.ok and r.status == "tree_size_not_complete", r
    largest = sum((1 << (h + 1)) - 1 for h in range(63))
    assert largest == 2**64 - 65 and [h for _p, h in m._peaks_of(largest)] == list(range(62, -1, -1))
    right = [bytes([k]) * 32 for k in range(63)]
    r = _cons(b.consistency_receipt(KEY, DB, [0, largest], contents=[[0, largest, [], right]],
                                    payload=b"".join(right)), 0)
    assert r.ok and r.tree_size == largest, r



def test_crit_in_the_unprotected_header_is_refused():
    """RFC 9052 section 3.1: crit MUST be in the protected bucket; the sibling reader scitt_ccf refuses it there too.
    Without crit the same unknown unprotected label is ignored, as any unknown label."""
    c = b.inclusion_content(DB, 0, 26)
    peak = oracle.included_root(0, DB[0], c[1])
    r = _incl(b.sign1(KEY, {1: -7, 395: b.VDS}, {2: [99], 99: 0, 396: {-1: [b.enc(c)]}}, peak), 0)
    assert not r.ok and r.status == "malformed", r
    content = b.consistency_content(DB, 4, 26)
    acc = b"".join(b.accumulator(DB, 26))
    r = _cons(b.sign1(KEY, {1: -7, 395: b.VDS, b.TS2: 26}, {2: [99], 99: 0, 396: {-2: [b.enc(content)]}}, acc), 4)
    assert not r.ok and r.status == "malformed", r
    assert _incl(b.sign1(KEY, {1: -7, 395: b.VDS}, {99: 0, 396: {-1: [b.enc(c)]}}, peak), 0).ok
    assert _cons(b.sign1(KEY, {1: -7, 395: b.VDS, b.TS2: 26}, {99: 0, 396: {-2: [b.enc(content)]}}, acc), 4).ok
