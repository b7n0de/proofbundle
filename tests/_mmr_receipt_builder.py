"""Builds MMR trees with the draft's own blocks and COSE receipts over them, for test_mmr_profile.

The tree is grown with ``add_leaf_hash`` and ``leaf_value`` of ``_mmr_profile_oracle`` (the draft's code),
proofs come from its ``inclusion_proof_path`` and ``consistency_proof_paths``, so nothing here uses
``proofbundle.mmr_receipt``. The CBOR encoder writes deterministic CBOR (RFC 8949 section 4.2.1) unless a
test hands it a ``Raw`` piece.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

import _mmr_profile_oracle as oracle
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

VDS = 3            # the code point these tests use for MMR_SHA256; IANA has not assigned TBD_1
TS2 = -65933


@dataclass(frozen=True)
class Raw:
    """Bytes put into the encoding as they are."""

    data: bytes


@dataclass(frozen=True)
class CTag:
    number: int
    value: object


def _head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([major << 5 | n])
    for ai, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * width):
            return bytes([major << 5 | ai]) + n.to_bytes(width, "big")
    raise ValueError(n)


def enc(v) -> bytes:
    if isinstance(v, Raw):
        return v.data
    if v is None:
        return b"\xf6"
    if v is True:
        return b"\xf5"
    if v is False:
        return b"\xf4"
    if isinstance(v, int):
        return _head(0, v) if v >= 0 else _head(1, -1 - v)
    if isinstance(v, bytes):
        return _head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode()
        return _head(3, len(b)) + b
    if isinstance(v, (list, tuple)):
        return _head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        pairs = sorted((enc(k), enc(x)) for k, x in v.items())
        return _head(5, len(pairs)) + b"".join(k + x for k, x in pairs)
    if isinstance(v, CTag):
        return _head(6, v.number) + enc(v.value)
    raise TypeError(type(v))


class DB(list):
    def append(self, x):
        super().append(x)
        return len(self)

    def get(self, i):
        return self[i]


def entry(k: int) -> bytes:
    return f"content-{k}".encode()


def grow(leaves: int, ts=lambda k: b""):
    """(db, [leaf index, ...]) of an MMR with ``leaves`` leaves, entry k = "content-k"."""
    db = DB()
    idx = []
    for k in range(leaves):
        i = len(db)
        idx.append(i)
        oracle.add_leaf_hash(db, oracle.leaf_value(i, ts(k), hashlib.sha256(entry(k)).digest()))
    return db, idx


def accumulator(db, size):
    return [db[p] for p in oracle.peaks(size - 1)] if size else []


def complete_sizes(limit):
    return [s for s in range(1, limit + 1) if oracle.index_height(s) == 0]


class Key:
    def __init__(self, curve=ec.SECP256R1, alg=-7, h=hashes.SHA256, n=32):
        self.priv = ec.generate_private_key(curve())
        self.alg, self.h, self.n = alg, h, n
        self.spki = self.priv.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    def sign(self, prot_raw: bytes, payload: bytes) -> bytes:
        tbs = enc(["Signature1", prot_raw, b"", payload])
        der = self.priv.sign(tbs, ec.ECDSA(self.h()))
        r, s = utils.decode_dss_signature(der)
        return r.to_bytes(self.n, "big") + s.to_bytes(self.n, "big")


def sign1(key: Key, prot, unprot, signed_payload: bytes, *, carried_payload=None, tag=True,
          prot_raw=None, sig=None) -> bytes:
    raw = enc(prot) if prot_raw is None else prot_raw
    s = key.sign(raw, signed_payload) if sig is None else sig
    body = [raw, unprot, carried_payload, s]
    return enc(CTag(18, body)) if tag else enc(body)


def inclusion_content(db, i, size, ts=b"", path=None):
    p = [db[j] for j in oracle.inclusion_proof_path(i, size - 1)] if path is None else path
    return [i, p] + ([ts] if ts else [])


def inclusion_receipt(key, db, i, size, ts=b"", *, prot=None, contents=None, payload=None, **kw):
    """A receipt of inclusion for node i in MMR(size); the signed payload is the oracle's peak."""
    c = inclusion_content(db, i, size, ts)
    peak = oracle.included_root(i, db[i], c[1]) if payload is None else payload
    prot = {1: key.alg, 395: VDS} if prot is None else prot
    contents = [c] if contents is None else contents
    unprot = {396: {-1: [enc(x) for x in contents]}}
    return sign1(key, prot, unprot, peak, **kw)


def consistency_content(db, size1, size2):
    paths = [[db[j] for j in path] for path in oracle.consistency_proof_paths(size1 - 1, size2 - 1)] \
        if size1 else []
    acc1 = accumulator(db, size1)
    roots, nright = oracle.consistent_roots(size1, size2, acc1, paths)
    right = accumulator(db, size2)[len(roots):]
    assert len(right) == nright
    return [size1, size2, paths, right]


def consistency_receipt(key, db, chain, *, prot=None, contents=None, payload=None, **kw):
    """A receipt of consistency along ``chain`` = [size0, size1, ...]; signed over the last accumulator."""
    contents = [consistency_content(db, a, b) for a, b in zip(chain, chain[1:])] if contents is None else contents
    acc = b"".join(accumulator(db, chain[-1])) if payload is None else payload
    prot = {1: key.alg, 395: VDS, TS2: chain[-1]} if prot is None else prot
    unprot = {396: {-2: [enc(x) for x in contents]}}
    return sign1(key, prot, unprot, acc, **kw)
