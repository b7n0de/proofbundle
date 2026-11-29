"""COSE Receipts of the MMR profile, draft-ietf-scitt-receipts-mmr-profile-00 (EXPERIMENTAL).

A second, independent reader of the two receipts the profile defines, the COSE Receipt of Inclusion and
the COSE Receipt of Consistency. It reads, recomputes and verifies. It is not an anchor type, no verify
path of a bundle reaches it, and it changes no verdict of any bundle.

THE TEXT is the main branch of https://github.com/ietf-wg-scitt/draft-ietf-scitt-receipts-mmr-profile at
a115fac6f9c7e79187ed8b28d9a8947381542691, file draft-ietf-scitt-receipts-mmr-profile.md (sha256
56286cdce6761f4354c2dd1d0893e7817c7430e0915b0dd1d89cc8a93ecc348b), read on 2026-11-28. It holds the
pull requests 70 (the value of every leaf), 74 (what a receipt of inclusion binds) and 80 (the bound 62
on height plus path length). Pull request 81 (the order of the inclusion-proofs) was open on that day and
is not applied here. A section named below is a section of that file.

INDEPENDENT OF THE DRAFT'S CODE. No python block of the draft is imported or copied. The node height
is found top down in a perfect tree that contains the node, the peaks of a size by greedy decomposition
into perfect trees, and a consistency proof is checked against the peaks of both sizes instead of the
bits of their leaf counts. ``tests/test_mmr_profile.py`` compares every function with the draft's blocks.

TRUST comes only from the caller: the receipt keys (SubjectPublicKeyInfo DER, EC P-256 or P-384, as for
``scitt_ccf`` receipts), the code point the caller uses for MMR_SHA256, which IANA has not assigned
(TBD_1), and for a receipt of consistency the trusted size, accumulator and ``vds`` value. A key, a size
or a digest inside the receipt is never trust. ``entry-digest`` is never taken from a receipt: the
caller gives the entry bytes, or the digest it computed itself from them.

ONE RESULT. Each entry point returns :class:`MmrResult` with one boolean ``ok`` and one status from
``STATUSES``; ``ok`` is True only for ``confirmed``. Every refusal is a status, never an exception, an
argument of the caller outside its contract included (``input_invalid``).

PROOFBUNDLE'S OWN RULES are stricter than the text and are marked as such where they stand. There are three:

1. A ts-leaf-data that is present but empty is refused (``ts_leaf_data_not_canonical``). The text makes
   omitting it a duty of the service; this reader holds the receipt to it.
2. Given a trusted size, accumulator and vds, the peak an inclusion proof implies MUST be the peak of that
   accumulator at the same index, with the same value (``not_in_trusted_accumulator``). The text allows the
   check; this reader makes it a requirement once the caller gives the trusted state.
3. Limits on the input: MAX_RECEIPT_BYTES per receipt, MAX_PROOFS proofs and MAX_DEPTH levels of nesting.
   Beyond them a receipt is ``malformed``.

PROOFBUNDLE'S READING, until the working group settles the order of inclusion-proofs (pull request 81): a
receipt with several inclusion-proofs is confirmed by the first proof whose peak the signature covers.
"""
from __future__ import annotations

import hashlib
import math
import struct
from dataclasses import dataclass
from typing import Any, Optional

from ._strict_cbor import CborInvalid, Tag, loads_strict_cbor
from .canonical import _ein_stand
from .scitt_ccf import _sig_structure
from .scitt_ccf import _verify as _cose_verify

PROFILE = "scitt-mmr/draft-ietf-scitt-receipts-mmr-profile-00"
DRAFT_COMMIT = "a115fac6f9c7e79187ed8b28d9a8947381542691"

# COSE labels (RFC 9052, RFC 9942) and the profile's private use label for tree-size-2
_ALG, _CRIT, _VDS, _VDP = 1, 2, 395, 396
_INCLUSION, _CONSISTENCY = -1, -2
TREE_SIZE_2_LABEL = -65933          # section "IANA Considerations": private use until TBD_2 is assigned
_RECEIPT_ALGS = (-7, -35)           # ES256, ES384, the receipt algorithms proofbundle verifies

#: The greatest height of a peak (section "Conventions and Definitions"). index_height of the index
#: plus the length of an inclusion path MUST NOT exceed it (section "Verifying the Receipt of inclusion").
MAX_HEIGHT = 62
NODE_SIZE = 32                      # node value size of MMR_SHA256
_U64 = 1 << 64

#: Limits of this reader, PROOFBUNDLE'S OWN RULE 3, counted in bytes of encoded input or in items.
MAX_RECEIPT_BYTES = 1 << 20
MAX_PROOFS = 64
MAX_DEPTH = 16

CONFIRMED = "confirmed"
#: The closed set of statuses. Each names the rule that failed.
STATUSES = (
    "input_invalid",                # an argument of the caller outside its contract; nothing was read
    "malformed",                    # not a COSE_Sign1, or a proof that is not the CDDL of the profile
    "header_not_deterministic",     # protected header not deterministic CBOR, duplicate labels, bytes after it
    "crit_not_processed",           # a label listed in crit that this reader does not process
    "vds_unsupported",              # vds absent or not the caller's MMR_SHA256 code point
    "vds_mismatch",                 # protected vds differs from the trusted vds
    "alg_unsupported",              # alg absent or not ES256/ES384
    "payload_attached",             # the payload MUST be detached
    "proof_missing",                # vdp without -1 (inclusion) or -2 (consistency), or an empty list
    "node_size_invalid",            # a path element or right-peak that is not 32 bytes
    "ts_leaf_data_not_canonical",   # PROOFBUNDLE'S OWN RULE 1: ts-leaf-data present but empty
    "path_too_long",                # _index_height(index) + len(path) > 62
    "tree_size_2_missing",          # protected tree-size-2 absent or not an unsigned integer
    "tree_size_2_mismatch",         # protected tree-size-2 != tree-size-2 of the last proof
    "tree_size_1_mismatch",         # first proof does not start at the trusted size, or a chain breaks
    "tree_size_not_complete",       # tree-size-2 is not a complete MMR size, has a peak above 62, or is not greater
    "proof_shape_invalid",          # paths in number or length other than the two sizes imply
    "peaks_differ",                 # paths to the same peak of tree-size-2 produce different values
    "right_peaks_count",            # len(right-peaks) != nright
    "not_in_trusted_accumulator",   # PROOFBUNDLE'S OWN RULE: the implied peak is not the trusted peak there
    "signature_invalid",            # no trusted key verifies the signature over the recomputed payload
    CONFIRMED,
)


@dataclass(frozen=True)
class MmrResult:
    """The one result of a verification. ``ok`` is True only when ``status`` is ``confirmed``."""

    ok: bool
    status: str
    reason: str = ""
    vds: Optional[int] = None
    index: Optional[int] = None          # inclusion: the index of the proof that verified
    peak: Optional[bytes] = None         # inclusion: the peak the path implies, the signed payload
    peak_index: Optional[int] = None     # inclusion: the index of that peak
    tree_size: Optional[int] = None      # consistency: the signed tree-size-2
    accumulator: tuple = ()              # consistency: the accumulator of tree-size-2, the signed payload


class _Refused(Exception):
    def __init__(self, status: str, reason: str):
        self.status = status
        self.reason = reason
        super().__init__(f"{status}: {reason}")


def _refuse(status: str, reason: str) -> MmrResult:
    return MmrResult(ok=False, status=status, reason=reason)


# ---------------------------------------------------------------------------------------------------
# The tree, computed without the draft's blocks
# ---------------------------------------------------------------------------------------------------

def _uint(v: Any) -> bool:
    return type(v) is int and 0 <= v < _U64


def _index_height(i: int) -> int:
    """The zero-based height of node ``i``, found top down.

    The first ``2^(H+1) - 1`` nodes of every MMR are one perfect tree of height H in post order: its
    root is last, its left subtree takes the first half of the rest, its right subtree the second.
    """
    if type(i) is not int or i < 0:
        raise ValueError("an index is a non-negative int")
    h = (i + 1).bit_length()          # 2^(h+1) - 1 > i
    size = (1 << (h + 1)) - 1
    j = i
    while j != size - 1:
        half = (size - 1) // 2
        if j >= half:
            j -= half
        size = half
        h -= 1
    return h


def _peaks_of(size: int) -> Optional[list]:
    """``[(index, height), ...]`` of the peaks of MMR(size), highest first, or None if MMR(size) is not
    complete. Greedy decomposition into perfect trees; a complete size uses each height at most once."""
    if type(size) is not int or size < 0:
        raise ValueError("a size is a non-negative int")
    out: list = []
    start = 0
    rest = size
    while rest:
        h = (rest + 1).bit_length() - 2          # largest h with 2^(h+1) - 1 <= rest
        tree = (1 << (h + 1)) - 1
        if out and out[-1][1] <= h:
            return None
        out.append((start + tree - 1, h))
        start += tree
        rest -= tree
    return out


def _is_complete(size: int) -> bool:
    return _peaks_of(size) is not None


def _hash_pospair(pos: int, a: bytes, b: bytes) -> bytes:
    """H(pos || a || b) for MMR_SHA256, pos as 8 bytes big-endian (section "hash_pospair64")."""
    if not 0 < pos < _U64:
        raise ValueError("pos outside 1 .. 2^64 - 1")
    return hashlib.sha256(pos.to_bytes(8, "big") + a + b).digest()


def _leaf_value(i: int, ts_leaf_data: bytes, entry_digest: bytes) -> bytes:
    """f = H(0x00 || pos || H(ts-leaf-data) || entry-digest) (section "Leaf Values")."""
    if not 0 <= i < _U64 - 1:
        raise ValueError("leaf index outside 0 .. 2^64 - 2")
    if len(entry_digest) != NODE_SIZE:
        raise ValueError("entry-digest is not 32 bytes")
    return hashlib.sha256(b"\x00" + (i + 1).to_bytes(8, "big") + hashlib.sha256(bytes(ts_leaf_data)).digest()
                          + bytes(entry_digest)).digest()


def _climb(i: int, value: bytes, path: list) -> tuple:
    """(peak index, peak value) implied by ``path`` from node ``i`` with ``value``.

    A node of height g is a right child exactly when the node after it is one higher: its parent is
    then at i + 1 and its sibling at i - 2^(g+1) + 1. Otherwise it is a left child, its sibling is at
    i + 2^(g+1) - 1 and its parent one after the sibling.
    """
    g = _index_height(i)
    for sibling in path:
        step = (2 << g) - 1
        if _index_height(i + 1) == g + 1:
            i = i + 1
            value = _hash_pospair(i + 1, sibling, value)
        else:
            i = i + step + 1
            value = _hash_pospair(i + 1, value, sibling)
        g += 1
    return i, value


def _consistency_roots(size_from: int, size_to: int, acc_from: list, paths: list) -> tuple:
    """Check one consistency proof against the peaks of both sizes; -> (roots, number of right-peaks).

    Every origin peak lies under exactly one peak of ``size_to``; its path MUST have the length of the
    height difference, and all paths under the same target peak MUST produce the same value. Raises
    ``_Refused`` for any proof of another shape (section "consistent_roots").
    """
    if not size_to > size_from:
        raise _Refused("tree_size_not_complete", f"tree-size-2 {size_to} is not greater than {size_from}")
    to_peaks = _peaks_of(size_to)
    if to_peaks is None:
        raise _Refused("tree_size_not_complete", f"tree-size-2 {size_to} is not a complete MMR size")
    if to_peaks[0][1] > MAX_HEIGHT:     # the bound 62 holds for every size a receipt names, also from the empty tree
        raise _Refused("tree_size_not_complete",
                       f"tree-size-2 {size_to} has a peak of height {to_peaks[0][1]}, above {MAX_HEIGHT}")
    from_peaks = _peaks_of(size_from)
    if from_peaks is None:      # a trusted size is always a checked tree-size-2; refused all the same
        raise _Refused("tree_size_not_complete", f"tree-size-1 {size_from} is not a complete MMR size")
    if len(acc_from) != len(from_peaks):
        raise _Refused("proof_shape_invalid",
                       f"trusted accumulator has {len(acc_from)} peaks, size {size_from} has {len(from_peaks)}")
    if len(paths) != len(from_peaks):
        raise _Refused("proof_shape_invalid",
                       f"{len(paths)} consistency paths for {len(from_peaks)} origin peaks")
    # target peak ranges: (first index, peak index, height)
    ranges = []
    start = 0
    for p, h in to_peaks:
        ranges.append((start, p, h))
        start = p + 1
    proven: dict = {}
    order: list = []
    for (p, h), value, path in zip(from_peaks, acc_from, paths):
        target = next(r for r in ranges if r[0] <= p <= r[1])
        if len(path) != target[2] - h:
            raise _Refused("proof_shape_invalid",
                           f"path of origin peak {p} has length {len(path)}, the sizes imply {target[2] - h}")
        top, root = _climb(p, value, path)
        if top != target[1]:      # second check of the shape: a path of the implied length always ends there
            raise _Refused("proof_shape_invalid", f"path of origin peak {p} ends at {top}, not {target[1]}")
        if top in proven:
            if proven[top] != root:
                raise _Refused("peaks_differ", f"paths to peak {top} of tree-size-2 produce different values")
        else:
            proven[top] = root
            order.append(top)
    roots = [proven[t] for t in order]
    return roots, len(to_peaks) - len(roots)


# ---------------------------------------------------------------------------------------------------
# COSE
# ---------------------------------------------------------------------------------------------------

def _head(b: bytes, i: int) -> tuple:
    """(major, argument, offset after the head, additional info) of a deterministic head, or _Refused."""
    if i >= len(b):
        raise _Refused("header_not_deterministic", f"protected header ends at offset {i}")
    ib = b[i]
    mt, ai = ib >> 5, ib & 0x1F
    if ai < 24:
        return mt, ai, i + 1, ai
    if ai > 27:
        raise _Refused("header_not_deterministic", f"indefinite or reserved length at offset {i}")
    n = 1 << (ai - 24)
    if i + 1 + n > len(b):
        raise _Refused("header_not_deterministic", f"protected header ends inside a head at offset {i}")
    arg = int.from_bytes(b[i + 1:i + 1 + n], "big")
    if mt != 7:
        shortest = 24 if arg < 256 else 25 if arg < 65536 else 26 if arg < (1 << 32) else 27
        if arg < 24 or ai != shortest:
            raise _Refused("header_not_deterministic", f"argument not in shortest form at offset {i}")
    return mt, arg, i + 1 + n, ai


def _float_shortest(ai: int, raw: bytes) -> bool:
    if ai == 25:
        return True
    value = struct.unpack(">f" if ai == 26 else ">d", raw)[0]
    if math.isnan(value):
        return False                 # the shortest NaN is the half 0xf97e00
    try:
        if struct.unpack(">e", struct.pack(">e", value))[0] == value:
            return False
    except OverflowError:
        pass
    if ai == 27:
        try:
            if struct.unpack(">f", struct.pack(">f", value))[0] == value:
                return False
        except OverflowError:
            pass
    return True


def _deterministic_item(b: bytes, i: int, depth: int) -> int:
    """Offset after one deterministically encoded item (RFC 8949 section 4.2.1), or _Refused."""
    if depth > MAX_DEPTH:
        raise _Refused("malformed", "protected header nested too deep")
    mt, arg, j, ai = _head(b, i)
    if mt in (0, 1):
        return j
    if mt in (2, 3):
        if j + arg > len(b):
            raise _Refused("header_not_deterministic", f"string beyond the protected header at offset {i}")
        return j + arg
    if mt == 4:
        for _ in range(arg):
            j = _deterministic_item(b, j, depth + 1)
        return j
    if mt == 5:
        last = None
        for _ in range(arg):
            k = _deterministic_item(b, j, depth + 1)
            key = b[j:k]
            if last is not None and not key > last:
                raise _Refused("header_not_deterministic",
                               f"map keys not in strictly increasing bytewise order at offset {j}")
            last = key
            j = _deterministic_item(b, k, depth + 1)
        return j
    if mt == 6:
        return _deterministic_item(b, j, depth + 1)
    # major 7: simple values and floats
    if ai == 24 and arg < 32:
        raise _Refused("header_not_deterministic", f"simple value in two-byte form at offset {i}")
    if ai in (25, 26, 27) and not _float_shortest(ai, b[i + 1:j]):
        raise _Refused("header_not_deterministic", f"float not in its shortest form at offset {i}")
    return j


def _protected(raw: bytes) -> dict:
    """The protected header map, after the deterministic encoding check (section "COSE Receipt of
    Consistency"): one map that occupies the whole byte string, keys strictly increasing."""
    if not raw or raw[0] >> 5 != 5:
        raise _Refused("malformed", "protected header is not a map")
    end = _deterministic_item(raw, 0, 0)
    if end != len(raw):
        raise _Refused("header_not_deterministic", f"{len(raw) - end} byte(s) after the protected header map")
    try:
        value = loads_strict_cbor(raw, max_bytes=MAX_RECEIPT_BYTES, max_depth=MAX_DEPTH)
    except CborInvalid as exc:
        raise _Refused("header_not_deterministic", f"protected header: {exc}") from None
    if type(value) is not dict:
        raise _Refused("malformed", "protected header is not a map")
    return value


def _labels(m: dict, where: str) -> dict:
    """Every key of a COSE header map and of vdp is a label: an int or a text string (RFC 9052 section 1.5).

    A float, a boolean or any other key is refused before a label is looked up. In Python 1.0 == 1 and
    True == 1 with equal hashes, so a lookup by an int label would otherwise find such a key and read a
    receipt outside the CDDL as if it were inside it.
    """
    for k in m:
        if type(k) is not int and type(k) is not str:
            raise _Refused("malformed", f"{where} carries the key {k!r}, which is not an int or text label")
    return m


def _sign1(receipt: Any) -> tuple:
    """(protected bytes, protected map, unprotected map, payload, signature) of a COSE_Sign1."""
    if type(receipt) is not bytes:
        raise _Refused("malformed", "a receipt is bytes")
    if len(receipt) > MAX_RECEIPT_BYTES:
        raise _Refused("malformed", f"receipt of {len(receipt)} bytes exceeds {MAX_RECEIPT_BYTES}")
    try:
        msg = loads_strict_cbor(receipt, max_bytes=MAX_RECEIPT_BYTES, max_depth=MAX_DEPTH)
    except CborInvalid as exc:
        raise _Refused("malformed", f"receipt is not valid CBOR: {exc}") from None
    if type(msg) is Tag:
        if msg.number != 18:
            raise _Refused("malformed", f"tag {msg.number}, a COSE_Sign1 is tag 18 or untagged")
        msg = msg.value
    if type(msg) is not list or len(msg) != 4:
        raise _Refused("malformed", "a COSE_Sign1 is an array of four")
    prot_raw, unprot, payload, sig = msg
    if type(prot_raw) is not bytes or type(unprot) is not dict or type(sig) is not bytes:
        raise _Refused("malformed", "COSE_Sign1 element of the wrong type")
    if payload is not None and type(payload) is not bytes:
        raise _Refused("malformed", "payload is neither bytes nor nil")
    prot = _labels(_protected(prot_raw), "protected header")
    _labels(unprot, "unprotected header")
    if _CRIT in unprot:       # RFC 9052 section 3.1: crit MUST be in the protected bucket, as scitt_ccf._receipt_crit holds
        raise _Refused("malformed", "crit in the unprotected header")
    both = sorted(set(prot) & set(unprot), key=repr)
    if both:
        raise _Refused("malformed", f"label(s) {both!r} in both header buckets")
    return prot_raw, prot, unprot, payload, sig


def _common(prot: dict, payload: Any, processed: tuple, vds_mmr_sha256: int) -> tuple:
    """crit, alg, vds and the detached payload; -> (alg, vds)."""
    if _CRIT in prot:
        crit = prot[_CRIT]
        if type(crit) is not list or not crit:
            raise _Refused("malformed", "crit is not a non-empty array")
        for label in crit:
            if type(label) not in (int, str) or label not in prot:
                raise _Refused("malformed", f"crit lists {label!r}, absent from the protected header")
            if label not in processed:
                raise _Refused("crit_not_processed", f"crit lists {label!r}, which this reader does not process")
    alg = prot.get(_ALG)
    if type(alg) is not int or alg not in _RECEIPT_ALGS:
        raise _Refused("alg_unsupported", f"alg {alg!r} is not ES256 or ES384")
    vds = prot.get(_VDS)
    if type(vds) is not int or vds != vds_mmr_sha256:
        raise _Refused("vds_unsupported", f"vds {vds!r} is not the MMR_SHA256 code point {vds_mmr_sha256}")
    if payload is not None:
        raise _Refused("payload_attached", "the payload MUST be detached")
    return alg, vds


def _proofs(unprot: dict, label: int) -> list:
    vdp = unprot.get(_VDP)
    if type(vdp) is not dict or label not in _labels(vdp, "vdp (396)"):
        raise _Refused("proof_missing", f"vdp (396) does not carry {label}")
    proofs = vdp[label]
    if type(proofs) is not list or not proofs:
        raise _Refused("proof_missing", f"vdp {label} is not a non-empty array")
    if len(proofs) > MAX_PROOFS:
        raise _Refused("malformed", f"{len(proofs)} proofs exceed {MAX_PROOFS}")
    out = []
    for k, p in enumerate(proofs):
        if type(p) is not bytes:
            raise _Refused("malformed", f"proof {k} is not a byte string")
        try:
            out.append(loads_strict_cbor(p, max_bytes=MAX_RECEIPT_BYTES, max_depth=MAX_DEPTH))
        except CborInvalid as exc:
            raise _Refused("malformed", f"proof {k} is not valid CBOR: {exc}") from None
    return out


def _hashes(v: Any, what: str) -> list:
    if type(v) is not list:
        raise _Refused("malformed", f"{what} is not an array")
    for k, h in enumerate(v):
        if type(h) is not bytes:
            raise _Refused("malformed", f"{what}[{k}] is not a byte string")
        if len(h) != NODE_SIZE:
            raise _Refused("node_size_invalid", f"{what}[{k}] has {len(h)} bytes, the node value size is 32")
    return v


def _keys(trusted_keys: Any) -> list:
    if type(trusted_keys) not in (list, tuple) or not all(type(k) is bytes for k in trusted_keys):
        raise ValueError("trusted_keys is a list of SubjectPublicKeyInfo DER bytes")
    return list(trusted_keys)


def _signed(alg: int, keys: list, prot_raw: bytes, payload: bytes, sig: bytes) -> bool:
    tbs = _sig_structure(prot_raw, payload)
    return any(_cose_verify(alg, k, tbs, sig) for k in keys)


def _vds_arg(vds_mmr_sha256: Any) -> int:
    if type(vds_mmr_sha256) is not int:
        raise ValueError("vds_mmr_sha256 is the int code point the caller uses for MMR_SHA256 (TBD_1)")
    return vds_mmr_sha256


# ---------------------------------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------------------------------

def _exact(v: Any) -> Any:
    """A caller's bytes, list or tuple as the exact built-in type, element by element; anything else as it is.
    A subclass of bytes or list keeps the meaning of its base type and none of its methods run."""
    if isinstance(v, (bytes, bytearray)) and not isinstance(v, bool):
        return bytes(v) if isinstance(v, bytes) else v
    if isinstance(v, (list, tuple)):
        return [_exact(x) for x in list.__iter__(v)] if isinstance(v, list) else [_exact(x) for x in tuple.__iter__(v)]
    return v


@_ein_stand
def verify_inclusion_receipt(receipt: bytes, *, trusted_keys: Any = None, vds_mmr_sha256: Any = None,
                             entry: Any = None, entry_digest: Any = None, trusted_size: Any = None,
                             trusted_accumulator: Any = None, trusted_vds: Any = None) -> MmrResult:
    """Verify a COSE Receipt of Inclusion for an entry; see :func:`_inclusion`. Never raises."""
    try:
        return _inclusion(_exact(receipt), trusted_keys=_exact(trusted_keys), vds_mmr_sha256=vds_mmr_sha256,
                          entry=_exact(entry), entry_digest=_exact(entry_digest), trusted_size=trusted_size,
                          trusted_accumulator=_exact(trusted_accumulator), trusted_vds=trusted_vds)
    except (ValueError, TypeError) as exc:
        return _refuse("input_invalid", str(exc))
    except RecursionError:
        return _refuse("malformed", "input nested beyond the stack")


def _inclusion(receipt: bytes, *, trusted_keys: list, vds_mmr_sha256: int,
                             entry: Optional[bytes] = None, entry_digest: Optional[bytes] = None,
                             trusted_size: Optional[int] = None, trusted_accumulator: Optional[list] = None,
                             trusted_vds: Optional[int] = None) -> MmrResult:
    """Verify a COSE Receipt of Inclusion for an entry (section "Verifying the Receipt of inclusion").

    Exactly one of ``entry`` (the entry bytes, hashed here) and ``entry_digest`` (computed by the
    caller from the entry, for SCITT the data-hash of the CCF profile) is given. Each inclusion proof is
    checked in the order of the steps: header, bound 62, included root, signature over that root. The
    receipt is confirmed by the first proof whose root the signature covers (PROOFBUNDLE'S READING until
    pull request 81); a proof that fails its header-independent checks refuses the receipt. With
    ``trusted_size``, ``trusted_accumulator`` and ``trusted_vds`` the protected vds MUST equal
    ``trusted_vds``, and the implied peak MUST be the peak of that accumulator at its index
    (PROOFBUNDLE'S OWN RULE 2).
    """
    vds_code = _vds_arg(vds_mmr_sha256)
    keys = _keys(trusted_keys)
    if (entry is None) == (entry_digest is None):
        raise ValueError("give exactly one of entry and entry_digest")
    if entry is not None:
        if type(entry) is not bytes:
            raise ValueError("entry is bytes")
        digest = hashlib.sha256(entry).digest()
    else:
        if type(entry_digest) is not bytes or len(entry_digest) != NODE_SIZE:
            raise ValueError("entry_digest is 32 bytes")
        digest = entry_digest
    tied = (trusted_size, trusted_accumulator, trusted_vds)
    if any(t is not None for t in tied) and not all(t is not None for t in tied):
        raise ValueError("trusted_size, trusted_accumulator and trusted_vds come together")
    trusted_peaks = None
    trusted_acc: list = []
    if trusted_size is not None:
        trusted_peaks = _peaks_of(trusted_size) if _uint(trusted_size) else None
        if trusted_peaks is None or not isinstance(trusted_accumulator, (list, tuple)) \
                or len(trusted_accumulator) != len(trusted_peaks) or type(trusted_vds) is not int:
            raise ValueError("trusted state is not a complete size with its accumulator and vds")
        trusted_acc = list(trusted_accumulator)
    try:
        prot_raw, prot, unprot, payload, sig = _sign1(receipt)
        alg, vds = _common(prot, payload, (_ALG, _VDS), vds_code)        # step 1
        if trusted_peaks is not None and vds != trusted_vds:
            raise _Refused("vds_mismatch", f"protected vds {vds} differs from the trusted vds {trusted_vds}")
        parsed = []
        for k, content in enumerate(_proofs(unprot, _INCLUSION)):
            if type(content) is not list or len(content) not in (2, 3):
                raise _Refused("malformed", f"inclusion proof {k} is not [index, path, ? ts-leaf-data]")
            index, path = content[0], _hashes(content[1], f"inclusion proof {k} path")
            if not _uint(index) or index >= _U64 - 1:
                raise _Refused("malformed", f"inclusion proof {k} index is not a uint64")
            ts = content[2] if len(content) == 3 else b""
            if type(ts) is not bytes:
                raise _Refused("malformed", f"inclusion proof {k} ts-leaf-data is not a byte string")
            if len(content) == 3 and not ts:
                raise _Refused("ts_leaf_data_not_canonical",
                               f"inclusion proof {k} carries an empty ts-leaf-data, which MUST be omitted")
            if _index_height(index) + len(path) > MAX_HEIGHT:                    # step 2
                raise _Refused("path_too_long", f"inclusion proof {k}: _index_height({index}) + {len(path)} > 62")
            parsed.append((index, path, ts))
        last = ("signature_invalid", "no inclusion proof")
        for index, path, ts in parsed:
            try:
                peak_index, peak = _climb(index, _leaf_value(index, ts, digest), path)   # step 3
            except ValueError:
                raise _Refused("malformed", f"the path from {index} climbs beyond position 2^64 - 1") from None
            if not _signed(alg, keys, prot_raw, peak, sig):                       # step 4
                last = ("signature_invalid", f"no trusted key signs the peak implied by the proof for {index}")
                continue
            if trusted_peaks is not None:                                         # PROOFBUNDLE'S OWN RULE 2
                slots = {p: v for (p, _h), v in zip(trusted_peaks, trusted_acc)}
                if slots.get(peak_index) != peak:
                    raise _Refused("not_in_trusted_accumulator",
                                   f"peak {peak_index} is not that peak of the trusted accumulator of size "
                                   f"{trusted_size}")
            return MmrResult(ok=True, status=CONFIRMED, vds=vds, index=index, peak=peak, peak_index=peak_index)
        raise _Refused(*last)
    except _Refused as r:
        return _refuse(r.status, r.reason)


@_ein_stand
def verify_consistency_receipt(receipt: bytes, *, trusted_keys: Any = None, vds_mmr_sha256: Any = None,
                               trusted_size: Any = None, trusted_accumulator: Any = None,
                               trusted_vds: Any = None) -> MmrResult:
    """Verify a COSE Receipt of Consistency from a trusted state; see :func:`_consistency`. Never raises."""
    try:
        return _consistency(_exact(receipt), trusted_keys=_exact(trusted_keys), vds_mmr_sha256=vds_mmr_sha256,
                            trusted_size=trusted_size, trusted_accumulator=_exact(trusted_accumulator),
                            trusted_vds=trusted_vds)
    except (ValueError, TypeError) as exc:
        return _refuse("input_invalid", str(exc))
    except RecursionError:
        return _refuse("malformed", "input nested beyond the stack")


def _consistency(receipt: bytes, *, trusted_keys: list, vds_mmr_sha256: int,
                               trusted_size: int, trusted_accumulator: list,
                               trusted_vds: Optional[int] = None) -> MmrResult:
    """Verify a COSE Receipt of Consistency from a trusted state (section "Verifying the Receipt of
    consistency"). From the empty tree (size 0, empty accumulator) ``trusted_vds`` may be None, and the
    vds is taken from the protected header; from any other state it is required. On ``confirmed``
    the result carries the new trusted state, ``tree_size``, ``accumulator`` and ``vds``.
    """
    vds_code = _vds_arg(vds_mmr_sha256)
    keys = _keys(trusted_keys)
    if not _uint(trusted_size) or type(trusted_accumulator) not in (list, tuple) \
            or not all(type(v) is bytes and len(v) == NODE_SIZE for v in trusted_accumulator):
        raise ValueError("trusted_size is a uint64 and trusted_accumulator a list of 32-byte values")
    if trusted_vds is None and (trusted_size != 0 or trusted_accumulator):
        raise ValueError("trusted_vds is required for a trusted state other than the empty tree")
    if trusted_vds is not None and type(trusted_vds) is not int:
        raise ValueError("trusted_vds is an int")
    try:
        prot_raw, prot, unprot, payload, sig = _sign1(receipt)
        alg, vds = _common(prot, payload, (_ALG, _VDS, TREE_SIZE_2_LABEL), vds_code)      # step 1
        size2 = prot.get(TREE_SIZE_2_LABEL)
        if not _uint(size2):
            raise _Refused("tree_size_2_missing", "protected tree-size-2 (-65933) absent or not a uint")
        if trusted_vds is not None and vds != trusted_vds:                                 # step 2
            raise _Refused("vds_mismatch", f"protected vds {vds} differs from the trusted vds {trusted_vds}")
        proofs = []
        for k, content in enumerate(_proofs(unprot, _CONSISTENCY)):
            if type(content) is not list or len(content) != 4:
                raise _Refused("malformed", f"consistency proof {k} is not [size1, size2, paths, right-peaks]")
            s1, s2, paths, right = content
            if not _uint(s1) or not _uint(s2):
                raise _Refused("malformed", f"consistency proof {k} tree size is not a uint64")
            if type(paths) is not list:
                raise _Refused("malformed", f"consistency proof {k} consistency-paths is not an array")
            paths = [_hashes(p, f"consistency proof {k} path {m}") for m, p in enumerate(paths)]
            proofs.append((s1, s2, paths, _hashes(right, f"consistency proof {k} right-peaks")))
        if size2 != proofs[-1][1]:                                                          # step 3
            raise _Refused("tree_size_2_mismatch",
                           f"protected tree-size-2 {size2} != tree-size-2 {proofs[-1][1]} of the last proof")
        if proofs[0][0] != trusted_size:                                                    # step 4
            raise _Refused("tree_size_1_mismatch",
                           f"first proof starts at {proofs[0][0]}, the trusted size is {trusted_size}")
        size_from, acc = trusted_size, list(trusted_accumulator)                            # step 5
        for k, (s1, s2, paths, right) in enumerate(proofs):                                 # step 6
            if s1 != size_from:
                raise _Refused("tree_size_1_mismatch", f"proof {k} starts at {s1}, the chain is at {size_from}")
            roots, nright = _consistency_roots(size_from, s2, acc, paths)
            if len(right) != nright:
                raise _Refused("right_peaks_count", f"proof {k} has {len(right)} right-peaks, the sizes imply {nright}")
            acc, size_from = roots + list(right), s2
        if not _signed(alg, keys, prot_raw, b"".join(acc), sig):                           # step 7
            raise _Refused("signature_invalid", "no trusted key signs the accumulator of tree-size-2")
        return MmrResult(ok=True, status=CONFIRMED, vds=vds, tree_size=size_from, accumulator=tuple(acc))
    except _Refused as r:
        return _refuse(r.status, r.reason)
