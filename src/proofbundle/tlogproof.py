"""C2SP tlog-proof — a portable, offline-verifiable transparency-log proof file (v1.3).

A tlog-proof composes, in one line-oriented text file (extension ``.tlog-proof``): the entry's
index, an RFC 6962 Merkle inclusion proof, and — verbatim — a tlog-checkpoint signed by the log
and optionally cosigned by witnesses. Because it verifies against a fixed set of trust anchors
(log key, witness keys, a k-of-n policy) it behaves like a detached signature — C2SP calls these
*transparent signatures*. Spec verified 2026-07-02 against C2SP/C2SP tlog-proof.md (format string
``c2sp.org/tlog-proof@v1``; the spec file is on main, not yet version-tagged — pinned here).

Byte-exact rules (the ones that bite):
  - Line 1 MUST be exactly ``c2sp.org/tlog-proof@v1``.
  - Line 2 MAY be ``extra <base64>`` (STANDARD RFC 4648 §4 base64). Omitted when absent — never
    an empty ``extra``: the producers here write no extra line for ``None`` or for ``b""``, and the
    parser refuses an extra line that carries no data, as the reference implementation of the format
    does (transparency-dev/formats, ``proof/tlog_proof.go``). The extra data is **unauthenticated**: it
    exists to carry data needed to reconstruct the leaf hash; a verifier MUST NOT trust it.
  - Next line: ``index <decimal>`` — zero-based entry index, ASCII decimal, no leading zeros
    (a lone ``0`` is allowed).
  - Then zero or more non-empty lines: the inclusion-proof hashes, one standard-base64 SHA-256
    hash (32 bytes) per line, ordered from the leaf's sibling upward (RFC 6962 §2.1.1).
  - Then ONE empty line, then the signed checkpoint **verbatim** (which itself contains its own
    empty-line separator and signature/cosignature lines) — so the proof-vs-checkpoint split is
    the FIRST empty line, never the last.

The producers frame the note as its verifier frames it, but they do not apply the verifier's budget on
signature lines (``DEFAULT_BUDGET.signatures``): that budget guards a verifier against foreign files, C2SP
sets no such limit, and an operator's own note with more cosignatures is still packaged (see
``checkpoint._split_signed_note``). The parser and the verifier of this library refuse a proof built from
such a note (sixth delta reading of deep gate E for 7.0.0, finding L6E6-01, named rather than changed).

Verification (spec steps, all offline):
  1. compute the leaf hash — application-specific; for proofbundle the leaf is the exact payload
     bytes, hashed with RFC 6962 ``leaf_hash`` (0x00 prefix), same as ``verify_bundle``;
  2. the checkpoint origin is acceptable and the log signature verifies (tlog-checkpoint);
  3. cosignatures verify per witness policy (k-of-n over DISTINCT witness KEY MATERIAL; Ed25519
     cosignature/v1 and ML-DSA-44 both accepted via :mod:`proofbundle.checkpoint`; a cosignature made
     with the log's OWN signing key, or one under the log's own origin name, never counts — a log does
     not vote in its own quorum, see :func:`proofbundle.checkpoint.witness_quorum` for the exact rule
     and its honest limit);
  4. the inclusion proof binds the leaf hash at ``index`` to the checkpoint's root at its size.
  Cosignature timestamps are verified-then-ignored (spec: application policy may add constraints;
  an offline verifier has no trusted clock, so freshness stays the relying party's call).
"""

from __future__ import annotations

import base64
from typing import Optional, Sequence

from . import merkle
from .budget import DEFAULT_BUDGET
from .canonical import (_bytes_von, _ein_stand, _folge_von, _ganzzahl_von, _plain_for_jcs,
                        _zeichen_von)
from .checkpoint import (_LARGEST_UINT64, _baumgroesse_der_note, _log_key_material_of, _origin_wellformed,
                         _split_signed_note, _uint64_decimal, expected_origin_wellformed, verify_checkpoint,
                         witness_quorum)
from .errors import BundleFormatError, ProofBundleError
from ._wire_b64 import decode_b64, decode_b64_c2sp

__all__ = ["MAGIC", "format_tlog_proof", "parse_tlog_proof", "tlog_proof_for_bundle",
           "verify_tlog_proof"]

MAGIC = "c2sp.org/tlog-proof@v1"


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(value: str, what: str) -> bytes:
    try:
        return decode_b64(value)
    except (ValueError, TypeError) as exc:
        raise BundleFormatError(f"{what} is not valid standard base64") from exc


def _kappe_der_schritte(n_steps: int) -> None:
    """ONE CAP ON THE STEPS OF AN INCLUSION PROOF, for the parser and for both producers (fifth delta reading of deep gate
    E for 7.0.0, the sweep of the class of C700ED5-L1-01). `parse_tlog_proof` refused a proof of more than `merkle_path`
    steps, and `format_tlog_proof` and `tlog_proof_for_bundle` wrote one: 257 steps built a proof this library's own
    parser refuses. The count is known before any hash is decoded, so the producers check it there as the parser does."""
    if n_steps > DEFAULT_BUDGET.merkle_path:
        raise BundleFormatError(
            f"inclusion proof has {n_steps} steps (> merkle_path={DEFAULT_BUDGET.merkle_path}) "
            "— refused before decoding (DoS guard, cap before work)")


@_ein_stand
def format_tlog_proof(index: int, inclusion_proof: Sequence[bytes], signed_checkpoint: str,
                      extra: Optional[bytes] = None) -> str:
    """Serialize a tlog-proof. ``signed_checkpoint`` is a complete signed note (log signature,
    optionally cosignatures) included verbatim; it must end with a newline. The note is framed as its
    verifier frames it, without the verifier's budget on signature lines (see the module docstring), and
    ``extra`` of ``None`` or ``b""`` writes no extra line. An index below 0 or past 2**64 - 1 and a hash
    of another length than 32 bytes are refused, as the parser of this library reads neither; these are
    not all its refusals (eighth delta reading of deep gate E for 7.0.0, finding L6E8-01).

    Every argument is read once (lens run 8 at fddc00f4, the sweep of finding B): the index as an exact
    `int` (it was compared through the caller's `__lt__` and written through `__format__`), the note as
    the text it holds (checked through `endswith` and the framing, written through `__add__`), and each
    hash and the extra as their stored bytes (measured through `__len__`, written through the buffer)."""
    # Each input by what it holds (round 12): the index, the note, the extra bytes and every proof hash
    # that are checked are the ones written. At cd5d39f4 the written file was the caller's own
    # `__format__`, `__len__`/`__radd__` and `__add__`, beside checks on other readings.
    from ._plain_value import plain_int, plain_list  # noqa: PLC0415
    from .signature import plain_text  # noqa: PLC0415
    if plain_int(index) is None or index < 0:
        raise BundleFormatError("tlog-proof index must be a non-negative integer")
    # THE INDEX LINE IS WRITTEN IN DECIMAL, and `parse_tlog_proof` reads it as a uint64 (`_uint64_decimal`). A
    # larger index built a proof the parser of this library refuses, and `10**5000` raised ValueError from the
    # f-string below (the public-surface generator on main 570dd164 and five carried commits). Refused here, by
    # the parser's own bound; until CLOUD-Z01-B3 that bound was 20 digits, and an index of 2**64 was written.
    if index > _LARGEST_UINT64:
        raise BundleFormatError("tlog-proof index must fit in a uint64 (below 2**64) — the parser of this "
                                "library refuses a larger one")
    note = plain_text(signed_checkpoint)
    if note is None:    # iter5 never-raise: non-str raised raw AttributeError from .endswith
        raise BundleFormatError("signed checkpoint must be a string (non-str is malformed, fail-closed)")
    signed_checkpoint = note
    if not signed_checkpoint.endswith("\n"):
        raise BundleFormatError("signed checkpoint must end with a newline")
    # Der Emitter darf nichts bauen, was sein eigener Verifizierer malformed nennt (dieselbe Regel,
    # die checkpoint_note fuer die leere Wurzel traegt): kanonische Rahmung, nicht nur "irgendwo eine
    # Leerzeile" (L1-600-NOTE-FRAMING-01).
    # apply_budget_cap=False: die Zeilenkappe ist ein Verifikations-Budget gegen FREMDE Dateien, keine
    # Formatregel — ein Betreiber mit mehr Zeugen als dem Budget muss seine eigene Note verpacken koennen.
    _split_signed_note(signed_checkpoint, "signed checkpoint", apply_budget_cap=False)
    if extra is not None and not issubclass(type(extra), bytes):    # iter5 never-raise: non-bytes extra raised raw from b64encode
        raise BundleFormatError("tlog-proof extra must be bytes or None")
    if extra is not None:
        extra = bytes.__getitem__(extra, slice(None))
    # iter5 never-raise: a non-iterable proof (or a str/bytes/bytearray that iterates to chars/ints) raised a raw
    # TypeError from the loop below; guard the container type, then each hash's type, before len().
    if issubclass(type(inclusion_proof), (str, bytes, bytearray)) or not hasattr(type(inclusion_proof), "__iter__"):
        raise BundleFormatError("inclusion proof must be a sequence of 32-byte hashes")
    stored = plain_list(inclusion_proof)                # the list read once from storage
    # any other iterable read once, through the base iteration where it has one (round 12)
    inclusion_proof = stored if stored is not None else _folge_von(inclusion_proof)
    _kappe_der_schritte(len(inclusion_proof))
    lines = [MAGIC]
    # NO EMPTY EXTRA (sixth delta reading of deep gate E for 7.0.0, finding L6E6-05). The module's byte rule says an
    # extra line is omitted when there is no extra data, and C2SP tlog-proof says the same ("If no extra data is
    # present, this line is omitted"); `extra=b""` wrote the line `extra ` all the same, which the reference reader
    # refuses ("tlog proof empty extra data"). Zero bytes are no extra data, so no line is written for them.
    if extra:
        lines.append(f"extra {_b64(extra)}")
    lines.append(f"index {index}")
    for h in inclusion_proof:
        h = _bytes_von(h) if issubclass(type(h), bytes) else None
        if h is None or len(h) != 32:
            raise BundleFormatError("inclusion proof hashes must be 32-byte SHA-256 values")
        lines.append(_b64(h))
    return "\n".join(lines) + "\n\n" + signed_checkpoint


@_ein_stand
def parse_tlog_proof(text: str) -> dict:
    """Parse a tlog-proof into ``{extra, index, proof, checkpoint}``. Strict, fail-closed:
    unknown leading lines, bad base64, bad index formatting or a missing separator are
    ``BundleFormatError`` — never a crash, never a silent skip."""
    text = _zeichen_von(text)   # its characters, one reading (round 12)
    if text is None:
        # adversarial re-audit round 7: honor the "never a crash" contract for a direct caller — a non-str (None
        # from a mis-wired caller) previously raised a raw TypeError from the `in` test below.
        raise BundleFormatError("tlog-proof text must be a string (non-str is malformed, fail-closed)")
    if "\n\n" not in text:
        raise BundleFormatError("tlog-proof has no empty-line separator before the checkpoint")
    head, checkpoint = text.split("\n\n", 1)
    lines = head.split("\n")
    if not lines or lines[0] != MAGIC:
        raise BundleFormatError(f"tlog-proof must start with {MAGIC!r}")
    pos = 1
    extra: Optional[bytes] = None
    if pos < len(lines) and lines[pos].startswith("extra "):
        daten = lines[pos][len("extra "):]
        # The same rule as the producers above, read the way the reference reader reads it: an extra line with no
        # data is refused, not read as `b""` (L6E6-05).
        if not daten:
            raise BundleFormatError("tlog-proof extra line carries no data — an empty extra is omitted, never written")
        extra = _b64d(daten, "extra data")
        pos += 1
    if pos >= len(lines) or not lines[pos].startswith("index "):
        raise BundleFormatError("tlog-proof is missing the index line")
    # ONE RULE FOR EVERY C2SP UINT64 LINE (witness of the P2 fixes of 7.0.0, CLOUD-Z01-B3, P3): the index is a
    # uint64 as the tree size of a checkpoint note is, and `_uint64_decimal` reads both. It holds what this parser
    # held before, ASCII digits only (release-review #7: str.isdigit() is True for '²' and the Arabic-Indic digits, as for
    # every digit the Unicode database of the interpreter knows; thirteenth delta reading, finding C700ED13-L3-04), no
    # leading zero and at most 20 digits before int() (CWE-674/CVE-2020-10735), and adds the bound the 20 digits
    # left open: an index of 2**64 parsed here, while the tree size of the same proof could never reach it.
    index = _uint64_decimal(lines[pos][len("index "):],
                            "tlog-proof index must be a uint64 ASCII decimal with no leading zeros")
    pos += 1
    # DIE KAPPE VOR DER ARBEIT, vierte Geschwisterflaeche (deep gate 2026-09-05, L2-BDOS-TLOGPROOF-MERKLEPATH-
    # INERT-01; Owner-Entscheid 2026-08-18, 2c52596-Familie): verify_bundle, recompute_merkle_root_b64 und
    # verify_sample_opening zaehlen die Beweisschritte, BEVOR sie dekodieren — dieser Parser dekodierte jede
    # Zeile zuerst (gemessen: 186408 Schritte bei 8 MiB, alle dekodiert, bevor root_from_inclusion 'too long'
    # sagte). `len(lines) - pos` ist ohne das Dekodieren berechenbar und exakt die Schrittzahl, also greift
    # die Owner-Ausnahme nicht. Ein Beweis ueber der Kappe kann per Konstruktion nie verifizieren.
    _kappe_der_schritte(len(lines) - pos)
    proof = []
    for line in lines[pos:]:
        if not line:
            raise BundleFormatError("unexpected empty line inside the inclusion proof")
        h = _b64d(line, "inclusion proof hash")
        if len(h) != 32:
            raise BundleFormatError("inclusion proof hashes must decode to 32 bytes")
        proof.append(h)
    # DIESELBE Frage, DERSELBE Helfer (L1-600-NOTE-FRAMING-01, Inventar-Auflage A2). Vorher stand hier
    # eine SCHWAECHERE Rahmungspruefung ("endet auf \n und enthaelt irgendwo eine Leerzeile") als in
    # verify_checkpoint eine Zeile weiter — zwei Antworten auf dieselbe Frage sind die naechste Drift,
    # und der oeffentliche Parser haette eine nicht-kanonische Note an seinen Aufrufer weitergereicht.
    # Die AEUSSERE Trennung oben bleibt die ERSTE Leerzeile: das ist die Regel des tlog-proof-Formats
    # selbst (Modul-Docstring), nicht die der Note.
    _split_signed_note(checkpoint, "embedded checkpoint")
    return {"extra": extra, "index": index, "proof": proof, "checkpoint": checkpoint}


@_ein_stand
def tlog_proof_for_bundle(bundle: dict, signed_checkpoint: str,
                          extra: Optional[bytes] = None) -> str:
    """Build a tlog-proof from a proofbundle's own ``merkle`` object plus a signed checkpoint
    over the SAME root/size. No-Fake guard: the checkpoint's tree size and root MUST match the
    bundle's merkle fields — a proof whose checkpoint disagrees with its bundle is refused at
    build time rather than left to fail at verify time. So is a checkpoint whose origin, size or
    root line its verifier would refuse as malformed: each of the three lines is read by the rule
    `verify_checkpoint` reads it with, and a root must be 32 bytes, as the inclusion proof binds a
    SHA-256 root. The verifier's budget on signature lines is not applied here (see the module
    docstring): a note with more signature lines than that budget builds a proof this library's parser
    refuses.

    The four ``merkle`` fields the proof is built from, ``tree_size``, ``root_b64``, ``leaf_index``
    and ``inclusion_proof_b64``, are read by the rules `verify_bundle` reads them with, and the two
    roots are compared as the bytes they decode to, not as texts. Each step of the inclusion proof
    must also be the 32 bytes of one SHA-256 hash, as the format writes one per line; `verify_bundle`
    takes a step of another length, so a bundle it verifies with such a step is refused here (sixth
    delta reading, finding C700ED6-L1-01). A `leaf_index` below 0 or past 2**64 - 1 is refused, as the
    index line of the format is a uint64 (finding L6E8-01). These are not all its refusals: an ``extra`` that
    is not bytes or None, for one, is refused as :func:`format_tlog_proof` refuses it (ninth delta reading of
    deep gate E for 7.0.0, finding L6E9-02). Every refusal is a
    `ProofBundleError`. The builder does not verify the bundle: its signature, its other fields and
    whether the inclusion proof binds the payload are left to `verify_bundle`."""
    from ._plain_value import plain_json  # noqa: PLC0415
    from .signature import plain_text  # noqa: PLC0415
    if not issubclass(type(bundle), dict):    # iter5 never-raise: non-dict raised raw AttributeError from .get
        raise BundleFormatError("bundle must be a dict")
    # read once (lens run 8, the sweep of finding B): the merkle fields were checked through `get` and
    # the leaf index written through `__getitem__`; the note checked here is the note that is framed.
    # One reading of the bundle and of the note, by what they store (round 12): the fields compared
    # against the checkpoint are the fields written into the proof.
    bundle = plain_json(bundle, what="bundle", error=BundleFormatError)
    bundle = _plain_for_jcs(bundle, lambda text: BundleFormatError(f"bundle: {text}"))
    note = plain_text(signed_checkpoint)
    if note is None:    # iter5 never-raise: non-str raised raw AttributeError from .split
        raise BundleFormatError("signed checkpoint must be a string (non-str is malformed, fail-closed)")
    signed_checkpoint = note
    mk = bundle.get("merkle")
    if not isinstance(mk, dict):
        raise BundleFormatError("bundle has no merkle object")
    # Dieselbe kanonische Rahmung wie der Verifizierer (L1-600-NOTE-FRAMING-01); frueher las diese
    # Zeile das ERSTE Tripel einer Note, deren signierter Text ein anderer sein konnte.
    note_text = _split_signed_note(signed_checkpoint, "signed checkpoint",
                                   apply_budget_cap=False)[0].split("\n")
    if len(note_text) < 3:
        raise BundleFormatError("signed checkpoint note must have at least 3 lines")
    # THE NOTE BY THE RULES OF ITS VERIFIER (fourth delta reading of deep gate E for 7.0.0, finding L6E4-05, and its
    # neighbours in the same three lines). This builder compared the size line with a rendered text of the bundle's
    # value, compared the root line with the bundle's text alone, and did not read the origin. So a note that
    # `verify_checkpoint` refuses as malformed built a proof: a size line that is no uint64 (the bounded text written
    # for an int past 8192 bits, or 2**64), a root line that is no standard base64, an origin with an edge space or an
    # invisible character. Each line is read here by the rule the verifier reads it with, and the bundle's tree size is
    # compared as the integer it is, never as a text, so no rendering of a value outside the contract of
    # `budget.render_safe` decides. A root of another length than 32 bytes is refused as well: the inclusion proof binds
    # a SHA-256 root, so such a proof could never verify.
    if not _origin_wellformed(note_text[0]):
        raise BundleFormatError("checkpoint origin must be a printable-ASCII identity without edge/double spaces, "
                                "invisible characters, or '+' (malformed)")
    size = _baumgroesse_der_note(note_text[1])
    try:
        root = decode_b64_c2sp(note_text[2])
    except (ValueError, TypeError) as exc:
        raise BundleFormatError("checkpoint root is not valid standard base64") from exc
    if len(root) != 32:
        raise BundleFormatError("checkpoint root must be 32 bytes, the SHA-256 root an inclusion proof binds")
    # THE BUNDLE BY THE RULES OF ITS VERIFIER (fifth delta reading of deep gate E for 7.0.0, findings L6E5-01,
    # C700ED5-L1-01 and C700ED5-L1-02). The note was read by its verifier's rules, the bundle was not: the root line was
    # compared with `merkle.root_b64` as a text, so a note `verify_checkpoint` reads, whose root is the bundle's 32 bytes
    # written with a pad bit set, was refused, and a bundle whose `root_b64` `verify_bundle` refuses for that pad bit was
    # built from. A missing `leaf_index` raised KeyError and an `inclusion_proof_b64` that is no list raised TypeError,
    # past the `ProofBundleError` this builder raises everywhere else, and a missing list was read as an empty one. The
    # four fields are read here by the helpers `verify_bundle` reads them with, and the roots are compared as bytes.
    from .bundle import _b64d as _feld_b64, _require, _require_int  # noqa: PLC0415 - local import avoids an import cycle
    if _require_int(mk, "tree_size", "merkle.tree_size") != size:
        raise BundleFormatError("checkpoint tree size does not match the bundle's merkle.tree_size")
    if _feld_b64(_require(mk, "root_b64", "merkle.root_b64"), "merkle.root_b64") != root:
        raise BundleFormatError("checkpoint root does not match the bundle's merkle.root_b64")
    leaf_index = _require_int(mk, "leaf_index", "merkle.leaf_index")
    proof_list = _require(mk, "inclusion_proof_b64", "merkle.inclusion_proof_b64")
    if not isinstance(proof_list, list):
        raise BundleFormatError("field merkle.inclusion_proof_b64 must be a list")
    _kappe_der_schritte(len(proof_list))
    proof = [_feld_b64(p, "merkle.inclusion_proof_b64[]") for p in proof_list]
    return format_tlog_proof(leaf_index, proof, signed_checkpoint, extra=extra)


def _tlog_failclosed(detail: str, expected_origin: "str | None" = None) -> dict:
    """RE-GATE never-raise: a fail-closed tlog-proof verdict (ok=False, every sub-verdict False) for
    malformed / type-confused untrusted input — the SAME dict shape as a full run, never a raw exception."""
    # 6-lens gate L3-01: "witnesses" must be a DICT to match the happy path (witness_quorum returns a name->
    # verdict dict). It was [] here, so a CLI/RP formatter doing res["witnesses"].items()/.values() on a fail-
    # closed verdict crashed with a raw AttributeError. Empty dict = same shape, still fail-closed (no witnesses).
    return {"ok": False, "log_ok": False, "witnesses_ok": False, "inclusion_ok": False,
            "origin": None, "tree_size": None, "root": None, "index": None, "witnesses": {},
            # False, nicht fehlend: auf dem fail-closed-Pfad wurde die Note nie so weit
            # geparst, dass eine Signaturzeile gefunden werden konnte. Gleiche Form wie der
            # gruene Pfad, damit ein Aufrufer den Schluessel nie vermissen muss.
            "signer_present": False,
            # DIESELBE FORM AUCH HIER, und das ist keine Formalie: die CLI liest den Schluessel
            # unbedingt, und ohne ihn brach sie auf JEDEM fail-closed-Pfad mit KeyError ab. Gemessen
            # sah das so aus, dass DREI verschiedene Ursachen (leere Datei, kaputter vkey, negative
            # Schranke) byte-identische Ausgabe lieferten — der Test, der genau diese
            # Unterscheidbarkeit sichert, hat es gefangen. Der Pin wird durchgereicht, weil seine
            # Wohlgeformtheit auch dann eine Aussage ist, wenn die Note selbst nie geparst wurde.
            "expected_origin_wellformed": expected_origin_wellformed(expected_origin),
            "detail": detail}


@_ein_stand
def verify_tlog_proof(text: str, leaf_data: bytes, log_vkey: str,
                      witness_vkeys: Sequence[str] = (), *, threshold: int = 0,
                      expected_origin: "str | None" = None) -> dict:
    """Verify a tlog-proof offline against explicit trust anchors.

    ``leaf_data`` is the exact logged entry (for proofbundle receipts: the payload bytes); its
    RFC 6962 leaf hash is recomputed here, never taken from the file. ``threshold`` witnesses
    (distinct key material, from ``witness_vkeys``) must have valid cosignatures; ``threshold=0``
    means no witness requirement (log signature only). A witness vkey named like the checkpoint's
    own origin line never counts (origin-quorum rule — a log never votes in its own quorum; see
    :func:`proofbundle.checkpoint.witness_quorum`). Returns ``{ok, log_ok, witnesses_ok,
    inclusion_ok, origin, tree_size, root, index, witnesses}`` — every sub-verdict reported,
    ``ok`` is their conjunction (fail-closed).
    """
    # RE-GATE never-raise (breadth sweep): this dict-returning verify surface must return a fail-closed
    # verdict for malformed / type-confused untrusted input, never a raw exception — a non-str `text` crashed
    # parse_tlog_proof with a raw TypeError, and a bad threshold raised BundleFormatError. Both fail-closed.
    # One reading of each input by what it holds (round 12): the proof text as its characters, the
    # threshold as its integer, the leaf as its bytes, the pinned origin as its characters.
    threshold = _ganzzahl_von(threshold)
    if threshold is None or threshold < 0:
        return _tlog_failclosed("witness threshold must be a non-negative integer", expected_origin)
    text = _zeichen_von(text)
    if text is None:
        return _tlog_failclosed("tlog-proof text must be a string (non-str is malformed, fail-closed)", expected_origin)
    if _bytes_von(leaf_data) is not None:
        leaf_data = _bytes_von(leaf_data)
    try:
        parsed = parse_tlog_proof(text)
    except (ProofBundleError, ValueError, TypeError) as exc:
        # adversarial re-audit round 3: catch the BASE ProofBundleError so any sibling (BudgetExceeded / an
        # UnsupportedError from a future parse step) maps to the same fail-closed verdict, never a raw escape.
        return _tlog_failclosed(f"malformed tlog-proof (fail-closed): {exc}", expected_origin)
    checkpoint = parsed["checkpoint"]

    # Bug-hunt follow-up (3.6.2): parse_tlog_proof only frames the checkpoint (endswith newline + an internal
    # blank line) — it does NOT validate the note interior. An attacker-supplied checkpoint with a non-base64
    # root / <3 lines / an over-long tree_size flows through to verify_checkpoint (and witness_quorum), which
    # raise BundleFormatError on a valid log_vkey — a RAW exception out of this documented never-raise surface
    # (crash/DoS for a direct API integrator). Wrap ALL remaining steps and catch the BASE ProofBundleError
    # (not just BundleFormatError, so no sibling escapes — repo lesson never_raise_fix_must_wrap_all_and_catch_base).
    try:
        log_res = verify_checkpoint(checkpoint, log_vkey)       # step 2: log signature
        # origin acceptance (release-review fix #5): the log signature alone does not bind the checkpoint ORIGIN
        # line; a relying party that knows which log it expects passes expected_origin to reject a validly-signed
        # checkpoint from a DIFFERENT origin than intended. Default None = origin not constrained (documented).
        # The pin by its characters (round 12, O1's class; a pin that is no string never matches).
        log_ok = bool(log_res["ok"]) and (expected_origin is None
                                          or log_res["origin"] == _zeichen_von(expected_origin))
        # step 3 — witness quorum via the SHARED helper (dedup by KEY MATERIAL, not name): a single key under N
        # names must NOT satisfy threshold>1. Reuses checkpoint.witness_quorum so this reimplementation cannot
        # drift from verify_witnessed_checkpoint's hardening again (release-review CRITICAL fix). Passes the log's
        # own key material so a cosignature made with the log key never counts as a witness (origin-quorum rule,
        # DEEP-GATE F-2) — same operand the sibling surface passes, so the two cannot drift on this either.
        witnesses_ok, witnesses = witness_quorum(checkpoint, witness_vkeys, threshold,
                                                 log_key_material=_log_key_material_of(log_vkey))

        inclusion_ok = False                                     # steps 1 + 4
        if 0 <= parsed["index"] < log_res["tree_size"]:
            # EIN Orakel fuer die Inklusion (deep gate 2026-09-05): `merkle.verify_inclusion` traegt die
            # merkle_path-Kappe, die int_bits-Schranke und die Typboeden; der direkte Aufruf von
            # root_from_inclusion umging alle drei. Die Kappe im Parser oben ist die erste Linie, diese die
            # zweite — dieselbe Zahl aus demselben Budget, damit die zwei Flaechen nicht auseinanderdriften.
            inclusion_ok = merkle.verify_inclusion(
                leaf_data, parsed["index"], log_res["tree_size"], parsed["proof"], log_res["root"])
    except (ProofBundleError, ValueError, TypeError, KeyError) as exc:
        return _tlog_failclosed(f"malformed embedded checkpoint (fail-closed): {exc}", expected_origin)

    return {"ok": log_ok and witnesses_ok and inclusion_ok,
            "log_ok": log_ok, "witnesses_ok": witnesses_ok, "inclusion_ok": inclusion_ok,
            "origin": log_res["origin"], "tree_size": log_res["tree_size"],
            "root": log_res["root"], "index": parsed["index"], "witnesses": witnesses,
            # Durchgereicht, damit ein falscher --log-vkey von einer verfaelschten Signatur
            # unterscheidbar wird: beide liefern log_ok=False, aber nur im zweiten Fall traegt
            # die Note ueberhaupt eine Signaturzeile fuer den uebergebenen Schluessel.
            "signer_present": bool(log_res.get("signer_present")),
            # Befund PB-EXPECTED-ORIGIN-ASCII-INKONSISTENZ-01, gleiche Auskunft wie an der
            # Schwesterflaeche: erfuellt der GEPINNTE Origin dieselbe Regel wie der des Logs?
            # None = kein Pin. Das Verdikt bleibt der exakte Vergleich — diese Zeile nimmt dem
            # Fehlschlag nur das Stille, sie aendert ihn nicht.
            "expected_origin_wellformed": expected_origin_wellformed(expected_origin)}
