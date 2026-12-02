"""Exception and result types for proofbundle."""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
from dataclasses import dataclass, field
from typing import List, Optional

# Nachtrag 46b (`KRAXO-CLOUD-N46B-N48B-BINDUNG-NACH-REVIEW-01`, Z309): the ORIGIN of a verification result.
# A per-process ephemeral key stamps a token over exactly the verified state a result records. A downstream
# judge (policy.evaluate_policy) that takes a result and the judged data separately needs the result to come
# from THIS process's real verifier, not from a hand-built object whose fields merely match — aptly-filled
# result fields are no proof (the review). The key is random per process and is never
# serialised; the threat model is caller mis-wiring (a hand-built or mutated result), NOT arbitrary in-process
# code that could read this key. A hand-built VerificationResult has no token (None) and is refused.
_ORIGIN_KEY = os.urandom(32)


def _tag_part(h, part) -> None:
    """Nachtrag 46e (`KRAXO-CLOUD-N46E-TYPMARKE-IM-HERKUNFTSTOKEN-01`, Z309): absorb one token part into
    ``h`` with a TYPE MARK before its length and content, so no two parts of DIFFERENT types collide. Until
    this Nachtrag bytes and str shared one presence marker and every non-bytes part ran through ``str(...)``,
    so ``b"x"`` and ``"x"``, ``1`` and ``"1"``, ``None`` and ``"None"`` encoded identically. The token is
    process-internal: its HMAC key (``_ORIGIN_KEY``) is never serialised, so a token is meaningful only inside THIS
    process. The token string itself may sit in a returned result or ``lineage`` dict (``decision.py``,
    ``relation.py``); an UNCHANGED copy stays authentic in this process, any copy is worthless in another process,
    and the CLI never emits it (Nachtrag 46g strips ``verified_origin`` from ``--json`` output).

    7.0.0, ONLY SUPPORTED VALUES, RECURSIVELY (deep gate D, then codex rounds 1 and 2 at cd4d11a8 and 1d58eb04). Until
    7.0.0 any other type took mark 0x03 with its type name before ``str(value)`` (variant a of Nachtrag 46e). That
    encoding was neither total nor injective: ``str()`` of a container holding an integer of 701 digits raised
    CPython's int-to-str ValueError under the lowest limit out of ``policy.evaluate_policy`` (36 calls over 14 paths),
    and ``[1]`` and ``[x]`` with ``repr(x) == "1"`` wrote the same text, so a detail changed after stamping kept its
    token. Now a part is encoded only when its type is one this encoding reads by its stored value
    (:func:`_kodiere`), and every other part makes the result NOT AUTHENTICATABLE (:class:`_NichtKodierbar`):
    stamping records no token, judging answers False, as for a hand-built result. The supported types are the JSON
    values and bytes, which is what the real producers write (VERTRAG 4 of Nachtrag 46e: str names and details;
    bytes, str and None as state parts; a JSON value as the supersession of a lineage), so a genuine run stays
    authentic."""
    _kodiere(h, part, (), 0)


#: How deep a part may nest before it is not authenticatable; a real part nests a JSON value of a receipt.
_TIEFE = 64


class _NichtKodierbar(Exception):
    """A token part this process does not encode: the result holding it is not authenticatable (see :func:`_tag_part`).
    Internal; it never leaves this module."""


def _feld(h, mark: bytes, b: bytes) -> None:
    h.update(mark)
    h.update(len(b).to_bytes(8, "big"))
    h.update(b)


def _kodiere(h, part, offen: tuple, tiefe: int) -> None:
    """One part, by its STORED value, read with the base methods of its type, so no method of a subclass runs:

    - ``None``: mark 0x00 alone.
    - ``bytes`` and ``bytearray``: mark 0x01, length, the stored bytes through the base slice ``bytes.__getitem__`` or
      ``bytearray.__getitem__``. Codex round 2 at 1d58eb04: ``bytes(part)`` ran ``__bytes__`` of a subclass, which
      could answer the bytes of another value; and from Python 3.12 ``memoryview(part)`` runs ``__buffer__`` of a
      subclass (PEP 688), measured under 3.12.15 to answer another value (7.0.0 round 6). Both share the mark: the
      promise is the byte value, which is what a judge compares.
    - ``str``: mark 0x02, length, the text through :func:`_utf8`.
    - ``bool``, ``int`` and ``float`` of EXACTLY these types: mark 0x03, the type name, then the value: ``True`` or
      ``False``; an integer in hexadecimal after ``x`` (CPython limits no power-of-two base, so the same bytes under
      every limit); a float as its 8 stored bytes (IEEE 754, big-endian), so every NaN payload and sign and both zeros
      stay apart (codex round 3 at 7a4148cc: ``float.__repr__`` wrote every NaN as ``nan``). A subclass of these is not
      encoded: it could name itself ``builtins.int`` and share the type name (codex round 3), and no real producer
      writes one; `_ein_stand` reads every argument of a public function into plain values.
    - ``list`` and ``tuple``: mark 0x04, the name of the BASE type, the count, then each item, read with
      ``list.__iter__`` or ``tuple.__iter__``.
    - ``dict``: mark 0x05, the count, then each key and value in order, read with ``dict.items``.

    A subclass of ``str``, ``bytes``, ``list``, ``tuple`` or ``dict`` is encoded as the value it stores, under the base
    type, through the base methods: so a subclass that stores the same value gives the same token (the promised form of
    tests/test_a_verdict_surface_holds_its_verdict_at_every_argument.py, recording subclasses of dict, list, str and
    bytes), and one whose own methods answer another value is judged by what it stores. Anything else, a cycle and a
    nesting deeper than :data:`_TIEFE` raise :class:`_NichtKodierbar`. Marks, lengths and counts make the encoding
    prefix-free, so two different parts never share it.

    The type is asked of ``type(part)``, never through ``isinstance`` (codex round 4 at c75e1169, P1): ``isinstance``
    falls back to the ``__class__`` attribute of the object, so a property there ran the caller's code and could name a
    type the object is not."""
    if tiefe > _TIEFE:
        raise _NichtKodierbar("nesting")
    typ = type(part)
    if part is None:
        h.update(b"\x00")
    elif issubclass(typ, bytes):
        _feld(h, b"\x01", bytes.__getitem__(part, slice(None)))
    elif issubclass(typ, bytearray):
        _feld(h, b"\x01", bytes(bytearray.__getitem__(part, slice(None))))
    elif issubclass(typ, str):
        _feld(h, b"\x02", _utf8(part))
    elif typ is bool:
        _feld(h, b"\x03", b"builtins.bool")
        h.update(b"True" if part is True else b"False")
    elif typ is int:
        _feld(h, b"\x03", b"builtins.int")
        _feld(h, b"x", int.__format__(part, "x").encode("ascii"))
    elif typ is float:
        _feld(h, b"\x03", b"builtins.float")
        _feld(h, b"f", struct.pack(">d", part))
    elif issubclass(typ, (list, tuple, dict)):
        if id(part) in offen:
            raise _NichtKodierbar("cycle")
        innen = offen + (id(part),)
        if issubclass(typ, dict):
            h.update(b"\x05")
            h.update(dict.__len__(part).to_bytes(8, "big"))
            for k, v in dict.items(part):
                _kodiere(h, k, innen, tiefe + 1)
                _kodiere(h, v, innen, tiefe + 1)
        else:
            basis = list if issubclass(typ, list) else tuple
            _feld(h, b"\x04", b"builtins.list" if basis is list else b"builtins.tuple")
            h.update(basis.__len__(part).to_bytes(8, "big"))
            for x in basis.__iter__(part):
                _kodiere(h, x, innen, tiefe + 1)
    else:
        raise _NichtKodierbar(typ.__qualname__)


def _utf8(text: str) -> bytes:
    """The bytes of a text part, total for every ``str``: a lone surrogate, which ``json.loads`` gives for
    ``"\\ud800"``, is written with ``surrogatepass`` instead of raising, and that error handler maps each code point
    to its own bytes, so two texts never share them. The base method runs no ``encode`` of a ``str`` subclass."""
    return str.encode(text, "utf-8", "surrogatepass")


def _token_text(token) -> Optional[str]:
    """The stored text of ``token`` when it has the form this process stamps, a ``str`` of 64 lowercase hex digits,
    else None. Checked before ``hmac.compare_digest``, which raises for a ``str`` outside ASCII (codex round 2 at
    1d58eb04). A subclass of ``str`` is read by its stored value through ``str.__str__``, which runs none of its
    methods, so a recording subclass holding the stamped token is that token (the promised form of
    tests/test_a_verdict_surface_holds_its_verdict_at_every_argument.py; round 3 required the exact type and refused
    it, measured at policy.evaluate_decision_policy) and one whose methods answer another text is judged by its store.
    The type is asked of ``type(token)``: ``isinstance`` ran a ``__class__`` property of the object, outside the
    boundary of both callers (codex round 4 at c75e1169, P1); both callers now call this inside their boundary too."""
    if not issubclass(type(token), str):
        return None
    text = str.__str__(token)
    if len(text) == 64 and all(c in "0123456789abcdef" for c in text):
        return text
    return None


def _compute_origin_token(signer_pub: Optional[bytes], payload_digest: Optional[str],
                          merkle_root: Optional[bytes], checks=(), inclusion_root: Optional[bytes] = None,
                          sd_jwt_vc_compact: Optional[str] = None,
                          inclusion_context: Optional[bytes] = None) -> str:
    """HMAC over the captured verified state AND the result's checks. Each part — the six state parts and
    every check's name and detail — is type-marked (None / bytes / str / other, see :func:`_tag_part`) and
    length-prefixed, and the checks are counted and in list order, so two states that differ in any part's
    VALUE or TYPE, or in a check's name, detail, order or count, produce different tokens (Nachtrag 46e closed
    the earlier type collisions: bytes vs str, ``1`` vs ``"1"``, ``None`` vs ``"None"``). The ONE intended
    collapse is a check's ``ok``: it is marked only as exactly ``True``, exactly ``False``, or a third
    "neither" class, because ``ok`` is read by identity and never trusted by its truth, so two distinct
    non-bool ``ok`` values share that third marker by design. Recomputed by the judge from the result's
    recorded fields and checks and compared with ``hmac.compare_digest``; a match proves the token was stamped
    by this process over exactly these fields and checks (origin AND no post-stamp mutation).

    Nachtrag 46c (`KRAXO-CLOUD-N46C-HERKUNFT-DECKT-DIE-CHECKS-01`, Z309): the token additionally covers
    every adopted check (its name, its ``ok`` as an EXACT truth value, and its detail), counted and in
    list order, so a check changed, removed or added after stamping, an ``ok`` flipped (including to a
    truthy non-bool) or a detail changed makes the token no longer match — and no derived verdict stays
    positive (``svr_properties`` reads each check's ``ok`` for ``PROOFBUNDLE_SIGNATURE_VALID`` /
    ``PROOFBUNDLE_RECEIPT_UNCHANGED``; ``policy.evaluate_policy`` gates on this token). Narrowing only.

    Addendum R6a-1/R6a-2 (`KRAXO-CLOUD-R6A-SIEBEN-P1-VOR-CRIT-JSON-01`, Z309): the token covers two
    out-of-payload states the signer and payload digest do NOT pin — ``inclusion_root``, the Merkle root
    the inclusion check passed under (R6a-2), and ``sd_jwt_vc_compact``, the exact ``sd_jwt_vc.compact`` the
    result verified (R6a-1). Reviewer round 6a showed the earlier claim here — that the sd_jwt_vc block and
    the ``via_trusted`` root needed no field because the verified signer alone bound them — was WRONG: a
    swapped KB-JWT signature (same signer and payload) and a pinned foreign root each kept an old positive
    ``evaluate_policy`` verdict. Both new parts are type-marked and length-prefixed like the other state
    parts; ``policy.evaluate_policy`` now compares the passed bundle's sd_jwt_vc and stated root against
    these, so a result cannot adopt its checks or authenticate a root for other data.

    6.2.1 R6b-1/R6b-2 (Z309): the token also covers ``inclusion_context``, the digest of the whole inclusion
    context the passing inclusion check verified (hash algorithm, leaf index, tree size, audit path, root;
    ``merkle._inclusion_context_digest``). An equal root does not name one inclusion, so a judge compares
    this digest, not the root alone.

    7.0.0: this function may raise for a part it does not encode or a ``checks`` it cannot read; its two callers,
    ``stamp_origin`` and ``origin_authentic``, turn every ``Exception`` into no token and False. A ``BaseException``
    such as ``KeyboardInterrupt`` is not an answer and passes through.

    7.0.0 (codex rounds 4 and 5 at c75e1169 and 48667727, P0): the checks are what ``checks`` STORES, each read once
    (:func:`_gespeicherte_checks`). Until then ``len(checks)`` and ``for c in checks`` ran the methods of a list
    subclass: a subclass that stored an added failed check and answered only the stamped one kept the token, and
    ``ok`` read the same answer. A check is authenticated only as an object of exactly :class:`Check`."""
    h = hmac.new(_ORIGIN_KEY, digestmod=hashlib.sha256)
    for part in (signer_pub, payload_digest, merkle_root, inclusion_root, sd_jwt_vc_compact, inclusion_context):
        _tag_part(h, part)   # Nachtrag 46e: type-marked (None/bytes/str/other), so bytes and str never collide
    # Nachtrag 46c: the checks block, after the six state parts, with a fixed section tag and a count so
    # a removed or added check changes the token. The six parts always run exactly above (a fixed count of
    # six), so this section tag sits at a determined position and is never confused with a part marker. `ok`
    # is read by identity (`is True`/`is False`), never by its truth, so a lying `__bool__` runs no code and a
    # truthy non-bool is a third, distinct marker.
    gelesen = _gespeicherte_checks(checks)
    h.update(b"\x02checks")
    h.update(len(gelesen).to_bytes(8, "big"))
    for ok, name, detail in gelesen:
        h.update(b"\x01" if ok is True else b"\x02" if ok is False else b"\x03")
        # Nachtrag 46e: name and detail are type-marked like the state parts, so Check(1, …) and Check("1", …),
        # detail 1 and "1", detail None and "None" no longer collide.
        _tag_part(h, name)
        _tag_part(h, detail)
    return h.hexdigest()


def _origin_token(domain: bytes, parts) -> Optional[str]:
    """The same per-process origin token for the DICT-result verify paths (decision, relation, svr), which do
    not return a VerificationResult. ``domain`` is a path tag so a token of one path never validates on another;
    ``parts`` is the captured verified state, each part type-marked (None / bytes / str / other, see
    :func:`_tag_part`, Nachtrag 46e) and length-prefixed so bytes and str no longer collide. The
    producer stamps it on a PASSING verification; a judge that takes such a result as a data argument recomputes
    it from the result's recorded fields and refuses a result this process's verifier did not stamp (a hand-built
    or post-stamp-mutated dict). Nachtrag 46b/48b (`KRAXO-CLOUD-N46B-N48B-BINDUNG-NACH-REVIEW-01`, Z309); reading
    the key is out of the review's threat model (an in-process hand-off). The returned token sits in the result
    (and the ``lineage`` sub-dict); it is meaningful only in THIS process and the CLI strips it from ``--json``
    output (Nachtrag 46g) — an unchanged copy stays authentic here, a copy in another process is worthless."""
    try:
        # codex round 3 at 7a4148cc (P2): the domain inside the boundary as well
        h = hmac.new(_ORIGIN_KEY, digestmod=hashlib.sha256)
        h.update(len(domain).to_bytes(8, "big"))
        h.update(domain)
        for part in parts:
            _tag_part(h, part)   # Nachtrag 46e: type-marked, see _kodiere
    except Exception:  # noqa: BLE001 — 7.0.0: a part not encoded, or parts not readable, give no token (see _tag_part)
        return None
    return h.hexdigest()


def _origin_authentic(domain: bytes, token, parts) -> bool:
    """True only when ``token`` is the str this process stamped with :func:`_origin_token` over exactly
    ``(domain, parts)``. A dict result carrying no token (hand-built) or one whose captured fields were
    changed after stamping fails, and so does one with a part this process does not encode or a token of another
    form (see :func:`_tag_part` and :func:`_token_text`). Not a defence against code that can read ``_ORIGIN_KEY``.
    Every ``Exception`` on the way is False (codex round 4 at c75e1169, P1: the token was read outside the boundary)."""
    try:
        text = _token_text(token)
        if text is None:
            return False
        jetzt = _origin_token(domain, parts)
        return jetzt is not None and hmac.compare_digest(text, jetzt)
    except Exception:  # noqa: BLE001 — 7.0.0: an unreadable token or state is not authentic
        return False


class ProofBundleError(Exception):
    """Base class for all proofbundle errors."""


class BundleFormatError(ProofBundleError):
    """The bundle JSON is missing fields or is malformed."""


class UnsupportedError(ProofBundleError):
    """The bundle uses an algorithm or schema this version does not support."""


class SwitchTypeError(ProofBundleError, TypeError):
    """A switch the caller passes is not an exact bool.

    Raised by ``_membership.require_switch`` for a keyword switch whose one side weakens a verdict or a
    check, or changes what is signed or published, before anything is computed or signed. It is a
    ``TypeError`` (the argument has the wrong type) and a ``ProofBundleError`` (every refusal of this
    package is one), and its message names the parameter and the type it got."""


@dataclass
class Check:
    """Result of a single verification step."""

    name: str
    ok: bool
    detail: str = ""

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        mark = "PASS" if self.ok is True else "FAIL"
        return f"[{mark}] {self.name}: {self.detail}".rstrip(": ")


def _nur_textschluessel(d) -> None:
    """Raise :class:`_NichtKodierbar` unless every key the dict ``d`` stores is an exact ``str`` (7.0.0, codex round 5 at
    48667727, P1). Read through ``dict.__iter__``, which runs no method of a key. Only then do a lookup and a write by an
    exact text compare exact texts alone: a stored key of another type whose hash meets the text's ran its own
    ``__eq__`` inside ``dict.__setitem__``, measured by the lens with a key that raised."""
    for k in dict.__iter__(d):
        if type(k) is not str:
            raise _NichtKodierbar("key")


def _liste_der_checks(checks) -> list:
    """The items ``checks`` STORES: a list or a tuple, or a subclass of one, read through ``list.__iter__`` or
    ``tuple.__iter__``, so no ``__len__`` or ``__iter__`` of a subclass runs (7.0.0, codex round 4 at c75e1169, P0: a
    subclass that stored an added failed check and answered only the stamped one kept the token and stayed ok).
    Anything else raises."""
    typ = type(checks)
    if issubclass(typ, list):
        return list(list.__iter__(checks))
    if issubclass(typ, tuple):
        return list(tuple.__iter__(checks))
    raise _NichtKodierbar("checks")


def _gespeicherte_checks(checks) -> tuple:
    """The checks the origin token covers, each as ``(ok, name, detail)``, read once (7.0.0, codex rounds 4 and 5).

    The items are what the list stores (:func:`_liste_der_checks`), and each must be an object of EXACTLY
    :class:`Check`: its attributes are then the fields its instance stores, read without a method of the caller,
    and ``VerificationResult.ok`` reads the same ``ok``. A subclass of Check could answer ``ok`` through a property, and
    no method of this module can vouch for what its code answers; an item that is no Check is the caller's own form.
    Both raise: such a result gets no token and is not authentic. Reading what a subclass stores would need its
    namespace (``__dict__``), which the core layer gate (scripts/core_layer_gate.py) forbids in the core, so it is
    refused instead. A real verifier writes Check objects into a list (`VerificationResult.add`), and `_ein_stand`
    hands a judge exactly that."""
    aus = []
    for c in _liste_der_checks(checks):
        if type(c) is not Check:
            raise _NichtKodierbar("check")
        aus.append((c.ok, c.name, c.detail))
    return tuple(aus)


@dataclass
class VerificationResult:
    """Aggregate result of verifying an evidence bundle.

    WHAT ITS METHODS CAN PROMISE (7.0.0, codex rounds 4 and 5 at c75e1169 and 48667727). ``stamp_origin`` and
    ``origin_authentic`` vouch only for an object of EXACTLY this class whose checks are objects of exactly
    :class:`Check`: on those an attribute is the field the instance stores, read without a method of the caller, and
    every ``Exception`` on the way (a key of another type in the instance dict that collides with a field's name runs
    its ``__eq__``) ends as no token or False. A subclass gets no token and is never authentic: it can answer any field
    through a property or replace any method, and no method of this class can vouch for its code. Reading what a
    subclass stores would need its namespace (``__dict__``), which the core layer gate (scripts/core_layer_gate.py)
    forbids in the core. ``ok`` reads the list by its base methods and the ``ok`` of each check once, as before 7.0.0,
    so an authentic result is judged by the state its token covers. The judges never ask an object of the caller:
    `_ein_stand` copies their arguments first, and an object of a class of the caller, a subclass of this one among
    them, becomes a stand-in (tests/test_a_verifier_reads_a_callers_value_once.py)."""

    checks: List[Check] = field(default_factory=list)
    # Nachtrag 46 (Z309, 6.2.0): what verify_bundle actually verified — additive, set ONLY when the
    # bundle's ed25519 signature verified (sig_ok is True), else None. verified_signer_pub is the raw
    # bytes of the key the payload signature verified under; verified_payload_digest is sha256(payload)
    # as hex. A downstream caller that takes a result and the verified data separately (policy.evaluate_policy)
    # binds the two with these, so a good result of bundle A cannot validate a different bundle B. Excluded
    # from equality/repr and from as_dict so ok, serialisation and existing comparisons are unchanged.
    verified_signer_pub: Optional[bytes] = field(default=None, compare=False, repr=False)
    verified_payload_digest: Optional[str] = field(default=None, compare=False, repr=False)
    # Nachtrag 46b (Z309): the verified state OUTSIDE the payload the N46 digest does not cover. The payload
    # digest binds the signed bytes; it does NOT bind the stated Merkle root (not signed — a coherent one-leaf
    # rewrap re-anchors the same payload under a different root). verified_merkle_root is the stated root bytes
    # the root-authenticity check verified (set only when that check passed). verified_origin is the per-process
    # token over the verified state AND the result's checks (Nachtrag 46c) — see _compute_origin_token. Both are set ONLY on a passing bundle signature;
    # excluded from equality, repr and as_dict so ok, serialisation and existing comparisons are unchanged.
    # Addendum R6a (Z309): two further out-of-payload states, both origin-covered and both set only on a passing
    # bundle signature. verified_inclusion_root is the Merkle root the merkle-inclusion check passed under
    # (R6a-2: a judge authenticating a pinned/expected root must confirm the result proved inclusion UNDER that
    # root, not merely that it is pinned). verified_sd_jwt_vc_compact is the exact sd_jwt_vc.compact the result
    # verified (R6a-1: the sd_jwt_vc block is outside the signed payload, so a swapped KB-JWT signature — same
    # signer and payload — would otherwise let a judge adopt the old key-binding / nonce verdict for a different
    # presentation). The earlier "sd_jwt_vc needs no field" note was disproved by reviewer round 6a.
    verified_merkle_root: Optional[bytes] = field(default=None, compare=False, repr=False)
    verified_inclusion_root: Optional[bytes] = field(default=None, compare=False, repr=False)
    verified_sd_jwt_vc_compact: Optional[str] = field(default=None, compare=False, repr=False)
    verified_origin: Optional[str] = field(default=None, compare=False, repr=False)
    # 6.2.1 R6b-1/R6b-2 (Z309): the digest of the whole inclusion context the passing inclusion check verified
    # (hash algorithm, leaf index, tree size, audit path, root), origin-covered, set only on a passing bundle
    # signature AND a passing inclusion. The same root holds under another leaf index or audit path, so a judge
    # that adopts the inclusion verdict compares the passed bundle's stated context with this digest.
    # It stands LAST: the class is exported, and a field inserted before an existing one moves every positional
    # argument after it. Placed before verified_origin, a call in the form of 6.2.0 set this field instead of the
    # origin token (final text review of 6.2.1).
    verified_inclusion_context: Optional[bytes] = field(default=None, compare=False, repr=False)

    def stamp_origin(self) -> None:
        """Record the origin token over the verified state AND the checks currently on this result. Called by
        the verifier exactly once, after the signature, the out-of-payload Merkle root and ALL checks are
        recorded (Nachtrag 46c: the token covers the checks, so it must be stamped after the last check). A result
        with a part this process does not encode gets NO token and is refused like a hand-built one (7.0.0, see
        :func:`_tag_part`); stamping clears an earlier token first and raises no ``Exception``.

        7.0.0 (codex round 5 at 48667727, P1): a subclass gets no token (see the class), and every write is inside the
        boundary: a ``__setattr__`` of a subclass that raises, or a key that collides with ``verified_origin`` and
        raises in its ``__eq__``, leaves this method without an exception. A write that fails leaves no token of a new
        state; an earlier one stays and matches only the state it was stamped over."""
        try:
            self.verified_origin = None
        except Exception:  # noqa: BLE001 — 7.0.0: a store that cannot be written gets no new token
            return
        if type(self) is not VerificationResult:
            return
        try:
            self.verified_origin = _token_des_ergebnisses(self)
        except Exception:  # noqa: BLE001 — 7.0.0: no token for a state this process does not encode
            try:
                self.verified_origin = None
            except Exception:  # noqa: BLE001 — a write that fails leaves no token of a new state
                pass

    def origin_authentic(self) -> bool:
        """True only when this result carries a token this process's verifier stamped over exactly the fields
        AND checks it now holds. A hand-built result (no token), one whose verified_* fields were changed, or
        one whose checks were changed/removed/added after stamping (Nachtrag 46c) fails, and so does one with a
        part this process does not encode, an unreadable ``checks`` or a token of another form (7.0.0, see
        :func:`_tag_part` and :func:`_token_text`). Not a defence against code that can read _ORIGIN_KEY (out of scope
        per the review). The token is read inside the boundary too (codex round 4 at c75e1169, P1), and only an object
        of exactly this class can be authentic (codex round 5 at 48667727, P0; see the class)."""
        try:
            if type(self) is not VerificationResult:
                return False
            text = _token_text(self.verified_origin)
            if text is None:
                return False
            return hmac.compare_digest(text, _token_des_ergebnisses(self))
        except Exception:  # noqa: BLE001 — 7.0.0: a state this process does not encode is not authentic
            return False

    @property
    def ok(self) -> bool:
        """True only if every check that ran passed and at least one ran. A check passes only as the
        exact ``True``: ``all(c.ok ...)`` read each check by its truth, so a caller-built
        ``Check("x", "false")`` made the whole result ok, and the check's own ``__bool__`` ran.

        7.0.0 (codex round 4 at c75e1169, P0): the list is read by what it stores (:func:`_liste_der_checks`), so a list
        subclass that hides an added failed check is not ok; each check's ``ok`` is read once, by its answer, as before
        7.0.0, so a check of the caller's own form still counts as it answers (``bundle._checks_passed`` relies on it),
        and for an authentic result this is the ``ok`` its token covers. ``checks`` of another kind, or an exception on
        the way, is not ok."""
        try:
            werte = [getattr(c, "ok", None) for c in _liste_der_checks(self.checks)]
        except Exception:  # noqa: BLE001 — 7.0.0: checks that cannot be read by their stored value are not ok
            return False
        return bool(werte) and all(w is True for w in werte)

    def add(self, name: str, ok: bool, detail: str = "") -> None:
        self.checks.append(Check(name, ok, detail))

    def as_dict(self) -> dict:
        return {
            "ok": self.ok,
            "checks": [
                {"name": c.name, "ok": c.ok, "detail": c.detail} for c in self.checks
            ],
        }


def _token_des_ergebnisses(r: VerificationResult) -> str:
    """The origin token over the fields of ``r``, an object of exactly VerificationResult, each read once."""
    return _compute_origin_token(r.verified_signer_pub, r.verified_payload_digest, r.verified_merkle_root, r.checks,
                                 inclusion_root=r.verified_inclusion_root,
                                 sd_jwt_vc_compact=r.verified_sd_jwt_vc_compact,
                                 inclusion_context=r.verified_inclusion_context)
