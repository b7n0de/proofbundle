"""VerificationBudget — a centralized, additive resource-budget primitive for proofbundle's ``verify_*``
entry points (2026-07 verify-layer hardening, Finding 15b).

WURZEL: individual modules already guard SPECIFIC DoS surfaces with their own hardcoded ``_MAX_*``
constant — ``sdjwt.py``'s ``_MAX_DISCLOSURES`` (PB-2026-0715-15a), ``statuslist.py``'s
``_MAX_STATUS_LIST_BYTES``, ``hf_evals.py``'s ``_MAX_TOKEN_BYTES``, ``anchors_chia.py``'s
``_MAX_LAYERS``/``_MAX_PROOF_BYTES``. Each is real and each is a good pattern — but 11 OTHER verify
surfaces (``trust_pack``'s ``keys``/role ``keyIds`` counts, ``renewal``'s ArchiveTimeStamp chain/sequence
length, ``decision``'s ``evidenceRefs``/``inputSnapshot`` lists, ``run_ledger``'s ``runs`` list,
``verification_summary``'s ``levels`` list, DSSE envelope ``signatures`` counts, …) carry NO explicit cap
at all — an attacker-supplied envelope with e.g. a million-entry ``keys`` map or a million-ATS renewal
sequence is only bounded by whatever the underlying JSON parser / process memory allows.

This module does NOT replace the existing per-module caps (they stay; they are proven; this is additive)
— it gives every OTHER verify_* entry point the SAME kind of guard through one shared, named, testable
primitive instead of a fresh ad hoc constant each time a new gap is found. Wired concretely (this
increment, Finding 15b) into the two most concretely identified unguarded paths — ``trust_pack``'s
``keys``/role ``keyIds`` counts and ``renewal.verify_sequence``'s total ArchiveTimeStamp count — plus the
cheap, universally-safe ``input_bytes`` cap on every DSSE ``verify_*`` entry point in ``decision.py``,
``outcome.py``, ``trust_pack.py``, ``verification_summary.py`` and ``run_ledger.py`` (checked on the raw
DSSE payload bytes, BEFORE JSON parsing — mirrors the ``anchors_chia``/``hf_evals`` "cap before the
expensive work runs" pattern).

No-Fake: the defaults are DELIBERATELY generous (comfortably above any legitimate receipt/pack/sequence
observed in this repo's own examples and tests) — a budget is a DoS backstop, not a behavioural policy
knob. Raising a limit never weakens a security *check*, it only widens how much attacker-controlled input
a ``verify_*`` call is willing to walk before refusing.
"""
from __future__ import annotations

import array as _array
import reprlib as _reprlib
import types as _types
from collections import deque as _deque
from dataclasses import dataclass

from .errors import ProofBundleError
from .canonical import _ein_stand

__all__ = ["VerificationBudget", "DEFAULT_BUDGET", "BudgetExceeded", "int_magnitude_ok",
           "render_safe", "render_keys_safe", "render_key_list", "render_text"]


class _BoundedRepr(_reprlib.Repr):
    """A ``reprlib.Repr`` that also honours the integer-magnitude budget.

    ``reprlib`` bounds DEPTH and WIDTH (a self-referential or 10,000-element container renders as a
    short elided form), but its ``repr_int`` still calls ``repr()`` on the integer and would trip the
    CVE-2020-10735 int->str cap from INSIDE the bounded walk. The walk picks its method by the exact type
    of a value, not by the name of the type as ``reprlib`` does, and every int it reaches goes through
    ``repr_int``, a subclass of int in the copy of the reading at the call included: a dict, list, tuple,
    set, frozenset, deque, array and a view of a dict (``keys()``, ``values()``, ``items()``, a
    ``types.MappingProxyType``) are walked within the bounds below, so an int past the magnitude budget
    (``int_bits``) nested three levels deep is described as ``<int, N bits>``, exactly like a top-level
    one. Any other object the walk reaches is written by its own ``repr()`` cut to 256 characters, and an int it
    holds as that ``repr()`` writes it (eleventh delta reading of deep gate E for 7.0.0, findings L6E11-01,
    L6E11-02, C700ED11-L1-01 and -02).

    WHAT THE WALK REACHES IS THE READING'S COPY, NOT THE CALLER'S VALUE (thirteenth delta reading, findings
    L6E13-01, C700ED13-L1-01, -02 and -03). :func:`render_safe` reads its argument at the call
    (``canonical._ein_stand``), and its body and this walk see what that reading hands on
    (``canonical._art_des_blatts``). Two closed lists of ``canonical`` decide what that is, and this paragraph
    names them rather than counting them again (fourteenth delta reading, findings L6E14-03, L6E14-04, C700ED14-L1-01
    to -03: it counted them, and every object of the interpreter or the standard library was said to be handed on as
    it is):
    a container ``canonical._lies`` reads (a ``dict``, ``list``, ``tuple``, ``set``, ``bytearray``,
    ``collections.deque`` or ``array.array``, or a subclass of one of them, a ``memoryview``, a dataclass of this
    package, a view of a dict) is a copy, a subclass as a copy of its base type and named by the base type, a
    ``memoryview`` as a new view over private bytes, a dataclass as a new object of its class whose fields are read
    in turn; a leaf ``canonical._art_des_blatts`` calls an atom (an exact ``complex``, ``range``, ``Decimal``,
    ``date`` or ``timedelta``, a ``datetime`` or ``time`` without the caller's ``tzinfo`` or with the standard
    library's ``timezone``, a path of ``pathlib``, a frozenset that ``canonical._schluessel_von`` keeps as it is, an
    object of a class of this package that is no subclass of ``str``, ``bytes``, ``int`` or ``float``, and a class of
    this package given as a value) is handed on as it is and written by its own ``repr()``. Which frozenset that
    function keeps is its own rule: a path, a ``datetime`` or ``time`` with any ``tzinfo`` and an object of this
    package are atoms but no items it keeps, so a frozenset holding one is a stand-in (fifteenth delta reading, findings
    L6E15-03 and -04: this sentence called every such frozenset an atom and left the class of this package out).
    A subclass of ``str``, ``bytes``, ``int`` or ``float`` is held as the value it stores; and every
    other value, an object of the interpreter or of the standard library that neither list names among them (a
    ``Fraction``, a ``UUID``, ``timezone.utc``, ``Ellipsis``, a ``slice``), is the stand-in the reading puts in
    its place (``_membership.Fremdkoerper``). A stand-in holds nothing of the caller and is written by the ``repr()``
    of ``object``, ``<proofbundle.canonical.NAME object at 0x...>``: the name of the caller's type and the
    address of the stand-in. The caller's own ``repr()`` is never called, so it cannot raise here.

    An int within that budget that the interpreter cannot write in decimal under a lowered limit is not
    described here, and neither is a value of the copy whose own ``repr()`` raises, an object of a class of this
    package holding such an int among them: the walk raises, and :func:`render_safe` names the value its body
    was handed by its type, the outermost container when the value is held in one and the walk reaches it, at
    most 8 items of a container and 4 levels deep; a value beyond those bounds is left out unshown, nothing
    raises, and the container is shown with its other items (seventh delta reading of deep gate E for 7.0.0,
    finding L6E7-01; eighth, L6E8-03; ninth, L6E9-01). ``reprlib`` writes such an object as
    ``<X instance at 0x...>``, the address of the object in memory, and raises nothing; the walk writes every
    object itself (``repr_instance`` below) and adds no address to the text an object's own ``repr()``
    writes, while a ``repr()`` that writes one keeps it, that of a ``memoryview`` and that of a stand-in
    among them (twelfth delta reading, findings L6E12-02, C700ED12-L1-01 and C700ED12-L2-02).
    """

    def __init__(self, budget: "VerificationBudget | None"):
        super().__init__()
        self._budget = budget
        self.maxlevel = 4
        self.maxdict = 8
        # Every container type the walk reads stops at 8 items, the deque included: reprlib leaves maxdeque at 6, and the
        # sentences on the bounds of the walk name 8 (tenth delta reading of deep gate E for 7.0.0, finding L6E10-01).
        self.maxlist = self.maxtuple = self.maxset = self.maxfrozenset = self.maxarray = self.maxdeque = 8
        self.maxstring = 256
        self.maxlong = 64
        self.maxother = 256

    def repr1(self, x, level):
        # reprlib picks the method by the NAME of the type: a view of a dict and a MappingProxyType, which the reading at
        # the call hands on as such (`canonical._lies`), had none and went to repr_instance, 20 of 20 items and an int past
        # int_bits as its digits; a subclass of int in the copy carries the name of the caller's type and missed repr_int,
        # and one named after a container of reprlib was walked as that container (eleventh delta reading, L6E11-01).
        if isinstance(x, bool):
            return repr(x)
        if isinstance(x, int):
            return self.repr_int(x, level)
        typ = type(x)
        methode = next((m for t, m in _WALK if t is typ), None)   # by identity: no type is hashed
        if methode is None:
            return self.repr_instance(x, level)
        # The method itself, not its name: a getattr with a computed name is a dynamic access the core-layer gate counts
        # (scripts/core_layer_exceptions.json holds 2 for this module; this line made it 3 at c7c726ca, full suite of the
        # twelfth delta reading).
        return methode(self, x, level)

    # A view of a dict is walked as the list or the dict it shows, within the same bounds.
    def _repr_mappingproxy(self, x, level):
        return "mappingproxy(" + self.repr_dict(dict(x), level) + ")"

    def _repr_dict_keys(self, x, level):
        return "dict_keys(" + self.repr_list(list(x), level) + ")"

    def _repr_dict_values(self, x, level):
        return "dict_values(" + self.repr_list(list(x), level) + ")"

    def _repr_dict_items(self, x, level):
        return "dict_items(" + self.repr_list(list(x), level) + ")"

    def repr_int(self, x, level):  # noqa: D401 - reprlib protocol name
        if not int_magnitude_ok(x, self._budget):
            return f"<int, {x.bit_length()} bits>"
        # Written here and not by reprlib: from CPython 3.13.6 on its repr_int names an int it cannot write in decimal
        # (CPython issue 135487) instead of raising, read from Lib/reprlib.py at the tags v3.13.0, v3.13.5 and v3.13.6, so
        # the walk raised before 3.13.6 and not from it on. int's own repr raises for such an int on every version, as the
        # sentences above say (eleventh delta reading; twelfth, finding C700ED12-L1-02: this said from Python 3.13 on).
        s = int.__repr__(x)
        if len(s) > self.maxlong:
            i = max(0, (self.maxlong - 3) // 2)
            j = max(0, self.maxlong - 3 - i)
            s = s[:i] + "..." + s[len(s) - j:]
        return s

    def repr_instance(self, x, level):  # noqa: D401 - reprlib protocol name
        # reprlib's own catches every exception of repr() and writes '<X instance at 0x...>', the address of the object:
        # an object whose repr() raised, an int it held that the interpreter cannot write among them, did not make the
        # walk raise, where the sentences above say it does (twelfth delta reading, findings L6E12-02, C700ED12-L1-01 and
        # C700ED12-L2-02). Here repr() raises as it does, and render_safe names the value its body was handed, the reading's
        # copy (fourteenth delta reading, L6E14-02: this said the value it was passed).
        s = repr(x)
        if len(s) > self.maxother:
            i = max(0, (self.maxother - 3) // 2)
            j = max(0, self.maxother - 3 - i)
            s = s[:i] + "..." + s[len(s) - j:]
        return s

    def repr_bool(self, x, level):  # a bool is an int subclass; keep it literal
        return repr(x)


#: The method of the walk for each type it reads, by the type itself and not its name: every method of
#: ``reprlib.Repr`` for a container or a text, and one for each view of a dict (``_BoundedRepr.repr1``). Pairs, compared
#: by identity, so the walk hashes no type; each holds the method itself, so the walk calls it without a getattr.
_WALK: "tuple[tuple[type, object], ...]" = (
    (dict, _BoundedRepr.repr_dict), (list, _BoundedRepr.repr_list), (tuple, _BoundedRepr.repr_tuple),
    (set, _BoundedRepr.repr_set), (frozenset, _BoundedRepr.repr_frozenset), (_deque, _BoundedRepr.repr_deque),
    (_array.array, _BoundedRepr.repr_array), (str, _BoundedRepr.repr_str),
    (_types.MappingProxyType, _BoundedRepr._repr_mappingproxy), (type({}.keys()), _BoundedRepr._repr_dict_keys),
    (type({}.values()), _BoundedRepr._repr_dict_values), (type({}.items()), _BoundedRepr._repr_dict_items),
)

# Hard ceiling on one rendered value, applied AFTER the bounded walk: no combination of the per-type
# widths above can produce an unbounded explanation.
_MAX_RENDER_CHARS = 512


@_ein_stand
def render_safe(value, budget: "VerificationBudget | None" = None, *, quote: bool = True) -> str:
    """Render ONE untrusted value for a diagnostic message without letting it raise.

    THE SECOND HALF OF THE MAGNITUDE CLASS, found by the pre-tag deep gate on 2026-08-25
    (L2-BDOS-RENEWAL-HUGEINT-01/02) — one round AFTER the first half was closed, on a neighbour
    the first sweep did not reach.

    The first half was about COMPUTE: a huge integer drives an O(bit_length) shift loop. This half
    is about RENDERING, and it is sneakier: CPython caps int->str conversion at
    ``sys.get_int_max_str_digits`` (4300 by default, CVE-2020-10735). Interpolating an untrusted
    integer into a diagnostic string therefore raises a raw ``ValueError`` — out of a surface whose
    entire contract is that it never raises. The value was never even used for a computation; it was
    used to explain WHY the input was rejected.

    WHY A RENDER HELPER AND NOT A GUARD AT EVERY SITE: a guard has to be remembered at each of the
    nine render sites in ``renewal.py`` alone, and the tenth one written next month is a new
    instance of the same class. A helper is remembered once — and the diagnostic keeps saying
    something useful about the value instead of refusing to mention it.

    Beyond the magnitude budget (``int_bits``, 8192 bits by default) the value is described rather than
    printed: ``<int, 16610 bits>``. That is honest (it names what it is and how big) and it is exactly
    what a reader needs — nobody diagnoses anything from 5000 decimal digits. An int within that budget
    that a lowered interpreter limit does not let ``str()`` write is not written either, nor a value of the
    reading's copy whose own ``repr()`` raises (an object of this package holding such an int among them):
    the value this body was handed is named by its type, the value itself when it is passed on its own
    (``<unrenderable int>``), and the outermost container when it is held in one and the bounded walk reaches
    it, at most 8 items of a container and 4 levels deep (``<unrenderable list>``), whose other items are then
    not shown; a value beyond those bounds is left out unshown and the container is shown with its other items,
    as the contract below allows (findings L6E7-01, L6E8-03 and L6E9-01; twelfth delta reading, L6E12-02,
    C700ED12-L1-01 and C700ED12-L2-02). The body is handed the reading's copy, not the caller's value, so the type
    that names a value is its type in that copy, and the caller's own ``repr()`` is never called; what the copy holds
    for each kind of value is said at ``_BoundedRepr`` above (thirteenth delta reading, findings L6E13-01,
    C700ED13-L1-01 and -03: this sentence named the value as passed by the caller).

    THE THIRD HALF, deep gate 2026-09-05 (L2-BDOS-RENDER-NEIGHBOURS-01, L3-600-01, L3-600-03): the
    rejection text of ``verify_bundle``, ``anchors.verify_anchor`` and ``hashalg.verify_dual_hash``
    rendered an enum-typed field with ``{value!r}`` directly, and ``_reject_unknown`` sorted a set of
    untrusted dict keys to name them. A huge int in ``schema``, a tuple holding one, or a mixed-type
    key set made the REJECTION fail harder than the check it explains — a raw ``ValueError`` /
    ``TypeError`` out of a typed-raise or never-raise surface. The renderer is now bounded in DEPTH
    and WIDTH too (``reprlib``), its body never raises for any input (a hostile ``__repr__``, a
    self-referential container, a nested huge int), and it is the ONE renderer every message site
    on those paths uses. Like every public function of this package, it reads its argument at the
    call, and a value that reading cannot take as one state is refused before the body with a
    ``ProofBundleError`` (``canonical._ein_stand``, second delta reading of deep gate E for 7.0.0,
    finding L6E2-07).

    THE CONTRACT, kept narrow on purpose (third delta reading of deep gate E for 7.0.0). Three readings
    in a row refuted a longer statement of this bound sentence by sentence: it listed the types the
    reading at the call hands on and how each is written, and each list was short by a case (findings
    L6D-02, L3D-02, L6E2-01, L6E2-03, L6E3-02 to L6E3-04, C700ED3-L1-01, -02, -05, -08, -09). The
    promise is made for one class of values now, and the tests measure it over generated values of that
    class and of every other (tests/test_a_sentence_on_unchanged_message_bytes_names_the_renderer_bounds_c700e.py):

    * A PLAIN VALUE is a ``str``, ``bytes``, ``int``, ``float`` or ``bool`` of exactly that type, or
      None, or a ``list``, ``tuple`` or ``dict`` of exactly that type that holds only plain values, a
      dict with ``str`` keys that stand in sorted order. For a plain value ``v`` within these bounds,
      ``render_safe(v) == repr(v)``: ``repr()`` writes every text and bytes in it in at most 256
      characters, quotes included, and every int inside a container in at most 64 characters, its sign
      included; every container has at most 8 items; the nesting is at most 4 levels; and the whole
      ``repr(v)`` has at most 512 characters. A top-level int of at most 8,192 bits is written in full,
      as ``repr()`` writes it, wherever the interpreter can write it in decimal at all.
    * EVERY OTHER VALUE, and a plain value past one of these bounds, is written as a text of at most
      512 characters (a top-level int within the budget excepted), and the call does not raise beyond
      the refusal before the body named above. The form of that text is not part of the contract: it
      may be cut and marked with ``...``, reordered, described (``<int, 8193 bits>``) or named by its
      type (``<unrenderable list>``), and it may change.

    Where the text is data rather than a diagnostic (a subject name, a key that is looked up),
    :func:`render_text` keeps a ``str`` whole.

    ``quote=True`` (default) is the bounded replacement for ``{value!r}``. ``quote=False`` is the bounded
    replacement for a plain ``{value}``: a ``str`` is written as itself, up to 512 characters, and every
    other value as with ``quote=True``. So the bytes of ``str()`` are promised for a plain value within
    the bounds, whose ``str()`` and ``repr()`` agree but for a text, and not for any other value (finding
    C700ED3-L1-05: a ``Decimal`` or a date is written as ``repr()`` writes it); ``str()`` on a hostile
    object recurses exactly like ``repr()`` does.
    """
    try:
        if isinstance(value, bool):
            return repr(value)
        if isinstance(value, int):
            if int_magnitude_ok(value, budget):
                return str(value)
            return f"<int, {value.bit_length()} bits>"
        if not quote and isinstance(value, str):
            return _clip_render(value)
        return _clip_render(_BoundedRepr(budget).repr(value))
    except BaseException:  # noqa: BLE001 — a renderer on a never-raise path must not raise, ever
        try:
            # clipped like every other text: a class name has no bound of its own, and one of 5000 characters
            # gave a text of 5020 (fourth delta reading of deep gate E for 7.0.0, finding C700ED4-L1-01)
            return _clip_render(f"<unrenderable {type(value).__name__}>")
        except BaseException:  # noqa: BLE001 — even type(...).__name__ can be booby-trapped
            return "<unrenderable>"


def _clip_render(text: str) -> str:
    if len(text) <= _MAX_RENDER_CHARS:
        return text
    return text[: _MAX_RENDER_CHARS - 3] + "..."


@_ein_stand
def render_keys_safe(keys) -> "list[str]":
    """Name a set of UNTRUSTED dict keys in a message: rendered first, sorted second, never raising.

    ``sorted(set(obj) - allowed)`` was the shape at seven sites (bundle, anchors, decision, relation,
    policy, evalclaim, hf_evals): it orders the RAW keys, and two unknown keys of incomparable types
    (``{5: 1, "zzz": 1}``, reachable on every direct-dict surface) raise a raw ``TypeError`` before
    the typed error that was about to name them is even built (deep gate 2026-09-05, L3-600-03).
    Rendering each key first (bounded, see :func:`render_safe`) turns the ordering into a string
    sort that cannot fail, and the message still names every key.
    """
    try:
        return sorted(render_safe(k) for k in keys)
    except BaseException:  # noqa: BLE001 — a hostile __iter__/__hash__ must not escape either
        return ["<unrenderable keys>"]


@_ein_stand
def render_key_list(keys) -> str:
    """The keys of an untrusted mapping as ONE list literal for a message, each key bounded, its body never raising.

    THE CONTRACT, narrow like that of :func:`render_safe` (third delta reading of deep gate E for 7.0.0,
    findings L6E3-03 and C700ED3-L1-11). When every key is a plain text, a ``str`` of exactly that type,
    and ``repr()`` writes each in at most 256 characters, quotes included, the result is the text
    ``str(sorted(keys))`` gives (``['sha512']``), so a message that named its keys that way keeps its
    bytes; a key of a subclass of ``str`` is no plain text. For any other keys the result is a list
    literal, each key written by :func:`render_safe` and so bounded, so keys of incomparable types or a key
    that cannot be written in decimal do not raise; the order and the form of that list are not part of the
    contract, and this docstring does not describe them (fifth delta reading of deep gate E for 7.0.0,
    findings L6E5-04 and C700ED5-L1-04: it gave the order of the written keys, and plain texts past 256
    characters are sorted as they are). The length of the list is not bounded: it grows with the number of keys,
    for plain texts as for any other keys (fourth delta reading of deep gate E for 7.0.0, finding
    C700ED4-L1-03). A mapping the reading at the call cannot take as one state refuses the
    call before this body runs, with ``_StandUnkopierbar``, a ``ProofBundleError``
    (``canonical._ein_stand``): a key that reading does not keep (``canonical._schluessel_von``), and two
    keys that meet as one in its copy (second delta reading of deep gate E for 7.0.0, finding L6E2-07;
    third, finding C700ED3-L1-03)."""
    try:
        gelesen = list(keys)
        if all(type(k) is str for k in gelesen):
            return "[" + ", ".join(render_safe(k) for k in sorted(gelesen)) + "]"
    except BaseException:  # noqa: BLE001 — a hostile __iter__ must not escape a renderer either
        return "[<unrenderable keys>]"     # what render_keys_safe gives for keys it cannot read
    return "[" + ", ".join(render_keys_safe(gelesen)) + "]"


@_ein_stand
def render_text(value, budget: "VerificationBudget | None" = None) -> str:
    """A value that stands in text AS ITSELF: a ``str`` unchanged, anything else bounded.

    For the places where the text is data rather than a diagnostic: a subject name, a key that is
    looked up, a line whose bytes a digest binds, two texts that are compared. There a clipped
    string would be a different string, so a ``str`` is never clipped here; everything else goes
    through :func:`render_safe` with ``quote=False`` and so cannot raise, whatever it holds."""
    if isinstance(value, str):
        return value
    return render_safe(value, budget, quote=False)


#: The longest path text a message renders for a walk that carries its path as a chain of links
#: (`_chain_text`). A path is diagnostic text, and the input controls the names it is made of.
_PATH_TEXT_LIMIT = 256


def _chain_text(start: str, chain, join) -> str:
    """The path of a link in a walk, as text: at most `_PATH_TEXT_LIMIT` characters and a mark ``…``.

    THE PATH IS A CHAIN, NOT A STRING (deep gate 6.4.0, iteration 1, finding C1 and its three neighbours).
    Four walks gave every child a fresh path string that copied the text of all its ancestors, so a deep
    input with long member names cost its children times the length of the path above them. Measured:
    `trace_record._canonicalizable_value` at 8608cb0f, 64301 bytes of input to 120 MB of traced memory
    (1872 times, a raw MemoryError under a 600 MiB limit before any signature was checked);
    `_plain_value.plain_json`, `subject_binding.nested_closure_violations` and `nested_type_violations` at
    e29a2683, 73190 bytes to about 100 MB each (1373 to 1376 times), against 3 to 5 times for a flat input
    of the same size. A walk now gives each child a link, a pair (parent link, step) with None at the
    root, and the text is built only here, when a message needs it, from ``start`` down and no further
    than the limit. ``join(text, step)`` appends one step in the walk's own notation; a member name longer
    than the limit is cut before it is joined."""
    steps = []
    while chain is not None:
        chain, step = chain
        steps.append(step)
    text, cut = start, False
    for step in reversed(steps):
        if len(text) > _PATH_TEXT_LIMIT:
            cut = True
            break
        if type(step) is str and len(step) > _PATH_TEXT_LIMIT:
            cut, step = True, step[:_PATH_TEXT_LIMIT]
        text = join(text, step)
    if cut or len(text) > _PATH_TEXT_LIMIT:
        text = text[:_PATH_TEXT_LIMIT] + "…"
    return text


@_ein_stand
def int_magnitude_ok(value, budget: "VerificationBudget | None" = None) -> bool:
    """Non-raising magnitude check for ONE untrusted integer — the shared entry guard.

    Deliberately non-raising and deliberately tolerant of a non-int: the callers are surfaces with
    different contracts. ``verify_inclusion`` returns ``bool`` and never raises; ``verify_sample_opening``
    returns a verdict dict; ``bundle._require_int`` raises a typed ``BundleFormatError``. A shared guard
    that RAISED would force the first two to catch it back — and a guard whose result has to be undone at
    two of three call sites is a guard nobody will call at the fourth.

    A non-integer passes here (``True``): type-checking is the caller's job and each does it its own way.
    This function answers exactly one question, and answering only it is why it can be shared.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        return True
    return value.bit_length() <= (budget or DEFAULT_BUDGET).int_bits


class BudgetExceeded(ProofBundleError):
    """A ``verify_*`` input exceeded its :class:`VerificationBudget`. Fail-closed: a ``ProofBundleError``
    subclass, so every existing ``except (ProofBundleError, ...)`` call site (CLI commands, test fuzz
    sweeps) already treats it exactly like any other malformed/over-limit input — never silently
    truncated, never silently continued."""

    def __init__(self, dimension: str, got: int, limit: int):
        self.dimension = dimension
        self.got = got
        self.limit = limit
        super().__init__(
            f"verification budget exceeded: {dimension} = {got} > limit {limit} (DoS guard, Finding 15b)")


@dataclass(frozen=True)
class VerificationBudget:
    """Generous ceilings, comfortably above legitimate use, fail-closed above them (Finding 15b). Every
    field is a COUNT/LENGTH ceiling on UNTRUSTED input, never a behavioural knob.

    * ``input_bytes``       — raw bytes of one DSSE payload / bundle / token before parsing.
    * ``json_nodes``        — combined dict-key + list-item count across one parsed JSON document
                               (a coarse proxy for "how much did the parser have to walk", independent of
                               ``json.loads``'s own C-recursion depth limit, which ``_strict_json`` already
                               maps to a clean error).
    * ``json_depth``        — maximum nesting depth of one parsed JSON document, enforced EXPLICITLY by
                               ``_strict_json`` so the bounded-depth guarantee holds interpreter-independently
                               (CPython <=3.11 raises ``RecursionError`` on deep nesting, but 3.12+ accepts
                               far deeper input without raising — relying on the exception alone left the
                               guarantee version-dependent, PB-2026-0718-11b). Sized comfortably above any
                               legitimate document (repo max observed depth = 9) yet far below CPython's own
                               ~1000-frame recursion limit, so downstream recursive walks (JCS
                               canonicalization) stay safe too.
    * ``string_len``        — length of a single JSON string value.
    * ``signatures``        — DSSE / threshold-signature entries on one envelope. Sized to admit a
                               legitimate TWO-STAGE ROTATION envelope (``trust_pack``'s rotation reuses ONE
                               ``signatures`` list for BOTH the new-root threshold AND the old-root vouch, so
                               a consortium at the ``witnesses`` ceiling per role needs up to ~2x that) while
                               still refusing an attacker-scaled million-entry list (a few-hundred Ed25519
                               verifies is microseconds; the DoS regime is orders of magnitude above).
    * ``merkle_path``       — RFC 6962 inclusion-proof steps (mirrors ``anchors_chia._MAX_LAYERS``, kept as
                               the SAME bar so the two never silently drift apart).
    * ``disclosures``       — SD-JWT disclosures (mirrors ``sdjwt._MAX_DISCLOSURES`` — same bar,
                               PB-2026-0715-15a).
    * ``renewal_ats_chain`` — total ArchiveTimeStamp count across a whole renewal sequence (all chains).
    * ``witnesses``         — named-key-material entries in a threshold/quorum construct: a Trust Pack's
                               ``keys`` map, or one role's ``keyIds`` list (mirrors the quorum-signer
                               concept ``checkpoint.py``'s ``witness_quorum`` already names).
    * ``int_bits``          — MAGNITUDE of a single untrusted integer (bit length), not a count. This is
                               the one dimension that bounds CPU rather than memory: a tree size or leaf
                               index arrives as a tiny JSON token (``2**1000000`` is seven characters of
                               source) and then drives an ``O(bit_length)`` shift loop. Every structural
                               budget above passes it — ``input_bytes``, ``json_nodes`` and ``string_len``
                               all see a scalar, and a scalar is small.

                               Found by the pre-tag deep gate on 2026-08-25 (L2-BDOS-HUGEINT, P2):
                               ``bundle._require_int`` has carried an 8192-bit ceiling since the earlier
                               L2-BDOS-01 fix, but the three EXPORTED surfaces that take their integers as
                               ARGUMENTS rather than from a dict — ``verify_inclusion``,
                               ``verify_consistency``, ``verify_sample_opening`` — never got it. Measured:
                               ``verify_inclusion(2**300000, …)`` ran 3.3 s and returned the correct
                               ``False``; at ``2**1000000`` that scales to roughly 34 s, against
                               ``verify_bundle``'s ~0.015 s on the identical magnitude. Correct verdict,
                               unbounded cost — which is precisely what a DoS looks like.

                               8192 bits is astronomically generous: a real tree size is below ``2**64``.
    * ``data_digests``      — data objects covered by ONE renewal sequence (``renewal.verify_sequence``'s
                               ``data_digests`` argument). Found by Review Runde 2 (deep gate 6.0.0,
                               L2-600-01 follow-up, B1): ``renewal_ats_chain`` bounds the chain-start COUNT,
                               but every chain-start's covering digest re-appends the FULL (sorted, joined)
                               data-digest tail (``_PraefixDeckung.deckung``) — unavoidable without changing
                               the signed wire format (the data tail sits at a fixed position AFTER a
                               VARYING prefix, so a standard incremental hash cannot skip re-processing it
                               per chain-start; see ``_PraefixDeckung``'s own docstring). An unbounded
                               ``data_digests`` therefore multiplies an ALREADY-bounded axis right back into
                               an unbounded one: measured on this tree 2026-09-05 (Farmer, 24 cores, Python
                               3.10.12, ``resource.getrusage``), 10,000 chain-starts (the ``renewal_ats_chain``
                               limit) times 50,000 data digests cost 16.2s CPU, while the SAME 10,000
                               chain-starts against a single data digest cost 0.04s. 2,000 is comfortably
                               above any legitimate RFC-4998 archival batch this repo's examples use, and
                               keeps the worst COMBINED case (``renewal_ats_chain`` x ``data_digests``, both
                               at their limit) at ~0.63s CPU — under the per-dimension ceiling with margin,
                               see ``tests/test_budget_kostenkurve.py``.
                               WOHER DIE ZAHL 2.000 KOMMT (Owner-Auflage 2026-09-05, nachgereicht). Die
                               erste Fassung begruendete sie mit "comfortably above any legitimate
                               RFC-4998 archival batch this repo's examples use" — und das war unbelegt.
                               Gemessen am 2026-09-05 ueber den ganzen Baum: 165 Aufrufstellen von
                               ``build_initial_sequence``/``renew_hashtree``/``verify_sequence`` in 15
                               Dateien, und KEINE EINZIGE uebergibt mehr als eine Handvoll Digests (null
                               Stellen mit ``range(...)`` oder einer Comprehension). Die Nutzung liefert
                               also gar keine Untergrenze — sie belegt nur, dass jede denkbare Schranke
                               nichts Bestehendes bricht. Das ist eine Unbedenklichkeitsbescheinigung,
                               keine Ableitung, und es waere unehrlich, sie als eine auszugeben.

                               Die Ableitung kommt von der anderen Seite, aus den KOSTEN. Gemessen bei
                               vollen ATS (10.000) und EINEM Kettenanfangs-Algorithmus, Maximum aus drei
                               Laeufen (Farmer, 24 Kerne, CPython 3.10.12, Lastmittel 70 — pessimistisch):
                               D=1 -> 0,087 s · D=100 -> 0,129 s · D=500 -> 0,266 s · D=1.000 -> 0,443 s ·
                               D=2.000 -> 0,773 s · D=4.000 -> 1,468 s. Der Verlauf ist ab D~100 linear
                               (rund 0,00036 s je Digest); die Zwei-Achsen-Latte des Kostenkurven-Tests
                               liegt bei 2,0 s, sie waere also erst bei D~5.600 gerissen.

                               2.000 sitzt damit bewusst zwischen beidem: gut zwei Groessenordnungen ueber
                               allem, was dieses Repo tatsaechlich tut, und mit rund 2,5-facher Reserve
                               unter der Kostenlatte — Reserve, weil eine Schranke auf einer ruhigen
                               Maschine gesetzt und auf einer belasteten gehalten werden muss.
    * ``renewal_work``      — das PRODUKT ``ATS x Datendigests x Kettenanfangs-Algorithmen`` fuer EINEN
                               ``verify_sequence``-Aufruf. Die DRITTE Achse und die Klassen-Antwort auf
                               den Fehlermodus, den dieses Modul schon zweimal getragen hat.

                               WARUM DIE ACHSEN ALLEIN NICHT REICHEN. ``renewal_ats_chain`` feuerte bei
                               10.000 korrekt und begrenzte nichts, weil der Durchlauf dahinter
                               quadratisch war (L2-600-01). ``data_digests`` schloss die zweite Achse
                               (Review Runde 2, B1) — und liess die dritte offen: ``_PraefixDeckung``
                               haelt je DISTINKTEM Kettenanfangs-Algorithmus einen eigenen laufenden
                               Hash-Zustand, und ``aufnehmen()`` fuettert JEDES ATS-Token in JEDEN
                               dieser Zustaende. Die Kosten wachsen also LINEAR in der Zahl der
                               Algorithmen, und keine Schranke sah sie an.

                               GEMESSEN am 2026-09-05 auf dem Farmer (24 Kerne, CPython 3.10.12,
                               Lastmittel 51 — also pessimistisch), 10.000 ATS x 2.000 Datendigests,
                               Maximum aus 3 Laeufen: A=1 -> 0,813 s · A=2 -> 1,577 s · A=3 -> 1,944 s ·
                               A=5 (alle aktuellen Registry-Algorithmen) -> 3,621 s. Die Latte des
                               Kostenkurven-Tests ist ``achsen * GRENZE_S``, bei drei Achsen also 3,0 s
                               — der A=5-Fall reisst sie. Die Achsen einzeln melden dabei nichts:
                               10.000 <= 10.000 und 2.000 <= 2.000.

                               40.000.000 laesst 10.000 x 2.000 x 2 zu (gemessen 1,577 s, mit Reserve
                               unter der Drei-Achsen-Latte auf einer ruhigeren Maschine) und weist die
                               Kombination aller Maxima ab. Legitime Nutzung liegt Groessenordnungen
                               darunter: der groesste Datendigest-Satz im ganzen Repo ist EINER.

    WAS DIESE SCHRANKEN SIND UND WAS SIE NICHT SIND — und diese Unterscheidung ist keine Feinheit,
    sondern die Auflage A2 aus Nachtrag 3, weil eine falsche Lesart hier einen Verifier zu einer
    Formatautoritaet macht, die er nicht ist.

    ``data_digests = 2000`` ist eine RESSOURCEN- UND KOMPATIBILITAETSGRENZE DIESES VERIFIERS. Sie
    sagt: mehr als 2.000 Datendigests in einem ATS lehnt DIESE Implementierung ab, weil die Arbeit
    dahinter linear waechst und die Kostenlatte sonst reisst. Sie sagt AUSDRUECKLICH NICHT, dass ein
    ATS mit mehr Datendigests gegen RFC 4998 verstiesse. Das Format kennt diese Grenze nicht; eine
    Evidence Record mit 5.000 Datendigests ist ein gueltiger Evidence Record, den dieses Werkzeug
    nicht verarbeitet.

    WARUM DAS HIER STEHT UND NICHT NUR IM BERICHT: eine frueherer Fassung dieser Herleitung behauptete,
    2.000 liege "ueber jeder legitimen RFC-4998-Nutzung". Das war eine Aussage ueber die NORM, gestuetzt
    auf eine Stichprobe aus einem einzigen Repository — und der Diff hat sie zu Recht zurueckgenommen.
    Was gemessen ist, ist die Nutzung HIER (165 Aufrufstellen in 15 Dateien, keine mit mehr als einer
    Handvoll Digests) und die Kosten DORT (D=1 -> 0,087 s … D=4.000 -> 1,468 s). Aus beidem folgt eine
    Politik dieses Werkzeugs, keine Eigenschaft des Formats.

    FUER EINEN NUTZER heisst das: wer diese Grenze reisst, hat nicht notwendig ein kaputtes ATS,
    sondern eines, das ausserhalb der Auslegung dieses Verifiers liegt. Die Ablehnung nennt deshalb
    die Dimension und ihren Wert, damit erkennbar bleibt, WELCHE Politik gegriffen hat. Dasselbe gilt
    fuer ``renewal_ats_chain``, ``witnesses`` und ``renewal_work``.
    """

    input_bytes: int = 8 * 1024 * 1024
    json_nodes: int = 200_000
    json_depth: int = 64
    string_len: int = 1_000_000
    signatures: int = 512
    merkle_path: int = 256
    disclosures: int = 256
    renewal_ats_chain: int = 10_000
    witnesses: int = 256
    int_bits: int = 8192
    data_digests: int = 2_000
    renewal_work: int = 40_000_000

    def within(self, dimension: str, value: int) -> bool:
        """Non-raising: True iff ``value`` is within the named dimension's limit. Prefer this in a
        ``validate_*``-style function that REPORTS a list of errors rather than raising (mirrors the rest
        of this repo's fail-closed-but-never-crash validators)."""
        return value <= getattr(self, dimension)

    def check(self, dimension: str, value: int) -> None:
        """Raising counterpart of :meth:`within`: raises :class:`BudgetExceeded` when ``value`` exceeds the
        named dimension's limit. Prefer this at a ``verify_*`` entry point that already raises
        ``ProofBundleError`` subclasses for other malformed-input classes (decision/outcome/trust_pack/
        verification_summary/run_ledger all do, for a duplicate JSON key or a non-JSON payload)."""
        if not self.within(dimension, value):
            raise BudgetExceeded(dimension, value, getattr(self, dimension))


DEFAULT_BUDGET = VerificationBudget()
