"""Duplicate-key-rejecting JSON parsing — the one strict parser for every verify path (WP-C1).

``json.loads`` silently keeps the LAST occurrence of a duplicated key (last-wins). On a verify
path that is a classic parser differential (Bishop Fox 2021; the exact bug class behind several
JWT/JOSE CVEs): two implementations parsing the same bytes can disagree about which ``root_b64``
or ``sig_b64`` they verified, so "cross-verifier consensus" silently stops meaning one thing.
RFC 8785 (JCS) forbids duplicate keys outright, and the DSSE statement paths already reject them
INDIRECTLY (a duplicated payload cannot be byte-equal to its own canonical re-serialization) —
but the native bundle path accepted them silently, and an explicit reject with a clear message
beats an incidental byte-mismatch everywhere.

Converted paths: the native bundle (``load_bundle``, the HF ``pb1.`` token), the DSSE statement
verifiers (eval-result / test-result / SVR / decision), the trust-policy loader, the per-sample
disclosure record, the chia-datalayer and markovian anchor envelopes, the status-list token, the
enclave EAT, and every ``json.load`` in the CLI. Emit-side inputs (a claim/predicate file the
caller authored) use it too — a duplicate key in something about to be signed is at best an
authoring bug, at worst an attempted differential.

Resolved 2026-07-12 (F12, release-audit): the SD-JWT/KB-JWT payload sites in ``sdjwt.py`` /
``kbjwt.py``, ``bundle._issuer_requires_holder_binding``, ``sdjwt_issue._jwt_payload`` and
``evalclaim.sd_jwt_hidden_count`` now parse with ``loads_strict`` too, each routed fail-closed —
a duplicate ``cnf`` is rejected, and ``_issuer_requires_holder_binding`` returns True on a duplicate
(binding REQUIRED), never the inverted "no holder binding required". Keys that differ only by Unicode normalization
(NFC/NFD) or a BOM are DISTINCT JSON keys by spec and stay distinct here — normalization games are
a downstream concern of the field validators, not of the parser.

Stdlib-only (``object_pairs_hook``), so the base install keeps rejecting duplicates without any
extra. The hook fires for every nested object (including objects inside arrays), so duplicates are
rejected at ANY depth.

Only JSON (DELTA-LOADS-STRICT-NUR-JSON-ZAHLEN-01, 2026-10-22): Python's ``json`` also reads ``NaN``,
``Infinity`` and ``-Infinity``, a number that overflows to an infinite double (``1e400``), and bytes with
a UTF-8 byte order mark or in UTF-16 or UTF-32. None of these is JSON under RFC 8259 and I-JSON (RFC 7493),
none has a form under RFC 8785, and the second verifier of this repository refuses each. ``loads_strict``
refuses them too, with the error of a duplicate key, so every caller handles them as it handles a duplicate.
An integer literal outside +-(2**53 - 1) is refused the same way (owner choice A, 2026-10-22), with the bound
and the literal rule of the Rust verifier (``tools/pb_verify_rs/src/main.rs``, owner order OA-2f7da83522):
before, it was read here and refused only where RFC 8785 canonicalized it.
"""
from __future__ import annotations

import json
import math
import re
from typing import Any, Union

from .errors import BundleFormatError

__all__ = ["loads_strict", "loads_reject_duplicate_keys", "enforce_structural_budget", "enforce_budget_only"]

#: Ein einsames Surrogat (U+D800..U+DFFF ohne Partner). RFC 7493 (I-JSON) §2.1: ein Dokument DARF es
#: nicht enthalten; RFC 8785 kann es nicht kanonisieren; serde_json weist es beim Parsen ab. Python
#: `json` nimmt es an — und damit verifizierte ein DSSE-Umschlag mit `keyid = "\\ud800"` in Python
#: (`verify_envelope -> True`), waehrend der Rust-Zweitverifizierer exit 2 meldete: dieselbe Datei,
#: zwei Urteile (Gegenlesung un_turbov1 zu Lauf 13, 11.09.2026, Stelle 6; P1 der L1-Klasse). Ein
#: gueltiges Paar dekodiert `json` zu EINEM Nicht-Surrogat-Codepoint, also ist jedes Surrogat, das
#: nach dem Parsen noch in einem str steht, einsam.
_EINSAMES_SURROGAT = re.compile("[\ud800-\udfff]")


def _reject_duplicate_keys(pairs: list) -> dict:
    obj: dict = {}
    for key, value in pairs:
        if key in obj:
            raise BundleFormatError(
                f"duplicate JSON key {key!r} — rejected fail-closed (a duplicated key parses "
                "differently across JSON implementations; parser-differential guard, WP-C1)")
        obj[key] = value
    return obj


def _no_json_constant(name: str):
    """``parse_constant`` hook: ``NaN``, ``Infinity`` and ``-Infinity`` are no JSON numbers (RFC 8259 section 6)."""
    raise BundleFormatError(f"{name} is not a JSON number (RFC 8259 section 6; RFC 8785 has no form for it) — "
                            "rejected fail-closed so both verifiers agree")


def _finite_number(text: str) -> float:
    """``parse_float`` hook: a JSON number with a fraction or an exponent, read as ``json`` reads it, and refused when
    it has no finite IEEE 754 double (``1e400`` overflows to infinity; RFC 7493 section 2.2)."""
    value = float(text)
    if not math.isfinite(value):
        raise BundleFormatError(f"the JSON number {text[:40]!r} has no finite IEEE 754 double (RFC 7493 section "
                                "2.2) — rejected fail-closed so both verifiers agree")
    return value


#: The I-JSON range of an integer (RFC 7493 section 2.2), inclusive at both ends, as the Rust verifier holds it
#: (``IJSON_INT_MAX``, ``IJSON_INT_MIN``) and as ``rfc8785`` holds it (``_INT_MAX``, ``_INT_MIN``).
_IJSON_INT_MAX = 2**53 - 1


def _ijson_int(text: str) -> int:
    """``parse_int`` hook: ``json`` hands it every number literal without a fraction or an exponent, which is the
    integer literal of the Rust verifier (a token without ``.``, ``e`` or ``E``). One outside +-(2**53 - 1) is
    refused; a float literal such as ``1e21`` or ``9007199254740992.0`` never reaches this hook and stays read, as
    RFC 8785 appendix B needs it. The digits are counted before the conversion, so a long literal costs no int."""
    ziffern = len(text) - text.startswith("-")
    value = int(text) if ziffern <= 16 else None
    if value is None or not -_IJSON_INT_MAX <= value <= _IJSON_INT_MAX:
        gezeigt = text if len(text) <= 40 else f"{text[:24]}... ({ziffern} digits)"
        raise BundleFormatError(f"the JSON integer literal {gezeigt} is outside the I-JSON range +-(2**53 - 1) "
                                "(RFC 7493 section 2.2) — rejected fail-closed so both verifiers agree")
    return value


def _utf8_bytes_only(head: bytes) -> None:
    """JSON bytes are UTF-8 without a byte order mark (RFC 8259 section 8.1, RFC 7493 section 2.1). ``json`` reads
    bytes in UTF-16 and UTF-32 too, recognized by a byte order mark or by NUL among the first four bytes, and drops a
    UTF-8 byte order mark; both are refused here from the first four bytes (no JSON text holds a raw NUL)."""
    if head[:3] == b"\xef\xbb\xbf":
        raise BundleFormatError("a UTF-8 byte order mark precedes the JSON bytes (RFC 8259 section 8.1) — rejected "
                                "fail-closed so both verifiers agree")
    if head[:2] in (b"\xff\xfe", b"\xfe\xff") or b"\x00" in head:
        raise BundleFormatError("the JSON bytes are UTF-16 or UTF-32, not UTF-8 (RFC 8259 section 8.1, RFC 7493 "
                                "section 2.1) — rejected fail-closed so both verifiers agree")


def _enforce_structural_budget(obj: Any, json_nodes: int, json_depth: int, string_len: int,
                               int_bits: int | None = None, *, einsame_surrogate_ablehnen: bool = True) -> None:
    """Bounded iterative walk (crypto-review 2026-07-15; depth added PB-2026-0718-11b): refuse a PARSED
    structure that is either too WIDE (combined dict-key + list-item count exceeds ``json_nodes`` — a
    wide-but-small-bytes document that slips under the raw ``input_bytes`` cap) or too DEEP (nesting depth
    exceeds ``json_depth``). The depth bound is enforced HERE, interpreter-independently, rather than relying
    on ``json.loads`` raising ``RecursionError`` — which it does on CPython <=3.11 but NOT on 3.12+ (the C
    scanner accepts far deeper nesting without raising), so the ``RecursionError`` mapping alone left the
    bounded-depth guarantee version-dependent. Depth-first, so it aborts the moment either ceiling is
    passed and never walks the whole of an over-budget document. Over-width raises
    :class:`proofbundle.budget.BudgetExceeded`; over-depth raises :class:`BundleFormatError` with the SAME
    ``"JSON nesting is too deep"`` message + class as the ``RecursionError`` mapping, so a deep document is
    one stable malformed-input outcome on every interpreter. Both are ``ProofBundleError`` subclasses,
    fail-closed.

    THE WALK READS STORED CONTENTS. The type that decides a branch is the object's own
    (``type(cur)``), not ``__class__``, which an object can set, and every length, item and integer
    width is read through the base type's own method (``dict.items``, ``list.__iter__``,
    ``str.__len__``, ``int.bit_length``, ...), never through one a subclass can override. A parsed
    document holds only the exact types, so nothing changes for it; a caller's own object is bounded
    by what it holds, which is what ``canonical._plain_for_jcs`` copies and a serializer writes.
    Measured at 93b3c6f5 and on main 1e95b197 through ``canonicalize_statement``: a dict subclass
    whose ``items``, ``values`` and ``keys`` returned nothing hid 500 nested lists from the depth
    bound (1036 bytes were written) and 2000 of them raised a raw RecursionError."""
    from .budget import BudgetExceeded  # noqa: PLC0415 - local import avoids an import cycle
    count = 0
    stack = [(obj, 1)]
    while stack:
        cur, depth = stack.pop()
        if depth > json_depth:
            raise BundleFormatError("JSON nesting is too deep")
        typ = type(cur)
        # THE MAGNITUDE DIMENSION AT THE CHOKEPOINT (deep gate 2026-09-05, L2-BDOS-RENDER-NEIGHBOURS-01 /
        # L3-600-01). ``loads_strict`` refuses a >4300-digit literal on the str/file path, so a parsed document
        # never carries an implausible integer — but a DIRECT-DICT caller can hand one over in ANY field
        # (``schema``, ``signature.alg``, ``anchors[].target``), and an enum-typed field was then interpolated
        # into the rejection text and tripped the CVE-2020-10735 int->str cap as a raw ``ValueError``. The
        # ``int_bits`` ceiling used to bound only the three integer-taking ARGUMENTS and ``_require_int``; now
        # it bounds every integer in a parsed structure, exactly where ``json_nodes``/``string_len`` already
        # bound its other axes, so the direct-dict path rejects with the same class as the file path.
        if int_bits is not None and issubclass(typ, int) and not issubclass(typ, bool):
            bits = int.bit_length(cur)
            if bits > int_bits:
                raise BudgetExceeded("int_bits", bits, int_bits)
            continue
        if issubclass(typ, (str, bytes, bytearray, memoryview)):
            # RT-BDOS-01 / RT09-STRINGLEN-INERT: cap a single oversized string VALUE. On the direct-dict
            # path input_bytes is inert (no bytes to measure), so without this a ~13 MB payload_b64 string
            # is processed uncapped (memory-amplification DoS) while the identical content on the str/file
            # path is rejected by input_bytes. This restores rejection parity between both paths.
            #
            # BYTES ZAEHLEN WIE STRINGS (deep gate Lauf 7, Fund L2-600-BYTES-01, P2) — der ungefegte
            # Zwilling des Tupel-Fixes aus Lauf 3. `bytes` ist auf genau diesen Flaechen eine
            # UNTERSTUETZTE Form (`_wire_b64.decode_b64` ist als `str | bytes` typisiert), traegt eine
            # Laenge wie ein String, fiel aber auf keinen Zweig und wurde weder begrenzt noch betreten.
            # Gemessen: 16/64/256/512 MB als bytes liefen 0,099/0,312/1,248/2,509 s bei RSS
            # +5/107/427/671 MB durch, waehrend derselbe Inhalt als str in 0,007/0,033/0,133/0,254 s
            # abgewiesen wurde. Die Achse ist dieselbe, also ist es dieselbe Schranke.
            # The stored length; `memoryview` cannot be subclassed, so its `len` is its own.
            laenge = (str.__len__(cur) if issubclass(typ, str) else bytes.__len__(cur)
                      if issubclass(typ, bytes) else bytearray.__len__(cur)
                      if issubclass(typ, bytearray) else len(cur))
            if laenge > string_len:
                raise BudgetExceeded("string_len", laenge, string_len)
            # The lone surrogate is a question of FORM; `enforce_budget_only` turns it off and keeps every size check
            # (Codex, round one of the fix for Z7B, P1: an early return on a surrogate skipped the size axes).
            if einsame_surrogate_ablehnen and issubclass(typ, str) and _EINSAMES_SURROGAT.search(cur) is not None:
                raise BundleFormatError(
                    "JSON string contains a lone surrogate code point (not I-JSON, RFC 7493 section 2.1; "
                    "not canonicalizable under RFC 8785) — rejected fail-closed so both verifiers agree")
        elif issubclass(typ, dict):
            count += dict.__len__(cur)
            if count > json_nodes:
                raise BudgetExceeded("json_nodes", count, json_nodes)
            for key, value in dict.items(cur):
                # DER SCHLUESSEL LAEUFT DURCH DIESELBE SCHRANKE WIE DER WERT (deep gate Lauf 8,
                # Fund L2-600-KEYS-01). Die zwei Zeilen, die hier vorher standen, zaehlten GENAU
                # ZWEI Typen auf — `str` und `int` — und waren damit derselbe Fehler eine Ebene
                # tiefer als der, den der Schluss-Arm unten gerade geschlossen hat: eine
                # Aufzaehlung statt einer Eigenschaft. Gemessen am Kopf 434e3a3: ein bytes-,
                # bytearray-, tupel- oder frozenset-SCHLUESSEL bekam WEDER eine Schranke NOCH eine
                # Abweisung, waehrend derselbe Inhalt als WERT abgewiesen wurde (3 von 7 Faellen
                # abgewiesen, angesagt 3 von 7).
                #
                # Der Schluessel wird deshalb auf denselben Stapel gelegt statt eigen behandelt.
                # Damit gilt fuer ihn Zeichen fuer Zeichen dieselbe geschlossene Fallunterscheidung
                # wie fuer jeden Wert, und der naechste eingefuehrte Typ ist automatisch mit
                # abgedeckt. MONOTON: ein `str`-Schluessel faellt weiter unter `string_len`, ein
                # `int`-Schluessel weiter unter `int_bits`, ein gewoehnlicher JSON-Schluessel
                # kommt weiter durch. Die Zaehlung bleibt unveraendert, weil `count` bereits oben
                # um `len(cur)` erhoeht wurde und ein Container-Schluessel jetzt seine eigenen
                # Elemente beitraegt — genau wie ein Container-Wert.
                stack.append((key, depth + 1))
                stack.append((value, depth + 1))
        elif issubclass(typ, (list, tuple)):
            # TUPEL ZAEHLEN WIE LISTEN (Deep-Gate 6.0.0, Lauf 3, Nachbar-Fund beim Schliessen der
            # Render-Klasse). Ein JSON-Parser erzeugt nie ein Tupel, also war der Walk auf dem FILE-Pfad
            # vollstaendig — auf dem DIRECT-DICT-Pfad nicht: ein Aufrufer kann ein Tupel uebergeben, und es
            # fiel weder unter `str` noch `dict` noch `list`, wurde also weder gezaehlt noch betreten.
            # Gemessen: `{"a": tuple(range(5_000_000))}` lief ungebremst durch, waehrend die identische Liste
            # mit 300.000 Elementen typisiert abgewiesen wurde — und ein Tupel, das einen implausiblen
            # Integer traegt, erreichte damit die Render-Stelle, die diese Runde gerade schliesst.
            reihe = list if issubclass(typ, list) else tuple
            count += reihe.__len__(cur)
            if count > json_nodes:
                raise BudgetExceeded("json_nodes", count, json_nodes)
            for value in reihe.__iter__(cur):
                stack.append((value, depth + 1))
        elif issubclass(typ, (set, frozenset)):
            # Dieselbe Achse wie Liste und Tupel: eine Elementzahl. Ein JSON-Parser erzeugt keine Menge,
            # ein Aufrufer auf dem Direkt-Dict-Weg kann eine uebergeben.
            menge = set if issubclass(typ, set) else frozenset
            count += menge.__len__(cur)
            if count > json_nodes:
                raise BudgetExceeded("json_nodes", count, json_nodes)
            for value in menge.__iter__(cur):
                stack.append((value, depth + 1))
        elif cur is None or issubclass(typ, (bool, int, float)):
            # JSON-Skalare. Keine Laenge, keine Elementzahl, nichts zu begrenzen. `int` steht hier auch
            # fuer den Fall int_bits=None, in dem der Zweig ganz oben nicht greift.
            continue
        else:
            # DER SCHLUSS-ARM, damit die Klasse nicht mit dem naechsten Typ wieder aufgeht.
            #
            # Bis hierher war der Walk eine AUFZAEHLUNG: str, dict, list, tuple — und alles andere fiel
            # lautlos hindurch. Genau daran ist der Tupel-Fix aus Lauf 3 gescheitert: er nahm das Tupel
            # dazu und liess `bytes`, `bytearray`, `memoryview` und `set` offen. Eine Aufzaehlung ist
            # immer nur so vollstaendig wie der Tag, an dem sie geschrieben wurde.
            #
            # Ab hier ist der Lauf GESCHLOSSEN statt aufgezaehlt: ein Wert, der auf keinen Zweig passt,
            # wird abgewiesen, nicht uebersprungen. Das faengt auch den Typ, den morgen jemand einfuehrt,
            # und es ist die einzige Form, in der diese Zusicherung ueber die Zeit traegt.
            #
            # The name is read through `type`'s own getter (round 8): `type(cur).__name__` runs a
            # metaclass that defines `__name__` as a property, and this walk runs no code of the caller.
            from .canonical import _type_name  # noqa: PLC0415 - local import avoids an import cycle
            raise BundleFormatError(
                f"value of type {_type_name(typ)!r} is not a JSON value — the structural budget "
                "cannot bound it, so it is rejected fail-closed (never silently skipped)")


def enforce_structural_budget(obj: Any, *, budget: Any = None) -> None:
    """Public wrapper (RT-09 / PB-2026-0718-16): enforce the node-count + nesting-depth structural budget
    on an ALREADY-PARSED structure — the DIRECT-DICT verify path, where a caller hands a parsed ``dict``
    straight to ``verify_bundle`` / the anchor verify-pack and bypasses the ``loads_strict`` chokepoint that
    owns the ``input_bytes`` + ``json_nodes`` + ``json_depth`` caps. The 8MiB byte cap is a FILE proxy that is
    inert on this path, so an over-limit inner structure (a proof with too many steps, nesting past
    ``json_depth``) would otherwise be walked unbounded and could surface as a raw ``RecursionError`` instead
    of a fail-closed budget verdict. Raises :class:`proofbundle.budget.BudgetExceeded` (over-width) or
    :class:`BundleFormatError` (over-depth) — both ``ProofBundleError`` subclasses, so existing
    ``except (ProofBundleError, ...)`` sites treat it as fail-closed over-limit input. Since 2026-09-05 the
    walk also refuses any integer (value or dict key) above ``budget.int_bits`` — the magnitude axis that the
    file path bounds via the parser's digit cap and the direct-dict path did not bound at all. ``budget``
    defaults to ``DEFAULT_BUDGET``; pass a tighter one to test the guard."""
    from .budget import DEFAULT_BUDGET  # noqa: PLC0415 - local import avoids an import cycle
    b = budget if budget is not None else DEFAULT_BUDGET
    _enforce_structural_budget(obj, b.json_nodes, b.json_depth, b.string_len, b.int_bits)


#: Digits that `int()` converts under every limit CPython lets a host set (`sys.int_info.str_digits_check_threshold`
#: is 640; a limit is either 0, meaning none, or at least that).
_ZIFFERN_JE_STUECK = 600
#: log2(10) rounded down, so that `int((n - 1) * _LOG2_10_ABGERUNDET) + 1` stays a lower bound of the bit length of an
#: integer of n decimal digits (it is at least 10**(n - 1)) also with the rounding of a float product.
_LOG2_10_ABGERUNDET = 3.3219280948


def _ganzzahl_im_budget(int_bits: Any):
    """``parse_int`` hook of :func:`enforce_budget_only`: an integer literal is judged against ``int_bits`` from its
    digit count before any conversion, so the size axis also holds where the interpreter cannot convert the literal.

    THE HOLE IT CLOSES (found in the fix of Z7B, before the pull request, by delta): `json.loads` raises a plain
    ValueError for a literal of more than `sys.get_int_max_str_digits()` digits (4300 by default), and the first form of
    `enforce_budget_only` read every ValueError as a question of form. Measured on Python 3.10.12 with the default
    budget (int_bits 8192): 4300 nines were refused for int_bits, 4301 and 20000 nines were signed. A literal whose lower
    bound is over the budget is refused here; a shorter one is converted in pieces of `_ZIFFERN_JE_STUECK` digits, which
    every limit allows, and the walk measures its exact bit length as before."""
    from .budget import BudgetExceeded  # noqa: PLC0415 - local import avoids an import cycle

    def lies(text: str) -> int:
        ziffern = len(text) - text.startswith("-")
        if ziffern > _ZIFFERN_JE_STUECK:
            untere = int((ziffern - 1) * _LOG2_10_ABGERUNDET) + 1
            if int_bits is not None and untere > int_bits:
                raise BudgetExceeded("int_bits", untere, int_bits)
            betrag = text.lstrip("-")
            wert = 0
            for i in range(0, len(betrag), _ZIFFERN_JE_STUECK):
                stueck = betrag[i:i + _ZIFFERN_JE_STUECK]
                wert = wert * 10 ** len(stueck) + int(stueck)
            return -wert if text.startswith("-") else wert
        return int(text)

    return lies


def enforce_budget_only(data: Union[str, bytes], *, budget: Any = None) -> None:
    """The budget ``loads_strict`` reads ``data`` under, and nothing else: the check a producer runs before it signs.

    THE CLASS (deep gate 6.6.0 at c71eeb12, lens L6, finding Z7B): a producer that reads its own output before
    signing asks one question, whether its verifier would refuse it for its SIZE. ``dsse.sign_envelope`` asked only
    that since the fix at d8881edc; ``issue_status_list_token`` and ``issue_enclave_attestation`` called
    ``loads_strict`` and so asked every question of the verifier's reader. Measured at c71eeb12: an ``iat`` of
    ``2**53`` is 54 bits, far inside ``int_bits``, and both producers refused it for the I-JSON integer range, a
    question of form that their verifiers answer. One function then held the budget for every such producer.

    SINCE 7.0.0 the two token issuers read their segments with ``loads_strict`` again: a witness of the P2 fixes
    found that ``issue_status_list_token`` signed an ``iat`` of ``2**60`` its verifier refuses (finding L2-B1), and
    7.0.0 holds every producer to the reader of its own verifier. This function stays the check of
    ``dsse.sign_envelope`` and ``sign_trust_pack`` over a ``+json`` body, whose own verifier ``verify_envelope``
    reads no body.

    Judged here, as ``loads_strict`` judges them: ``input_bytes`` over the bytes, ``json_depth`` (also as the
    ``RecursionError`` of the parser), and ``json_nodes``, ``string_len`` and ``int_bits`` over the parsed value;
    ``int_bits`` also from the digit count of an integer literal too long for the interpreter to convert
    (:func:`_ganzzahl_im_budget`).
    Left to the verifier, because none is a question of size: text that is not JSON, ``NaN`` and the infinities, an
    integer outside the I-JSON range, a duplicate key, a byte order mark, a lone surrogate. Everything this raises is
    a budget refusal (``BudgetExceeded`` or the ``"JSON nesting is too deep"`` ``BundleFormatError``)."""
    from .budget import DEFAULT_BUDGET, BudgetExceeded  # noqa: PLC0415 - local import avoids an import cycle
    b = budget if budget is not None else DEFAULT_BUDGET
    groesse = len(data.encode("utf-8", "surrogatepass")) if isinstance(data, str) else len(data)
    if groesse > b.input_bytes:
        raise BudgetExceeded("input_bytes", groesse, b.input_bytes)
    try:
        obj = json.loads(data, parse_int=_ganzzahl_im_budget(b.int_bits))
    except RecursionError as exc:
        raise BundleFormatError("JSON nesting is too deep") from exc
    except ValueError:
        return  # not JSON, or not UTF-8: a question of form
    # EVERY SIZE AXIS ALSO WHERE A STRING HOLDS A LONE SURROGATE (Codex, round one of this fix, P1): the first form
    # returned on a surrogate before the walk, so a `uri` of 1,000,001 characters with one lone surrogate was signed,
    # which the full reader before had refused for `string_len`. The walk now runs with the surrogate check off: the
    # sizes are judged, the surrogate is left to the verifier.
    _enforce_structural_budget(obj, b.json_nodes, b.json_depth, b.string_len, b.int_bits,
                               einsame_surrogate_ablehnen=False)


def loads_strict(text: Union[str, bytes], *, budget: Any = None) -> Any:
    """``json.loads`` that rejects duplicate object keys at any nesting depth, and everything that is no JSON.

    Raises :class:`BundleFormatError` for a duplicate key (fail-closed, clear message), for ``NaN``, ``Infinity``
    and ``-Infinity``, for a number without a finite double (``1e400``), for an integer literal outside
    +-(2**53 - 1), for bytes with a UTF-8 byte order mark or
    in UTF-16 or UTF-32 (text with a leading U+FEFF stays the ``ValueError`` ``json`` raises), for
    pathologically deep nesting (both the CPython ``RecursionError`` on <=3.11 AND the explicit
    ``budget.json_depth`` bound that catches the 3.12+ case where the C scanner accepts deep input without
    raising — one stable ``"JSON nesting is too deep"`` outcome on every interpreter), and maps the
    ``int``/``str`` conversion-limit ``ValueError`` from a JSON integer literal
    with more than ``sys.get_int_max_str_digits()`` digits (CWE-674 / CVE-2020-10735) to it too —
    never a raw traceback — mirroring :func:`proofbundle.bundle.load_bundle` (since 2026-10-22 the
    I-JSON rule refuses such a literal before any conversion; the mapping stays as a backstop). Ordinary JSON syntax
    errors keep raising ``ValueError`` (``json.JSONDecodeError``) so existing ``except (ValueError,
    ...)`` handling at the call sites stays correct.

    DoS backstop (Finding 15b, crypto-review 2026-07-15): this is the ONE parse chokepoint every verify
    path funnels through, so the resource caps live here rather than at each of ~10 call sites. The raw
    ``text`` is refused BEFORE parsing when it exceeds ``budget.input_bytes`` (``json.loads`` cost scales
    with input size, so an unbounded parse of a 50 MB envelope is a real pre-loop DoS the downstream
    signature/list caps cannot reach), and the PARSED structure is refused when its combined dict-key +
    list-item count exceeds ``budget.json_nodes``. Both raise :class:`proofbundle.budget.BudgetExceeded`
    (a ``ProofBundleError`` subclass, so existing ``except (ProofBundleError, ...)`` sites treat it as
    fail-closed malformed/over-limit input). ``budget`` defaults to ``DEFAULT_BUDGET``; pass a tighter one
    to test the guard."""
    from .budget import DEFAULT_BUDGET  # noqa: PLC0415 - local import avoids an import cycle
    b = budget if budget is not None else DEFAULT_BUDGET
    # DIE GRENZE HEISST input_bytes UND MASS ZEICHEN (deep gate Lauf 8, Fund L3-600-BYTESUNIT-01).
    # `len(text)` auf einem `str` zaehlt Codepoints, nicht Bytes. Gemessen am Kopf 434e3a3: ein
    # Dokument aus 8.100.007 Zeichen wird angenommen — als ASCII sind das 8.100.007 Bytes (0,97x
    # der Grenze), mit vierbyteigen Zeichen 31.050.007 Bytes, also das 3,70-fache. Die Schranke
    # gegen den Vor-Parse-DoS war damit je nach Zeichenvorrat bis zu viermal zu weit.
    #
    # Gemessen wird jetzt die EIGENSCHAFT (Bytes), aber ohne jedes Dokument zu kodieren:
    #   * Zeichen > Grenze  -> sicher abweisen, denn Bytes >= Zeichen.
    #   * Zeichen * 4 <= Grenze -> sicher annehmen, denn UTF-8 braucht hoechstens 4 Byte je Zeichen.
    #   * nur das schmale Band dazwischen wird wirklich kodiert.
    # Ein `bytes`-Eingang wird direkt gemessen; dort ist len() bereits die Bytezahl.
    from .budget import BudgetExceeded  # noqa: PLC0415
    if isinstance(text, (bytes, bytearray, memoryview)):
        _n_bytes = len(text)
    elif len(text) > b.input_bytes:
        _n_bytes = len(text)              # untere Schranke reicht zum Abweisen
    elif len(text) * 4 <= b.input_bytes:
        _n_bytes = 0                      # obere Schranke reicht zum Annehmen
    else:
        _n_bytes = len(text.encode("utf-8", "surrogatepass"))
    if _n_bytes > b.input_bytes:
        raise BudgetExceeded("input_bytes", _n_bytes, b.input_bytes)
    if isinstance(text, (bytes, bytearray, memoryview)):
        _utf8_bytes_only(bytes(text[:4]))
    try:
        obj = json.loads(text, object_pairs_hook=_reject_duplicate_keys, parse_constant=_no_json_constant,
                         parse_float=_finite_number, parse_int=_ijson_int)
    except RecursionError as exc:
        # CPython <=3.11 raises here on deep nesting; 3.12+ accepts it and the explicit depth bound in
        # _enforce_structural_budget catches it below. Both map to the SAME BundleFormatError.
        raise BundleFormatError("JSON nesting is too deep") from exc
    except ValueError as exc:
        # The int<->str conversion cap raises a plain ValueError DURING parsing (not a JSONDecodeError),
        # which a pre-auth caller without a broad `except ValueError` would surface as a raw traceback.
        # Map only that specific case; a normal JSONDecodeError keeps raising ValueError as documented.
        if "integer string conversion" in str(exc):
            raise BundleFormatError("JSON integer literal is implausibly long (fail-closed)") from exc
        raise
    _enforce_structural_budget(obj, b.json_nodes, b.json_depth, b.string_len, b.int_bits)
    return obj


def loads_reject_duplicate_keys(text: Union[str, bytes]) -> Any:
    """``json.loads`` that rejects duplicate object keys at any nesting depth, WITHOUT the verify-path
    DoS structural/byte budget.

    Nachtrag 51 (``KRAXO-CLOUD-N51-STRIKTER-JSON-LESER-IN-ADAPTERN-01``, class K6): the PRODUCER-side
    readers of a local results file the caller chose to attest — the eval-tool adapters
    (``adapters/eee``, ``adapters/promptfoo``, ``adapters/lm_eval``, ``adapters/samples``) and the
    conformance-corpus manifest (``verifier_block.measure_vector_set``) — parsed with lax ``json.loads``,
    which keeps the LAST value of a duplicated key (last-wins). A duplicated ``score`` / ``successes`` /
    ``acc,none`` / ``cases`` therefore fed a signable ``passed`` / verifier-block assurance that another
    JSON reader (first-wins or reject) would compute differently; the signature afterwards no longer
    discovers that parser differential. The ONLY cross-reader hazard on these producer paths is exactly
    that duplicate-key ambiguity, so this routes them through the same ``object_pairs_hook`` reject
    (:class:`BundleFormatError`, fail-closed, clear message) that :func:`loads_strict` uses.

    It deliberately does NOT impose the ``loads_strict`` input-byte / node-count / depth / string-length
    budget: that budget is a pre-auth DoS backstop for the VERIFY chokepoint (attacker-controlled envelope
    bytes), not for a file the caller produced from their own eval run and is about to sign. Adding it here
    would be a new narrowing beyond the K6 finding and could false-close a legitimately large eval-result
    file. A dup-free document of ANY size therefore parses here exactly as ``json.loads`` did before — no
    behaviour change for a well-formed file. Ordinary JSON syntax errors keep raising ``ValueError``
    (``json.JSONDecodeError``) so existing ``except (ValueError, ...)`` handling at the call sites stays
    correct."""
    return json.loads(text, object_pairs_hook=_reject_duplicate_keys)
