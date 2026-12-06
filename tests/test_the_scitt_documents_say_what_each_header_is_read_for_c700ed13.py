"""The documents of `scitt match` say what the unprotected header is read for, the rules of the two headers stand in the order
the code asks them, and a refused header keeps its reason before the length of the signature is looked at.

Thirteenth delta reading of deep gate E for 7.0.0:
- C700ED13-L2-01 (P2; three of three jurors: it holds 7.0.0 up). The module docstring of `proofbundle.scitt_statement_id`
  said the unprotected header "is read for these three rules alone"; `match_statement` also hands it to the header values
  of `scitt_ccf`, and docs/SCITT_STATEMENT_MATCH.md sends a reader to that docstring.
- L6E13-04. The signature row, the section Signature and the docstring named the rules of the two headers in another order
  than `_header_refusal` asks them, so a candidate that breaks two of them got the reason of the other one. (The same
  reading, C700ED13-L2-02, was refuted in another round: there "in that order" was read as ordering the four steps alone.
  Both readings now hold.)
- C700ED13-L2-03. The row puts the reason of a refused header before the check of a 64-byte signature, and no case measured
  that order, so a mutant that asks the length first stayed green over the six test files of `scitt match`.

THE CLASS, stated as the violated assumption: *a document that describes what the code reads stays true when the code reads
more, or in another order.* The guards read the facts from the code: which steps of the expression that decides `refused` take
the unprotected header, and the order of the reasons in `_header_refusal`. A step added or reordered there fails here until
every document says so. A sentence that says what the header is NOT read for ("is not read for it", of the algorithm) is no
statement of what it is read for and is not held to the steps.
"""
from __future__ import annotations

import ast
import inspect
import re
from pathlib import Path

from proofbundle import scitt_statement_id
from proofbundle._cbor_prescan import encode_head
from proofbundle.scitt_statement_id import match_statement

REPO = Path(__file__).resolve().parents[1]

#: The words a sentence names each step by that takes the unprotected header.
WORTE = {"_header_refusal": ("three rules", "two headers"), "_value_refusal": ("header values",)}

#: The rules of `_header_refusal`: the words of its reason, and the words each document names the rule by.
REGELN = (
    ("which is not a label", {"row": "a key that is no label", "section": "every key of both headers is a label",
                              "docstring": "every key of the protected and of the unprotected header is a label"}),
    ("carries crit (label 2), which RFC 9052", {"row": "crit in the unprotected header",
                                                "section": "crit stands in the protected header alone",
                                                "docstring": "crit stands in the protected header alone"}),
    ("stands in both headers", {"row": "a label in both headers", "section": "no label stands in both headers",
                                "docstring": "no label stands in both"}),
)


def _norm(text: str) -> str:
    return " ".join(text.split())


def _schritte_mit_unprotected() -> list:
    """The refusal functions of `match_statement` that are handed the unprotected header, read from its source."""
    baum = ast.parse(inspect.getsource(scitt_statement_id.match_statement).lstrip())
    for knoten in ast.walk(baum):
        if isinstance(knoten, ast.Assign) and any(isinstance(z, ast.Name) and z.id == "refused" for z in knoten.targets):
            return [k.func.id for k in ast.walk(knoten.value) if isinstance(k, ast.Call) and isinstance(k.func, ast.Name)
                    and any(isinstance(a, ast.Name) and a.id == "unprotected" for a in k.args)]
    raise AssertionError("match_statement assigns no refused")


def _dokumente() -> dict:
    return {"docstring": _norm(scitt_statement_id.__doc__ or ""),
            "docs/SCITT_STATEMENT_MATCH.md": _norm((REPO / "docs" / "SCITT_STATEMENT_MATCH.md").read_text(encoding="utf-8"))}


def test_RED_every_sentence_on_what_the_unprotected_header_is_read_for_names_each_step_that_reads_it():
    schritte = _schritte_mit_unprotected()
    assert sorted(schritte) == sorted(WORTE), schritte
    gelesen = 0
    for name, text in _dokumente().items():
        for satz in re.split(r"(?<=\.)\s+(?=[A-Z(])", text):
            m = re.search(r"(?<!not )\bread for\b", satz) if "unprotected header" in satz else None
            if m is None:
                continue
            gelesen += 1
            rest = satz[m.start():]
            assert not re.match(r"read for [^.;]*\balone\b", rest), (name, satz)
            for schritt in schritte:
                assert any(w in rest for w in WORTE[schritt]), (name, schritt, satz)
    assert gelesen >= 2, gelesen


def test_RED_the_rules_of_the_two_headers_stand_in_the_order_the_code_asks_them():
    quelle = inspect.getsource(scitt_statement_id._header_refusal)
    code = [quelle.index(grund) for grund, _ in REGELN]
    assert code == sorted(code), "the reasons of _header_refusal are read in the order the table lists them"
    docs = (REPO / "docs" / "SCITT_STATEMENT_MATCH.md").read_text(encoding="utf-8")
    row = next(z for z in docs.splitlines() if z.startswith("| `signature` |"))
    texte = {"row": row, "section": _norm(docs), "docstring": _norm(scitt_statement_id.__doc__ or "")}
    for wo, text in texte.items():
        stellen = [text.find(worte[wo]) for _grund, worte in REGELN]
        assert all(s >= 0 for s in stellen), (wo, stellen)
        assert stellen == sorted(stellen), (wo, "names the rules of the two headers in another order than the code asks them")


def _cbor(x):
    if isinstance(x, int):
        return encode_head(0, x) if x >= 0 else encode_head(1, -1 - x)
    if isinstance(x, bytes):
        return encode_head(2, len(x)) + x
    if isinstance(x, str):
        b = x.encode()
        return encode_head(3, len(b)) + b
    if isinstance(x, list):
        return encode_head(4, len(x)) + b"".join(_cbor(i) for i in x)
    return encode_head(5, len(x)) + b"".join(_cbor(k) + _cbor(v) for k, v in x.items())


REFERENZ = _cbor([-16, "ToBeSigned", bytes(32)])
#: RFC 8032, section 7.1, test 1: a public key, so the check of a key does not refuse it.
SCHLUESSEL = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")


def _ergebnis(alg: int, laenge: int) -> dict:
    kandidat = encode_head(6, 18) + _cbor([_cbor({1: alg}), {}, b"payload", bytes(laenge)])
    return match_statement(REFERENZ, kandidat, scheme="ToBeSigned", alg=-16, external_aad=b"", public_key=SCHLUESSEL)


def test_RED_a_refused_header_keeps_its_reason_before_the_length_of_the_signature():
    """C700ED13-L2-03: alg -7 with a signature of 63 bytes gives `signature` false with the reason of the algorithm, as the row
    orders them; a mutant that asks the length first loses that reason."""
    r = _ergebnis(-7, 63)
    assert r["signature"] is False
    assert any("names alg -7, not Ed25519" in g for g in r["reasons"]), r["reasons"]


def test_control_the_length_alone_gives_false_without_a_reason_of_the_header():
    r = _ergebnis(-19, 63)
    assert r["signature"] is False
    assert not any("so no signature is checked" in g or "checks no signature" in g for g in r["reasons"]), r["reasons"]
    r64 = _ergebnis(-7, 64)
    assert r64["signature"] is False and any("names alg -7, not Ed25519" in g for g in r64["reasons"]), r64["reasons"]
