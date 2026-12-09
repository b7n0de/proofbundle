"""The signature row of docs/SCITT_STATEMENT_MATCH.md names every refusal `match_statement` applies, in its order.

Twelfth delta reading of deep gate E for 7.0.0, finding C700ED12-L2-01 (P2; three of three jurors: it holds 7.0.0 up). The row
said `signature` is decided in this order and named the algorithm of the protected header, the length of the signature and
the ToBeSigned, then "otherwise the library's result"; and the section Signature said the unprotected header is not read.
`match_statement` refuses before the Ed25519 check also for crit, for the rules of the two headers and for the header
values of `scitt_ccf`, so four header forms that passed every step the row named reported `signature` false.

THE CLASS: a list of steps in a document that reads as complete and is short by the steps a later fix added in the code.
The guard reads the steps from the code, the names of the refusal functions in the expression `match_statement` assigns to
`refused`, so a step added there fails here until the row names it. The behaviour of each step is held by
tests/test_scitt_match_reads_both_headers_c700e.py and tests/test_scitt_match_reads_the_algorithm_of_the_protected_header.py.
"""
from __future__ import annotations

import ast
import inspect
from pathlib import Path

from proofbundle import scitt_statement_id

REPO = Path(__file__).resolve().parents[1]

#: Each refusal of `match_statement`, by its function, with the words the signature row names it by.
STEPS = {
    "_alg_refusal": "names no algorithm or one that is not Ed25519",
    "_crit_refusal": "carries crit (label 2) that is not a non-empty array of labels this reader processes",
    "_header_refusal": "the two headers break a rule of RFC 9052",
    "_value_refusal": "a header value is one the statement rules of `scitt_ccf` refuse",
}


def _refusal_chain() -> list:
    """The refusal functions in the order `match_statement` asks them, read from its source."""
    baum = ast.parse(inspect.getsource(scitt_statement_id.match_statement).lstrip())
    for knoten in ast.walk(baum):
        if isinstance(knoten, ast.Assign) and any(isinstance(z, ast.Name) and z.id == "refused" for z in knoten.targets):
            return [k.func.id for k in ast.walk(knoten.value) if isinstance(k, ast.Call) and isinstance(k.func, ast.Name)]
    raise AssertionError("match_statement assigns no refused")


def _row() -> str:
    text = (REPO / "docs" / "SCITT_STATEMENT_MATCH.md").read_text(encoding="utf-8")
    return next(z for z in text.splitlines() if z.startswith("| `signature` |"))


def test_RED_the_row_names_every_refusal_of_match_statement_in_its_order():
    kette = _refusal_chain()
    assert kette and set(kette) == set(STEPS), kette
    row = _row()
    stellen = [row.find(STEPS[name]) for name in kette]
    assert all(s >= 0 for s in stellen), [n for n, s in zip(kette, stellen) if s < 0]
    assert stellen == sorted(stellen), "the row names the steps in the order match_statement asks them"
    assert "otherwise the library's result" not in row


def test_RED_the_section_says_the_unprotected_header_is_read_for_the_two_steps():
    text = " ".join((REPO / "docs" / "SCITT_STATEMENT_MATCH.md").read_text(encoding="utf-8").split())
    assert "The unprotected header is not authenticated and is not read for this." not in text
    assert "it is read for the rules of the two headers and of the header values below" in text


def test_control_the_row_of_c7c726ca_is_short_by_three_steps():
    alt = ("| `signature` | Ed25519 over the ToBeSigned under `--pub`, as proofbundle checks it, decided in this order once "
           "the candidate passes the read check: `null` without `--pub`; `false` when the protected header names no "
           "algorithm or one that is not Ed25519, with or without a ToBeSigned (see Signature below); `false` for a "
           "signature that is not 64 bytes, with or without a ToBeSigned; `null` for a 64-byte signature when there is no "
           "ToBeSigned; otherwise the library's result |")
    fehlt = [name for name in _refusal_chain() if STEPS[name] not in alt]
    assert fehlt == ["_crit_refusal", "_header_refusal", "_value_refusal"], fehlt
