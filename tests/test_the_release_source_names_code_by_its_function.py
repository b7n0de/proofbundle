"""The release source names code by its function, not by its lines.

Delta reading of deep gate E for 7.0.0, finding L6D-05 (P3), a neighbour of L6-04. The field `warum_diese_datei` of
release_notes/release-source.json said that the last paragraph of `nicht_bewiesen` was read in
src/proofbundle/renewal.py "(lines 876 to 907, 1066 to 1169 and 1397 to 1445)" and bound that to the tree of
`release_commit`. The render commit moved `release_commit` from 54184767 to dbad9a04, which had itself added 72 lines
to renewal.py, and none of the three ranges held there any more. The field is not rendered into the notes.

THE CLASS, stated as the violated assumption: *a line number into a file that changes before the tag stays true when
the source is carried on to the next release commit.* It does not. THE RULE here: the fields the source writes
itself name code in src/ or tools/, and an entry of CHANGELOG.md, without a line number. The entries under
`abschnitte` are copies of CHANGELOG.md, byte for byte, and keep its wording; the record of residual risk has its own
test (tests/test_the_residual_risk_record_names_a_changelog_entry_by_its_title.py).

LIMITS, said here. It reads release-source.json alone. A line number into another file (a release scope, a residual-risk
record, docs/NON_CLAIMS.md) is not read, and neither is one written without a path before it.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SOURCE = REPO / "release_notes" / "release-source.json"

#: A path into src/ or tools/, or CHANGELOG.md, followed within one clause by a line number.
LINE_REF = re.compile(r"(?:\bsrc/|\btools/|\bCHANGELOG\.md)[\w./-]*[^;.]{0,40}?\blines?\s+\d")


def _strings(value, where):
    if isinstance(value, str):
        yield where, value
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from _strings(item, f"{where}[{i}]")
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _strings(item, f"{where}.{key}")


def _problems(source: dict) -> list:
    own = {key: value for key, value in source.items() if key != "abschnitte"}
    return [f"{where}: {m.group(0)!r}" for where, text in _strings(own, "") for m in LINE_REF.finditer(text)]


def _source() -> dict:
    return json.loads(SOURCE.read_text(encoding="utf-8"))


def test_the_fields_of_the_source_name_no_line_of_code_or_of_the_changelog():
    source = _source()
    assert "renew_hashtree" in source["warum_diese_datei"], "the field names the code it was read in by function"
    assert _problems(source) == []


@pytest.mark.parametrize("planted", [
    "read in src/proofbundle/renewal.py (lines 876 to 907, 1066 to 1169 and 1397 to 1445).",
    "`verify_sdjwt_issuer` in tools/pb_verify_rs/src/main.rs line 1106 accepts only EdDSA",
    "(CHANGELOG.md, line 43)",
])
def test_control_the_wording_of_dbad9a04_and_its_kin_is_refused(planted):
    source = _source()
    source["warum_diese_datei"] += " " + planted
    assert _problems(source)


def test_control_a_copied_changelog_entry_keeps_its_own_wording():
    source = _source()
    source["abschnitte"][0]["zeilen"].append("A copied entry that names src/proofbundle/x.py line 3.")
    assert _problems(source) == []
