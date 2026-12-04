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

THE RULE WAS NARROWER THAN ITS CLASS (second delta reading of deep gate E for 7.0.0, cloud lens L3, finding
C700ED2-L3-05). It found "lines N" only within forty characters after the path and with no dot between, so
`src/proofbundle/renewal.py:901`, `tools/pb_verify_rs/src/main.rs:1106`, `src/proofbundle/renewal.py#L901-L960`, a
line named after `renewal.verify_sequence` in the same clause, and "CHANGELOG.md, at its 43rd line" all passed. It now
reads a line number right after the path (`:N`, `#LN`) and, within the clause, "line N", "lines N" and "Nth line";
a dot inside a name (`renewal.verify_sequence`) does not end the clause, a dot before a space does. The cases below
plant every form after every kind of path.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SOURCE = REPO / "release_notes" / "release-source.json"

#: A path into src/ or tools/, or CHANGELOG.md, followed right away (`:N`, `#LN`) or within one clause by a line number
#: ("line N", "lines N", "Nth line"). A dot inside a name does not end the clause; a dot before a space does.
LINE_REF = re.compile(r"(?:\bsrc/|\btools/|\bCHANGELOG\.md)[\w./-]*(?:(?::|#L)\d"
                      r"|(?:[^;.]|\.(?=\S)){0,120}?(?:\blines?\s+\d|\b\d+(?:st|nd|rd|th)\s+lines?\b))")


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


PATHS = ("src/proofbundle/renewal.py", "tools/pb_verify_rs/src/main.rs", "CHANGELOG.md")
FORMS = ("{p}:901", "{p}#L901-L960", "{p}, in `renewal.verify_sequence` at lines 1235 to 1300", "{p}, at its 43rd line,",
         "{p} line 7", "{p} (lines 1 to 9)", "{p}, where `budget.render_safe` and `budget.render_key_list` stand, line 77")


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("path", PATHS)
def test_control_every_form_of_a_line_number_after_every_kind_of_path_is_refused(path, form):
    source = _source()
    source["warum_diese_datei"] += " It was read in " + form.format(p=path) + "."
    assert _problems(source)


@pytest.mark.parametrize("free", [
    "read in src/proofbundle/renewal.py, in `renew_hashtree`, `_check_every_stamp` and `verify_sequence`.",
    "CHANGELOG.md names the entry by its title. Two lines below it stands the next one.",
    "tools/pb_verify_rs/src/main.rs; the issuer rule there takes 3 lines of input.",
])
def test_control_a_path_without_a_line_number_passes(free):
    source = _source()
    source["warum_diese_datei"] += " " + free
    assert _problems(source) == []


def test_control_a_copied_changelog_entry_keeps_its_own_wording():
    source = _source()
    source["abschnitte"][0]["zeilen"].append("A copied entry that names src/proofbundle/x.py line 3.")
    assert _problems(source) == []
