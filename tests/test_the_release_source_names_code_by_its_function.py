"""The release source names code by its function, not by its lines.

Delta reading of deep gate E for 7.0.0, finding L6D-05 (P3), a neighbour of L6-04. The field `warum_diese_datei` of
release_notes/release-source.json said that the last paragraph of `nicht_bewiesen` was read in
src/proofbundle/renewal.py "(lines 876 to 907, 1066 to 1169 and 1397 to 1445)" and bound that to the tree of
`release_commit`. The render commit moved `release_commit` from 54184767 to dbad9a04, which had itself added 72 lines
to renewal.py, and none of the three ranges held there any more. The field is not rendered into the notes.

THE CLASS, stated as the violated assumption: *a line number into a file that changes before the tag stays true when
the source is carried on to the next release commit.* It does not. THE RULE here: the fields the source writes
itself name code and documents by function or title, without a line number. The entries under `abschnitte` are
copies of CHANGELOG.md, byte for byte, and keep its wording; the record of residual risk has its own test
(tests/test_the_residual_risk_record_names_a_changelog_entry_by_its_title.py).

THE RULE IS READ THE OTHER WAY ROUND NOW (third delta reading of deep gate E for 7.0.0, findings L6E3-06 and
C700ED3-L3-04). The second delta reading had widened a list of forms ("line N", "lines N", "Nth line", `:N`, `#LN`),
and the third found six more past it: "Lines" with a capital, "line no. 43", "L43", "ll. 1100-1110", a number in
words, "i.e. line 901" and a reference more than 120 characters after the path. A rule that lists the forms of a line
number is one form short each time. So the rule no longer lists forms. It finds every path (under src/, tools/,
docs/, tests/, scripts/, release_notes/, conformance/ or examples/, CHANGELOG.md, and any name with the suffix of a
source file or document) and reads the rest of its sentence, other paths in it skipped. A sentence ends at a full
stop, a question or an exclamation mark that stands before a capital, a parenthesis, a backtick, a bracket or the
end; a dot inside a name or in "i.e." does not end it. Any mark of a line in that rest refuses the field: the words
line, lines or ll. in any case, an L with a number, or a colon or # with a number right after the path.

LIMITS, said here. It reads release-source.json alone, every field but `abschnitte`. A number without a mark of a line
is not read as one, so "holds 39 cases" and "than for 6.6.1" after a path pass; and a line named before the path in
its sentence, or with no path in the sentence, is not read either.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SOURCE = REPO / "release_notes" / "release-source.json"

#: A path: under one of the directories of the repository, CHANGELOG.md, or a name with the suffix of a source file or
#: document. A path never ends on a dot, so the full stop after it still ends the sentence.
PATH = re.compile(r"\b(?:src|tools|docs|tests|scripts|release_notes|conformance|examples)/(?:[\w./-]*[\w/-])?"
                  r"|\bCHANGELOG\.md\b|\b[\w-]+\.(?:py|rs|md|json|toml|ya?ml)\b")
#: The end of a sentence: a full stop, a question or an exclamation mark before a capital, a parenthesis, a backtick, a
#: bracket or the end. A dot inside a name (`renewal.verify_sequence`, `x.py`) or in "i.e." is no end.
SENTENCE_END = re.compile(r"[.!?](?=\s+[A-Z(`\[]|\s*$)")
#: A mark of a line in the rest of the sentence after a path: line, lines or ll. in any case, L with a number, or a
#: colon or # with a number right after the path.
LINE_MARK = re.compile(r"\b(?:lines?|ll)\b|\bL\d+|^[:#]L?\d", re.IGNORECASE)


def _line_references(text: str) -> list:
    """Each path of `text` with the rest of its sentence, where that rest carries a mark of a line."""
    found = []
    for m in PATH.finditer(text):
        end = SENTENCE_END.search(text, m.end())
        stop = end.start() if end else len(text)
        if LINE_MARK.search(PATH.sub(" ", text[m.end():stop])):
            found.append(text[m.start():stop])
    return found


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
    return [f"{where}: {found!r}" for where, text in _strings(own, "") for found in _line_references(text)]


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


PATHS = ("src/proofbundle/renewal.py", "tools/pb_verify_rs/src/main.rs", "CHANGELOG.md", "docs/release_scope/7.0.0.md")
#: The forms of the second delta reading, then the forms the third found past the rule that listed them
#: (L6E3-06, C700ED3-L3-04).
FORMS = ("{p}:901", "{p}#L901-L960", "{p}, in `renewal.verify_sequence` at lines 1235 to 1300", "{p}, at its 43rd line,",
         "{p} line 7", "{p} (lines 1 to 9)", "{p}, where `budget.render_safe` and `budget.render_key_list` stand, line 77",
         "{p} (Lines 1 to 9)", "{p}, line no. 43", "{p} L43", "{p}, ll. 1100-1110", "{p}, line forty-three",
         "{p} (Line 901)", "{p}, ll. 901 to 960", "{p} L1106", "{p}, at its forty-third line", "{p}, i.e. line 901",
         "{p}, line no. 901",
         "{p} in `renew_hashtree`, `_check_every_stamp`, `verify_sequence`, `_PraefixDeckung.deckung`, `aufnehmen` and "
         "the three helpers above them, around line 901")


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("path", PATHS)
def test_control_every_form_of_a_line_number_after_every_kind_of_path_is_refused(path, form):
    source = _source()
    source["warum_diese_datei"] += " It was read in " + form.format(p=path) + "."
    assert _problems(source)


@pytest.mark.parametrize("free", [
    "read in src/proofbundle/renewal.py, in `renew_hashtree`, `_check_every_stamp` and `verify_sequence`.",
    "CHANGELOG.md names the entry by its title. Two lines below it stands the next one.",
    "tools/pb_verify_rs/src/main.rs; the issuer rule there reads the header alone.",
    "conformance/dsse_envelope_refused/ holds 39 cases.",
    "docs/NON_CLAIMS.md stands with one item more than for 6.6.1.",
    "src/proofbundle/renewal.py. Release 7.0.0 changes it in three places.",
])
def test_control_a_path_without_a_line_number_passes(free):
    source = _source()
    source["warum_diese_datei"] += " " + free
    assert _problems(source) == []


def test_control_a_full_stop_after_a_path_ends_its_sentence():
    source = _source()
    source["warum_diese_datei"] += " It was read in src/proofbundle/renewal.py. Line 4 of the release notes says why."
    assert _problems(source) == []
    source["warum_diese_datei"] += " It was read in src/proofbundle/renewal.py at line 4."
    assert _problems(source)


def test_control_a_copied_changelog_entry_keeps_its_own_wording():
    source = _source()
    source["abschnitte"][0]["zeilen"].append("A copied entry that names src/proofbundle/x.py line 3.")
    assert _problems(source) == []
