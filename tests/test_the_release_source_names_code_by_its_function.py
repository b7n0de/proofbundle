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
docs/, tests/, scripts/, release_notes/, conformance/ or examples/, CHANGELOG.md, and any name with one of the suffixes
.py, .rs, .md, .json, .toml, .yaml, .yml, .txt, .sh, .rst, .cfg, .ini, .xml, .html or .csv) and reads the rest of its
sentence, other paths in it skipped. A sentence ends at a full stop, a question or an exclamation mark that stands
before a capital, a parenthesis, a backtick, a bracket or the end; a dot inside a name does not end it, nor the dot
that closes i.e., e.g. or cf. written so, in lower case and without a space. Three marks of a line in that rest refuse
the field, and only these: the words line, lines or ll. in any case; an L directly followed by a number; and a colon
or # with a number right after the path or right after the backtick that closes it (fourth delta reading, finding
C700ED4-L3-04: "`src/proofbundle/renewal.py`:901" passed).

THE FOURTH DELTA READING of deep gate E for 7.0.0 found the rule short of its own sentences (findings L6E4-07 and
L6E4-08): the sentence ended at "i.e." before a capital, so "i.e. Line 901" passed, and the suffix list had no .txt or
.sh, so an Internet-Draft in text form and a shell script of this tree passed with "line 40" after them.

LIMITS, said here. THE RULE READS THE FORMS NAMED ABOVE AND NO OTHER. Every other form is not read, and the field
passes. The fifth delta reading of deep gate E for 7.0.0 (findings L6E5-05 to -07 and C700ED5-L3-05 to -07) found
again a spelling past a sentence that promised more than its expression read, as each reading before it had; so the
promise is narrowed to what the expressions read, and the examples below are named, not the bound. Another
abbreviation or spelling of a line is not read ("l. 901", "ln. 901", "lineno 901", "L 901" with a space); a colon or #
after another character that closes the path is not read ('"src/proofbundle/renewal.py":901',
"**src/proofbundle/renewal.py**:901", "(src/proofbundle/renewal.py):901"); the dot of i.e., e.g. or cf. written
another way ends the sentence before a capital, so the mark after it is not read ("Cf. Line 901", "I.e. Line 901",
"i. e. Line 901"), and so does the dot of any other abbreviation ("at approx. L901"; fourth delta reading, findings
C700ED4-L3-04 and -05). It reads release-source.json alone, every field but `abschnitte`. A number without a mark of a
line is not read as one, so "holds 39 cases" and "than for 6.6.1" after a path pass; a line named before the path in
its sentence, or with no path in the sentence, is not read either; and a name with another suffix than those above,
outside the directories above, is not read as a path (MANIFEST.in, formal/z381_pruefentscheidung/Cargo.lock).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SOURCE = REPO / "release_notes" / "release-source.json"

#: A path: under one of the directories of the repository, CHANGELOG.md, or a name with one of the suffixes the
#: docstring lists. A path never ends on a dot, so the full stop after it still ends the sentence.
PATH = re.compile(r"\b(?:src|tools|docs|tests|scripts|release_notes|conformance|examples)/(?:[\w./-]*[\w/-])?"
                  r"|\bCHANGELOG\.md\b|\b[\w-]+\.(?:py|rs|md|json|toml|ya?ml|txt|sh|rst|cfg|ini|xml|html|csv)\b")
#: The end of a sentence: a full stop, a question or an exclamation mark before a capital, a parenthesis, a backtick, a
#: bracket or the end. A dot inside a name (`renewal.verify_sequence`, `x.py`) is no end, nor the dot that closes i.e.,
#: e.g. or cf. (L6E4-07).
SENTENCE_END = re.compile(r"(?<!\bi\.e)(?<!\be\.g)(?<!\bcf)[.!?](?=\s+[A-Z(`\[]|\s*$)")
#: A mark of a line in the rest of the sentence after a path: line, lines or ll. in any case, L with a number, or a
#: colon or # with a number right after the path.
LINE_MARK = re.compile(r"\b(?:lines?|ll)\b|\bL\d+|^`?[:#]L?\d", re.IGNORECASE)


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


#: Fourth delta reading of deep gate E for 7.0.0: a line mark after an abbreviation before a capital (L6E4-07), and after
#: a path with a suffix the list did not hold (L6E4-08), each with the forms the finding measured.
PAST_THE_OLD_RULE = ("It was read in src/proofbundle/renewal.py, i.e. Line 901.", "It was read in src/proofbundle/renewal.py, i.e. L901.",
                     "It was read in tools/pb_verify_rs/src/main.rs, cf. Lines 1100 to 1110.", "It was read in CHANGELOG.md, e.g. Line 43.",
                     "It was read in interop/scitt-statement-identification-04/draft-gruszka-scitt-statement-identification-04.txt, line 40.",
                     "It was read in audit_artifacts/661/pre_tag_audit_output_v6.6.1.txt, line 40.",
                     "It was read in .clusterfuzzlite/build.sh, line 40.",
                     # C700ED4-L3-04: the colon right after the backtick that closes the path
                     "It was read in `src/proofbundle/renewal.py`:901.", "It was read in `CHANGELOG.md`:43.")


@pytest.mark.parametrize("planted", PAST_THE_OLD_RULE)
def test_RED_a_line_mark_after_an_abbreviation_or_a_further_suffix_is_refused(planted):
    source = _source()
    source["warum_diese_datei"] += " " + planted
    assert _problems(source)


#: The limits the docstring names for C700ED4-L3-04 and -05, each with the text that passes (it holds the limit, not a
#: promise): the docstring names each of them in these words.
NAMED_LIMITS = ("It was read in MANIFEST.in, line 12.", "It was read in formal/z381_pruefentscheidung/Cargo.lock, line 12.",
                "It was read in src/proofbundle/renewal.py at approx. L901.")


@pytest.mark.parametrize("named", NAMED_LIMITS)
def test_a_named_limit_passes_and_the_docstring_names_it(named):
    source = _source()
    source["warum_diese_datei"] += " " + named
    assert not _problems(source)
    doc = " ".join(__doc__.split())
    assert ("approx. L901" if "approx." in named else named.split()[4].rstrip(",")) in doc


#: Fifth delta reading of deep gate E for 7.0.0 (L6E5-05 to -07, C700ED5-L3-05 to -07): each form a finding measured past
#: the rule, with the words the docstring names it by. The rule is not widened to read them; the promise is narrowed, so
#: each passes and the docstring says so.
NOT_READ = (
    ("It was read in src/proofbundle/renewal.py, l. 901.", '"l. 901"'),
    ("It was read in src/proofbundle/renewal.py, ln. 901.", '"ln. 901"'),
    ("It was read in src/proofbundle/renewal.py, lineno 901.", '"lineno 901"'),
    ("It was read in src/proofbundle/renewal.py, L 901.", '"L 901" with a space'),
    ('It was read in "src/proofbundle/renewal.py":901.', '\'"src/proofbundle/renewal.py":901\''),
    ("It was read in **src/proofbundle/renewal.py**:901.", '"**src/proofbundle/renewal.py**:901"'),
    ("It was read in (src/proofbundle/renewal.py):901.", '"(src/proofbundle/renewal.py):901"'),
    ("It was read in src/proofbundle/renewal.py, Cf. Line 901.", '"Cf. Line 901"'),
    ("It was read in src/proofbundle/renewal.py, I.e. Line 901.", '"I.e. Line 901"'),
    ("It was read in src/proofbundle/renewal.py, i. e. Line 901.", '"i. e. Line 901"'),
)


@pytest.mark.parametrize("planted, words", NOT_READ)
def test_RED_a_form_the_rule_does_not_read_passes_and_the_docstring_names_it(planted, words):
    source = _source()
    source["warum_diese_datei"] += " " + planted
    assert not _problems(source), "the example passes: the rule does not read this form"
    doc = " ".join(__doc__.split())
    assert words in doc
    assert "THE RULE READS THE FORMS NAMED ABOVE AND NO OTHER. Every other form is not read" in doc


def _cases(word):
    """Every spelling of `word` in upper and lower case, letters only varied."""
    spellings = [""]
    for ch in word:
        spellings = [s + c for s in spellings for c in ({ch.lower(), ch.upper()} if ch.isalpha() else {ch})]
    return sorted(spellings)


@pytest.mark.parametrize("path", PATHS)
def test_every_mark_the_docstring_names_is_read_in_every_case_and_place(path):
    """The other direction of the narrowed promise, by a generator: the words line, lines and ll. in every case, an L with a
    number in either case, and a colon or # after the path or after its closing backtick, each refuses the field."""
    planted = [f"It was read in {path}, {w} 901." for word in ("line", "lines", "ll.") for w in _cases(word)]
    planted += [f"It was read in {path} {w}901." for w in ("L", "l")]
    planted += [f"It was read in {q}{path}{q}{m}901." for q in ("", "`") for m in (":", "#", "#L", ":L")]
    missed = []
    for text in planted:
        source = _source()
        source["warum_diese_datei"] += " " + text
        if not _problems(source):
            missed.append(text)
    assert len(planted) == 16 + 32 + 4 + 2 + 8 and missed == [], missed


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
