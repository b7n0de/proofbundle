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
sentence, other paths in it skipped. A sentence ends at a full stop, a question or an exclamation mark that is followed
by white space and then an ASCII capital letter (A to Z), an opening parenthesis, a backtick or an opening bracket, or
by nothing but white space up to the end of the text, and nowhere else: a dot inside a name does not end it, nor a stop
directly before a parenthesis or a capital, nor one before a capital outside ASCII such as Ü, nor a full stop, question
or exclamation mark right after i.e, e.g or cf written so, in lower case and without a space. Three marks of a line in
that rest refuse the field: the word line, lines or ll as a word of its own, in any case as the re module folds case
(so the dotless ı and the dotted capital İ count as i, and the long ſ as s), with or without a dot after it, and an
apostrophe bounds a word, so the ll of "we'll" counts; an L
directly followed by a number; and a colon or # with a number right after the path, or right after the backtick string
that closes the code span the path stands in, as CommonMark reads a code span: a backtick string of any length opens it,
the next backtick string of the same length closes it, and what stands between, spaces and line breaks included, is its
content (fourth delta reading, finding C700ED4-L3-04: "`src/proofbundle/renewal.py`:901" passed; ninth, finding
C700ED9-L3-02: "``src/proofbundle/renewal.py``:901" passed; eleventh, finding C700ED11-L3-03:
"`` src/proofbundle/renewal.py ``:901" passed). The code span is read with the expression of scripts/render_release.py
(`_CODE`), so the page and its source are read one way, and a field is held to the part of CommonMark that the page is
held to: each form `_rr._zweideutig` names refuses the field, whatever follows, because CommonMark may read a code span
there otherwise or not at all. Among them a backslash right before a backtick, a backtick between a < and the next >,
which CommonMark may read as an HTML tag or an autolink first, and a code span over a blank line, which ends a paragraph
(twelfth delta reading, findings L6E12-01, C700ED12-L3-01 and -02: a mark after a span that an escaped backtick or a
tag before it hid passed); and since the thirteenth (findings L6E13-03, C700ED13-L3-01 to -03), a carriage return, a line
that begins with white space or starts a block, a backtick after raw HTML or a comment with a > inside, and a backtick in
the destination or title of a link. That reading is measured against markdown-it in
tests/test_the_page_reads_one_part_of_commonmark_c700ed13.py. A colon after white space that follows the closing string is not read, nor one after a
backtick string that closes no code span ("`` src/proofbundle/renewal.py `` :901", "`` src/proofbundle/renewal.py `:901",
"`` src/proofbundle/renewal.py`:901", "src/proofbundle/renewal.py`:901"; twelfth delta reading, finding C700ED12-L3-02:
the last two were refused).

THE FOURTH DELTA READING of deep gate E for 7.0.0 found the rule short of its own sentences (findings L6E4-07 and
L6E4-08): the sentence ended at "i.e." before a capital, so "i.e. Line 901" passed, and the suffix list had no .txt or
.sh, so an Internet-Draft in text form and a shell script of this tree passed with "line 40" after them.

LIMITS, said here. The rule reads the marks named above in the rest of a path's sentence, and this docstring promises
nothing about a form it does not name, in either direction. The fifth delta reading of deep gate E for 7.0.0 (findings
L6E5-05 to -07 and C700ED5-L3-05 to -07) found a spelling past a sentence that promised more than its expression read,
as each reading before it had, and the sixth (findings L6E6-03 and -04) found the narrowed promise closed by a sentence
that said every other form passes, while "we'll" and "ll 901" were refused, and a sentence end described wider than
its expression; so the promise is what the expressions read and refuse, and the examples below are named, not the
bound. These forms are not read, each measured below: "l. 901", "ln. 901", "lineno 901", "L 901" with a space; a colon or #
after another character that closes the path is not read ('"src/proofbundle/renewal.py":901',
"**src/proofbundle/renewal.py**:901", "(src/proofbundle/renewal.py):901"); the dot of i.e., e.g. or cf. written
another way ends the sentence before a capital, so the mark after it is not read ("Cf. Line 901", "I.e. Line 901",
"i. e. Line 901"), and so does the dot of any other abbreviation ("at approx. L901"; fourth delta reading, findings
C700ED4-L3-04 and -05). It reads release-source.json alone, every field but `abschnitte`. A number without a mark of a
line is not read as one, so "holds 39 cases" and "than for 6.6.1" after a path pass; a line named before the path in
its sentence, or with no path in the sentence, is not read either; and a name with another suffix than those above,
outside the directories above, is not read as a path (MANIFEST.in, formal/z381_pruefentscheidung/Cargo.lock). A path
under one of the directories above runs on over the word characters of Python's re (letters, digits and the underscore,
beyond ASCII too, such as ½, as far as the Unicode database of the interpreter running the test knows them), dots,
hyphens and slashes, so a mark written onto it with no white space between is read as part of the path, not as a mark
(U+10D50, a letter since Unicode 16.0, is none under Python 3.10 to 3.13, so a mark glued with it refuses the field;
twelfth delta reading, finding C700ED12-L3-03): "src/proofbundle/renewal.py.Line 901" and "src/proofbundle/renewal.py-L901" pass; any
other character ends the path, and a mark after it refuses the field. Onto a name outside those directories, and onto
CHANGELOG.md, a mark glued with a character that is no word character is read as a mark and refuses the field
("renewal.py.Line 901", "renewal.py-L901", "CHANGELOG.md.Line 43"; seventh delta reading, finding L6E7-02), and one glued
with a word character makes one word with the name, which is then no path, so it passes ("renewal.py_Line 901",
"CHANGELOG.md_Line 43"; eighth delta reading, finding L6E8-04).
"""
from __future__ import annotations

import importlib.util
import json
import random
import re
import string
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SOURCE = REPO / "release_notes" / "release-source.json"
_spec = importlib.util.spec_from_file_location("_rr_codeabschnitt_c700ed12", REPO / "scripts" / "render_release.py")
_rr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_rr)

#: A path: under one of the directories of the repository, CHANGELOG.md, or a name with one of the suffixes the
#: docstring lists. A path never ends on a dot, so the full stop after it ends the sentence where the docstring says one
#: ends; a path that itself ends on i.e, e.g or cf after a character that is no word character (docs/cf, tools/i.e,
#: examples/e.g) is the exception: SENTENCE_END reads those letters before the stop, the path included, so the
#: sentence runs on (ninth delta reading of deep gate E for 7.0.0, finding C700ED9-L3-04).
PATH = re.compile(r"\b(?:src|tools|docs|tests|scripts|release_notes|conformance|examples)/(?:[\w./-]*[\w/-])?"
                  r"|\bCHANGELOG\.md\b|\b[\w-]+\.(?:py|rs|md|json|toml|ya?ml|txt|sh|rst|cfg|ini|xml|html|csv)\b")
#: The end of a sentence: a full stop, a question or an exclamation mark followed by white space and then an ASCII capital,
#: `(`, a backtick or `[`, or by white space alone up to the end. A dot inside a name (`renewal.verify_sequence`, `x.py`)
#: is no end, nor a stop right after i.e, e.g or cf in lower case (L6E4-07, C700ED6-L3-05), nor a stop directly before `(`
#: or a capital (L6E6-04).
SENTENCE_END = re.compile(r"(?<!\bi\.e)(?<!\be\.g)(?<!\bcf)[.!?](?=\s+[A-Z(`\[]|\s*$)")
#: A mark of a line in the rest of the sentence after a path: the word line, lines or ll in any case, with or without a
#: dot, also after an apostrophe (L6E6-03), L with a number, or a colon or # with a number right after the path. Right
#: after the backtick string that closes the code span the path stands in, SPAN_MARK reads it (C700ED9-L3-02); this read
#: any backticks after the path, a string that closes no span among them (twelfth delta reading, C700ED12-L3-02).
LINE_MARK = re.compile(r"\b(?:lines?|ll)\b|\bL\d+|^[:#]L?\d", re.IGNORECASE)
#: A code span as CommonMark reads it (CommonMark 0.31.2, section 6.1), the renderer's own expression: a backtick string that
#: no backtick precedes or follows, then any text, line breaks included, then the next backtick string of the same length
#: (C700ED11-L3-03). A field with a form of `_rr._zweideutig` is refused (L6E12-01, L6E13-03); the reading of the others is
#: measured against markdown-it in tests/test_the_page_reads_one_part_of_commonmark_c700ed13.py.
CODE_SPAN = _rr._CODE
#: A mark of a line right after the backtick string that closes the code span a path stands in.
SPAN_MARK = re.compile(r"[:#]L?\d", re.IGNORECASE)


def _line_references(text: str) -> list:
    """Each path of `text` with the rest of its sentence, where that rest carries a mark of a line."""
    found = []
    spans = [(s.start(), s.end(), len(s.group(1))) for s in CODE_SPAN.finditer(text)]
    for m in PATH.finditer(text):
        end = SENTENCE_END.search(text, m.end())
        stop = end.start() if end else len(text)
        in_span = any(a + n <= m.start() and m.end() <= e - n and SPAN_MARK.match(text, e) for a, e, n in spans)
        if in_span or LINE_MARK.search(PATH.sub(" ", text[m.end():stop])):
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
    problems = []
    for where, text in _strings(own, ""):
        problems += [f"{where}: {form!r}, where CommonMark may read a code span otherwise" for form in _rr._zweideutig(text)]
        problems += [f"{where}: {found!r}" for found in _line_references(text)]
    return problems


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
                     "It was read in `src/proofbundle/renewal.py`:901.", "It was read in `CHANGELOG.md`:43.",
                     # C700ED9-L3-02: the colon right after a closing backtick string of two
                     "It was read in ``src/proofbundle/renewal.py``:901.", "It was read in ``CHANGELOG.md``:43.")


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
    assert "this docstring promises nothing about a form it does not name, in either direction" in doc
    assert "AND NO OTHER" not in doc and "Every other form is not read" not in doc, "L6E6-03: the closure does not hold"


#: Sixth delta reading of deep gate E for 7.0.0, finding L6E6-03: forms the expression reads that the narrowed docstring of
#: the fifth said pass, each refused, with the words the docstring names it by now.
READ_PAST_THE_OLD_LIST = (
    ("It was read in src/proofbundle/renewal.py, and we'll keep it so.", "the ll of \"we'll\" counts"),
    ("It was read in src/proofbundle/renewal.py, and we’ll keep it so.", "an apostrophe bounds a word"),
    ("It was read in src/proofbundle/renewal.py, ll 901.", "with or without a dot after it"),
    ("It was read in src/proofbundle/renewal.py, lıne 901.", "the dotless ı and the dotted capital İ count as i"),
    ("It was read in src/proofbundle/renewal.py, LİNE 901.", "the dotted capital İ count as i"),
    ("It was read in src/proofbundle/renewal.py, lineſ 901.", "and the long ſ as s"),
    # C700ED6-L3-05: the exception of i.e, e.g and cf holds for all three stops, so the sentence runs on to the mark
    ("It was read in CHANGELOG.md, cf? Line 43 is another matter.",
     "nor a full stop, question or exclamation mark right after i.e, e.g or cf written so"),
    ("It was read in CHANGELOG.md, i.e! Line 43 is another matter.",
     "nor a full stop, question or exclamation mark right after i.e, e.g or cf written so"),
)


@pytest.mark.parametrize("planted, words", READ_PAST_THE_OLD_LIST)
def test_RED_a_form_the_expression_reads_is_refused_and_the_docstring_names_it(planted, words):
    source = _source()
    source["warum_diese_datei"] += " " + planted
    assert _problems(source), "the expression reads this form"
    assert words in " ".join(__doc__.split())


ASCII_CAPITALS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _sentence_ends(gap: str, nxt: str) -> bool:
    """The docstring's sentence end, written out without the expression: white space and then an ASCII capital, `(`, a
    backtick or `[`; or nothing but white space up to the end."""
    if nxt == "":
        return gap.strip() == ""
    return gap != "" and gap.strip() == "" and (nxt in ASCII_CAPITALS or nxt in "(`[")


def test_RED_a_sentence_ends_where_the_docstring_says_and_nowhere_else():
    """L6E6-04, by a generator over the three stops, four gaps and the characters that follow: the path's sentence ends
    exactly where the docstring says, so a line mark past the end passes and one before it refuses the field."""
    checked = 0
    for stop in ".?!":
        for gap in ("", " ", "\n", "  "):
            for nxt in ("A", "Z", "Ü", "É", "a", "(", "`", "[", "1", ""):
                text = f"It was read in src/proofbundle/renewal.py{stop}{gap}{nxt}"
                ends = SENTENCE_END.search(text, len("It was read in src/proofbundle/renewal.py")) is not None
                assert ends == _sentence_ends(gap, nxt), (stop, gap, nxt)
                if nxt:
                    source = _source()
                    source["warum_diese_datei"] += " " + text + "x line 901 is in another file."
                    assert bool(_problems(source)) is (not _sentence_ends(gap, nxt)), (stop, gap, nxt)
                checked += 1
    assert checked == 3 * 4 * 10
    doc = " ".join(__doc__.split())
    assert "is followed by white space and then an ASCII capital letter (A to Z)" in doc
    assert "nor one before a capital outside ASCII such as Ü" in doc
    assert "nor a stop directly before a parenthesis or a capital" in doc


def _cases(word):
    """Every spelling of `word` in upper and lower case, letters only varied."""
    spellings = [""]
    for ch in word:
        spellings = [s + c for s in spellings for c in ({ch.lower(), ch.upper()} if ch.isalpha() else {ch})]
    return sorted(spellings)


@pytest.mark.parametrize("path", PATHS)
def test_every_mark_the_docstring_names_is_read_in_every_case_and_place(path):
    """The other direction of the narrowed promise, by a generator: the words line, lines and ll. in every case, an L with a
    number in either case, and a colon or # after the path or after its closing backticks, one or two, each refuses the
    field."""
    planted = [f"It was read in {path}, {w} 901." for word in ("line", "lines", "ll.") for w in _cases(word)]
    planted += [f"It was read in {path} {w}901." for w in ("L", "l")]
    planted += [f"It was read in {q}{path}{q}{m}901." for q in ("", "`", "``") for m in (":", "#", "#L", ":L")]
    missed = []
    for text in planted:
        source = _source()
        source["warum_diese_datei"] += " " + text
        if not _problems(source):
            missed.append(text)
    assert len(planted) == 16 + 32 + 4 + 2 + 12 and missed == [], missed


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


#: Seventh delta reading of deep gate E for 7.0.0, finding L6E7-02: a mark written onto a path with no white space between.
GLUED = (".Line 901", "-L901", ".line 901", "-Line 901")


def test_RED_a_mark_written_onto_a_path_under_a_directory_is_part_of_the_path_and_the_docstring_names_it():
    """L6E7-02, by a generator over the four paths and four glued marks: onto a path under one of the directories the mark
    is read as part of the path and passes; onto the file name alone, and onto CHANGELOG.md, it is read as a mark and
    refuses the field. The docstring names the limit with its examples. The oracle of the split is the docstring's own
    rule, written out here: a path under a directory runs on over letters, digits, `_`, `.`, `-` and `/`."""
    in_einem_verzeichnis = ("src/", "tools/", "docs/")
    checked = 0
    for path in PATHS:
        for glued in GLUED:
            for name in dict.fromkeys((path, path.rsplit("/", 1)[-1])):    # CHANGELOG.md is its own file name: once
                source = _source()
                source["warum_diese_datei"] += f" It was read in {name}{glued} holds it."
                passes = name.startswith(in_einem_verzeichnis)
                assert (not _problems(source)) is passes, (name, glued)
                checked += 1
    assert checked == 3 * 4 * 2 + 1 * 4
    doc = " ".join(__doc__.split())
    for words in ('"src/proofbundle/renewal.py.Line 901"', '"src/proofbundle/renewal.py-L901"', '"renewal.py.Line 901"',
                  '"renewal.py-L901"', '"CHANGELOG.md.Line 43"', "runs on over the word characters of Python's re"):
        assert words in doc, words


#: Eighth delta reading of deep gate E for 7.0.0, finding L6E8-04: the character between a name and a glued mark decides.
#: U+10D50 since the twelfth delta reading (C700ED12-L3-03): a letter of Unicode 16.0 that the databases of Python 3.10
#: to 3.13 leave unassigned; the oracle asks the interpreter, so it decides as that database does.
KLEBER = string.ascii_letters + string.digits + "_" + ".-/" + "\u00bd\u00e9" + ",;:()" + "\U00010d50"


def test_RED_the_character_between_a_name_and_a_glued_mark_decides_as_the_docstring_says():
    """L6E8-04, by a generator over the glue characters above and the three kinds of name. Under a directory the path runs on
    over a word character of re, a dot, a hyphen or a slash, so the mark is part of the path and passes, and any other
    character ends the path and the mark refuses; after a bare name or CHANGELOG.md a word character makes one word with the
    name, which is no path, so the mark passes, and any other character refuses. The oracle asks re for one character at a
    time whether it is a word character (the re documentation), not the expressions of this rule."""
    def wort(g):
        return re.fullmatch(r"\w", g) is not None
    checked = 0
    for name, unter in (("src/proofbundle/renewal.py", True), ("renewal.py", False), ("CHANGELOG.md", False)):
        for g in KLEBER:
            source = _source()
            source["warum_diese_datei"] += f" It was read in {name}{g}Line 901 holds it."
            passes = (wort(g) or g in ".-/") if unter else wort(g)
            assert (not _problems(source)) is passes, (name, g)
            checked += 1
    assert checked == 3 * len(KLEBER) == 3 * 74
    doc = " ".join(__doc__.split())
    for words in ('"renewal.py_Line 901"', '"CHANGELOG.md_Line 43"', "such as \u00bd", "the word characters of Python's re",
                  "any other character ends the path",
                  "as far as the Unicode database of the interpreter running the test knows them"):
        assert words in doc, words


#: Ninth delta reading of deep gate E for 7.0.0, finding C700ED9-L3-04: a path that itself ends on i.e, e.g or cf.
ABKUERZUNGEN = ("i.e", "e.g", "cf")


def test_RED_a_path_that_ends_on_an_abbreviation_runs_its_sentence_on_and_the_comment_names_it():
    """C700ED9-L3-04, by a generator over the three abbreviations and three characters before them, under docs/: the stop
    after such a path does not end its sentence, so a line mark in the next sentence refuses the field; the same path
    with other last letters ends it and passes. The oracle is the docstring's sentence end, written out in the text: one
    space and the ASCII capital L after the stop. The comment over PATH names the exception with its examples."""
    checked = 0
    for vor in "/.-":
        for kurz in ABKUERZUNGEN + ("cg",):
            source = _source()
            source["warum_diese_datei"] += f" It was read in docs/x{vor}{kurz}. Line 4 of the release notes says why."
            assert bool(_problems(source)) is (kurz in ABKUERZUNGEN), (vor, kurz)
            checked += 1
    assert checked == 3 * 4
    quelle = Path(__file__).read_text(encoding="utf-8")
    kommentar = " ".join(z[2:].strip() for z in quelle.splitlines() if z.startswith("#:"))
    for words in ("(docs/cf, tools/i.e, examples/e.g)", "the path included, so the sentence runs on"):
        assert words in kommentar, words
    assert "so the full stop after it still ends the sentence." not in kommentar


#: Eleventh delta reading of deep gate E for 7.0.0, finding C700ED11-L3-03: a code span padded inside before its closing string.
POLSTER = (("", ""), (" ", " "), ("  ", "  "), ("\n", " "), (" ", "\n"), ("\t", ""), ("", " x"), ("see ", ""))


def test_RED_a_mark_right_after_the_code_span_a_path_stands_in_is_refused():
    """C700ED11-L3-03, by a generator over backtick strings of one to three, the padding inside the span before and after the
    path, the four paths and four marks: the mark stands right after the backtick string that closes the span the path
    stands in, so it refuses the field. The oracle is the text as built here, where that closing string is known."""
    missed, checked = [], 0
    for n in (1, 2, 3):
        for vor, nach in POLSTER:
            for path in PATHS:
                for mark in (":", "#", ":L", "#L"):
                    text = "It was read in " + "`" * n + vor + path + nach + "`" * n + mark + "901."
                    source = _source()
                    source["warum_diese_datei"] += " " + text
                    if not _problems(source):
                        missed.append(text)
                    checked += 1
    assert checked == 3 * len(POLSTER) * len(PATHS) * 4 and missed == [], missed[:4]


@pytest.mark.parametrize("planted", ["It was read in `` src/proofbundle/renewal.py `` :901.",
                                     "It was read in `` src/proofbundle/renewal.py `:901.",
                                     # C700ED12-L3-02: a backtick string right after the path that closes no span
                                     "It was read in `` src/proofbundle/renewal.py`:901.",
                                     "It was read in src/proofbundle/renewal.py`:901."])
def test_a_colon_after_a_space_or_after_a_string_that_closes_no_span_passes_and_the_docstring_names_it(planted):
    source = _source()
    source["warum_diese_datei"] += " " + planted
    assert not _problems(source)
    assert planted[len("It was read in "):-1] in " ".join(__doc__.split())


#: Twelfth delta reading of deep gate E for 7.0.0: texts where CommonMark reads a code span otherwise than the expression, or
#: none (L6E12-01, C700ED12-L3-01, the blank line of C700ED12-L3-02); each holds a form of `_rr._zweideutig`.
OTHERWISE = (
    "It was read in \\`` src/proofbundle/renewal.py `:901.", "It was read in \\``` CHANGELOG.md ``:43.",
    'It was read in <a href="`">` src/proofbundle/renewal.py `:901.', "It was read in <http://x.y/`>` src/proofbundle/renewal.py `:901.",
    "It was read in \\`` src/proofbundle/renewal.py ``:901.", "It was read in a\\` ` src/proofbundle/renewal.py `:901.",
    'It was read in <a title="`"> `` src/proofbundle/renewal.py ``:901 and `x`.',
    "It was read in <https://e.x/`> `` src/proofbundle/renewal.py ``:901 and `x`.",
    "It was read in `` src/proofbundle/renewal.py\n\n``:901.",
)


@pytest.mark.parametrize("planted", OTHERWISE)
def test_RED_a_field_where_commonmark_may_read_a_code_span_otherwise_is_refused(planted):
    source = _source()
    source["warum_diese_datei"] += " " + planted
    assert any("CommonMark may read a code span otherwise" in p for p in _problems(source)), _problems(source)


def test_the_rule_reads_code_spans_with_the_renderers_expression():
    assert CODE_SPAN is _rr._CODE
    doc = " ".join(__doc__.split())
    for words in ("a backslash right before a backtick", "a backtick between a < and the next >",
                  "a code span over a blank line", "(`_CODE`), so the page and its source are read one way"):
        assert words in doc, words


def _commonmark_spans(md, text):
    return [tok.content for blk in md.parse(text) if blk.type == "inline" for tok in blk.children if tok.type == "code_inline"]


def _rule_spans(text):
    spans = []
    for m in CODE_SPAN.finditer(text):
        inhalt = m.group(2).replace("\n", " ")
        if len(inhalt) >= 2 and inhalt.startswith(" ") and inhalt.endswith(" ") and inhalt.strip():
            inhalt = inhalt[1:-1]
        spans.append(inhalt)
    return spans


@pytest.mark.skipif(importlib.util.find_spec("markdown_it") is None,
                    reason="markdown-it-py, the CommonMark oracle, is not installed (.github/pr-form-requirements.txt pins it)")
def test_every_code_span_the_rule_reads_is_commonmarks_in_a_field_it_does_not_refuse():
    """By a generator over short texts of backtick strings, spaces, line breaks, backslashes, angle brackets and letters,
    three seeds: in every text without a form of `_rr._zweideutig` the rule reads the code spans that markdown-it reads with
    the CommonMark preset, their content normalized as CommonMark section 6.1 does (a line break as a space, one space
    stripped from both ends). A line break is followed by a letter here, so no line starts a block; the generator that writes
    block starts, carriage returns, raw HTML and link titles is the one of
    tests/test_the_page_reads_one_part_of_commonmark_c700ed13.py. The oracle is markdown-it, not the expression of the rule."""
    from markdown_it import MarkdownIt
    md = MarkdownIt("commonmark")
    teile = ("`", "``", "```", " ", "\n", "a", "\\", "<", ">", "<a>", "x`y", "src/p.py")
    verglichen = abgelehnt = 0
    for seed in (20261206, 7, 712):
        rng = random.Random(seed)
        for _ in range(3000):
            text = "w" + "".join(rng.choice(teile) for _ in range(rng.randint(1, 10))).replace("\n", "\nw")
            if _rr._zweideutig(text):
                abgelehnt += 1
                continue
            assert _rule_spans(text) == _commonmark_spans(md, text), repr(text)
            verglichen += 1
    assert verglichen > 3000 and abgelehnt > 500, (verglichen, abgelehnt)


def test_control_a_copied_changelog_entry_keeps_its_own_wording():
    source = _source()
    source["abschnitte"][0]["zeilen"].append("A copied entry that names src/proofbundle/x.py line 3.")
    assert _problems(source) == []
