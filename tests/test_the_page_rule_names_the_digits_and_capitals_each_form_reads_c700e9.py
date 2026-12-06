"""The page rule names which digits and capitals each form of KENNUNGSFORM reads.

Ninth delta reading of deep gate E for 7.0.0, finding C700ED9-L3-03 (P3). The comment above KENNUNGSFORM in
scripts/render_release.py said "digit" for both forms alike. The first form reads [A-Z0-9], the digits 0 to 9 alone, and the
second reads \\d, which in a str pattern of Python's re is every decimal digit (category Nd) that the Unicode database of
the interpreter knows: "finding S\u0661\u0662\u0660"
refused the page and "finding AB-\u0661\u0662" passed, and no sentence said so.

THE CLASS: a sentence of a rule names a character class by one word, digit or capital, where two parts of the expression
read two different sets. THE RULE HELD HERE: for every decimal digit and every capital letter the Unicode database of this interpreter knows, each
form decides
as the comment now says, and the comment names the sets with examples. The oracle is the Unicode Character Database through
unicodedata (categories Nd and Lu), not the expressions of the rule.
"""
import ast
import importlib.util
import io
import re
import sys
import tokenize
import unicodedata
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("_rr_ziffern_c700e9", REPO / "scripts" / "render_release.py")
_rr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_rr)

ASCII_ZIFFERN = "0123456789"
ASCII_GROSS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _alle(kategorie):
    """Every code point of `kategorie` in the Unicode Character Database of this interpreter, surrogates left out."""
    return [chr(c) for c in range(sys.maxunicode + 1)
            if not 0xD800 <= c <= 0xDFFF and unicodedata.category(chr(c)) == kategorie]


def _kommentar():
    quelle = (REPO / "scripts" / "render_release.py").read_text(encoding="utf-8")
    return " ".join(z.strip().lstrip("#: ").strip() for z in quelle.splitlines())


def test_RED_each_form_reads_the_digits_and_capitals_the_comment_names():
    ziffern = _alle("Nd")
    assert len(ziffern) > 600 and set(ASCII_ZIFFERN) <= set(ziffern)
    for d in ziffern:
        # the second form: one to four capitals, then decimal digits of any script this interpreter's database knows
        assert _rr.interne_marken(f"finding S{d}{d}"), ("the second form reads every decimal digit", hex(ord(d)))
        # the first form: a part after a dash begins with a digit 0 to 9 alone
        assert bool(_rr.interne_marken(f"finding AB-{d}{d}")) is (d in ASCII_ZIFFERN), ("the first form", hex(ord(d)))
    grosse = _alle("Lu")
    assert len(grosse) > 1000 and set(ASCII_GROSS) <= set(grosse)
    for c in grosse:
        assert bool(_rr.interne_marken(f"finding {c}5")) is (c in ASCII_GROSS), ("a capital is one of A to Z", hex(ord(c)))
    kommentar = _kommentar()
    for words in ('"finding \u00c95"', '"finding S\u0661\u0662\u0660"', '"finding AB-\u0661\u0662"', "one of the digits 0 to 9 in the first form",
                  "in the second, every decimal digit that the Unicode database of the interpreter running the rule knows",
                  "a capital A to Z in both forms",
                  "then one or more decimal digits of any script"):
        assert words in kommentar, words


#: A SENTENCE THAT NAMES A SET OF UNICODE NAMES THE DATABASE OF THE INTERPRETER (eleventh delta reading of deep gate E for
#: 7.0.0, findings C700ED11-L3-01 and -02). The comment said "every decimal digit of Unicode" and "a letter outside ASCII";
#: the re module reads the Unicode database of the interpreter that runs it, so under Python 3.12 (Unicode 15.0) a decimal
#: digit a later version added is no digit, and a letter a later version added is no word character. The same words stood
#: in four comments of src/ on `\\d`. Every sentence of the prose of src/ and scripts/ that names such a set names the
#: interpreter.
#:
#: TWELFTH DELTA READING (findings L6E12-03, C700ED12-L3-03, -04 and -05): the guard knew three wordings and read src/ and
#: scripts/, and four sentences passed it ("are Unicode-wide", "digits of other scripts", "a word character in ANY script",
#: "took Unicode digits"), one more in the docstring of a rule under tests/. So the guard no longer lists wordings. A
#: sentence that ties a character class (`\\d`, `\\w`, `isdigit` and its kin, a word character, a digit the sentence
#: qualifies by a set: a decimal digit, a Unicode digit, the digits of a script) to a set beyond ASCII (Unicode, other,
#: any, every or all scripts, outside or beyond ASCII, non-ASCII, Unicode-wide, category Nd or Nl) names the interpreter,
#: in the prose of src/, scripts/ and tests/, where text in quotation marks is a citation and not read. Every Python file
#: of the three folders is read; one that does not parse fails the guard rather than being passed over. A digit alone is
#: no class: a hex digit, the `<digit>` of a list marker and the digits a test feeds in are decided by no class of re or
#: str, and the first run of this guard read four such sentences (the negative control below).
#:
#: THIRTEENTH DELTA READING (findings L6E13-02, C700ED13-L3-04 and -05): three sentences passed the guard of the twelfth.
#: One tied `isdigit` to "the Arabic-Indic digits" and to the example '²', a set named by a script and a character, not by
#: the words above; two tied `\\s` to Unicode, a class the guard did not know. So the classes also take `\\s`, `isspace`
#: and `isprintable`, and a set beyond ASCII is also named by a script (Arabic-Indic, Devanagari, Bengali, Thai, fullwidth,
#: superscript) or by an example: one letter or digit outside ASCII in single quotes or backticks. And a sentence that
#: names `\\d` and `isdigit` together names which set each reads, decimal digits (category Nd) for `\\d`: the third
#: sentence, in policy.py, said the two "read every digit", while `isdigit` reads '²' and `\\d` does not. The method names are
#: read as Python writes them, in small letters and not after `unicode.`, since Go's `unicode.IsSpace` reads Go's tables and not
#: the interpreter's (the first run of this extension read five sentences on it); this file, which describes the forms, is not
#: read; and every sentence that fails is reported, not only the first, which hid three neighbours behind it.
KLASSENWORT = re.compile(r"\\[dws]|(?-i:(?<!unicode\.)\b(?:isdigit|isalnum|isalpha|isdecimal|isnumeric|isspace|isprintable)\b)"
                         r"|word characters?"
                         r"|decimal digits?|\bUnicode (?:decimal )?digits?|\bdigits? of (?:other|any|every|all) scripts?", re.I)
JENSEITS_ASCII = re.compile(r"\bUnicode\b|\b(?:other|any|every|all) scripts?\b|beyond ASCII|outside ASCII|non-ASCII"
                            r"|Unicode-wide|category N[dl]\b|\b(?:Arabic-Indic|Devanagari|Bengali|Thai|fullwidth|superscript)\b",
                            re.I)
ZITAT = re.compile(r"\"[^\"]*\"|\u201c[^\u201d]*\u201d|\u201e[^\u201c\u201d]*[\u201c\u201d]")
#: An example of a character beyond ASCII: one letter or digit outside ASCII alone in single quotes or backticks ('²').
BEISPIEL = re.compile(r"['`]([^\x00-\x7f])['`]")
#: FOURTEENTH DELTA READING (findings L6E14-01, C700ED14-L3-05 and -06): eleven sentences passed the guard of the
#: thirteenth. It told a set beyond ASCII from a list of forms, struck every text in double quotation marks as a citation
#: with the examples in it ("²"), and read no code point written as U+00A0 or \u0663 and no name of a space ("a no-break
#: space", NBSP). A list of the forms of an example is one form short each time. So a sentence also ties a class to a set
#: beyond ASCII when it holds an example of the set that class reads: a character outside ASCII in quotation marks or
#: backticks (at most 12 characters between them) or within the four words after "such as", "e.g.", "for example" or
#: "like" (fifteenth delta reading: "such as the digit" kept the example out of a guard that read the word right after); a code point
#: (U+XXXX, \uXXXX, \UXXXXXXXX, or \xNN from 0x80 on); and, for `\s` and `isspace`, the name of a space. An example counts
#: for the class whose set holds it, by its category in the Unicode database of the interpreter running the guard: a number
#: (N) for `\d`, `isdigit` and their kin, a separator (Z) for `\s` and `isspace`, a letter or a number for `\w`, `isalnum`
#: and `isalpha`, a letter, number, punctuation, symbol or separator for `isprintable`; a code point that database leaves
#: unassigned counts for each. A character outside ASCII in the running text, unquoted, is no example (a dash in a German
#: comment, the box-drawing line of a heading), and text in quotation marks still names no class.
#:
#: FIFTEENTH DELTA READING (finding L6E15-05): the name of a space was a hand list, and five names that `\s` reads passed the
#: guard (OGHAM SPACE MARK, EN QUAD, EM QUAD, PUNCTUATION SPACE, MEDIUM MATHEMATICAL SPACE). A hand list of the names of a set
#: is one name short as a list of forms is. So the names are read from the Unicode database of the interpreter running the
#: guard: every name `unicodedata.name` gives a character outside ASCII that `\s` or `isspace` reads, in any case and with
#: an s for the plural, and beside them the short forms and wordings no database names (NBSP, NNBSP, ZWSP, a non-breaking,
#: narrow or zero-width space).
KLASSEN_MENGE = (
    (re.compile(r"\\d|(?-i:\b(?:isdigit|isdecimal|isnumeric)\b)|decimal digits?|\bUnicode (?:decimal )?digits?", re.I), "N"),
    (re.compile(r"\\s|(?-i:(?<!unicode\.)\bisspace\b)", re.I), "Z"),
    (re.compile(r"\\w|(?-i:\b(?:isalnum|isalpha)\b)|word characters?", re.I), "LN"),
    (re.compile(r"(?-i:\bisprintable\b)", re.I), "LNPSZ"),
)
CODEPUNKT = re.compile(r"\bU\+([0-9A-Fa-f]{4,6})\b|\\u([0-9A-Fa-f]{4})|\\U([0-9A-Fa-f]{8})|\\x([89A-Fa-f][0-9A-Fa-f])")
LEERZEICHEN_NAMEN = sorted({unicodedata.name(chr(c)) for c in range(0x80, sys.maxunicode + 1)
                            if not 0xD800 <= c <= 0xDFFF and (re.fullmatch(r"\s", chr(c)) or chr(c).isspace())
                            and unicodedata.name(chr(c), None)}, key=len, reverse=True)
LEERNAME = re.compile(r"\b(?:" + "|".join(re.escape(n).replace(r"\ ", r"\s+") for n in LEERZEICHEN_NAMEN) + r")s?\b"
                      r"|\b(?:no-break|non-breaking|narrow(?: no-break)?|thin|hair|figure|ideographic|em|en|zero[- ]width)\s+spaces?\b"
                      r"|\bNBSP\b|\bNNBSP\b|\bZWSP\b", re.I)
ANGEFUEHRT = re.compile(r"['\"`\u201c\u2018]([^'\"`\u201d\u2019\n]{1,12})['\"`\u201d\u2019]")
SOLCHE = re.compile(r"\b(?:such as|e\.g\.|for example|like)\s+((?:\S+\s+){0,3}\S+(?:\s+(?:or|and)\s+\S+)*)")


def _beispiele(satz):
    """The examples of a sentence (see FOURTEENTH DELTA READING above): each character outside ASCII in quotation marks or
    backticks or within the four words after such as, e.g., for example or like, and each code point written as one."""
    zeichen = [c for m in ANGEFUEHRT.finditer(satz) for c in m.group(1) if ord(c) > 0x7F]
    zeichen += [c for m in SOLCHE.finditer(satz) for c in m.group(1) if ord(c) > 0x7F]
    for m in CODEPUNKT.finditer(satz):
        wert = int(next(g for g in m.groups() if g), 16)
        if wert <= 0x10FFFF:
            zeichen.append(chr(wert))
    return zeichen


def _nennt_eine_menge(satz):
    """Whether a sentence ties a character class to a set beyond ASCII, a class in quotation marks left out: by a word for
    such a set, by an example in single quotes or backticks, or by an example of the set its class reads."""
    ohne = ZITAT.sub(" ", satz)
    if not KLASSENWORT.search(ohne):
        return False
    beispiel = any(unicodedata.category(c)[0] in "LN" for c in BEISPIEL.findall(ohne))
    if JENSEITS_ASCII.search(ohne) or beispiel:
        return True
    kategorien = "".join(k for muster, k in KLASSEN_MENGE if muster.search(ohne))
    for c in _beispiele(satz):
        kategorie = unicodedata.category(c)
        if kategorie == "Cn" or kategorie[0] in kategorien:
            return True
    return "Z" in kategorien and bool(LEERNAME.search(satz))


def _verschmilzt_d_und_isdigit(satz):
    """Whether a sentence names `\\d` and `isdigit` together without saying that `\\d` reads decimal digits (category Nd)."""
    ohne = ZITAT.sub(" ", satz)
    return bool(re.search(r"\\d", ohne) and re.search(r"\bisdigit\b", ohne) and not re.search(r"category Nd|decimal digit", ohne))


def _prosa(quelle):
    """The prose of a module: each run of comment lines on consecutive lines as one text, and every docstring."""
    stuecke, block, letzte = [], [], None
    for tok in tokenize.generate_tokens(io.StringIO(quelle).readline):
        if tok.type == tokenize.COMMENT:
            if letzte is not None and tok.start[0] != letzte + 1:
                stuecke.append(" ".join(block))
                block = []
            block.append(tok.string.lstrip("#:").strip())
            letzte = tok.start[0]
    if block:
        stuecke.append(" ".join(block))
    for knoten in ast.walk(ast.parse(quelle)):
        if isinstance(knoten, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            doc = ast.get_docstring(knoten, clean=True)
            if doc:
                stuecke.append(doc)
    return [" ".join(s.split()) for s in stuecke]


def _saetze(text):
    return re.split(r"(?<=\.)\s+(?=[A-Z`(\"'])", text)


def test_RED_a_sentence_that_names_a_set_of_unicode_names_the_interpreter():
    gefunden, dateien, fehler = 0, 0, []
    for ordner in (REPO / "src" / "proofbundle", REPO / "scripts", REPO / "tests"):
        for pfad in sorted(ordner.rglob("*.py")):
            dateien += 1
            if pfad.resolve() == Path(__file__).resolve():
                continue
            for stueck in _prosa(pfad.read_text(encoding="utf-8")):
                for satz in _saetze(stueck):
                    if _nennt_eine_menge(satz):
                        gefunden += 1
                        # case aside: a German comment writes the noun with a capital ("des Interpreters")
                        if "interpreter" not in satz.lower() or _verschmilzt_d_und_isdigit(satz):
                            fehler.append((str(pfad.relative_to(REPO)), satz[:200]))
    assert fehler == [], fehler
    assert dateien > 1000, "the guard reads the three folders"
    # 45 measured at the fourteenth delta reading's fix (33 at the thirteenth), this file and the sentences on Go's
    # unicode.IsSpace not read
    assert gefunden >= 40, ("the guard reads the sentences it was written for", gefunden)


def test_control_the_sentences_of_3c2ec49d_are_caught():
    for alt in ("#:   passes; a digit is one of the digits 0 to 9 in the first form and every decimal digit of Unicode in the second\n"
                "#:   (\\d of Python's re, category Nd), so it refuses the page.",
                "#:   of Python's re at their ends, so a word character right beside an id, such as an underscore or a letter outside\n"
                "#:   ASCII, keeps it from matching.",
                "# [0-9], not \\d: in a str pattern \\d is every\n# Unicode decimal digit, which int() then reads as a number.\n"):
        saetze = [s for p in _prosa(alt) for s in _saetze(p) if _nennt_eine_menge(s)]
        assert len(saetze) == 1 and "interpreter" not in saetze[0], saetze


def test_control_the_sentences_of_c7c726ca_are_caught():
    """The five sentences the twelfth delta reading found past the guard of the eleventh, as they stood at c7c726ca: each is
    read as naming a set, and none names the interpreter. A citation in quotation marks is not read."""
    for alt in ("# refuses. An explicit class, because `\\d` and `isdigit` are\n# Unicode-wide.\n",
                "# `str.isdigit()` also held for digits of other scripts and a root was only measured.\n",
                "#: is wider: a word character in ANY script, plus the punctuation an identifier may carry.\n",
                '"""every RFC3339 and 0.1.x pattern in eight modules took Unicode digits, so it accepted a fullwidth date."""\n',
                '"""A path runs on over the word characters of Python\'s re (letters, digits and the underscore, beyond ASCII '
                'too, such as \u00bd), dots, hyphens and slashes."""\n'):
        saetze = [s for p in _prosa(alt) for s in _saetze(p) if _nennt_eine_menge(s)]
        assert len(saetze) == 1 and "interpreter" not in saetze[0], (alt, saetze)
    zitat = '# The comment said "every decimal digit of Unicode" and was fixed.\n'
    assert [s for p in _prosa(zitat) for s in _saetze(p) if _nennt_eine_menge(s)] == []
    # A digit alone is no class: the four sentences the first run of the widened guard read name no set a class reads.
    for kein in ("# A commitment is ``sha256:`` and hex digits, so one outside ASCII matches nothing.\n",
                 "# A line that starts with `<digit>.` reads as a block start; the patterns are ASCII, so Unicode-homoglyph "
                 "evasion is a residual.\n",
                 "# (4) End to end, agent-review's time and version in non-ASCII digits.\n",
                 "# non-ASCII digits and a zero width\n"):
        assert [s for p in _prosa(kein) for s in _saetze(p) if _nennt_eine_menge(s)] == [], kein


def test_control_the_sentences_of_6897f22a_are_caught():
    """The three sentences the thirteenth delta reading found past the guard of the twelfth, as they stood at 6897f22a: each
    is read as naming a set and none names the interpreter, and the sentence of policy.py names \\d and isdigit as one set."""
    for alt in ("    # held before, ASCII digits only (release-review #7: str.isdigit() is True for '\u00b2' and Arabic-Indic digits), no\n",
                "#: A URI as a scheme, a colon and no whitespace or control character, in ASCII classes only: `\\s` is a\n"
                "#: Unicode class in Python and another one in ECMA-262, so a schema validator would read it differently.\n"):
        saetze = [s for p in _prosa(alt) for s in _saetze(p) if _nennt_eine_menge(s)]
        assert len(saetze) == 1 and "interpreter" not in saetze[0], (alt, saetze)
    alt = ("# line refuses. An explicit class, because `\\d` and `isdigit` read every digit the Unicode database of the\n"
           "# interpreter knows, a set that grows with the Python version.\n")
    saetze = [s for p in _prosa(alt) for s in _saetze(p) if _nennt_eine_menge(s)]
    assert len(saetze) == 1 and _verschmilzt_d_und_isdigit(saetze[0]), saetze
    # A German comment with an umlaut and no example in quotes names no set by that letter alone.
    assert [s for p in _prosa("# Die Pruefung ueber isdigit fuer die Hoehe.\n") for s in _saetze(p) if _nennt_eine_menge(s)] == []


#: The eleven sentences the fourteenth delta reading found past the guard of the thirteenth (L6E14-01, C700ED14-L3-05 and
#: -06, and one in the changelog test that no lens named), as they stood at a452454e, each with its file.
SAETZE_A452454E = (
    ('src/proofbundle/cli.py',
     '`bytes.fromhex` took ASCII white space between the byte pairs, so `--bitcoin-header` put into the header map a root the policy loader refuses, and `--bundled-header` asked `str.isdigit()` of a height, which also holds for "٣", "８００" and "²" (the reading of pull request 439, Z2, and its neighbour).'),
    ('scripts/b7_release_scope_title_gate.py',
     '`\\s` in Python matches U+00A0 and U+2009 as well, so `[6.1.0<narrow space>A1] feat(x): y` passed.'),
    ('scripts/check_version_and_changelog.py',
     'An ATX heading needs a space or a tab after its hashes; `\\s` would also take U+2028 or a no-break space, and `*` no space at all (fifth reading of 2026-11-01).'),
    ('scripts/render_site_data.py',
     'ASCII DIGITS ONLY: `str.isdigit` accepts "²", which `int()` refuses, so a folder of that name made the sort raise (measured by a review lens, on main as well).'),
    ('tests/_schema_oracle.py',
     'Measured 2026-09-26: jsonschema 4.26 accepted "a"*64 + "\\n" for `^[0-9a-f]{64}$` and "0.1.\\u0663" for `^0\\.1\\.\\d+$`, so a generator using it as the oracle could not see either reading in a validator.'),
    ('tests/test_no_local_path_ships_in_the_package.py',
     'A name that starts with another digit, such as ² or ½, starts with a word character that is no decimal digit and is read (thirteenth delta reading of deep gate E for 7.0.0, finding L6E13-02: this sentence said a name that starts with a digit is not read).'),
    ('tests/test_origin_quorum_rule.py',
     'A name carrying NBSP (Zs, isspace) or ZWSP (Cf) looks identical to the origin yet is byte-different, so the name compare would miss it. _parse_witness_vkey now rejects such a name (the emit path always did) — the vkey is malformed, so the line cannot count.'),
    ('tests/test_plugin_pin_is_the_newest_release.py',
     'After a tag name `\\s` takes more than the blank and tab the specification names, such as U+00A0, and so does markdown-it 4.2.0, which opens a block there and renders no heading after it: where the two disagree the case stops, since a reader that follows either one reads a heading the other does not render (a tenth and a thirteenth pre-run, Codex, P2, each noted).'),
    ('tests/test_release_scope_title_gate.py',
     '`\\s` in Python matches U+00A0 and U+2009 as readily as a space, and it matches a newline, so the anchored expression bound the first line and said nothing about the rest.'),
    ('tests/test_site_data_every_value_with_its_source.py',
     '`str.isdigit` accepts "²" and `int()` refuses it, so the numeric sort raised.'),
    ('tests/test_the_changelog_section_of_the_version_opens_with_prose.py',
     "── a version heading is an ATX heading as CommonMark reads it (fifth reading of 2026-11-01, sol-pro, P1, and the owner's answer A on card OA-acecdb2300) ────────────────────────────────────────────────────────────────────────────── `^##\\s*\\[` took Python's whitespace, U+2028 and a no-break space included, and no space at all, for the space an ATX heading needs after its `##`."),
)


def test_control_the_sentences_of_a452454e_are_caught():
    """Each of the eleven is read as naming a set and none names the interpreter; a character outside ASCII in the running
    text, unquoted, is no example, and the name of a space counts only beside `\\s` or `isspace`."""
    for pfad, satz in SAETZE_A452454E:
        assert _nennt_eine_menge(satz) and "interpreter" not in satz.lower(), (pfad, satz[:80])
    for kein in ("Die Funktion ist per Konstruktion eine Whitelist (`isprintable()`) und deckt alle zwoelf ab \u2014 gedeckt war "
                 "bisher die FUNKTION.",
                 "\u2500\u2500 a version heading is an ATX heading as CommonMark reads it \u2500\u2500",
                 "A name may carry a no-break space, and `isdigit` refuses it."):
        assert not _nennt_eine_menge(kein), kein


def test_RED_a_letter_or_digit_the_interpreter_does_not_know_is_none_to_the_rule():
    """C700ED11-L3-01 and -02, by a generator over the code points the Unicode database of this interpreter leaves unassigned
    (category Cn), every 97th from U+0080 and U+10D50 where it is one: none is a word character of re, so beside an id the
    word boundary stands and the id is caught, and none is a digit of the second form. The oracle is unicodedata of this
    interpreter and re asked for one character at a time, not the expressions of the rule."""
    unbekannt = [chr(c) for c in range(0x80, sys.maxunicode + 1, 97)
                 if not 0xD800 <= c <= 0xDFFF and unicodedata.category(chr(c)) == "Cn"]
    if unicodedata.category("\U00010d50") == "Cn":
        unbekannt.append("\U00010d50")
    assert len(unbekannt) > 1000
    for c in unbekannt:
        assert re.fullmatch(r"\w", c) is None, hex(ord(c))
        assert _rr.interne_marken(f"finding G5{c}"), ("the boundary stands beside an unassigned code point", hex(ord(c)))
        assert not _rr.interne_marken(f"finding S{c}{c}"), ("an unassigned code point is no digit", hex(ord(c)))
    kommentar = _kommentar()
    for words in ("the Unicode database of the interpreter running the rule knows", "``unicodedata.unidata_version``",
                  "U+10D50, unassigned in the databases of Python 3.10 to 3.13"):
        assert words in kommentar, words


def test_control_the_shape_comment_of_b34a9294_named_no_set():
    alt = ("#: The shape: a capital, then capitals, small letters or digits, then one or more parts after a dash that each begin\n"
           "#: with a capital or a digit (C700E-L1-01, RT-04, F-9, SHA-1, ML-DSA-65, L3-620v6-T15, R6b-1, Abc-1); or one to four\n"
           "#: capitals, then one or more digits, then one letter at most (S120, L4, R6b, ES256, OP17), in this order: a word\n")
    assert "0 to 9" not in alt and "decimal digits of any script" not in alt
    assert _rr.interne_marken("finding S\u0661\u0662\u0660") and not _rr.interne_marken("finding AB-\u0661\u0662")


def test_RED_every_name_of_a_space_that_s_reads_ties_the_class_to_its_set():
    """L6E15-05: for every character outside ASCII that `\\s` reads and the Unicode database of this interpreter names, a
    sentence that ties `\\s` to it by that name is read as naming a set. The oracle is unicodedata and re asked for one
    character at a time, not LEERNAME."""
    namen = [(hex(c), unicodedata.name(chr(c))) for c in range(0x80, sys.maxunicode + 1)
             if not 0xD800 <= c <= 0xDFFF and re.fullmatch(r"\s", chr(c)) and unicodedata.name(chr(c), None)]
    assert len(namen) >= 18, namen
    fehlt = [(c, n) for c, n in namen if not _nennt_eine_menge(f"`\\s` in Python also matches the {n.lower()}, so the title passed.")]
    assert fehlt == [], fehlt


def test_control_the_hand_list_of_8794793a_misses_five_names():
    alt = re.compile(r"\b(?:no-break|non-breaking|narrow(?: no-break)?|thin|hair|figure|ideographic|em|en|zero[- ]width)\s+spaces?\b"
                     r"|\bNBSP\b|\bNNBSP\b|\bZWSP\b|\bline separator\b|\bparagraph separator\b", re.I)
    fehlt = sorted(n for n in ("OGHAM SPACE MARK", "EN QUAD", "EM QUAD", "PUNCTUATION SPACE", "MEDIUM MATHEMATICAL SPACE")
                   if not alt.search(f"the {n.lower()}"))
    assert len(fehlt) == 5, fehlt
    assert all(LEERNAME.search(f"the {n.lower()}") for n in fehlt)


def test_an_example_within_four_words_after_such_as_is_read():
    """The neighbour L6 named beside L6E15-05: an article or a noun between "such as" and the example."""
    assert _nennt_eine_menge("`isdigit` holds for a digit of another script, such as the digit \u0663, and int() refuses it.")
    assert not _nennt_eine_menge("`isdigit` holds for such as the ASCII digit 3 only.")
