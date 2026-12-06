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
        # the second form: one to four capitals, then decimal digits of any script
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
UNICODE_MENGE = re.compile(r"every (?:Unicode )?decimal digit|decimal digits? of any script|letters? outside ASCII", re.I)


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
    gefunden = 0
    for pfad in sorted(list((REPO / "src" / "proofbundle").rglob("*.py")) + list((REPO / "scripts").rglob("*.py"))):
        for stueck in _prosa(pfad.read_text(encoding="utf-8")):
            for satz in _saetze(stueck):
                if UNICODE_MENGE.search(satz):
                    gefunden += 1
                    assert "interpreter" in satz, (pfad.name, satz[:200])
    assert gefunden >= 7, "the guard reads the sentences it was written for"


def test_control_the_sentences_of_3c2ec49d_are_caught():
    for alt in ("#:   passes; a digit is one of the digits 0 to 9 in the first form and every decimal digit of Unicode in the second\n"
                "#:   (\\d of Python's re, category Nd), so it refuses the page.",
                "#:   of Python's re at their ends, so a word character right beside an id, such as an underscore or a letter outside\n"
                "#:   ASCII, keeps it from matching.",
                "# [0-9], not \\d: in a str pattern \\d is every\n# Unicode decimal digit, which int() then reads as a number.\n"):
        saetze = [s for p in _prosa(alt) for s in _saetze(p) if UNICODE_MENGE.search(s)]
        assert len(saetze) == 1 and "interpreter" not in saetze[0], saetze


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
