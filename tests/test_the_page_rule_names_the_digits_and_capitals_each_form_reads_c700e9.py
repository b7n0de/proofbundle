"""The page rule names which digits and capitals each form of KENNUNGSFORM reads.

Ninth delta reading of deep gate E for 7.0.0, finding C700ED9-L3-03 (P3). The comment above KENNUNGSFORM in
scripts/render_release.py said "digit" for both forms alike. The first form reads [A-Z0-9], the digits 0 to 9 alone, and the
second reads \\d, which in a str pattern of Python's re is every decimal digit of Unicode (category Nd): "finding S\u0661\u0662\u0660"
refused the page and "finding AB-\u0661\u0662" passed, and no sentence said so.

THE CLASS: a sentence of a rule names a character class by one word, digit or capital, where two parts of the expression
read two different sets. THE RULE HELD HERE: for every decimal digit and every capital letter of Unicode, each form decides
as the comment now says, and the comment names the sets with examples. The oracle is the Unicode Character Database through
unicodedata (categories Nd and Lu), not the expressions of the rule.
"""
import importlib.util
import sys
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
                  "every decimal digit of Unicode in the second", "a capital A to Z in both forms",
                  "then one or more decimal digits of any script"):
        assert words in kommentar, words


def test_control_the_shape_comment_of_b34a9294_named_no_set():
    alt = ("#: The shape: a capital, then capitals, small letters or digits, then one or more parts after a dash that each begin\n"
           "#: with a capital or a digit (C700E-L1-01, RT-04, F-9, SHA-1, ML-DSA-65, L3-620v6-T15, R6b-1, Abc-1); or one to four\n"
           "#: capitals, then one or more digits, then one letter at most (S120, L4, R6b, ES256, OP17), in this order: a word\n")
    assert "0 to 9" not in alt and "decimal digits of any script" not in alt
    assert _rr.interne_marken("finding S\u0661\u0662\u0660") and not _rr.interne_marken("finding AB-\u0661\u0662")
