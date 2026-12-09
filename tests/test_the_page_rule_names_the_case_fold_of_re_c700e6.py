"""The page rule names what the case fold of `re` reads beyond the letters of its patterns.

Sixth delta reading of deep gate E for 7.0.0, finding C700ED6-L3-01 (P3). The comment of the page rule in
scripts/render_release.py says "NO SPELLING IS READ THAT THE PATTERNS DO NOT NAME. Each pattern reads its characters as
they stand in it", and the words before an id are read "in any case". FUNDWORT_DAVOR, PRUEFKLAMMER_DAVOR and the review
words of INTERNE_MARKEN are compiled with re.IGNORECASE, and Python's re then reads a letter i also as the dotless ı and
the dotted capital İ, and s also as the long ſ, so "the fındıng G5" and "(revıew of the release, G5)" refuse the page.
The comment now says so.

THE CLASS: a sentence about the spellings a rule reads is stated beside an expression whose flags read more than its
letters. THE RULE HELD HERE: each word the page rule reads before or around an id is refused in every spelling the case
fold of `re` gives its letters, and the comment names that fold with its three letters. The oracle is the documentation
of Python's re module, which names the letters IGNORECASE adds to the ASCII ones for a Unicode pattern: İ (U+0130),
ı (U+0131), ſ (U+017F) and the Kelvin sign K (U+212A); no word of these patterns has a k, so three of them apply.
"""
import importlib.util
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("_rr_fold_c700e6", REPO / "scripts" / "render_release.py")
_rr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_rr)

#: The letters the documentation of re names for IGNORECASE beyond ASCII, by the ASCII letter they stand for.
FOLD = {"i": ("ı", "İ"), "s": ("ſ",), "k": ("K",)}

#: (a text with the word in the context of a finding or in a review form, the word to spell otherwise)
FORMS = (
    ("the finding G5", "finding"), ("the findings G5", "findings"), ("the lens G5", "lens"), ("the lenses G5", "lenses"),
    ("the item G5", "item"), ("the register row G5", "register"), ("(review of the release, G5)", "review"),
    ("two review rounds", "review"), ("the jurors met", "jurors"), ("a class search ran", "class search"),
)


def _spellings(word):
    """Each spelling with one letter of `word` replaced by one fold letter of the documentation."""
    for i, ch in enumerate(word):
        for other in FOLD.get(ch.lower(), ()):
            yield word[:i] + other + word[i + 1:]


def test_RED_every_spelling_the_case_fold_gives_a_word_of_the_rule_refuses_the_page_and_the_comment_names_the_fold():
    checked = 0
    for text, word in FORMS:
        assert _rr.interne_marken(text), ("the ASCII form refuses the page", text)
        for spelling in _spellings(word):
            planted = text.replace(word, spelling, 1)
            assert _rr.interne_marken(planted), ("the case fold of re reads this spelling", planted)
            checked += 1
    assert checked >= 20, checked
    quelle = (REPO / "scripts" / "render_release.py").read_text(encoding="utf-8")
    kommentar = " ".join(z.strip().lstrip("#: ").strip() for z in quelle.splitlines())
    assert "reads the dotless ı and the dotted capital İ as i and the long ſ as s" in kommentar
    assert '"the fındıng G5"' in kommentar
    assert "in any case as the re module folds it" in kommentar


def test_control_a_listed_term_outside_a_finding_context_passes():
    assert _rr.interne_marken("No SHA-1 collision is known.") == []
    assert _rr.interne_marken("The rule G5 holds.") == []
