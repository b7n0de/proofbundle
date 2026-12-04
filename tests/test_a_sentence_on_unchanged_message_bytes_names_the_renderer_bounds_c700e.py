"""A sentence that promises unchanged message bytes names the bounds of the renderer that writes them.

Deep gate E for 7.0.0, cloud lens L3, finding C700E-L3-06: the 7.0.0 entry on an integer that cannot be written in
decimal said "For an input that did not raise before, every verdict and every message text is unchanged." The five
verdict surfaces write the value through `budget.render_safe` now, which shortens a value past its bounds, so an
evidence pack whose `type` is a text of 300 characters, which never raised, got another refusal text. The same class
stood in the entry on `validate_statement_shape` and in the docstring of `budget.render_key_list`, which promised the
bytes of `str(sorted(keys))` for every string key; a key of 255 characters is shortened.

Each bound a sentence names is measured here on both sides, with `repr()`, `str()` or `str(sorted())` as the oracle,
so a sentence whose number no longer matches the renderer fails, and so does a renderer whose bound moves.
"""
import re
import unittest
from pathlib import Path

from proofbundle.budget import render_key_list, render_safe

REPO = Path(__file__).resolve().parent.parent


def _nested(levels):
    v = 1
    for _ in range(levels):
        v = [v]
    return v


#: (the words a sentence names the bound with, the value at the bound, the value one past it). The oracle is `repr()`.
REPR_BOUNDS = (
    ("254 characters", "a" * 254, "a" * 255),
    ("8 items", list(range(8)), list(range(9))),
    ("4 levels", _nested(4), _nested(5)),
    ("64 digits", [10 ** 63], [10 ** 64]),
    ("8192 bits", 2 ** 8191, 2 ** 8192),
    ("512 characters", ["a" * 250, "b" * 250, ""], ["a" * 250, "b" * 250, "c"]),
)


def _seven_zero_zero() -> str:
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    start = text.index("\n## [7.0.0]")
    return text[start:text.index("\n## [", start + 1)]


def _entry(section: str, title: str) -> str:
    for line in section.splitlines():
        if line.startswith("- **" + title + "**"):
            return line
    raise AssertionError("no entry titled %r in the 7.0.0 section" % title)


class TheBoundsAreMeasured(unittest.TestCase):

    def test_render_safe_writes_repr_up_to_each_bound_and_not_one_past(self):
        for words, inside, outside in REPR_BOUNDS:
            with self.subTest(bound=words):
                self.assertEqual(render_safe(inside), repr(inside))
                self.assertNotEqual(render_safe(outside), repr(outside))

    def test_a_text_on_its_own_without_quotes_is_whole_up_to_512_characters(self):
        self.assertEqual(render_safe("a" * 512, quote=False), "a" * 512)
        self.assertNotEqual(render_safe("a" * 513, quote=False), "a" * 513)

    def test_render_key_list_gives_the_bytes_of_sorted_up_to_254_characters(self):
        for n, same in ((1, True), (254, True), (255, False), (600, False)):
            with self.subTest(key_length=n):
                keys = {"k" * n: 1, "a": 2}
                self.assertEqual(render_key_list(keys) == str(sorted(keys)), same)


class TheSentencesNameTheBounds(unittest.TestCase):

    def test_the_entry_on_an_unwritable_integer_names_every_bound(self):
        entry = _entry(_seven_zero_zero(), "An integer that cannot be written in decimal no longer escapes a surface "
                                           "that promises a result.")
        start = entry.find("For an input that did not raise before, ")
        end = entry.find("as the docstring of `budget.render_safe` states", start)
        self.assertTrue(0 <= start < end, "the sentence and the reference to the docstring stand in the entry")
        sentence = entry[start:end]
        for words, _inside, _outside in REPR_BOUNDS:
            with self.subTest(bound=words):
                self.assertRegex(sentence, r"\bat most %s\b" % re.escape(words))
        self.assertIn("512 for a text on its own written without quotes", sentence)

    def test_no_entry_of_7_0_0_promises_every_message_text_unchanged_without_a_bound(self):
        self.assertNotIn("every verdict and every message text is unchanged", _seven_zero_zero())

    def test_the_entry_on_validate_statement_shape_names_the_key_bound(self):
        entry = _entry(_seven_zero_zero(), "`validate_statement_shape` names a digest key that is no string instead of "
                                           "raising.")
        self.assertIn("`str(sorted(keys))` gave for string keys of at most 254 characters", entry)

    def test_the_docstring_of_render_key_list_names_the_key_bound(self):
        self.assertIn("For string keys of at most 254 characters", " ".join(render_key_list.__doc__.split()))


if __name__ == "__main__":
    unittest.main()
