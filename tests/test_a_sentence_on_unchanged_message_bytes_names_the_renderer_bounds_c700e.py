"""A sentence that promises unchanged message bytes names the bounds of the renderer that writes them.

Deep gate E for 7.0.0, cloud lens L3, finding C700E-L3-06: the 7.0.0 entry on an integer that cannot be written in
decimal said "For an input that did not raise before, every verdict and every message text is unchanged." The five
verdict surfaces write the value through `budget.render_safe` now, which shortens a value past its bounds, so an
evidence pack whose `type` is a text of 300 characters, which never raised, got another refusal text. The same class
stood in the entry on `validate_statement_shape` and in the docstring of `budget.render_key_list`, which promised the
bytes of `str(sorted(keys))` for every string key; a key of 255 characters is shortened.

Each bound a sentence names is measured here on both sides, with `repr()`, `str()` or `str(sorted())` as the oracle,
so a sentence whose number no longer matches the renderer fails, and so does a renderer whose bound moves.

The delta reading of deep gate E for 7.0.0 found two more (L6D-01, L6D-02). The bounds were stated in characters and
digits, and reprlib measures the written text: a text of 128 newlines, 128 characters, was shortened under "at most
254 characters", and -10**63 in a list under "at most 64 digits". The sentences name the written length now, and the
cases here hold a text with escapes and a negative integer on both sides. And `render_key_list` sorted the written
keys, so a quote moved a key: `{"sha256": h, "sha256 ": h}` gave `['sha256 ', 'sha256']`. It sorts string keys as
keys now, and the keys that showed it are cases here.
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
    ("256 characters, quotes included", "\n" * 127, "\n" * 128),
    ("254 characters of text", "a" * 254, "a" * 255),
    ("8 items", list(range(8)), list(range(9))),
    ("sorted order", {"a": 1, "b": 2}, {"b": 1, "a": 2}),
    ("4 levels", _nested(4), _nested(5)),
    ("64 digits", [10 ** 63], [10 ** 64]),
    ("63 for a negative integer", [-(10 ** 62)], [-(10 ** 63)]),
    ("8192 bits", 2 ** 8191, 2 ** 8192),
    ("512 characters in all", ["a" * 250, "b" * 250, ""], ["a" * 250, "b" * 250, "c"]),
)

#: Keys whose written text sorts in another order than the keys (L6D-01). The oracle is `str(sorted(keys))`.
KEY_ORDER_CASES = (
    {"sha256": "0" * 64, "sha256 ": "0" * 64},
    {"b'": "x", "a": "y"},
    {"sha1": "x", "sha1!": "y"},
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

    def test_a_set_is_written_sorted(self):
        """The delta reading found the order of a dict and a set (L3D-02): reprlib writes keys and items sorted. A set of
        small ints whose repr() is not in sorted order is written otherwise than repr(); one in sorted order is not."""
        unsortiert = next(s for s in ({8, 1}, {2 ** 40, 1}, {16, 2}) if repr(s) != "{" + ", ".join(map(repr, sorted(s))) + "}")
        self.assertNotEqual(render_safe(unsortiert), repr(unsortiert))
        self.assertEqual(render_safe({1, 2}), "{1, 2}")

    def test_a_text_on_its_own_without_quotes_is_whole_up_to_512_characters(self):
        self.assertEqual(render_safe("a" * 512, quote=False), "a" * 512)
        self.assertNotEqual(render_safe("a" * 513, quote=False), "a" * 513)

    def test_render_key_list_gives_the_bytes_of_sorted_up_to_254_characters(self):
        for n, same in ((1, True), (254, True), (255, False), (600, False)):
            with self.subTest(key_length=n):
                keys = {"k" * n: 1, "a": 2}
                self.assertEqual(render_key_list(keys) == str(sorted(keys)), same)

    def test_render_key_list_measures_a_key_by_its_written_length(self):
        for n, same in ((127, True), (128, False)):
            with self.subTest(backslashes=n):
                keys = {"\\" * n: 1, "a": 2}
                self.assertEqual(render_key_list(keys) == str(sorted(keys)), same)

    def test_render_key_list_sorts_string_keys_as_keys(self):
        for keys in KEY_ORDER_CASES:
            with self.subTest(keys=sorted(keys)):
                self.assertEqual(render_key_list(keys), str(sorted(keys)))

    def test_control_keys_of_mixed_types_are_written_and_never_raise(self):
        self.assertEqual(render_key_list({5: 1, "zzz": 1}), "['zzz', 5]")
        self.assertEqual(render_key_list(5), "[<unrenderable keys>]")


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
                self.assertRegex(sentence, r"\b%s\b" % re.escape(words))
        self.assertIn("512 for a text on its own written without quotes", sentence)

    def test_no_entry_of_7_0_0_promises_every_message_text_unchanged_without_a_bound(self):
        self.assertNotIn("every verdict and every message text is unchanged", _seven_zero_zero())

    def test_the_entry_on_validate_statement_shape_names_the_key_bound(self):
        entry = _entry(_seven_zero_zero(), "`validate_statement_shape` names a digest key that is no string instead of "
                                           "raising.")
        self.assertIn("`str(sorted(keys))` gave for string keys that `repr()` writes in at most 256 characters", entry)

    def test_the_docstring_of_render_key_list_names_the_key_bound(self):
        self.assertIn("For string keys whose ``repr()`` has at most 256 characters, quotes included",
                      " ".join(render_key_list.__doc__.split()))

    def test_the_docstring_of_render_safe_names_the_written_length(self):
        doc = " ".join(render_safe.__doc__.split())
        for words in ("in at most 256 characters, quotes included", "at most 254 characters of text",
                      "64 digits and 63 for a negative int", "already stands in sorted order"):
            with self.subTest(words=words):
                self.assertIn(words, doc)


class EveryPromiseOfReprBytesInTheSourceNamesItsBounds(unittest.TestCase):
    """The delta reading found a further sentence (L3D-05): a comment in agent_review.py said that "an ordinary value
    renders as repr() did", with no bound. Each place in src/ that promises repr() bytes now names the bounds of
    render_safe, within the comment or docstring that makes the promise."""

    VERSPRECHEN = re.compile(r"(?:renders|is written|writes it) as repr\(\) did")

    def _stellen(self):
        for pfad in sorted((REPO / "src" / "proofbundle").rglob("*.py")):
            text = pfad.read_text(encoding="utf-8")
            for m in self.VERSPRECHEN.finditer(text):
                yield pfad.name, text[max(0, m.start() - 300):m.end()]

    def test_each_promise_names_the_bounds(self):
        stellen = list(self._stellen())
        self.assertTrue(stellen, "no promise found; the search would hold vacuously")
        for name, umgebung in stellen:
            with self.subTest(datei=name):
                self.assertIn("bounds", umgebung)

    def test_control_the_old_comment_is_caught(self):
        alt = "# (CVE-2020-10735 cap) is described, not printed, and an ordinary value renders as repr() did."
        self.assertTrue(self.VERSPRECHEN.search(alt))
        self.assertNotIn("bounds", alt)


if __name__ == "__main__":
    unittest.main()
