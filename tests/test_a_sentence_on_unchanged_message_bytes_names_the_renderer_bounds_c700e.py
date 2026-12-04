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

The second delta reading of deep gate E for 7.0.0 found four more. The bound held only for values the reading at the
call hands on as they are (an object of another class is written as a stand-in), and a bytes past 256 characters and a
deque of 7 items were shortened under no named bound (L6E2-01). Two comments promised the bytes of `str(sorted())`
and of `str()` without a bound, and the guard here knew one wording only (L6E2-02); it now reads every wording of the
class, over comment and docstring lines joined. "Shortened where it is cut" did not hold for the order of a dict or an
int past the budget (L6E2-03). And a key the reading at the call does not keep, a `Fraction`, made `render_key_list`
and `validate_statement_shape` raise where the entry said they raise for no key (L6E2-07): the reading refuses such a
call before the body, as at every public function, and the sentences name that now.
"""
import collections
import datetime
import decimal
import enum
import fractions
import pathlib
import re
import sys
import unittest
from pathlib import Path

from proofbundle import agent_review
from proofbundle.budget import render_key_list, render_safe
from proofbundle.errors import ProofBundleError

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
    ("a bytes or a Decimal", b"x" * 253, b"x" * 254),
    ("at most 6 items", collections.deque(range(6)), collections.deque(range(7))),
    ("an object of another class", decimal.Decimal("1.5"), fractions.Fraction(1, 3)),
)

#: Values the reading at the call hands on as they are (`canonical._art_des_blatts`), each on its own and in a list.
KEPT_LEAVES = (1 + 2j, range(3), decimal.Decimal("-0.5"), datetime.date(2026, 12, 4), datetime.timedelta(days=1),
               datetime.datetime(2026, 12, 4, 21, 0), datetime.datetime(2026, 12, 4, tzinfo=datetime.timezone.utc),
               datetime.time(21, 0), pathlib.PurePosixPath("/x"), b"bytes", 1.5, None, True)


class _Colour(enum.Enum):
    RED = 1


#: Keys the reading at the call keeps (`canonical._schluessel_von`) and keys it does not keep, with no code of this
#: package as the oracle: the lists are those of the docstring of `_schluessel_von`.
KEPT_KEYS = (b"k", 5, 1.5, True, None, 1 + 2j, decimal.Decimal(1), range(2), datetime.date(2026, 1, 1),
             datetime.timedelta(1), datetime.datetime(2026, 1, 1), (1, "a"), frozenset({1}),
             type("Text", (str,), {})("k"))
REFUSED_KEYS = (fractions.Fraction(1, 3), _Colour.RED, object(), len,
                datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc))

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

    def test_every_value_the_reading_keeps_is_written_as_repr_alone_and_in_a_list(self):
        for v in KEPT_LEAVES:
            with self.subTest(value=repr(v)):
                self.assertEqual(render_safe(v), repr(v))
                self.assertEqual(render_safe([v]), repr([v]))

    def test_under_a_lowered_limit_a_container_holding_an_unwritable_int_is_named_by_its_type(self):
        alt = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(640)
        try:
            ergebnis = [render_safe(10 ** 700), render_safe([10 ** 700]), render_safe((10 ** 700,)),
                        render_safe({"a": 10 ** 700})]
        finally:
            sys.set_int_max_str_digits(alt)
        self.assertEqual(ergebnis, ["<unrenderable int>", "<unrenderable list>", "<unrenderable tuple>",
                                    "<unrenderable dict>"])

    def test_past_a_bound_a_value_is_cut_reordered_or_described_as_the_docstring_says(self):
        """L6E2-03: past the order bound a dict is written sorted at the same length, past the budget an int is
        described; past the length bounds a value is cut and says so."""
        unsortiert = {"b": 1, "a": 2}
        self.assertEqual(render_safe(unsortiert), "{'a': 2, 'b': 1}")
        self.assertEqual(len(render_safe(unsortiert)), len(repr(unsortiert)))
        self.assertEqual(render_safe(2 ** 8192), "<int, 8193 bits>")
        for lang in ("a" * 300, list(range(9)), [10 ** 64], _nested(5)):
            with self.subTest(value=repr(lang)[:20]):
                self.assertIn("...", render_safe(lang))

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


def _statement(key):
    return {"_type": agent_review.INTOTO_STATEMENT_TYPE, "subject": [{"name": "x", "digest": {key: "a" * 64}}]}


class AKeyTheReadingDoesNotKeepIsRefusedBeforeTheBodyAsNamed(unittest.TestCase):
    """L6E2-07: every key the reading at the call keeps is written and raises nothing, beside a text key and alone in
    the digest; every other key refuses the call before the body with a `ProofBundleError`, which the entry and both
    docstrings name."""

    def test_a_kept_key_raises_nowhere(self):
        for key in KEPT_KEYS:
            with self.subTest(key=repr(key)):
                self.assertIsInstance(render_key_list({key: 1, "a": 2}), str)
                self.assertIsInstance(render_safe({key: 1}), str)
                self.assertIsInstance(agent_review.validate_statement_shape(_statement(key), {}), list)

    def test_a_key_the_reading_does_not_keep_is_refused_before_the_body(self):
        for key in REFUSED_KEYS:
            with self.subTest(key=repr(key)):
                for aufruf in (lambda: render_key_list({key: 1, "a": 2}), lambda: render_safe({key: 1}),
                               lambda: agent_review.validate_statement_shape(_statement(key), {})):
                    with self.assertRaises(ProofBundleError) as fang:
                        aufruf()
                    self.assertEqual(type(fang.exception).__name__, "_StandUnkopierbar")

    def test_the_entry_and_both_docstrings_name_the_refusal(self):
        entry = _entry(_seven_zero_zero(), "`validate_statement_shape` names a digest key that is no string instead of "
                                           "raising.")
        for words in ("raises for no key that the reading at the call keeps",
                      "is refused before the body with a `ProofBundleError`", "`canonical._ein_stand`"):
            with self.subTest(words=words):
                self.assertIn(words, entry)
        self.assertIn("refuses the call before this body runs", " ".join(render_key_list.__doc__.split()))
        self.assertIn("is refused before the body", " ".join(render_safe.__doc__.split()))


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
                      "64 digits and 63 for a negative int", "already stands in sorted order",
                      "a bytes or a Decimal among them", "with at most 6 items", "as a stand-in of the reading",
                      "``<unrenderable list>``", "is written sorted, at the same length", "``<int, 8193 bits>``"):
            with self.subTest(words=words):
                self.assertIn(words, doc)


class EveryPromiseOfReprBytesInTheSourceNamesItsBounds(unittest.TestCase):
    """The delta reading found a further sentence (L3D-05): a comment in agent_review.py said that "an ordinary value
    renders as repr() did", with no bound. Each place in src/ that promises repr() bytes now names the bounds of
    render_safe, within the comment or docstring that makes the promise.

    The second delta reading found two more in other words (L6E2-02): "`render_key_list` gives the bytes
    `str(sorted(dig))` gave" in agent_review.py, across a line break of the comment, and "An ordinary int renders as
    `str()`" in _strict_cbor.py. The guard reads every wording of the class now, over comment and docstring lines
    joined, and a bound is "bounds" or "at most" near the promise."""

    VERSPRECHEN = re.compile(r"(?:renders|is written|writes it) as `*repr\(\)`* did"
                             r"|gives? the (?:bytes|text) `*str\(sorted|is the text `*str\(sorted"
                             r"|renders as `*str\(\)|byte-identical to `*repr\(\)"
                             r"|(?:bytes|text) `*(?:repr|str)\(.{0,30}?\)`* gave")
    ZEILENUMBRUCH = re.compile(r"\n[ \t]*#?[ \t]*")

    def _stellen_in(self, text):
        text = self.ZEILENUMBRUCH.sub(" ", text)
        for m in self.VERSPRECHEN.finditer(text):
            yield text[max(0, m.start() - 300):m.end() + 200]

    def _stellen(self):
        for pfad in sorted((REPO / "src" / "proofbundle").rglob("*.py")):
            for umgebung in self._stellen_in(pfad.read_text(encoding="utf-8")):
                yield pfad.name, umgebung

    @staticmethod
    def _nennt_grenze(umgebung):
        return "bounds" in umgebung or "at most" in umgebung

    def test_each_promise_names_the_bounds(self):
        stellen = list(self._stellen())
        self.assertGreaterEqual(len(stellen), 5, "the search found fewer promises than stand in src/")
        for name, umgebung in stellen:
            with self.subTest(datei=name, stelle=umgebung[300:360]):
                self.assertTrue(self._nennt_grenze(umgebung), umgebung)

    def test_control_the_old_comments_are_caught(self):
        for alt in ("# (CVE-2020-10735 cap) is described, not printed, and an ordinary value renders as repr() did.",
                    "        # a TypeError, where this function promises a list of errors. `render_key_list` gives the bytes\n"
                    "        # `str(sorted(dig))` gave for text keys and raises for none.",
                    "    message that names it (the public-surface generator, 2026-10-18). An ordinary int renders as `str()`."):
            with self.subTest(alt=alt[-40:]):
                stellen = list(self._stellen_in(alt))
                self.assertEqual(len(stellen), 1, alt)
                self.assertFalse(self._nennt_grenze(stellen[0]))


if __name__ == "__main__":
    unittest.main()
