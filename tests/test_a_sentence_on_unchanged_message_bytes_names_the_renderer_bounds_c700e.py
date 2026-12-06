"""A sentence that promises unchanged message bytes names the contract of the renderer that writes them.

Deep gate E for 7.0.0, cloud lens L3, finding C700E-L3-06: the 7.0.0 entry on an integer that cannot be written in
decimal said "For an input that did not raise before, every verdict and every message text is unchanged." The five
verdict surfaces write the value through `budget.render_safe` now, which shortens a value past its bounds, so an
evidence pack whose `type` is a text of 300 characters, which never raised, got another refusal text. The same class
stood in the entry on `validate_statement_shape` and in the docstring of `budget.render_key_list`, which promised the
bytes of `str(sorted(keys))` for every string key; a key of 255 characters is shortened.

The delta reading of deep gate E for 7.0.0 found two more (L6D-01, L6D-02): the bounds were stated in characters and
digits while reprlib measures the written text, and `render_key_list` sorted the written keys, so a quote moved a key.
The second delta reading found four more (L6E2-01, -02, -03, -07): values the reading at the call does not hand on as
they are, two comments without a bound, the form past a bound, and the refusal before the body.

THE CONTRACT INSTEAD OF A LIST (third delta reading of deep gate E for 7.0.0). The second statement of the bound listed
the types the reading at the call hands on and how each is written, and the third reading refuted it again and again
(findings L6E3-02 to L6E3-04, C700ED3-L1-01, -02, -05, -08 to -11): a time with a zone or a path in a set, an Enum
member, a namedtuple, a set without a sort order, an int past the budget in a list, a key of a subclass of str. Each fix
of one sentence had brought the next case. The docstrings now promise ``repr()`` for one class of values, a PLAIN VALUE
within named bounds, and for every other value only a bounded text, with its form left open; the refusal before the
body stays. The cases here measure both halves over generated values (three seeds), with ``repr()`` and ``str()`` as the
oracle for the first and the length of the text and the type of the exception for the second, and they measure each
named bound on both sides. The guard reads every promise of repr() or str() bytes in src/, over comment and docstring
lines joined, and asks that it names the plain value and the bounds.
"""
import ast
import collections
import datetime
import decimal
import enum
import fractions
import io
import pathlib
import random
import re
import sys
import tokenize
import unittest
from pathlib import Path

from proofbundle import agent_review
from proofbundle.budget import render_key_list, render_safe
from proofbundle.errors import ProofBundleError
from proofbundle.hashalg import verify_dual_hash

REPO = Path(__file__).resolve().parent.parent
SEEDS = (20261205, 7, 700)


def _nested(levels):
    v = 1
    for _ in range(levels):
        v = [v]
    return v


#: (the bound, a plain value at it, a plain value one past it). The oracle is `repr()`.
REPR_BOUNDS = (
    ("256 characters, quotes included", "\n" * 127, "\n" * 128),
    ("a text of 254 characters", "a" * 254, "a" * 255),
    ("bytes in 256 characters", b"x" * 253, b"x" * 254),
    ("8 items", list(range(8)), list(range(9))),
    ("keys in sorted order", {"a": 1, "b": 2}, {"b": 1, "a": 2}),
    ("4 levels", _nested(4), _nested(5)),
    ("64 characters for an int in a container", [10 ** 63], [10 ** 64]),
    ("its sign included", [-(10 ** 62)], [-(10 ** 63)]),
    ("8,192 bits", 2 ** 8191, 2 ** 8192),
    ("512 characters", ["a" * 250, "b" * 250, ""], ["a" * 250, "b" * 250, "c"]),
)


def _levels(v):
    if type(v) in (list, tuple):
        return 1 + max((_levels(x) for x in v), default=0)
    if type(v) is dict:
        return 1 + max((_levels(x) for x in v.values()), default=0)
    return 0


def _parts_within(v, top):
    """Each part of a plain value within the bounds of the contract, measured on `repr()` of the part."""
    t = type(v)
    if t in (list, tuple, dict):
        if len(v) > 8:
            return False
        if t is dict:
            keys = list(v)
            if any(type(k) is not str for k in keys) or keys != sorted(keys):
                return False
            return all(_parts_within(k, False) and _parts_within(x, False) for k, x in v.items())
        return all(_parts_within(x, False) for x in v)
    if t is int:
        return v.bit_length() <= 8192 if top else len(repr(v)) <= 64
    return len(repr(v)) <= 256


def _within(v):
    if type(v) is int:
        return v.bit_length() <= 8192
    return _levels(v) <= 4 and _parts_within(v, True) and len(repr(v)) <= 512


def _plain(rng, depth=0):
    kinds = ("str", "bytes", "int", "float", "bool", "none") + (("list", "tuple", "dict") if depth < 5 else ())
    kind = rng.choice(kinds)
    if kind == "str":
        return "".join(rng.choice("ab \n\t\\'\"é") for _ in range(rng.choice((0, 3, 40, 130, 260))))
    if kind == "bytes":
        return bytes(rng.randrange(256) for _ in range(rng.choice((0, 5, 70, 260))))
    if kind == "int":
        return rng.choice((rng.randint(-100, 100), rng.randint(-10 ** 20, 10 ** 20), 10 ** 63, -(10 ** 63), 2 ** 8191))
    if kind == "float":
        return rng.choice((rng.uniform(-1e6, 1e6), float("inf"), float("nan"), -0.0, 1e300))
    if kind == "bool":
        return rng.random() < 0.5
    if kind == "none":
        return None
    items = [_plain(rng, depth + 1) for _ in range(rng.choice((0, 1, 3, 8, 9)))]
    if kind == "list":
        return items
    if kind == "tuple":
        return tuple(items)
    keys = sorted({"".join(rng.choice("abc") for _ in range(rng.randint(1, 3))) for _ in items})
    return dict(zip(keys, items))


class _Colour(enum.Enum):
    RED = 1


class _Level(enum.IntEnum):
    A = 1


class _Text(str):
    pass


_Pair = collections.namedtuple("_Pair", "a b")


def _other(rng):
    """A value that is no plain value, or a plain value past a bound."""
    utc = datetime.timezone.utc
    makers = (
        lambda: _Text("sha256"), lambda: _Level.A, lambda: _Colour.RED, lambda: _Pair(1, 2),
        lambda: collections.OrderedDict(b=1, a=2), lambda: collections.deque(range(rng.randint(0, 12))),
        lambda: {None, 3, 1j}, lambda: {frozenset({1}), frozenset({2}), frozenset({3})}, lambda: {-3, "c"},
        lambda: frozenset({fractions.Fraction(1, 3)}), lambda: {datetime.datetime(2026, 12, 5, tzinfo=utc)},
        lambda: [datetime.time(1, tzinfo=utc)], lambda: {pathlib.PurePosixPath("/x")}, lambda: decimal.Decimal("1.5"),
        lambda: datetime.date(2026, 12, 5), lambda: datetime.timedelta(1), lambda: 1 + 2j, lambda: range(10 ** 50),
        lambda: fractions.Fraction(1, 3), lambda: object(), lambda: [2 ** 9000], lambda: {"k": 2 ** 9000},
        lambda: "a" * rng.randint(300, 900), lambda: list(range(rng.randint(9, 40))), lambda: _nested(rng.randint(5, 9)),
        lambda: {"b": 1, "a": 2}, lambda: {5: 1, "zzz": 1}, lambda: {fractions.Fraction(1, 3): 1},
        lambda: {_Colour.RED: 1}, lambda: [_plain(rng) for _ in range(20)],
    )
    return rng.choice(makers)()


class ThePlainValueContractHolds(unittest.TestCase):

    def test_a_plain_value_within_the_bounds_is_written_as_repr_and_str_without_quotes(self):
        for seed in SEEDS:
            rng = random.Random(seed)
            measured = 0
            for _ in range(3000):
                v = _plain(rng)
                if not _within(v):
                    continue
                measured += 1
                with self.subTest(seed=seed, value=repr(v)[:60]):
                    self.assertEqual(render_safe(v), repr(v))
                    self.assertEqual(render_safe(v, quote=False), str(v))
            self.assertGreater(measured, 500, "the generator measured too few plain values within the bounds")

    def test_every_other_value_is_a_bounded_text_or_refused_before_the_body(self):
        for seed in SEEDS:
            rng = random.Random(seed)
            refused = 0
            for _ in range(1500):
                v = _other(rng)
                try:
                    text = render_safe(v)
                except ProofBundleError as refusal:
                    self.assertEqual(type(refusal).__name__, "_StandUnkopierbar")
                    refused += 1
                    continue
                with self.subTest(seed=seed, value=type(v).__name__):
                    self.assertIsInstance(text, str)
                    self.assertLessEqual(len(text), 512)
            self.assertGreater(refused, 0, "the generator reached no refusal before the body")

    def test_each_bound_holds_on_both_sides(self):
        for words, inside, outside in REPR_BOUNDS:
            with self.subTest(bound=words):
                self.assertTrue(_within(inside) and not _within(outside), "the case is measured by the contract")
                self.assertEqual(render_safe(inside), repr(inside))
                self.assertNotEqual(render_safe(outside), repr(outside))

    def test_a_text_on_its_own_without_quotes_is_whole_up_to_512_characters(self):
        self.assertEqual(render_safe("a" * 512, quote=False), "a" * 512)
        self.assertNotEqual(render_safe("a" * 513, quote=False), "a" * 513)

    def test_under_a_lowered_limit_an_unwritable_int_is_a_bounded_text(self):
        alt = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(640)
        try:
            texts = [render_safe(10 ** 700), render_safe([10 ** 700]), render_safe({"a": 10 ** 700})]
        finally:
            sys.set_int_max_str_digits(alt)
        for text in texts:
            self.assertLessEqual(len(text), 512)


class TheKeyListContractHolds(unittest.TestCase):

    def test_plain_text_keys_give_the_bytes_of_str_sorted(self):
        for seed in SEEDS:
            rng = random.Random(seed)
            for _ in range(500):
                keys = {"".join(rng.choice("ab \n\\'\"") for _ in range(rng.choice((0, 2, 9, 126)))): 1
                        for _ in range(rng.randint(0, 6))}
                if all(len(repr(k)) <= 256 for k in keys):
                    with self.subTest(keys=sorted(keys)[:3]):
                        self.assertEqual(render_key_list(keys), str(sorted(keys)))

    def test_each_key_bound_holds_on_both_sides(self):
        for keys, same in (({"k" * 254: 1, "a": 2}, True), ({"k" * 255: 1, "a": 2}, False),
                           ({"\\" * 127: 1, "a": 2}, True), ({"\\" * 128: 1, "a": 2}, False),
                           ({"sha256": 1, "sha256 ": 2}, True), ({"b'": 1, "a": 2}, True)):
            with self.subTest(keys=sorted(keys)[0][:12]):
                self.assertEqual(render_key_list(keys) == str(sorted(keys)), same)

    def test_other_keys_give_a_bounded_list_and_never_raise_in_the_body(self):
        for keys in ({5: 1, "zzz": 1}, {_Text("sha256"): 1, "sha256 ": 2}, {10 ** 5000: 1}, {(1, "a"): 1}, 5):
            with self.subTest(keys=type(keys).__name__):
                text = render_key_list(keys)
                self.assertIsInstance(text, str)
                self.assertTrue(text.startswith("[") and text.endswith("]"))


def _statement(digest):
    return {"_type": agent_review.INTOTO_STATEMENT_TYPE, "subject": [{"name": "x", "digest": digest}]}


class _Separate(str):
    """A text key that writes as `sha512` and stays apart from the plain `sha512` in the caller's dict."""

    def __hash__(self):
        return 1

    def __eq__(self, other):
        return self is other


#: Keys the reading at the call keeps (`canonical._schluessel_von`) and keys it does not keep.
KEPT_KEYS = (b"k", 5, 1.5, True, None, 1 + 2j, decimal.Decimal(1), range(2), datetime.date(2026, 1, 1),
             datetime.timedelta(1), datetime.datetime(2026, 1, 1), (1, "a"), frozenset({1}), _Text("k"))
REFUSED_KEYS = (fractions.Fraction(1, 3), _Colour.RED, object(), len,
                datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc))


class AMappingTheReadingCannotTakeIsRefusedBeforeTheBody(unittest.TestCase):
    """L6E2-07 and C700ED3-L1-03: every key the reading at the call keeps is written and raises nothing; a key it does
    not keep, and two keys that meet as one in its copy, refuse the call before the body with a `ProofBundleError`."""

    def _refused(self, digest):
        for call in (lambda: render_key_list(digest), lambda: render_safe(digest),
                     lambda: agent_review.validate_statement_shape(_statement(digest), {})):
            with self.assertRaises(ProofBundleError) as refusal:
                call()
            self.assertEqual(type(refusal.exception).__name__, "_StandUnkopierbar")

    def test_a_kept_key_raises_nowhere(self):
        for key in KEPT_KEYS:
            with self.subTest(key=repr(key)):
                self.assertIsInstance(render_key_list({key: 1, "a": 2}), str)
                self.assertIsInstance(render_safe({key: 1}), str)
                self.assertIsInstance(agent_review.validate_statement_shape(_statement({key: "a" * 64}), {}), list)

    def test_a_key_the_reading_does_not_keep_is_refused_before_the_body(self):
        for key in REFUSED_KEYS:
            with self.subTest(key=repr(key)):
                self._refused({key: 1, "a": 2})

    def test_two_keys_that_meet_as_one_in_the_copy_are_refused_before_the_body(self):
        digest = {"sha512": "a" * 128, _Separate("sha512"): "b" * 128}
        self.assertEqual(len(digest), 2)
        self._refused(digest)


def _seven_zero_zero() -> str:
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    start = text.index("\n## [7.0.0]")
    return text[start:text.index("\n## [", start + 1)]


def _entry(section: str, title: str) -> str:
    for line in section.splitlines():
        if line.startswith("- **" + title + "**"):
            return line
    raise AssertionError("no entry titled %r in the 7.0.0 section" % title)


#: Words of the list the third delta reading refuted; no sentence of the contract carries them any more.
LIST_WORDS = ("as a stand-in", "a date and the like", "a deque is written", "with at most 6 items",
              "a bytes or a Decimal among them", "is written sorted, at the same length", "hands on as it is")


class TheSentencesNameTheContract(unittest.TestCase):

    def test_the_docstrings_state_the_plain_value_contract_and_no_list(self):
        safe = " ".join(render_safe.__doc__.split())
        keys = " ".join(render_key_list.__doc__.split())
        for words in ("A PLAIN VALUE is a ``str``, ``bytes``, ``int``, ``float`` or ``bool`` of exactly that type",
                      "``render_safe(v) == repr(v)``", "in at most 256 characters, quotes included",
                      "in at most 64 characters, its sign included", "at most 8 items", "at most 4 levels",
                      "at most 512 characters", "8,192 bits", "is not part of the contract",
                      "is refused before the body"):
            with self.subTest(words=words):
                self.assertIn(words, safe)
        for words in ("a ``str`` of exactly that type", "``str(sorted(keys))``", "are not part of the contract",
                      "refuses the call before this body runs", "two keys that meet as one in its copy"):
            with self.subTest(words=words):
                self.assertIn(words, keys)
        for words in LIST_WORDS:
            with self.subTest(gone=words):
                self.assertNotIn(words, safe)
                self.assertNotIn(words, keys)

    def test_the_entries_of_7_0_0_state_the_contract_and_no_list(self):
        section = _seven_zero_zero()
        integer = _entry(section, "An integer that cannot be written in decimal no longer escapes a surface that "
                                  "promises a result.")
        keys = _entry(section, "`validate_statement_shape` names a digest key that is no string instead of raising.")
        for words in ("a plain value within the bounds of the contract", "in at most 256 characters, quotes included",
                      "in at most 64 characters, its sign included", "at most 8 items", "at most 4 levels",
                      "at most 512 characters", "8192 bits", "whose form the contract does not fix"):
            with self.subTest(words=words):
                self.assertIn(words, integer)
        for words in ("when every key is a plain text", "whose order and form it does not promise",
                      "is refused before the body with a `ProofBundleError`", "`canonical._ein_stand`",
                      "two keys that meet as one in its copy"):
            with self.subTest(words=words):
                self.assertIn(words, keys)
        for words in LIST_WORDS:
            with self.subTest(gone=words):
                self.assertNotIn(words, integer)
                self.assertNotIn(words, keys)
        self.assertNotIn("every verdict and every message text is unchanged", section)


class EveryPromiseOfReprBytesInTheSourceNamesThePlainValue(unittest.TestCase):
    """The delta readings found promise after promise in other words (L3D-05, L6E2-02), and the third found two more
    that the guard did not read (C700ED3-L1-06 in hashalg.py, "byte-identical for every real id", and C700ED3-L1-07 in
    tlogproof.py, "in decimal as `str()` did"). The guard reads every wording of the class over comment and docstring
    lines joined, and a promise names the contract: the plain value, and the bounds or a length."""

    VERSPRECHEN = re.compile(r"(?:renders|is written|writes it) as `*repr\(\)`* did"
                             r"|gives? the (?:bytes|text) `*str\(sorted|is the text `*str\(sorted"
                             r"|renders as `*str\(\)|byte-identical to `*repr\(\)|quote=False keeps [^.]{0,60}?byte-identical"
                             r"|(?:bytes|text) `*(?:repr|str)\(.{0,30}?\)`* gave|as `*str\(\)`* did"
                             # fourth delta reading of deep gate E for 7.0.0, finding L6E4-06: two more wordings
                             r"|renders the bytes it rendered before|an exact int as its digits")
    ZEILENUMBRUCH = re.compile(r"\n[ \t]*#?[ \t]*")

    def _stellen_in(self, text):
        text = self.ZEILENUMBRUCH.sub(" ", text)
        for m in self.VERSPRECHEN.finditer(text):
            yield text[max(0, m.start() - 300):m.end() + 300]

    def _stellen(self):
        for pfad in sorted((REPO / "src" / "proofbundle").rglob("*.py")):
            for umgebung in self._stellen_in(pfad.read_text(encoding="utf-8")):
                yield pfad.name, umgebung

    #: The bound of an int on its own, in bits. A promise that names it names the condition the contract sets beside it
    #: (fifth delta reading of deep gate E for 7.0.0, findings L6E5-03 and C700ED5-L1-03: `trust_pack._zahl_text` and a
    #: comment in `agent_review.py` promised digits up to 8192 bits and a bounded text past them, and under a limit the
    #: host lowered to 640 digits an int of 2326 bits was neither).
    BITS = re.compile(r"8,?192 bits")

    @classmethod
    def _nennt_vertrag(cls, umgebung):
        return ("plain" in umgebung.lower() and ("bounds" in umgebung or "at most" in umgebung)
                and (cls.BITS.search(umgebung) is None or "can write it in decimal" in umgebung))

    def test_each_promise_names_the_plain_value_and_the_bounds(self):
        stellen = list(self._stellen())
        namen = {name for name, _ in stellen}
        self.assertTrue({"budget.py", "agent_review.py", "_strict_cbor.py", "hashalg.py", "attested_inference.py",
                         "trust_pack.py"} <= namen, namen)
        for name, umgebung in stellen:
            with self.subTest(datei=name, stelle=umgebung[300:360]):
                self.assertTrue(self._nennt_vertrag(umgebung), umgebung)

    #: A GENERAL SENTENCE THAT TIES A BIT LENGTH TO A CLASS OF INTS (sixth delta reading of deep gate E for 7.0.0, finding
    #: L6E6-02: `trust_pack._zahl_text` said `render_safe` describes an int past the int->str cap by its bit length). The
    #: contract of `render_safe` leaves the form of a bounded text open, and an int within 8192 bits that the interpreter
    #: cannot write in decimal gets another form. A concrete example for one value past the budget, such as `10**5000`
    #: in agent_review.py, names today's form of that one value and is not of this class.
    BITLAENGE = re.compile(r"(?:describes|writes|renders)\s+(?:such\s+an?|an?|every|each)\s+(?:\w+\s+)?ints?\b"
                           r"[^.]{0,80}?by\s+its\s+bit\s+length")

    def test_RED_no_general_sentence_ties_a_bit_length_to_a_class_of_ints(self):
        for pfad in sorted((REPO / "src" / "proofbundle").rglob("*.py")):
            if pfad.name == "budget.py":     # the contract itself, which names the form as open
                continue
            text = self.ZEILENUMBRUCH.sub(" ", pfad.read_text(encoding="utf-8"))
            with self.subTest(datei=pfad.name):
                self.assertIsNone(self.BITLAENGE.search(text), pfad.name)

    def test_control_the_bit_length_sentence_of_312ba0eb_is_caught(self):
        alt = ("    raised out of the message that explains the refusal. `render_safe` describes such an int by its bit\n"
               "    length, and for an exact int it runs no method of the caller's.")
        self.assertIsNotNone(self.BITLAENGE.search(self.ZEILENUMBRUCH.sub(" ", alt)))
        beispiel = "    rendered bounded, so `10**5000` reads `<int, 16610 bits>` instead of raising ValueError."
        self.assertIsNone(self.BITLAENGE.search(beispiel))

    #: A SENTENCE THAT SAYS AN INT IS DESCRIBED NAMES THE MAGNITUDE BUDGET (seventh delta reading of deep gate E for 7.0.0,
    #: finding L6E7-01). Three sentences said an int is described (`<int, N bits>`) without the class of ints that form holds
    #: for: it holds past `int_bits`, and an int within it that the interpreter cannot write in decimal under a lowered limit
    #: is named by its type. The guard of L6E6-02 above read the active wording only and left budget.py out; this one reads
    #: the passive wording in every file, budget.py included, over comment and docstring lines joined.
    BESCHRIEBEN = re.compile(r"\b(?:is|are)\s+described\b")
    GANZZAHL = re.compile(r"\bint(?:eger)?s?\b")

    @staticmethod
    def _satz(text, m):
        a = text.rfind(". ", 0, m.start())
        e = text.find(". ", m.end())
        return text[a + 1 if a >= 0 else 0:e if e >= 0 else len(text)]

    def test_RED_a_sentence_that_says_an_int_is_described_names_the_magnitude_budget(self):
        gefunden = 0
        for pfad in sorted((REPO / "src" / "proofbundle").rglob("*.py")):
            text = self.ZEILENUMBRUCH.sub(" ", pfad.read_text(encoding="utf-8"))
            for m in self.BESCHRIEBEN.finditer(text):
                satz = self._satz(text, m)
                if self.GANZZAHL.search(satz) is None:
                    continue
                gefunden += 1
                with self.subTest(datei=pfad.name, satz=satz[-120:]):
                    self.assertIn("int_bits", satz)
        self.assertGreaterEqual(gefunden, 3, "the guard reads the sentences it was written for")

    def test_control_the_described_sentences_of_84ca4349_are_caught(self):
        for alt in ("# The one renderer for a value from outside in a message: an integer too long to write in decimal\n"
                    "# (CVE-2020-10735 cap) is described, not printed, and a plain value within the bounds",
                    "    the one place every integer passes, so a huge int nested three levels deep is described exactly\n"
                    "    like a top-level one.",
                    "    Beyond the ceiling the value is described rather than printed: ``<int, 16610 bits>``. That is"):
            with self.subTest(alt=alt[-40:]):
                text = self.ZEILENUMBRUCH.sub(" ", alt)
                m = self.BESCHRIEBEN.search(text)
                self.assertIsNotNone(m)
                satz = self._satz(text, m)
                self.assertIsNotNone(self.GANZZAHL.search(satz))
                self.assertNotIn("int_bits", satz)

    #: A SENTENCE IN ANY WORDING THAT SAYS AN INT IS DESCRIBED NAMES THE MAGNITUDE BUDGET (ninth delta reading of deep gate
    #: E for 7.0.0, finding C700ED9-L1-02). The guard above reads the English passive only. A German comment in hashalg.py
    #: said that `render_safe` BESCHREIBT a huge key, without `int_bits`, and a key within it that the interpreter cannot
    #: write in decimal under a lowered limit is not described. This guard reads the prose of src/, each run of comment
    #: lines on consecutive lines as one text and every docstring, but no code; every sentence in it that says, in English
    #: or German and in either voice, that an int or a key is described names `int_bits`. The int or key is looked for
    #: outside the written form `<int, N bits>` itself.
    BESCHREIBT = re.compile(r"\b(?:is|are)\s+described\b|\bdescribes\b|\bbeschreibt\b|\bbeschrieben\b", re.I)
    GANZZAHL_ODER_SCHLUESSEL = re.compile(r"\bint(?:eger)?s?\b|\bkeys?\b|\bschl(?:ue|\u00fc)ssel\w*|\bganzzahl\w*", re.I)
    FORM = re.compile(r"<int, [^>]*>")

    @staticmethod
    def _prosa(quelle):
        """The prose of a module: each run of comment lines on consecutive lines as one text, and every docstring."""
        stuecke, block, letzte = [], [], None
        for tok in tokenize.generate_tokens(io.StringIO(quelle).readline):
            if tok.type == tokenize.COMMENT:
                if letzte is not None and tok.start[0] != letzte + 1:
                    stuecke.append(" ".join(block))
                    block = []
                block.append(tok.string.lstrip("#").strip())
                letzte = tok.start[0]
        if block:
            stuecke.append(" ".join(block))
        for knoten in ast.walk(ast.parse(quelle)):
            if isinstance(knoten, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                doc = ast.get_docstring(knoten, clean=True)
                if doc:
                    stuecke.append(doc)
        return [" ".join(s.split()) for s in stuecke]

    @classmethod
    def _beschreibende_saetze(cls, prosa):
        for satz in re.split(r"(?<=\.)\s+(?=[A-Z`(\"'])", prosa):
            if cls.BESCHREIBT.search(satz) and cls.GANZZAHL_ODER_SCHLUESSEL.search(cls.FORM.sub("", satz)):
                yield satz

    def test_RED_a_sentence_in_any_wording_that_says_an_int_is_described_names_the_magnitude_budget(self):
        gefunden = 0
        for pfad in sorted((REPO / "src" / "proofbundle").rglob("*.py")):
            for stueck in self._prosa(pfad.read_text(encoding="utf-8")):
                for satz in self._beschreibende_saetze(stueck):
                    gefunden += 1
                    with self.subTest(datei=pfad.name, satz=satz[-160:]):
                        self.assertIn("int_bits", satz)
        self.assertGreaterEqual(gefunden, 3, "the guard reads the sentences it was written for")

    #: A COMMENT THAT LIFTS AN AXIS NAMES THE VALUE IT IS LIFTED TO (tenth delta reading of deep gate E for 7.0.0, finding
    #: L6E10-02). hashalg.py replaced the budget with `int_bits=1 << 30` under a comment that said the axis was dropped, so a
    #: key past 2**30 bits got the general refusal the comment said it would not. Every call in src that replaces `int_bits`
    #: with a power of two has the value as 2**k in the run of comment lines right above it.
    def test_RED_a_comment_over_a_lifted_int_bits_names_its_value(self):
        gefunden = 0
        for pfad in sorted((REPO / "src" / "proofbundle").rglob("*.py")):
            quelle = pfad.read_text(encoding="utf-8")
            zeilen = quelle.splitlines()
            for knoten in ast.walk(ast.parse(quelle)):
                if not isinstance(knoten, ast.Call):
                    continue
                for kw in knoten.keywords:
                    if kw.arg != "int_bits":
                        continue
                    try:
                        wert = eval(compile(ast.Expression(body=kw.value), "<int_bits>", "eval"),  # noqa: S307
                                    {"__builtins__": {}})
                    except Exception:  # noqa: BLE001, a name or call is no literal value
                        continue
                    if not (isinstance(wert, int) and wert > 0 and wert & (wert - 1) == 0):
                        continue
                    gefunden += 1
                    i = knoten.lineno - 2
                    block = []
                    while i >= 0 and zeilen[i].strip().startswith("#"):
                        block.append(zeilen[i])
                        i -= 1
                    with self.subTest(datei=pfad.name, zeile=knoten.lineno):
                        self.assertIn("2**%d" % (wert.bit_length() - 1), " ".join(block))
        self.assertGreaterEqual(gefunden, 1, "the guard reads the call it was written for")

    def test_control_the_german_sentence_of_65049431_is_caught(self):
        alt = ("    # BEREITS geloest, und zwar besser: `render_safe` BESCHREIBT einen riesigen Schluessel\n"
               "    # (`<int, 16610 bits>`), statt ihn zu drucken, und die Ablehnung nennt damit den Uebeltaeter.\n")
        saetze = [s for p in self._prosa(alt) for s in self._beschreibende_saetze(p)]
        self.assertEqual(len(saetze), 1, saetze)
        self.assertNotIn("int_bits", saetze[0])

    def test_control_an_english_key_sentence_without_the_budget_is_caught(self):
        alt = "    # `render_safe` describes a huge key (`<int, 16610 bits>`) instead of printing it.\n"
        saetze = [s for p in self._prosa(alt) for s in self._beschreibende_saetze(p)]
        self.assertEqual(len(saetze), 1, saetze)
        self.assertNotIn("int_bits", saetze[0])

    def test_control_code_is_not_read_as_prose(self):
        code = ('def f(itemsize: int) -> bool:\n'
                '    return g(f"{n} - a negative run count describes nothing, an int is described")\n')
        self.assertEqual([s for p in self._prosa(code) for s in self._beschreibende_saetze(p)], [])

    def test_a_key_is_described_past_int_bits_and_not_within_it(self):
        """The sentence in hashalg.py, measured on `verify_dual_hash`, whose check name writes the key: past `int_bits` of the
        default budget a key is described; within it, a key the interpreter cannot write in decimal under a lowered limit is
        written `<unrenderable int>`. Oracle: `str()` itself raises ValueError for that key, and `int.bit_length` gives the
        bits."""
        gross = 2 ** 16609
        self.assertGreater(gross.bit_length(), 8192)
        self.assertEqual(verify_dual_hash(b"x", {gross: "ab"}).checks[0].name, f"hashalg:<int, {gross.bit_length()} bits>")
        alt = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(640)
        try:
            k = 10 ** 1000
            with self.assertRaises(ValueError):
                str(k)
            self.assertLessEqual(k.bit_length(), 8192)
            self.assertEqual(verify_dual_hash(b"x", {k: "ab"}).checks[0].name, "hashalg:<unrenderable int>")
        finally:
            sys.set_int_max_str_digits(alt)

    def test_the_two_forms_the_sentences_name_are_the_forms_written(self):
        """Past `int_bits` an int is described as `<int, N bits>`, on its own and nested; within it, an int the interpreter
        cannot write in decimal under a lowered limit is named by its type. Oracle: `str()` itself raises ValueError for that
        int (Python documentation, integer string conversion length limitation), and `int.bit_length` gives the bits."""
        gross = 10 ** 5000
        self.assertGreater(gross.bit_length(), 8192)
        self.assertEqual(render_safe(gross), f"<int, {gross.bit_length()} bits>")
        self.assertEqual(render_safe([[[gross]]]), f"[[[<int, {gross.bit_length()} bits>]]]")
        alt = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(640)
        try:
            v = 10 ** 700
            with self.assertRaises(ValueError):
                str(v)
            self.assertLessEqual(v.bit_length(), 8192)
            self.assertEqual(render_safe(v), "<unrenderable int>")
            self.assertEqual(render_safe([[v]]), "<unrenderable list>")
            # L6E8-03: held in a container the walk reaches (at most 8 items, 4 levels deep), the outermost container
            # is named and its other items are not shown; beyond those bounds see L6E9-01 below
            self.assertEqual(render_safe({"a": v, "b": 1}), "<unrenderable dict>")
            self.assertEqual(render_safe((1, v)), "<unrenderable tuple>")
        finally:
            sys.set_int_max_str_digits(alt)

    #: A SENTENCE THAT NAMES AN UNWRITABLE INT BY ITS TYPE NAMES THE CONTAINER (eighth delta reading of deep gate E for
    #: 7.0.0, finding L6E8-03). Two sentences said such an int is named by its type; held in a container the walk
    #: reaches, the outermost container is named instead and its other items are not shown. Every sentence in src/ that names an int by its type
    #: says so, over comment and docstring lines joined. A sentence counts when it names an int that cannot be written in decimal;
    #: the sentence of the contract that leaves the form of every other value open names no such int and is not read.
    #: Thirteenth delta reading: the wording "names the value its body was handed by its type" escaped the pattern, which
    #: read "it was passed" alone between the value and its type; up to six words may stand there now.
    NACH_TYP = re.compile(r"\bname[sd]?\s+(?:the\s+value\s+(?:[\w`]+\s+){0,6}?)?by\s+its\s+type")
    UNSCHREIBBAR = re.compile(r"(?:cannot|does\s+not\s+let\s+``str\(\)``)\s+(?:be\s+)?writ(?:e|ten)")

    def test_RED_a_sentence_that_names_an_unwritable_int_by_its_type_names_the_container(self):
        gefunden = 0
        for pfad in sorted((REPO / "src" / "proofbundle").rglob("*.py")):
            text = self.ZEILENUMBRUCH.sub(" ", pfad.read_text(encoding="utf-8"))
            for m in self.NACH_TYP.finditer(text):
                satz = self._satz(text, m)
                if self.GANZZAHL.search(satz) is None or self.UNSCHREIBBAR.search(satz) is None:
                    continue
                gefunden += 1
                with self.subTest(datei=pfad.name, satz=satz[-120:]):
                    self.assertIn("container", satz)
        self.assertGreaterEqual(gefunden, 3, "the guard reads the sentences it was written for")

    #: A SENTENCE THAT TIES A FORM TO A VALUE HELD IN A CONTAINER NAMES THE BOUNDS OF THE WALK (ninth delta reading of
    #: deep gate E for 7.0.0, finding L6E9-01). `_BoundedRepr` walks at most 8 items of a container and 4 levels deep;
    #: an int beyond those bounds is left out, so it is neither described nor named, and the container is shown with
    #: its other items. Every sentence in src/ that names the outermost container names both bounds.
    BEHAELTER = re.compile(r"\boutermost\s+container\b")

    def test_RED_a_sentence_that_names_the_outermost_container_names_the_bounds_of_the_walk(self):
        gefunden = 0
        for pfad in sorted((REPO / "src" / "proofbundle").rglob("*.py")):
            text = self.ZEILENUMBRUCH.sub(" ", pfad.read_text(encoding="utf-8"))
            for m in self.BEHAELTER.finditer(text):
                satz = self._satz(text, m)
                gefunden += 1
                with self.subTest(datei=pfad.name, satz=satz[-160:]):
                    self.assertRegex(satz, r"\b8\s+items\b")
                    self.assertRegex(satz, r"\b4\s+levels\b")
        self.assertGreaterEqual(gefunden, 3, "the guard reads the sentences it was written for")

    def test_an_int_beyond_the_bounds_of_the_walk_is_left_out_unshown(self):
        """Oracle: the Python documentation of `reprlib`, `Repr.maxlist`, `Repr.maxdict` and `Repr.maxlevel`: items past
        the limits are not represented; and the documentation of the integer string conversion length limitation, under which
        `str()` raises ValueError for the int. Within the bounds the container is named, just past them it is shown with its
        other items and the int is not, and nothing raises."""
        alt = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(640)
        try:
            v = 10 ** 700
            with self.assertRaises(ValueError):
                str(v)
            self.assertEqual(render_safe([0] * 7 + [v]), "<unrenderable list>")
            self.assertEqual(render_safe([[[[v]]]]), "<unrenderable list>")
            for wert in ([0] * 8 + [v], [[[[[v]]]]], {**{c: 0 for c in "abcdefgh"}, "z": v}):
                with self.subTest(wert=type(wert).__name__):
                    text = render_safe(wert)
                    self.assertFalse(text.startswith("<unrenderable"), text)
                    self.assertIn("...", text)
                    self.assertNotIn("7" * 3, text)
        finally:
            sys.set_int_max_str_digits(alt)

    #: EVERY ITEM LIMIT OF THE WALK IS THE ONE THE SENTENCES NAME (tenth delta reading of deep gate E for 7.0.0, finding
    #: L6E10-01). The sentences name 8 items of a container; reprlib keeps one limit per container type, and the deque kept
    #: its default of 6. Read from reprlib itself, so a limit a later Python adds is held too: every attribute max* of a
    #: `reprlib.Repr` but the depth and the three length limits.
    def test_RED_every_item_limit_of_the_walk_is_the_one_the_sentences_name(self):
        import reprlib
        from proofbundle.budget import _BoundedRepr
        laengen = {"maxlevel", "maxstring", "maxlong", "maxother"}
        grenzen = sorted(a for a in dir(reprlib.Repr()) if a.startswith("max") and a not in laengen)
        self.assertIn("maxdeque", grenzen)
        walk = _BoundedRepr(None)
        for a in grenzen:
            with self.subTest(grenze=a):
                self.assertEqual(getattr(walk, a), 8)
        self.assertEqual(walk.maxlevel, 4)

    def test_an_int_in_a_deque_is_named_within_8_items_and_left_out_past_them(self):
        """Oracle: `str()` raises ValueError for the int under a limit of 640 digits (Python documentation, integer string
        conversion length limitation); the position of the int in the deque is counted."""
        alt = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(640)
        try:
            v = 10 ** 700
            with self.assertRaises(ValueError):
                str(v)
            self.assertEqual(render_safe(collections.deque([0] * 7 + [v])), "<unrenderable deque>")
            text = render_safe(collections.deque([0] * 8 + [v]))
            self.assertTrue(text.startswith("deque([0, 0, 0, 0, 0, 0, 0, 0, ..."), text)
        finally:
            sys.set_int_max_str_digits(alt)

    def test_control_the_container_sentences_of_65049431_are_caught(self):
        for alt in ("    raises, and :func:`render_safe` names the value it was passed by its type, the outermost container when\n"
                    "    the int is held in one (seventh delta reading of deep gate E for 7.0.0, finding L6E7-01; eighth, L6E8-03).",
                    "# passed is named by its type, the outermost container when the int is held in one; a plain value within the"):
            with self.subTest(alt=alt[-40:]):
                text = self.ZEILENUMBRUCH.sub(" ", alt)
                m = self.BEHAELTER.search(text)
                self.assertIsNotNone(m)
                satz = self._satz(text, m)
                self.assertNotRegex(satz, r"\b4\s+levels\b")

    def test_control_the_type_sentences_of_0e481d7e_are_caught(self):
        for alt in ("# The one renderer: an integer past the magnitude budget (`int_bits`) is described, not printed, and one\n"
                    "# within it that the interpreter cannot write in decimal (CVE-2020-10735 cap) is named by its type; a",
                    "    that a lowered interpreter limit does not let ``str()`` write is named by its type instead\n"
                    "    (``<unrenderable int>``), as the contract below allows (finding L6E7-01).",
                    "    levels deep is described as ``<int, N bits>``, exactly like a top-level one. An int within that budget\n"
                    "    that the interpreter cannot write in decimal under a lowered limit is not described here: the walk\n"
                    "    raises, and :func:`render_safe` names the value by its type (seventh delta reading of deep gate E for",
                    # the wording of the thirteenth delta reading's first fix, without the container
                    "    An int within that budget that the interpreter cannot write in decimal: the walk raises, and\n"
                    "    :func:`render_safe` names the value its body was handed by its type (thirteenth delta reading)."):
            with self.subTest(alt=alt[-40:]):
                text = self.ZEILENUMBRUCH.sub(" ", alt)
                m = self.NACH_TYP.search(text)
                self.assertIsNotNone(m)
                satz = self._satz(text, m)
                self.assertIsNotNone(self.GANZZAHL.search(satz))
                self.assertIsNotNone(self.UNSCHREIBBAR.search(satz))
                self.assertNotIn("container", satz)

    def test_control_the_sentence_that_leaves_the_form_open_is_not_read(self):
        """The contract of render_safe leaves the form of every other value open, naming `<int, 8193 bits>` and `<unrenderable list>`
        as forms it may take; it names no int that cannot be written in decimal, so the guard does not read it."""
        offen = ("    512 characters (a top-level int within the budget excepted), and the call does not raise beyond the refusal. The form\n"
                 "    of that text is not part of the contract: it may be cut and marked with ``...``, reordered, described\n"
                 "    (``<int, 8193 bits>``) or named by its type (``<unrenderable list>``), and it may change.")
        text = self.ZEILENUMBRUCH.sub(" ", offen)
        m = self.NACH_TYP.search(text)
        self.assertIsNotNone(m)
        satz = self._satz(text, m)
        self.assertIsNotNone(self.GANZZAHL.search(satz))
        self.assertIsNone(self.UNSCHREIBBAR.search(satz))

    def test_control_the_old_comments_are_caught(self):
        for alt in ("# (CVE-2020-10735 cap) is described, not printed, and an ordinary value renders as repr() did.",
                    "        # a TypeError, where this function promises a list of errors. `render_key_list` gives the bytes\n"
                    "        # `str(sorted(dig))` gave for text keys and raises for none.",
                    "    message that names it (the public-surface generator, 2026-10-18). An ordinary int renders as `str()`.",
                    "    # here. `render_text` writes an int of up to 8192 bits in decimal\n    # as `str()` did, and a larger one",
                    "            # (quote=False keeps 'hashalg:sha256' byte-identical\n            # for every real id)",
                    "    # either. A valid predicate renders the bytes it rendered before (`_RENDER_PINS`).",
                    "    \"\"\"A relying party's number for a message: an exact int as its digits, any other value by its type only,",
                    # the wording of 0fe07e96 (L6E5-03, C700ED5-L1-03): the bound in bits without the condition of the interpreter
                    "    \"\"\"A relying party's number for a message: an exact int as its digits where it is a plain value within the bounds\n"
                    "    of the contract of `budget.render_safe` (up to 8192 bits), a larger one as a bounded text, any other value by its"):
            with self.subTest(alt=alt[-40:]):
                stellen = list(self._stellen_in(alt))
                self.assertEqual(len(stellen), 1, alt)
                self.assertFalse(self._nennt_vertrag(stellen[0]))


if __name__ == "__main__":
    unittest.main()
