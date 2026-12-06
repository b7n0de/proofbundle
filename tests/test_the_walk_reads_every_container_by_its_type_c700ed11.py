"""The bounded walk of render_safe reads every container the reading at the call hands on by its type, and every int
through repr_int.

Eleventh delta reading of deep gate E for 7.0.0, findings L6E11-01, L6E11-02, C700ED11-L1-01 and -02 (P3, each held by
three of three jurors). The sentences in budget.py and agent_review.py say the walk reads at most 8 items of a container
and 4 levels deep, and that an int past `int_bits` it reaches is described. reprlib picks its method by the NAME of a type
and has none for a view of a dict or a `types.MappingProxyType`, which the reading at the call hands on as such
(`canonical._lies`): they went to `repr_instance`, which writes `repr()` whole up to 256 characters, 20 of 20 items, and
an int past `int_bits` in them as its digits. A subclass of int in the copy carries the name of the caller's type, so it
missed `repr_int` too, and one named after a container of reprlib was walked as that container.

The class is a walk that picks its method by the name of a type. The guards measure the kinds of container the walk reads
within its bounds, made here for each case, against the bounds the sentences name, and they read the methods reprlib
has from reprlib itself, so one a later Python adds is held too. Oracles: the 20 ints each written as three digits no
other part of the text writes, `int.bit_length`, and `str()` raising ValueError under a limit of 640 digits (Python
documentation, integer string conversion length limitation).

TWELFTH DELTA READING (findings C700ED12-L1-03, L6E12-02, C700ED12-L1-01, C700ED12-L2-02, C700ED12-L1-02). `_kinds` said it
held every kind the reading at the call hands on, and `canonical._lies` also hands on a bytearray, a memoryview and an
object of a dataclass of this package, which the walk writes by their own repr(); an object of such a dataclass that held
an int the interpreter cannot write made reprlib write `<X instance at 0x...>` instead of raising as the sentences say.
The guard now reads the kinds `_lies` answers with from `_lies` itself, so a kind it adds later has a case here or fails,
and measures the kinds written by their own repr() on both sides of a raising repr().
"""
import array
import collections
import re
import reprlib
import sys
import types
import unittest

import proofbundle.budget as budget
from proofbundle.budget import _BoundedRepr, render_safe

ITEMS = list(range(100, 120))
SHOWN = re.compile(r"(?<!\d)1[01]\d(?!\d)")


class _List(list):
    pass


class _Dict(dict):
    pass


class _Tuple(tuple):
    pass


def _kinds(items):
    """The kinds of container the walk reads within its bounds that the reading at the call hands on (`canonical._lies`
    and `_bauen`), holding ``items``; the other kinds `_lies` answers with are read in OWN_REPR and REFUSED below."""
    named = {"k%02d" % i: v for i, v in enumerate(items)}
    kinds = {
        "list": list(items), "tuple": tuple(items), "set": set(items), "frozenset": frozenset(items),
        "deque": collections.deque(items), "dict": named, "OrderedDict": collections.OrderedDict(named),
        "subclass of list": _List(items), "subclass of dict": _Dict(named), "subclass of tuple": _Tuple(items),
        "keys()": {v: 0 for v in items}.keys(), "values()": named.values(), "items()": named.items(),
        "MappingProxyType": types.MappingProxyType(named),
    }
    if all(-(2 ** 63) <= v < 2 ** 63 for v in items):
        kinds["array"] = array.array("q", items)
    return kinds


class TheWalkReadsEveryContainerByItsType(unittest.TestCase):

    def test_RED_every_container_the_reading_hands_on_shows_at_most_8_items(self):
        for name, value in _kinds(ITEMS).items():
            with self.subTest(kind=name):
                text = render_safe(value)
                shown = len(SHOWN.findall(text))
                self.assertGreaterEqual(shown, 1, text)
                self.assertLessEqual(shown, 8, text)

    def test_RED_every_int_past_int_bits_the_walk_reaches_is_described(self):
        big = 2 ** 9000
        self.assertEqual(big.bit_length(), 9001)
        for name, value in _kinds([1, big]).items():
            with self.subTest(kind=name):
                text = render_safe(value)
                self.assertIn("<int, 9001 bits>", text)
                self.assertIsNone(re.search(r"\d{65}", text), text)
        self.assertEqual(render_safe([[{"a": big}.values()]]), "[[dict_values([<int, 9001 bits>])]]")

    def test_RED_a_subclass_of_int_goes_through_repr_int_whatever_its_name(self):
        big = 2 ** 9000
        for name in ("Level", "dict", "list", "str", "deque"):
            with self.subTest(name=name):
                klasse = type(name, (int,), {})
                self.assertEqual(render_safe([klasse(5)]), "[5]")
                self.assertEqual(render_safe([klasse(big)]), "[<int, 9001 bits>]")

    def test_RED_under_a_lowered_limit_a_view_that_holds_an_unwritable_int_is_named(self):
        alt = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(640)
        try:
            v = 10 ** 700
            with self.assertRaises(ValueError):
                str(v)
            self.assertLessEqual(v.bit_length(), 8192)
            named = {"a": 1, "b": v}
            for value, name in ((named.values(), "dict_values"), (named.items(), "dict_items"),
                                ({v: 0}.keys(), "dict_keys"), (types.MappingProxyType(named), "mappingproxy"),
                                ([[v]], "list"), ([0] * 7 + [v], "list"), ((1, v), "tuple")):
                with self.subTest(kind=name):
                    self.assertEqual(render_safe(value), "<unrenderable %s>" % name)
        finally:
            sys.set_int_max_str_digits(alt)

    def test_RED_every_method_of_reprlib_is_reached_by_the_type_of_its_name(self):
        names = sorted(a[len("repr_"):] for a in dir(reprlib.Repr) if a.startswith("repr_"))
        self.assertIn("deque", names)
        # each pair holds the method itself since the twelfth delta reading (K45b), so its name is read off the method
        by_name = {t.__name__: getattr(m, "__name__", m) for t, m in getattr(budget, "_WALK", ())}
        for name in names:
            if name in ("instance", "int"):     # the fallback, and every int by isinstance in repr1
                continue
            with self.subTest(method=name):
                self.assertEqual(by_name.get(name), "repr_" + name)

    def test_control_the_walk_by_name_is_caught(self):
        """reprlib's own repr1 and repr_int, rebuilt on the walk: a MappingProxyType shows more than 8 items, and a subclass
        of int past int_bits is written as its digits. The guards above refuse both, on every version: from CPython 3.12.8
        and 3.13.1 on reprlib also asks the module of a type, so a class of another module named after a container goes to
        repr_instance there and not to that container's method; and from CPython 3.13.6 on its repr_int names an int it
        cannot write instead of raising (CPython issue 135487), which the case under a lowered limit above measures. Both
        versions were read from Lib/reprlib.py at the tags v3.12.7, v3.12.8, v3.13.0, v3.13.1, v3.13.5 and v3.13.6 (twelfth
        delta reading, finding C700ED12-L1-02: this said from Python 3.12 and from 3.13 on)."""

        class _ByName(_BoundedRepr):
            repr1 = reprlib.Repr.repr1

        named = {"k%02d" % i: v for i, v in enumerate(ITEMS)}
        self.assertGreater(len(SHOWN.findall(_ByName(None).repr(types.MappingProxyType(named)))), 8)
        self.assertIsNotNone(re.search(r"\d{65}", _ByName(None).repr([type("Level", (int,), {})(2 ** 9000)])))


#: The kinds `canonical._lies` answers with, sorted by how the walk writes them. WALKED: read within the bounds of the walk
#: (`_kinds` above). OWN_REPR: written by their own repr(), cut to 256 characters. REFUSED: an OrderedDict whose own order
#: cannot be read stays the caller's object, and the reading at the call refuses it before the body.
WALKED = {"dict", "list", "tuple", "set", "deque", "array", "sicht"}
OWN_REPR = {"bytearray", "memoryview", "daten"}
REFUSED = {"lebend"}


class EveryKindTheReadingHandsOnHasACase(unittest.TestCase):

    def test_every_kind_lies_answers_with_is_sorted_here(self):
        """The vocabulary is read from the source of `_lies`, every first item of a returned tuple, so a kind it adds later
        fails here until it is sorted and has a case (C700ED12-L1-03)."""
        import inspect
        from proofbundle import canonical
        arten = set(re.findall(r'return \(\s*"(\w+)"', inspect.getsource(canonical._lies)))
        self.assertGreaterEqual(len(arten), 11, arten)
        self.assertEqual(arten, WALKED | OWN_REPR | REFUSED)
        self.assertFalse(WALKED & OWN_REPR or WALKED & REFUSED or OWN_REPR & REFUSED)
        from proofbundle.errors import Check
        # a frozenset is walked but not read by `_lies`: it is handed on as a leaf (`_lies`, "Not read"), so it answers None
        antworten = [canonical._lies(w) for w in (*_kinds(ITEMS).values(), bytearray(b"ab"), memoryview(b"ab"),
                                                 Check("c", True, [1]))]
        self.assertEqual({a[0] for a in antworten if a is not None}, WALKED | OWN_REPR)
        self.assertEqual(sum(a is None for a in antworten), 1, "the frozenset alone")

    def test_RED_a_kind_written_by_its_own_repr_is_written_so_and_one_that_raises_is_named(self):
        """OWN_REPR, each kind on both sides: with a writable value its own repr(), cut to 256 characters; holding an int the
        interpreter cannot write under a limit of 640 digits, the walk raises and render_safe names the value passed by its
        type, the outermost container when it is held in one; two calls on equal values give equal texts. The oracle is
        repr() of the same value, and str() raising ValueError for the int (L6E12-02, C700ED12-L1-01, C700ED12-L2-02)."""
        from proofbundle._strict_cbor import Tag
        from proofbundle.errors import Check
        for value in (bytearray(b"ab"), bytearray(b"x" * 400), Check("c", True, list(ITEMS)), Tag(1, ITEMS)):
            with self.subTest(kind=type(value).__name__, length=len(repr(value))):
                text = render_safe(value)
                own = repr(value)
                self.assertEqual(text, own if len(own) <= 256 else own[:126] + "..." + own[-127:])
        self.assertTrue(render_safe(memoryview(b"ab")).startswith("<memory at 0x"))
        alt = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(640)
        try:
            v = 10 ** 700
            with self.assertRaises(ValueError):
                str(v)
            self.assertLessEqual(v.bit_length(), 8192)
            for value, name in ((Check("c", True, v), "Check"), (Tag(1, v), "Tag"), ([Check("c", True, v)], "list"),
                                ({"k": Tag(1, v)}, "dict"), ([range(v)], "list"), ((1, Check("c", True, [v])), "tuple")):
                with self.subTest(kind=name):
                    self.assertEqual(render_safe(value), "<unrenderable %s>" % name)
                    self.assertEqual(render_safe(value), render_safe(value))
        finally:
            sys.set_int_max_str_digits(alt)

    def test_control_the_walk_with_reprlibs_own_repr_instance_writes_an_address(self):
        """reprlib's own repr_instance, rebuilt on the walk, catches the ValueError and writes `<Check instance at 0x...>`:
        the case above refuses that form."""

        class _Fallback(_BoundedRepr):
            repr_instance = reprlib.Repr.repr_instance

        from proofbundle.errors import Check
        alt = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(640)
        try:
            text = _Fallback(None).repr([Check("c", True, 10 ** 700)])
        finally:
            sys.set_int_max_str_digits(alt)
        self.assertRegex(text, r"^\[<Check instance at 0x[0-9a-f]+>\]$")


#: The leaf kinds of `canonical._art_des_blatts`, sorted by what the body of render_safe is handed for each (thirteenth delta
#: reading of deep gate E for 7.0.0, finding C700ED13-L1-02: the vocabulary above read only the first items of the tuples
#: `_lies` returns, not the None answer behind which these are handed on, and stayed green while a stand-in was written with
#: an address; L6E13-01, C700ED13-L1-01 and -03: the sentences said the value passed is written by its own repr() or named
#: by its type). The kinds are read from the syntax tree of `_art_des_blatts`, a kind in a conditional expression included,
#: so a kind it adds later fails here until it is sorted and has a case.
BLATT_EIGEN = {"atom"}
BLATT_WERT = {"text", "roh", "zahl", "komma"}
BLATT_STELLVERTRETER = {"zeit", "klasse", "pfadartig", "aufrufbar", "fremd"}
BLATT_VERWEIGERT = {"iterator"}


def _blattarten():
    import ast
    import inspect
    from proofbundle import canonical
    arten = set()
    for k in ast.walk(ast.parse(inspect.getsource(canonical._art_des_blatts).lstrip())):
        if isinstance(k, ast.Return):
            arten |= {c.value for c in ast.walk(k.value) if isinstance(c, ast.Constant) and isinstance(c.value, str)}
    return arten


class EveryLeafKindTheReadingHandsOnHasACase(unittest.TestCase):

    def test_every_leaf_kind_of_the_reading_is_sorted_here(self):
        gruppen = (BLATT_EIGEN, BLATT_WERT, BLATT_STELLVERTRETER, BLATT_VERWEIGERT)
        self.assertEqual(_blattarten(), set().union(*gruppen))
        self.assertEqual(sum(len(g) for g in gruppen), len(set().union(*gruppen)), "each kind in one group")

    def test_RED_each_leaf_kind_is_written_as_the_sentences_say(self):
        import datetime
        import decimal
        from proofbundle.errors import ProofBundleError

        class Zone(datetime.tzinfo):
            def utcoffset(self, d):
                return datetime.timedelta(0)

        class Pfad:
            def __fspath__(self):
                return "/x"

        class Ruf:
            def __call__(self):
                return 1

        class Wirft:
            def __repr__(self):
                raise RuntimeError("the repr of the caller raises")

        class Punkt:
            def __repr__(self):
                return "Punkt(1, 2)"

        stellvertreter = {"zeit": (datetime.time(1, 2, tzinfo=Zone()), "time"), "klasse": (Punkt, "type"),
                          "pfadartig": (Pfad(), "Pfad"), "aufrufbar": (Ruf(), "Ruf"), "fremd": (Wirft(), "Wirft"),
                          "fremd, own repr writes": (Punkt(), "Punkt"), "fremd, object()": (object(), "object")}
        for art, (wert, name) in stellvertreter.items():
            with self.subTest(kind=art):
                text = render_safe(wert)
                self.assertRegex(text, r"^<proofbundle\.canonical\.%s object at 0x[0-9a-f]+>$" % name)
                self.assertNotIn("Punkt(1, 2)", text)
                self.assertRegex(render_safe([wert]), r"^\[<proofbundle\.canonical\.%s object at 0x[0-9a-f]+>\]$" % name)
        for wert, eigen in ((type("S", (str,), {})("t"), "'t'"), (type("B", (bytes,), {})(b"b"), "b'b'"),
                            (type("I", (int,), {})(5), "5"), (type("F", (float,), {})(1.5), "1.5")):
            with self.subTest(kind=type(wert).__name__):
                self.assertEqual(render_safe(wert), eigen)
        self.assertEqual(render_safe(decimal.Decimal("1.5")), "Decimal('1.5')")
        with self.assertRaises(ProofBundleError):
            render_safe(iter([1]))

    def test_RED_a_copied_container_is_named_by_its_base_type_and_an_int_by_its_own_name(self):
        """C700ED13-L1-03, under a limit of 640 digits: a caller's subclass of list, dict, tuple or deque reaches the body
        as a copy of its base type and is named by it; a caller's subclass of int keeps its own name."""
        alt = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(640)
        try:
            v = 10 ** 700
            for basis, wert in ((list, [v]), (dict, {"k": v}), (tuple, (v,)), (collections.deque, collections.deque([v]))):
                with self.subTest(base=basis.__name__):
                    unter = type("Zeilen", (basis,), {})(wert)
                    self.assertEqual(render_safe(unter), "<unrenderable %s>" % basis.__name__)
            self.assertEqual(render_safe(type("Level", (int,), {})(v)), "<unrenderable Level>")
        finally:
            sys.set_int_max_str_digits(alt)

    def test_the_sentences_say_what_the_body_is_handed(self):
        doc = " ".join(((budget._BoundedRepr.__doc__ or "") + " " + (budget.render_safe.__doc__ or "")).split())
        for worte in ("WHAT THE WALK REACHES IS THE READING'S COPY, NOT THE CALLER'S VALUE",
                      "The caller's own ``repr()`` is never called, so it cannot raise here.",
                      "a subclass of ``list``, ``dict``, ``tuple`` or ``deque`` as a copy of that base type, named by the base type",
                      "so the type that names a value is its type in that copy",
                      "``<proofbundle.canonical.NAME object at 0x...>``"):
            self.assertIn(worte, doc)
        self.assertNotIn("the value passed is named by its type", doc)


if __name__ == "__main__":
    unittest.main()
