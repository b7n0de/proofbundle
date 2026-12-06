"""The bounded walk of render_safe reads every container the reading at the call hands on by its type, and every int
through repr_int.

Eleventh delta reading of deep gate E for 7.0.0, findings L6E11-01, L6E11-02, C700ED11-L1-01 and -02 (P3, each held by
three of three jurors). The sentences in budget.py and agent_review.py say the walk reads at most 8 items of a container
and 4 levels deep, and that an int past `int_bits` it reaches is described. reprlib picks its method by the NAME of a type
and has none for a view of a dict or a `types.MappingProxyType`, which the reading at the call hands on as such
(`canonical._lies`): they went to `repr_instance`, which writes `repr()` whole up to 256 characters, 20 of 20 items, and
an int past `int_bits` in them as its digits. A subclass of int in the copy carries the name of the caller's type, so it
missed `repr_int` too, and one named after a container of reprlib was walked as that container.

The class is a walk that picks its method by the name of a type. The guards measure every kind of container the reading
at the call hands on, made here for each case, against the bounds the sentences name, and they read the methods reprlib
has from reprlib itself, so one a later Python adds is held too. Oracles: the 20 ints each written as three digits no
other part of the text writes, `int.bit_length`, and `str()` raising ValueError under a limit of 640 digits (Python
documentation, integer string conversion length limitation).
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
    """Every kind of container the reading at the call hands on (`canonical._lies` and `_bauen`), holding ``items``."""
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
        by_name = {t.__name__: m for t, m in getattr(budget, "_WALK", ())}
        for name in names:
            if name in ("instance", "int"):     # the fallback, and every int by isinstance in repr1
                continue
            with self.subTest(method=name):
                self.assertEqual(by_name.get(name), "repr_" + name)

    def test_control_the_walk_by_name_is_caught(self):
        """reprlib's own repr1 and repr_int, rebuilt on the walk: a MappingProxyType shows more than 8 items, and a subclass
        of int past int_bits is written as its digits. The guards above refuse both, on every version: from Python 3.12 on
        reprlib also asks the module of a type, so a class of another module named after a container goes to repr_instance
        there and not to that container's method; and from 3.13 on its repr_int names an int it cannot write instead of
        raising (CPython issue 135487), which the case under a lowered limit above measures."""

        class _ByName(_BoundedRepr):
            repr1 = reprlib.Repr.repr1

        named = {"k%02d" % i: v for i, v in enumerate(ITEMS)}
        self.assertGreater(len(SHOWN.findall(_ByName(None).repr(types.MappingProxyType(named)))), 8)
        self.assertIsNotNone(re.search(r"\d{65}", _ByName(None).repr([type("Level", (int,), {})(2 ** 9000)])))


if __name__ == "__main__":
    unittest.main()
