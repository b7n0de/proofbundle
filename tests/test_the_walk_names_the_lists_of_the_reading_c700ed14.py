"""The paragraph on what the walk of render_safe reaches names the two closed lists of the reading, and each value is written
as it says.

Fourteenth delta reading of deep gate E for 7.0.0, findings L6E14-02 to -04 and C700ED14-L1-01 to -04 (P3, each held by three
of three jurors). The paragraph WHAT THE WALK REACHES IS THE READING'S COPY counted the kinds of value by hand. It said an
object of the interpreter or of the standard library is handed on as it is, while only a closed list is: a Fraction, a UUID,
timezone.utc, Ellipsis and a slice are stand-ins. It named only subclasses of list, dict, tuple and deque as copies, while
subclasses of set, bytearray and array.array are copied too. It said a memoryview and a dataclass of this package reach the
walk as they are, while both are copies. And two comments, in budget.py and agent_review.py, still said render_safe names the
value it was passed.

THE CLASS, stated as the violated assumption: *a sentence that counts the members of a closed list by hand stays that list.*
It does not; the list changes and the sentence does not. So the guard reads the two lists from the code of `canonical` (the
bases `_lies` asks with ``issubclass``, the types `_art_des_blatts` asks by identity), requires the paragraph to name each,
and measures each against render_safe: a subclass of every base is written as a copy of the base, an instance of every atom
type by its own repr(), and objects of the standard library that neither list names as stand-ins. A base or an atom type
that a later change adds fails here until the paragraph names it and the case holds. It also reads the prose of
src/proofbundle for a sentence that names the value passed to render_safe.
"""
import ast
import collections
import datetime
import decimal
import fractions
import inspect
import io
import re
import tokenize
import unittest
import uuid
from pathlib import Path

import proofbundle.budget as budget
from proofbundle import canonical
from proofbundle.budget import render_safe

SRC = Path(budget.__file__).resolve().parent
STELLVERTRETER = re.compile(r"^<proofbundle\.canonical\.\w+ object at 0x[0-9a-f]+>$")


def _absatz():
    doc = " ".join((budget._BoundedRepr.__doc__ or "").split())
    a = doc.index("WHAT THE WALK REACHES IS THE READING'S COPY")
    return doc[a:doc.index("An int within that budget", a)]


def _namen(knoten):
    if isinstance(knoten, ast.Name):
        return knoten.id
    if isinstance(knoten, ast.Attribute):
        return f"{_namen(knoten.value)}.{knoten.attr}"
    return None


def _basen_von_lies():
    """The bases `_lies` asks with ``issubclass(typ, X)``, as written there (``array.array`` with its module)."""
    baum = ast.parse(inspect.getsource(canonical._lies).lstrip())
    return {_namen(k.args[1]) for k in ast.walk(baum)
            if isinstance(k, ast.Call) and _namen(k.func) == "issubclass" and len(k.args) == 2
            and _namen(k.args[0]) == "typ" and _namen(k.args[1]) not in ("OrderedDict",)}


def _atomtypen():
    """The types `_art_des_blatts` asks by identity (``typ is X``) before it answers ``"atom"``."""
    baum = ast.parse(inspect.getsource(canonical._art_des_blatts).lstrip())
    typen = set()
    for k in ast.walk(baum):
        if isinstance(k, ast.Compare) and _namen(k.left) == "typ" and all(isinstance(o, ast.Is) for o in k.ops):
            typen |= {_namen(c) for c in k.comparators}
    return typen - {"frozenset", "pfadtyp"}


#: How the paragraph writes each name the code uses.
IM_ABSATZ = {"dict": "``dict``", "list": "``list``", "tuple": "``tuple``", "set": "``set``", "bytearray": "``bytearray``",
             "deque": "``collections.deque``", "array.array": "``array.array``", "complex": "``complex``",
             "range": "``range``", "Decimal": "``Decimal``", "date": "``date``", "timedelta": "``timedelta``",
             "datetime": "``datetime``", "dt_time": "``time``"}


class TheParagraphNamesTheListsOfTheReading(unittest.TestCase):

    def test_the_code_holds_the_lists_this_guard_knows(self):
        self.assertEqual(_basen_von_lies(), {"dict", "list", "tuple", "set", "bytearray", "deque", "array.array"})
        self.assertEqual(_atomtypen(), {"complex", "range", "Decimal", "date", "timedelta", "datetime", "dt_time"})

    def test_the_paragraph_names_every_base_and_every_atom_type(self):
        absatz = _absatz()
        fehlt = sorted(n for n in _basen_von_lies() | _atomtypen() if IM_ABSATZ[n] not in absatz)
        self.assertEqual(fehlt, [])
        for worte in ("a subclass as a copy of its base type and named by the base type", "a ``memoryview`` as a new view",
                      "a dataclass as a new object of its class", "an object of the interpreter or of the standard library "
                      "that neither list names among them"):
            self.assertIn(worte, absatz)
        self.assertNotIn("among them, as it is, written by its own ``repr()``", absatz)

    def test_RED_a_subclass_of_every_base_is_written_as_a_copy_of_the_base(self):
        import array
        faelle = {"dict": ({"k": 1}, dict), "list": ([1], list), "tuple": ((1,), tuple), "set": ({1}, set),
                  "bytearray": (b"x", bytearray), "deque": ([1], collections.deque), "array.array": (None, array.array)}
        for name in sorted(_basen_von_lies()):
            inhalt, basis = faelle[name]
            with self.subTest(base=name):
                unter = type("Unter", (basis,), {})
                wert, kopie = (unter("i", [1]), array.array("i", [1])) if basis is array.array else (unter(inhalt), basis(inhalt))
                self.assertEqual(render_safe(wert), render_safe(kopie))
                self.assertIsNone(STELLVERTRETER.match(render_safe(wert)))

    def test_RED_an_instance_of_every_atom_type_is_written_by_its_own_repr(self):
        werte = {"complex": complex(1, 2), "range": range(3), "Decimal": decimal.Decimal("1.5"),
                 "date": datetime.date(2026, 1, 1), "timedelta": datetime.timedelta(1),
                 "datetime": datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc), "dt_time": datetime.time(1, 2)}
        for name in sorted(_atomtypen()):
            with self.subTest(type=name):
                self.assertEqual(render_safe(werte[name]), repr(werte[name]))

    def test_RED_objects_of_the_standard_library_that_no_list_names_are_stand_ins(self):
        for wert in (fractions.Fraction(1, 3), uuid.UUID(int=0), datetime.timezone.utc, ..., slice(1, 2)):
            with self.subTest(value=repr(wert)):
                self.assertRegex(render_safe(wert), STELLVERTRETER)
        mv = memoryview(b"ab")
        self.assertTrue(render_safe(mv).startswith("<memory at 0x"))
        self.assertNotEqual(render_safe(mv), repr(mv), "the copy is a new view")

    def test_control_the_paragraph_of_a452454e_counted_by_hand(self):
        alt = ("an object of the interpreter, of the standard library or of this package, a ``memoryview`` and a dataclass "
               "of this package among them, as it is, written by its own ``repr()``; a subclass of ``str``, ``bytes``, "
               "``int`` or ``float`` as the value it stores; a subclass of ``list``, ``dict``, ``tuple`` or ``deque`` as a "
               "copy of that base type, named by the base type")
        fehlt = sorted(n for n in _basen_von_lies() | _atomtypen() if IM_ABSATZ[n] not in alt)
        self.assertIn("set", fehlt)
        self.assertIn("bytearray", fehlt)
        self.assertIn("array.array", fehlt)


def _prosa(quelle):
    stuecke = [t.string.lstrip("#: ").strip() for t in tokenize.generate_tokens(io.StringIO(quelle).readline)
               if t.type == tokenize.COMMENT]
    for k in ast.walk(ast.parse(quelle)):
        if isinstance(k, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            doc = ast.get_docstring(k, clean=True)
            if doc:
                stuecke.append(doc)
    return " ".join(" ".join(stuecke).split())


WERT_DES_AUFRUFERS = re.compile(r"\bthe value passed is named by its type\b|\bnames the value it was passed\b")


class NoSentenceNamesTheValuePassed(unittest.TestCase):

    def test_no_comment_or_docstring_of_src_names_the_value_passed(self):
        funde = [p.name for p in sorted(SRC.rglob("*.py")) if WERT_DES_AUFRUFERS.search(_prosa(p.read_text(encoding="utf-8")))]
        self.assertEqual(funde, [])

    def test_control_the_two_comments_of_a452454e_are_caught(self):
        for alt in ("# is described, not printed; where one within it cannot be written in decimal (CVE-2020-10735 cap), "
                    "the value\n# passed is named by its type, the outermost container when the int is held in one\n",
                    "# Here repr() raises as it does, and render_safe names the value it was passed.\n"):
            self.assertRegex(_prosa(alt), WERT_DES_AUFRUFERS)


if __name__ == "__main__":
    unittest.main()
