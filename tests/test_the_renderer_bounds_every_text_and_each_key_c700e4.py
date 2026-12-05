"""THE FOURTH DELTA READING of deep gate E for 7.0.0, findings C700ED4-L1-01 and -03 (cloud lens L1), on the contract of
`budget.render_safe` and `budget.render_key_list`.

-01: a value whose `repr()` raises was named by its type, unclipped, so an object of a class whose name is 5000 characters
long gave a text of 5020 characters, where the contract promises at most 512 for every value. -03: `render_key_list`, the CHANGELOG and a comment in
`agent_review.py` called its list bounded; each key is, the list grows with their number.

The class is a sentence of the contract that the code does not hold. The test measures the bound over generated hostile
values (class names of growing length on the names `reprlib` dispatches on, and a `repr()` that raises), and holds the words of the places that described the list.
"""
from __future__ import annotations

from pathlib import Path

from proofbundle import budget as _b
from proofbundle.budget import render_key_list, render_safe
from proofbundle.errors import ProofBundleError

REPO = Path(__file__).resolve().parents[1]


def _boese(name):
    def kaputt(self):
        raise RuntimeError("no repr")
    return type(name, (), {"__repr__": kaputt})()


NAMEN = [basis + fuell * n for basis in ("list", "dict", "set", "tuple", "str", "frozenset", "Wert")
         for fuell in (" ", "x") for n in (0, 1, 600, 5000)]


def test_every_value_is_written_in_at_most_512_characters():
    erreicht = 0
    for name in NAMEN:
        for wert in (type(name, (), {})(), _boese(name)):
            for quote in (True, False):
                try:
                    text = render_safe(wert, quote=quote)
                except ProofBundleError:
                    continue                    # the refusal before the body the contract names
                erreicht += 1
                assert len(text) <= 512, (name[:12], len(name), len(text))
    assert erreicht >= len(NAMEN), "the body was reached too seldom for the bound to be measured"


def test_each_key_is_bounded_and_the_list_grows_with_their_number():
    laengen = [len(render_key_list({i: 1 for i in range(n)})) for n in (10, 100, 1000)]
    assert laengen[0] < laengen[1] < laengen[2], laengen     # the list is not bounded, and the words say so now
    lang = render_key_list({"k" * 10000: 1, 5: 1})
    assert all(len(teil) <= 512 for teil in lang[1:-1].split(", ")), "each key is written bounded"
    doc = " ".join(_b.render_key_list.__doc__.split())
    assert "each key bounded" in doc and "The length of the list is not bounded" in doc
    assert "is a bounded list literal" not in doc
    # fifth delta reading (L6E5-04, C700ED5-L1-04): the order is outside the contract, and no sentence describes it any more
    assert "sorted as written" not in doc and "this docstring does not describe them" in doc
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "for any other keys a bounded list" not in changelog
    assert "whose length grows with the number of keys" in changelog
    review = (REPO / "src" / "proofbundle" / "agent_review.py").read_text(encoding="utf-8")
    assert "its list is bounded" not in review
