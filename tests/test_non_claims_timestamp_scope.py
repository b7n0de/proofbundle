"""docs/NON_CLAIMS.md states what a timestamp does and does not show.

A validated RFC 3161 token is evidence that the stamped bytes existed by the time the TSA states, subject
to any applicable accuracy; where no accuracy is known, the token alone gives no numerical bound on the
time error. A validated OpenTimestamps proof anchors them in a Bitcoin block, under the chain's own time
assumptions. Neither shows from when a revocation takes effect. Measured on 19cadafc: the page named time
anchors only as optional and as producer-clock testimony without them, and said nothing about
revocation. A first wording said "no later than its time T" for both kinds alike, which ignores the
accuracy of a TSA and the nature of a block time (CODEX-567-R2); a second assumed the TSA always declares
an accuracy, which RFC 3161 leaves optional in the token (CODEX-567-R3).
"""
from __future__ import annotations

import re
from pathlib import Path

PAGE = Path(__file__).resolve().parents[1] / "docs" / "NON_CLAIMS.md"


def _negative_list() -> str:
    text = PAGE.read_text(encoding="utf-8")
    start = text.index("does **not** prove:")
    end = text.index("It also does **not**:")
    return " ".join(text[start:end].split())


def test_the_negative_list_bounds_what_a_timestamp_shows():
    items = _negative_list()
    assert re.search(r"RFC 3161 token is evidence that the stamped bytes existed by the time the TSA states, "
                     r"subject to any applicable accuracy; where no accuracy is known, the token alone gives no "
                     r"numerical bound on the time error", items), items
    assert re.search(r"OpenTimestamps proof anchors them in a Bitcoin block, under the chain's own time "
                     r"assumptions", items), items
    assert re.search(r"Neither shows from when a revocation takes effect", items), items


def test_the_negative_list_no_longer_gives_one_time_bound_for_both_kinds():
    assert "no later than its time T" not in _negative_list()
