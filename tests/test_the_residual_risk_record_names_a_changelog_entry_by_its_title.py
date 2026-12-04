"""The residual-risk record of 7.0.0 names an entry of CHANGELOG.md by its title and code by its function.

Deep gate E for 7.0.0, finding L6-04 (P3). RESTRISIKO_700.md says that each line names where it comes from, a file
and its lines in the tree of this release. Measured at 310936a3, four references to CHANGELOG.md, one "(line 35)" and
one to tools/pb_verify_rs/src/main.rs line 1106 pointed at other lines than the sentences they stood for, and so did
the reference to the 6.6.1 entry on `treeSizeExpectation.actualSource` ("line 71", which the lens did not name). The
record was written at d986368d; every entry added above the cited ones since then moved them, and main.rs grew by 101
lines before `verify_sdjwt_issuer`.

THE CLASS, stated as the violated assumption: *a line number into a file that keeps growing until the tag stays
true.* It does not. THE RULE: the record names an entry of CHANGELOG.md by its title, the words in bold that open
the entry, quoted in curly quotation marks, and code by the name of its function. This file holds both: every title the record quotes in curly quotes is the title of an entry of
CHANGELOG.md, and no line number into CHANGELOG.md or main.rs is left.

LIMITS, said here. It reads RESTRISIKO_700.md alone. The records of earlier releases name the lines of their own trees
and are not changed. Line numbers into files that do not change before the tag (RESTRISIKO_661.md, the release scopes,
docs/NON_CLAIMS.md) are not read here. A bare "(line N)" without a file is recognised only as "same line", so a
reference written that way escapes this file.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
RECORD = REPO / "docs" / "residual_risk" / "RESTRISIKO_700.md"

#: A line number into the two growing files, and the "same line" that pointed back at one.
LINE_REF = re.compile(r"CHANGELOG\.md,?\s+lines?\s+\d|main\.rs\s+lines?\s+\d|\bsame line\b")
QUOTED = re.compile(r"“([^”]+)”")


def _titles() -> set:
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    return {t.rstrip(".") for t in re.findall(r"^- \*\*(.+?)\*\*", text, re.M)}


def _problems(record: str, titles: set) -> list:
    out = [f"line number: {m.group(0)!r}" for m in LINE_REF.finditer(record)]
    out += [f"no CHANGELOG entry has the title {q!r}" for q in QUOTED.findall(record) if q not in titles]
    return out


def test_the_record_quotes_titles_and_names_no_growing_line():
    record = RECORD.read_text(encoding="utf-8")
    assert QUOTED.search(record), "the record quotes no title; the rule would hold vacuously"
    assert _problems(record, _titles()) == []


@pytest.mark.parametrize("planted", [
    "pull request 575, CHANGELOG.md line 43)",
    "(CHANGELOG.md lines 48 and 50)",
    "tools/pb_verify_rs/src/main.rs line 1106 still accepts only `EdDSA`",
    "passed either flag (same line).",
    "(CHANGELOG.md, entry “`scitt match` checks a signature only under a protected header that names ES256”)",
])
def test_control_each_old_or_wrong_form_is_refused(planted):
    """A record carrying the wording of 310936a3, or a title no entry has, is refused."""
    assert _problems(RECORD.read_text(encoding="utf-8") + "\n" + planted, _titles())


def test_the_record_states_the_form_it_quotes_a_title_in():
    """Delta reading of deep gate E for 7.0.0, finding L6D-07: the record said it names an entry "by its title in bold",
    and it quotes every title in curly quotation marks and none in bold. Its opening states the form it uses."""
    opening = RECORD.read_text(encoding="utf-8").split("\n## ", 1)[0]
    assert "quoted in curly quotation marks" in opening
    assert "title in bold" not in opening
    assert not re.search(r"\*\*[^*\n]+\*\*", RECORD.read_text(encoding="utf-8")), "a title in bold, against the stated form"


def test_control_a_title_matches_without_its_final_full_stop():
    """The entries end their bold title with a full stop; the record quotes it without one."""
    assert "`scitt match` checks a signature only under a protected header that names Ed25519" in _titles()
