"""The release page and its source are held to one part of CommonMark, and the reading of that part is CommonMark's.

Thirteenth delta reading of deep gate E for 7.0.0, findings L6E13-03, C700ED13-L3-01, -02, -03 and -06. Three readings in a
row found a text where `_CODE` and `_link_ziele` of scripts/render_release.py read a code span or a link otherwise than
CommonMark: an escaped backtick, a tag and a blank line in the twelfth; a tag or comment with a > inside it, a line that
starts a block, a blank line written with CR, a reference definition over two lines or inside a list item and a backtick in
the title of a link in the thirteenth. A link CommonMark renders and the renderer hid stayed unbound to the release commit
and unchecked in its tree.

THE CLASS, stated as the violated assumption: *an expression can read the code spans and links of any text as CommonMark
does.* It cannot; each reading named one more form, and the next found the next. So the texts are held to a part of
CommonMark instead, and `_rr._zweideutig` names the forms outside it that these readings found; the source refuses a field
that holds one (see A SUBSET OF COMMONMARK in scripts/render_release.py). The fourteenth delta reading found forms outside
the part that `_rr._zweideutig` does not name (L6E14-05 to -07), so the page is held to the part as written in THE PART IS
WRITTEN AS WHAT IT HOLDS, measured in tests/test_the_page_part_is_written_positively_c700ed14.py; it refuses every form here
as well.

THE MEASURE. A generator writes texts of the pieces below, which hold every form outside the part: a carriage return, a
line that begins with white space or starts a block, raw HTML and comments with a > inside, autolinks, link titles in three
kinds of quotes, reference definitions on one line and over two, escapes, blank lines, and backtick strings of one to
three. Line breaks are written as they come, so a line may start with any piece. For every text without a form of
`_rr._zweideutig`, alone and as a highlight of the page (after `- **k** `), the code spans the renderer reads are the ones
markdown-it reads with the CommonMark preset, and every link or image CommonMark renders to a path is a target
`_rr._link_ziele` names. The oracle is markdown-it, not the expressions of the rule. An HTML `href` that CommonMark passes
through as raw HTML is not compared; since the fourteenth delta reading the page refuses raw HTML (L6E14-07: a > inside a
quoted attribute hid an href from the renderer).

LIMITS, said here. The promise is what this generator writes, over three seeds; a text it does not write is not measured.
Without markdown-it the comparisons skip, as a bare install must (tests/test_bare_install_degrades_to_clean_skips.py), and
in the job test of .github/workflows/ci.yml a missing oracle fails instead: it installs it from
.github/pr-form-requirements.txt, pinned by hash, and sets PROOFBUNDLE_REQUIRE_COMMONMARK_ORACLE, so the comparison cannot
skip there unseen; a test below holds the job to that. The job coverage-part runs the suite as well, but it measures
src/proofbundle alone, which this renderer is not part of, and tests/test_coverage_parts_cover_the_suite.py holds its
install line and its environment word for word; the comparison skips there as in a bare install.
"""
from __future__ import annotations

import importlib.util
import os
import random
import re
import urllib.parse
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("_rr_teilsprache_c700ed13", REPO / "scripts" / "render_release.py")
_rr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_rr)

ORAKEL = importlib.util.find_spec("markdown_it") is not None

#: The pieces of the generator. Each form outside the part is written by at least one of them.
TEILE = ("`", "``", "```", " ", "\n", "\n\n", "\r", "\r\n", "a", "w", "\\`", "\\", "<", ">", "<a>", '<a title=">" ',
         "<!-- a > b ", " -->", "<? a > b ", " ?>", "<http://e.x/", "x`y", "[", "]", "](", ")", '"', "'", "(", " \"t ",
         "# ", "> ", "- ", "* ", "+ ", "1. ", "~~~", "---", "===", "|", "    ", "\t", "[r]: ", "[r]", "[a\nb]: ",
         "d/x.md", "src/p.py", "![", "](d/x.md)", "](<d/y.md>)", "](d/z.md \"`\")")
#: One kind of form each, with a text that holds it and nothing else outside the part.
FORMEN = {
    "a carriage return": "w `a\r\rb` [x](d/x.md)",
    "a line that starts a block": "w `a\n# b` [x](d/x.md)",
    "a line that begins with white space": "w `a\n    b` [x](d/x.md)",
    "a backtick after raw HTML with a > inside": 'w <span title=">" x="`"> [x](d/x.md) `y`',
    "a backtick after a comment with a > inside": "w <!-- a > b ` --> [x](d/x.md) `y`",
    "a backtick in the title of a link": 'w [c](d/y.md "a `b") [x](d/x.md) `y`',
    # after a blank line: a reference definition cannot interrupt a paragraph, so CommonMark reads one only there
    "a label of a reference definition over a line break": "w\n\n[a\nb]: d/x.md\n\n[a b]",
    "a backslash right before a backtick": "w \\`` a `[x](d/x.md)`",
    "a code span over a blank line": "w `` a\n\n`` [x](d/x.md)",
}


def _md():
    from markdown_it import MarkdownIt
    return MarkdownIt("commonmark")


def _inline(md, text):
    return [tok for blk in md.parse(text) if blk.type == "inline" for tok in blk.children or []]


def _cm_spans(md, text):
    return [t.content for t in _inline(md, text) if t.type == "code_inline"]


def _rule_spans(text):
    spans = []
    for m in _rr._CODE.finditer(text):
        inhalt = m.group(2).replace("\r\n", " ").replace("\n", " ")
        if len(inhalt) >= 2 and inhalt.startswith(" ") and inhalt.endswith(" ") and inhalt.strip():
            inhalt = inhalt[1:-1]
        spans.append(inhalt)
    return spans


def _pfad(ziel):
    return bool(ziel.strip()) and not re.match(r"https?://|mailto:|#", ziel)


def _cm_paths(md, text):
    hrefs = [t.attrs.get("href") or t.attrs.get("src") or "" for t in _inline(md, text) if t.type in ("link_open", "image")]
    return {urllib.parse.unquote(h) for h in hrefs if _pfad(urllib.parse.unquote(h))}


def _rule_paths(text):
    ziele = set()
    for _s, _e, z in _rr._link_ziele(text):
        z = re.sub(r"\\(.)", r"\1", z.strip().strip("<>"))
        if _pfad(z):
            ziele.add(z)
    return ziele


def _texte(seed, n=3000):
    rng = random.Random(seed)
    for _ in range(n):
        yield "w" + "".join(rng.choice(TEILE) for _ in range(rng.randint(1, 12)))


def test_the_oracle_is_present_where_the_job_requires_it():
    """Where PROOFBUNDLE_REQUIRE_COMMONMARK_ORACLE is set, the comparison below must not skip: a missing oracle fails here
    instead of leaving the class unmeasured, as tests/_pb_verify_rs.py does for the Rust verifier."""
    if os.environ.get("PROOFBUNDLE_REQUIRE_COMMONMARK_ORACLE") != "1":
        pytest.skip("this run does not require the oracle; the comparison skips without it, as a bare install must")
    assert ORAKEL, "markdown-it-py is not installed although this job requires it, so the reading of the page was not measured"


def _job(ci: str, name: str) -> str:
    a = ci.index("\n  " + name + ":\n")
    m = re.search(r"\n  [a-z0-9_-]+:\n", ci[a + 1:])
    return ci[a:a + 1 + m.start()] if m else ci[a:]


def test_the_test_job_installs_and_requires_the_oracle():
    """The job test of ci.yml installs markdown-it from the pinned file and requires it; coverage-part keeps the shape
    its own contract holds (see LIMITS above)."""
    ci_pfad = REPO / ".github" / "workflows" / "ci.yml"
    if not ci_pfad.is_file():
        pytest.skip("no .github/workflows/ci.yml in this tree (an sdist)")
    ci = ci_pfad.read_text(encoding="utf-8")
    for name in ("test",):
        job = _job(ci, name)
        assert "-m pytest" in job, name
        assert "pip install --no-deps --require-hashes -r .github/pr-form-requirements.txt" in job, name
        assert 'PROOFBUNDLE_REQUIRE_COMMONMARK_ORACLE: "1"' in job, name


@pytest.mark.parametrize("form", sorted(FORMEN))
def test_every_form_outside_the_part_is_refused_by_the_rule(form):
    """Each kind of form, written once, is named by `_rr._zweideutig`, and the page refuses it; the control without the form
    is not named."""
    assert _rr._zweideutig(FORMEN[form]), form
    assert not _rr._zweideutig("w `a` [x](d/x.md) and `b`")


@pytest.mark.skipif(not ORAKEL, reason="markdown-it-py, the CommonMark oracle, is not installed (.github/pr-form-requirements.txt pins it)")
@pytest.mark.parametrize("seed", (20261206, 13, 700))
def test_the_rule_reads_commonmarks_spans_and_links_in_every_text_of_the_part(seed):
    """By the generator above: in every text without a form of `_rr._zweideutig`, alone and as a highlight of the page, the
    code spans are CommonMark's and every path CommonMark links is one the rule binds and checks. The generator writes every
    form outside the part, so the refused count is large and each kind is among them."""
    md = _md()
    verglichen = abgelehnt = 0
    for text in _texte(seed):
        if _rr._zweideutig(text):
            abgelehnt += 1
            continue
        for seite in (text, "- **k** " + text):
            assert _rule_spans(seite) == _cm_spans(md, seite), repr(seite)
            assert _cm_paths(md, seite) <= _rule_paths(seite), (repr(seite), _cm_paths(md, seite), _rule_paths(seite))
        verglichen += 1
    assert verglichen > 300 and abgelehnt > 1000, (verglichen, abgelehnt)


@pytest.mark.skipif(not ORAKEL, reason="markdown-it-py, the CommonMark oracle, is not installed (.github/pr-form-requirements.txt pins it)")
@pytest.mark.parametrize("form", sorted(FORMEN))
def test_RED_each_form_is_one_where_commonmark_reads_otherwise(form):
    """The other direction: each form named here is one where the expressions and CommonMark disagree, so refusing it is
    needed, not only safe. The oracle shows a span or a linked path the expressions do not read alike."""
    md = _md()
    text = FORMEN[form]
    anders = (_rule_spans(text) != _cm_spans(md, text) or not _cm_paths(md, text) <= _rule_paths(text)
              or _rule_spans("- **k** " + text) != _cm_spans(md, "- **k** " + text))
    assert anders, (form, _rule_spans(text), _cm_spans(md, text), _cm_paths(md, text), _rule_paths(text))


def test_the_release_source_of_this_tree_holds_no_form():
    """The real source renders: every text of its page lies in the part."""
    import json
    daten = json.loads((REPO / "release_notes" / "release-source.json").read_text(encoding="utf-8"))
    funde = [(str(t)[:40], f) for t in _rr._seitentexte(daten) for f in _rr._zweideutig(str(t))]
    assert funde == [], funde
