"""The release page holds the form of the README, and the release workflow refuses a page that does not.

WHY THIS FILE EXISTS. The owner asked three times that every text for human readers on GitHub reads in the form of the
README (2026-11-06, 2026-11-28, 2026-12-11). The page of 7.0.0 went out in the old form all the same: a lead paragraph
of 1664 characters and no head like the README. No check of the release chain held the page to the form of the README,
so the old page passed them all. `release_text_hygiene.py --house-form` is that check, and the release workflow runs it
on the rendered notes before the draft exists.

THE CASES. The old page of 7.0.0 (`RELEASE_NOTES_v7.0.0.md`, the text the release went out with) is red;
the new page (`RELEASE_NOTES_v7.0.0_house_form.md`) is green. Each refusal the check can give is then
provoked on the green page alone, one at a time, and exactly that finding must appear: a check that only knows the two
pages above could pass both by accident. The cases are the ones listed in FAELLE and the tests below; they do not prove
that the check reads every possible page the way the rules mean.
"""
from __future__ import annotations

import hashlib
import importlib.util
import io
import re
import sys
from pathlib import Path

import pytest

# The check reads Markdown with markdown-it-py, which the test extra brings. A bare install without it skips this module
# cleanly instead of failing on the parser (tests/test_bare_install_degrades_to_clean_skips.py).
pytest.importorskip("markdown_it", reason="markdown-it-py (test extra) is not installed; the house form reads Markdown with it")

REPO = Path(__file__).resolve().parents[1]
#: The two pages of 7.0.0 are fixtures of this file. They lay under release_notes/ until the notes of 7.0.1 took that
#: place, as the notes of each release take the place of the ones before; a case that reads a page of one release
#: keeps its own copy, so the next release does not take it away.
SEITEN_700 = REPO / "tests" / "fixtures" / "release_page_v7.0.0"
ALT = SEITEN_700 / "RELEASE_NOTES_v7.0.0.md"
NEU = SEITEN_700 / "RELEASE_NOTES_v7.0.0_house_form.md"
#: The sha256 of the new page as its review released it. The file is that text, not a later edit of it.
NEU_SHA256 = "4c802bfc014187407ee463517c5019e0e07c99a52e7a82f517497f46c6aea55c"


def _modul():
    spec = importlib.util.spec_from_file_location("_rth_house_form", str(REPO / "scripts" / "release_text_hygiene.py"))
    m = importlib.util.module_from_spec(spec)
    sys.modules["_rth_house_form"] = m
    spec.loader.exec_module(m)
    return m


M = _modul()
README = (REPO / "README.md").read_text(encoding="utf-8")
CHANGELOG = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
ALT_TEXT = ALT.read_bytes().decode("utf-8")


def _neu() -> str:
    return NEU.read_bytes().decode("utf-8")


def _befunde(text: str, version: str = "7.0.0", readme: "str | None" = README, technical: "str | None" = ALT_TEXT,
             breaking: bool = False, changelog: "str | None" = None) -> "list[str]":
    return M.hausform_befunde(text, version, readme, technical, breaking, changelog)


def test_the_new_page_is_the_text_its_review_released():
    assert hashlib.sha256(NEU.read_bytes()).hexdigest() == NEU_SHA256


def test_the_new_page_holds_the_house_form():
    assert _befunde(_neu()) == []
    assert _befunde(_neu(), changelog=CHANGELOG) == []


def test_the_old_page_of_7_0_0_is_refused():
    befunde = _befunde(ALT_TEXT)
    assert "the page has no line '## Technical details'" in befunde
    assert any(b.startswith("line 1 of the head is not the opening of the centred block") for b in befunde), befunde
    assert any(b.startswith("the head has 72542 characters") for b in befunde), befunde


# THE THREE CONTRACTS OF THE FULL FILE (external review of 2026-12-11, finding 01).

def test_the_old_block_keeps_its_own_digest_inside_the_closed_shell():
    block = M.technischer_block(_neu())
    assert block is not None
    assert hashlib.sha256(block.encode("utf-8")).hexdigest() == hashlib.sha256(ALT.read_bytes()).hexdigest()


def test_another_technical_block_or_foot_gives_another_digest_and_is_refused():
    neu = _neu()
    anders = neu.replace("Assisted by little helpers.\n\n</details>", "Assisted by little helpers!\n\n</details>", 1)
    assert anders != neu and hashlib.sha256(anders.encode()).hexdigest() != NEU_SHA256
    assert "the collapsed technical text is not the technical text byte for byte" in _befunde(anders)
    fuss = neu[: -len("Assisted by little helpers.\n")] + "Assisted by helpers.\n"
    assert hashlib.sha256(fuss.encode()).hexdigest() != NEU_SHA256
    assert "the last line is not 'Assisted by little helpers.'" in _befunde(fuss)


def test_the_disclosure_is_the_last_line_after_the_closed_details():
    neu = _neu()
    assert neu.endswith("\n</details>\n\nAssisted by little helpers.\n")
    innen = neu.replace("\n</details>\n\nAssisted by little helpers.\n", "\nAssisted by little helpers.\n</details>\n")
    assert any(b.startswith("Technical details is not the heading") for b in _befunde(innen))
    sichtbar = neu.replace("\n</details>\n\nAssisted", "\n</details>\n\nVisible text.\n\nAssisted")
    assert any(b.startswith("Technical details is not the heading") for b in _befunde(sichtbar))


def _ersetze(alt: str, neu: str, anzahl: int = 1):
    def f(t: str) -> str:
        assert t.count(alt) >= anzahl, f"the green page no longer carries {alt[:60]!r}; the case must be rewritten"
        return t.replace(alt, neu, anzahl)
    return f


def _kopf_auf(laenge: int):
    """Pads the Install paragraph so that the head has exactly `laenge` characters, without a new sentence."""
    def f(t: str) -> str:
        kopf = t[: t.index("\n## Technical details\n") + 1]
        fehlt = laenge - len(kopf)
        assert fehlt >= 0
        return t.replace("Python 3.10 or newer.", "Python 3.10 or newer" + "x" * fehlt + ".", 1)
    return f


_HL = "- **Python and Rust.** Our Python and Rust checkers now agree in more cases.\n"
_ZELLE = "`prereg_document`, the preregistration's exact bytes"

#: Each refusal provoked alone on the green page: (name, edit, the finding it must give).
FAELLE = [
    ("no centred head", _ersetze('<div align="center">\n', "<div>\n"), "line 1 of the head is not the opening of the centred block"),
    ("no image", lambda t: re.sub(r'<img [^>]*>\n', "", t, count=1), "is not the image of the repository"),
    ("image on main", _ersetze("proofbundle/v7.0.0/assets/", "proofbundle/main/assets/"),
     "the image of the head points at main, not at the tag v7.0.0"),
    ("another image", _ersetze("proofbundle-hase-pluesch-kopf-512.png", "other.png"),
     "the image of the head is not the image of the README"),
    ("title without version", _ersetze("<h1>proofbundle 7.0.0</h1>", "<h1>proofbundle</h1>"), "is not the title <h1>proofbundle <version></h1>"),
    ("title of another release", _ersetze("<h1>proofbundle 7.0.0</h1>", "<h1>proofbundle 6.6.1</h1>"),
     "the title names 6.6.1, the release is 7.0.0"),
    ("no PyPI badge", lambda t: re.sub(r"\[!\[PyPI 7\.0\.0\][^ ]* ", "", t, count=1), "is not the line of the badges PyPI and DOI"),
    ("badge shows and links differ", _ersetze("badge/PyPI-7.0.0-", "badge/PyPI-6.6.1-"),
     "the PyPI badge names 7.0.0, shows 6.6.1 and links 7.0.0"),
    ("badge of another release", lambda t: t.replace("badge/PyPI-7.0.0-", "badge/PyPI-6.6.1-", 1)
     .replace("pypi.org/project/proofbundle/7.0.0/", "pypi.org/project/proofbundle/6.6.1/", 1).replace("[![PyPI 7.0.0]", "[![PyPI 6.6.1]", 1),
     "the PyPI badge names 6.6.1, the release is 7.0.0"),
    ("no DOI badge", lambda t: re.sub(r" \[!\[DOI\][^\n]*", "", t, count=1), "is not the line of the badges PyPI and DOI"),
    ("DOI badge and link differ", _ersetze("doi.org/10.5281/zenodo.25092755", "doi.org/10.5281/zenodo.1"),
     "the DOI badge shows zenodo.25092755 and links zenodo.1"),
    ("no tagline", _ersetze("**Portable evidence for AI work, verifiable offline. Integrity, not truth**\n", ""),
     "is not the tagline"),
    ("another tagline", _ersetze("Integrity, not truth**\n", "Integrity first**\n"),
     "the tagline of the head is not the tagline of the README"),
    ("no intro", _ersetze("7.0.0 is a major release following 6.6.1, with more checks you can rely on. Two caller flags "
                          "are refused, and a signed SVR property is checked by the package.\n\n", ""),
     "is not the intro, one line of text"),
    ("intro of three sentences", _ersetze("checked by the package.\n", "checked by the package. One more.\n"),
     "the intro has 3 sentences, at most 2"),
    ("a second intro paragraph", _ersetze("checked by the package.\n", "checked by the package.\n\nOne. Two.\n"),
     "is not the section ## Install"),
    ("no box", _ersetze("> [!IMPORTANT]\n", "> [!NOTE]\n"),
     "the release breaks existing use, and the head has no box > [!IMPORTANT]"),
    ("no section Before you upgrade", _ersetze("## Before you upgrade\n", "## Before upgrading\n"),
     "the release breaks existing use, and the head has no section '## Before you upgrade'"),
    ("Before you upgrade after Install",
     lambda t: re.sub(r"(## Before you upgrade\n\n(?:\|[^\n]*\n)+\n[^\n]+\n\n)(## Install\n\n```sh\n[^\n]+\n```\n\n[^\n]+\n\n)",
                      r"\2\1", t, count=1),
     "the release breaks existing use, and the head has no section '## Before you upgrade'"),
    ("box after Install", lambda t: re.sub(r"(> \[!IMPORTANT\]\n> [^\n]+\n\n)((?:.|\n)*?## Install\n\n```sh\n[^\n]+\n```\n\n)",
                                           r"\2\1", t, count=1),
     "the release breaks existing use, and the head has no box > [!IMPORTANT]"),
    ("a table with two columns", _ersetze("| If your code | In 7.0.0 | Use instead |\n|---|---|---|",
                                          "| If your code | In 7.0.0 |\n|---|---|"),
     "is not the header | If your code | In 7.0.0 | Use instead |"),
    ("an empty cell", _ersetze(_ZELLE, " "), "is not a row of three cells that each show something"),
    ("no Install", _ersetze("## Install\n", "## Installation\n"), "is not the section ## Install"),
    ("Install twice", _ersetze("## What is new\n", "## Install\n\n## What is new\n"),
     "is not the section ## What is new"),
    ("a heading in a code block is no section", _ersetze("## Install\n", "```\n## Install\n```\n"),
     "is not the section ## Install"),
    ("no pip command", _ersetze("```sh\npython -m pip install --upgrade proofbundle==7.0.0\n```\n", "Use pip.\n"),
     "is not the opening of the fence ```sh"),
    ("pip of another release", _ersetze("proofbundle==7.0.0\n```", "proofbundle==6.6.1\n```"),
     "is not the house command python -m pip install --upgrade proofbundle==7.0.0"),
    ("sections out of order",
     lambda t: t.replace("## Check it yourself\n", "## TMP\n", 1).replace("## What is new\n", "## Check it yourself\n", 1)
     .replace("## TMP\n", "## What is new\n", 1),
     "is not the section ## What is new"),
    ("no highlights list", _ersetze("### Highlights in short\n", "### Highlights\n"),
     "is not the heading ### Highlights in short"),
    ("six highlights", _ersetze(_HL, _HL + _HL), "Highlights in short lists 6 items, one to five"),
    ("a sixth highlight after a blank line", _ersetze(_HL, _HL + "\n" + _HL), "is not the section ## Check it yourself"),
    ("a highlight without a bold keyword", _ersetze("- **Renewal.** Older", "- Renewal. Older"),
     "is not a highlight - **<keyword>** <one sentence>"),
    ("a highlight of two sentences", _ersetze("now agree in more cases.\n", "now agree in more cases. And more.\n"),
     "highlight 5 has 2 sentences after its keyword, one"),
    ("no limit of a signature", _ersetze(" It does not make a reported result true.\n\n[CHANGELOG]", "\n\n[CHANGELOG]"),
     "the section Check it yourself does not state the limit of a signature"),
    ("Check it yourself without a link at the tag",
     lambda t: t[:t.index("## Check it yourself\n")] + t[t.index("## Check it yourself\n"):].replace(
         "https://github.com/b7n0de/proofbundle/blob/v7.0.0/", "https://proofbundle.dev/", 3),
     "the section Check it yourself links nothing of the repository at the tag v7.0.0"),
    ("a link of the head on a commit",
     _ersetze("blob/v7.0.0/RELEASE.md", "blob/faf7ca69acca4937f4cfa6326322fcc31b5c9fef/RELEASE.md"),
     "a link of the head into the repository does not carry the tag v7.0.0: https://github.com/b7n0de/proofbundle/blob/faf7"),
    ("a link of the head on tree/main", _ersetze("[proofbundle.dev](https://proofbundle.dev)\n\n## Technical",
                                                 "[proofbundle.dev](https://proofbundle.dev) [src](https://github.com/b7n0de/proofbundle/tree/main)\n\n## Technical"),
     "a link of the head into the repository does not carry the tag v7.0.0: https://github.com/b7n0de/proofbundle/tree/main"),
    ("an HTML comment in the head", _ersetze("## Install\n", "<!-- hidden -->\n## Install\n"),
     "is not the section ## Install"),
    ("technical details not collapsed",
     _ersetze("## Technical details\n\n<details>\n<summary>", "## Technical details\n\n<div>\n<summary>"),
     "Technical details is not the heading"),
    ("details not closed", _ersetze("\n</details>\n\nAssisted by little helpers.\n", "\n\nAssisted by little helpers.\n"),
     "Technical details is not the heading"),
    ("disclosure not the last line", lambda t: t.rstrip("\n") + "\n\nThanks.\n", "the last line is not 'Assisted by little helpers.'"),
    ("a head of 3501 characters", _kopf_auf(3501), "the head has 3501 characters, at most 3500"),
    ("a cell of 401 characters", _ersetze(_ZELLE, "y" * 401),
     "a paragraph, list item or table cell of the head has 401 characters, at most 400"),
    ("a carriage return", _ersetze("## Install\n", "## Install\r\n"), "the page holds a carriage return"),
    ("a raw link of the head on main", _ersetze("[proofbundle.dev](https://proofbundle.dev)\n\n## Technical",
                                                "[proofbundle.dev](https://proofbundle.dev) [r](https://raw.githubusercontent.com/b7n0de/proofbundle/main/README.md)\n\n## Technical"),
     "does not carry the tag v7.0.0: https://raw.githubusercontent.com/b7n0de/proofbundle/main/README.md"),
    ("a highlight continued on a second line", _ersetze(_HL, _HL[:-1] + "\n  And one more sentence.\n"),
     "is not a blank line: '  And one more sentence.'"),
    ("a separator of one column", _ersetze("|---|---|---|", "|---|"), "is not the separator of a table of three columns"),
    ("a limit of a signature with another subject", _ersetze("A valid signature binds the signed content to the signing key. "
                                                             "It does not make a reported result true.",
                                                             "A signature is a mark. A banana does not make a reported result true."),
     "does not state the limit of a signature"),
    ("a pip command with a prompt", _ersetze("python -m pip install --upgrade proofbundle==7.0.0",
                                             "$ python -m pip install --upgrade proofbundle==7.0.0"),
     "is not the house command"),
    ("a table without rows", lambda t: re.sub(r"(\|---\|---\|---\|\n)(?:\|[^\n]*\n)+", r"\1", t, count=1),
     "is not a row of the table"),
    ("more after Check it yourself", _ersetze("[proofbundle.dev](https://proofbundle.dev)\n\n## Technical",
                                              "[proofbundle.dev](https://proofbundle.dev)\n\n## More\n\nText.\n\n## Technical"),
     "is not the end of the head before ## Technical details"),
    ("a box with two lines", _ersetze("> [!IMPORTANT]\n> ", "> [!IMPORTANT]\n> One more line.\n> "),
     "is not a blank line"),
    # Codex reading riegel_r3 (2026-12-12): the limit inside a statement that disputes it, a tag in the query or the
    # fragment of a link, and an escaped bar that Markdown keeps inside a cell.
    ("a limit of a signature inside a statement that disputes it",
     _ersetze("A valid signature binds the signed content to the signing key. It does not make a reported result true.",
              "A common misconception is: A valid signature does not make a reported result true. This is false."),
     "does not state the limit of a signature"),
    ("a tag in the query of a link", _ersetze("[proofbundle.dev](https://proofbundle.dev)\n\n## Technical",
                                              "[proofbundle.dev](https://proofbundle.dev) [r](https://raw.githubusercontent.com/b7n0de/proofbundle/main/a?x=/v7.0.0/)\n\n## Technical"),
     "does not carry the tag v7.0.0: https://raw.githubusercontent.com/b7n0de/proofbundle/main/a?x=/v7.0.0/"),
    ("a tag in the fragment of a link", _ersetze("[proofbundle.dev](https://proofbundle.dev)\n\n## Technical",
                                                 "[proofbundle.dev](https://proofbundle.dev) [r](https://github.com/b7n0de/proofbundle/tree/main#v7.0.0)\n\n## Technical"),
     "does not carry the tag v7.0.0: https://github.com/b7n0de/proofbundle/tree/main#v7.0.0"),
    # An escaped backslash before a bar leaves the bar a separator: four cells (Codex riegel_r4).
    ("a row with an escaped backslash before a bar",
     lambda t: re.sub(r"(\|---\|---\|---\|\n)\|[^\n]*\n", lambda m: m.group(1) + "| a \\\\| b | c | d |\n", t, count=1),
     "is not a row of three cells that each show something"),
    # Three cells to a split on every bar, two as Markdown shows them: the row must be refused (the old reading passed it).
    ("a row whose escaped bar leaves two cells",
     lambda t: re.sub(r"(\|---\|---\|---\|\n)\|[^\n]*\n", lambda m: m.group(1) + "| a \\| b | c |\n", t, count=1),
     "is not a row of three cells that each show something"),
    # Codex riegel_r5: a URL in code is no link; with the links of Check it yourself turned into code spans the section
    # links nothing of the repository, although every URL still carries the tag.
    ("the links of Check it yourself only as code",
     lambda t: t[:t.index("## Check it yourself\n")] + re.sub(r"\[[^\]]*\]\((https://[^)]+)\)", r"`\1`",
                                                              t[t.index("## Check it yourself\n"):t.index("\n## Technical details\n")])
     + t[t.index("\n## Technical details\n"):],
     "the section Check it yourself links nothing of the repository at the tag v7.0.0"),
    # Codex riegel_r6 finding 1: a repository URL as the text of a link to another host, and the path of the repository on
    # another host, link nothing of the repository; only the target counts, by host and path segment.
    ("a repository URL as the text of a link to another host",
     lambda t: _im_pruefen(t, lambda a: re.sub(r"\[[^\]]*\]\((https://github\.com/b7n0de/proofbundle/[^)]+)\)", r"[\1](https://example.org)", a)),
     "the section Check it yourself links nothing of the repository at the tag v7.0.0"),
    ("the path of the repository on another host",
     lambda t: _im_pruefen(t, lambda a: a.replace("https://github.com/b7n0de/proofbundle/blob/v7.0.0/",
                                                  "https://example.org/b7n0de/proofbundle/v7.0.0/")),
     "the section Check it yourself links nothing of the repository at the tag v7.0.0"),
    # Codex, reading r1 of the release page slice, P1 4: HTML parsing drops a repeated attribute, so an anchor whose
    # second href names the repository links another host.
    ("the second href of an anchor names the repository",
     lambda t: _im_pruefen(t, lambda a: a.replace(_NUR_ERSTE_ZEILE, "", 1).replace(
         _RELEASE_LINK, '<a href="https://example.com" href="https://github.com/b7n0de/proofbundle/blob/v7.0.0/RELEASE.md">'
         'RELEASE.md</a>', 1)),
     "the section Check it yourself links nothing of the repository at the tag v7.0.0"),
    # P1 5: an escaped closing asterisk leaves the keyword unbold; markdown-it-py renders no strong emphasis there.
    ("a highlight whose closing bold is escaped", _ersetze("- **Renewal.** Older", "- **Renewal.\\** Older"),
     "is not a highlight - **<keyword>** <one sentence>"),
]


def _im_pruefen(t: str, aendern) -> str:
    """Changes only the section Check it yourself of the page."""
    a, b = t.index("## Check it yourself\n"), t.index("\n## Technical details\n")
    return t[:a] + aendern(t[a:b]) + t[b:]


#: The links of Check it yourself without the two at the start of the last line, so that the first line carries the only
#: link into the repository (Codex riegel_r6 findings 2 and 3).
_NUR_ERSTE_ZEILE = ("[CHANGELOG](https://github.com/b7n0de/proofbundle/blob/v7.0.0/CHANGELOG.md) · [Known limitations for 7.0.0]"
                    "(https://github.com/b7n0de/proofbundle/blob/v7.0.0/docs/residual_risk/RESTRISIKO_700.md) · ")
_RELEASE_LINK = "[RELEASE.md](https://github.com/b7n0de/proofbundle/blob/v7.0.0/RELEASE.md#verifying-a-published-release-anyone)"


@pytest.mark.parametrize("name,aendern,erwartet", FAELLE, ids=[f[0] for f in FAELLE])
def test_each_refusal_provoked_alone_gives_its_finding(name, aendern, erwartet):
    text = aendern(_neu())
    assert text != _neu(), f"{name}: the edit did not change the page"
    befunde = _befunde(text)
    assert any(erwartet in b for b in befunde), f"{name}: expected {erwartet!r}, got {befunde}"


#: Pages that hold the form although they differ from the green page: none may be refused.
GUELTIG = [
    ("a head of exactly 3500 characters", _kopf_auf(3500)),
    ("trailing blanks on a heading and on the box", lambda t: t.replace("## Install\n", "## Install  \n", 1)
     .replace("> [!IMPORTANT]\n", "> [!IMPORTANT] \n", 1)),
    ("an abbreviation in the intro", _ersetze("checked by the package.\n", "checked, e.g. by the package.\n")),
    ("the limit of a signature in the words of the README",
     _ersetze("A valid signature binds the signed content to the signing key. It does not make a reported result true.",
              "A valid signature does not make a reported result true.")),
    ("highlights with * bullets", lambda t: t.replace("\n- **", "\n* **", 5)),
    # Markdown reads a row without its closing bar as the same three cells (Codex riegel_r4: the first form refused it).
    ("a row without its closing bar", lambda t: re.sub(r"(\|---\|---\|---\|\n\|[^\n]*?) \|\n", r"\1\n", t, count=1)),
    ("an escaped bar inside a cell", lambda t: t.replace(_ZELLE, "a \\| b", 1)),
    # GitHub links a bare URL in text (its autolink extension), so it counts as the link at the tag (Codex riegel_r5).
    ("a bare URL in text links the repository",
     _ersetze("[RELEASE.md](https://github.com/b7n0de/proofbundle/blob/v7.0.0/RELEASE.md#verifying-a-published-release-anyone)",
              "https://github.com/b7n0de/proofbundle/blob/v7.0.0/RELEASE.md#verifying-a-published-release-anyone")),
    # Codex riegel_r6 finding 2: the href of an HTML anchor is a link GitHub renders; here it is the only one into the repository.
    ("an HTML anchor is the only link into the repository",
     lambda t: _im_pruefen(t, lambda a: a.replace(_NUR_ERSTE_ZEILE, "", 1).replace(
         _RELEASE_LINK, '<a href="https://github.com/b7n0de/proofbundle/blob/v7.0.0/RELEASE.md">RELEASE.md</a>', 1))),
    # Codex riegel_r6 finding 3: the full stop after a bare URL ends the sentence, not the path; the URL is the only link.
    ("a bare URL at the end of a sentence is the only link into the repository",
     lambda t: _im_pruefen(t, lambda a: a.replace(_NUR_ERSTE_ZEILE, "", 1).replace(
         _RELEASE_LINK + ".", "https://github.com/b7n0de/proofbundle/tree/v7.0.0.", 1))),
    # The good cases of P1 4 and P2 8: the first of two href is the target, and GFM links a bare www. form.
    ("the first href of an anchor is the only link into the repository",
     lambda t: _im_pruefen(t, lambda a: a.replace(_NUR_ERSTE_ZEILE, "", 1).replace(
         _RELEASE_LINK, '<a href="https://github.com/b7n0de/proofbundle/blob/v7.0.0/RELEASE.md" href="https://example.com">'
         'RELEASE.md</a>', 1))),
    ("a www autolink is the only link into the repository",
     lambda t: _im_pruefen(t, lambda a: a.replace(_NUR_ERSTE_ZEILE, "", 1).replace(
         _RELEASE_LINK, "www.github.com/b7n0de/proofbundle/blob/v7.0.0/RELEASE.md", 1))),
    # Codex, reading r2 of the slice, P1 5: the keyword is compared as the parser reads it, an entity and an escape resolved.
    ("an entity in the bold keyword", _ersetze("- **Python and Rust.** Our", "- **Python &amp; Rust.** Our")),
    ("an escape in the bold keyword", _ersetze("- **Renewal.** Older", "- **Renewal\\.** Older")),
    # Codex, reading r3 of the slice, P1 3: an escaped asterisk inside the keyword renders bold as one run.
    ("an escaped asterisk in the bold keyword", _ersetze("- **Python and Rust.** Our", "- **Python \\* Rust.** Our")),
    ("an escaped backslash at the end of the bold keyword", _ersetze("- **Renewal.** Older", "- **Renewal \\\\** Older")),
]


@pytest.mark.parametrize("name,aendern", GUELTIG, ids=[g[0] for g in GUELTIG])
def test_a_page_that_holds_the_form_in_another_way_passes(name, aendern):
    text = aendern(_neu())
    assert text != _neu()
    assert _befunde(text) == [], name


@pytest.mark.parametrize("zeile,ende", [
    ("**a**", 3), ("**a \\* b**", 8), ("**a \\\\**", 6), ("**a\\**", -1), ("**a*b**", 5), ("x**", 1), ("**", 0),
    ("**a `**` b**", 10), ("**a ` b**", 7), ("**a ``x`**`y`` b**", 16),
], ids=["plain", "escaped asterisk", "escaped backslash", "escaped closing asterisk", "single asterisk", "late", "only",
        "asterisks in a code span", "a backtick without its close", "a span of two backticks"])
def test_the_end_of_bold_is_read_with_the_escape_rules(zeile, ende):
    """THE CLASS OF READING r3, P1 3: the end of a bold run is the first `**` no backslash escapes."""
    assert M._fett_ende(zeile, 2 if zeile.startswith("**") and len(zeile) > 2 else 0) == ende


@pytest.mark.parametrize("zeile,teile", [
    ("- **Python \\* Rust.** Our checkers agree.", ("Python \\* Rust.", "Our checkers agree.")),
    ("* **Renewal\\.** Older ones.", ("Renewal\\.", "Older ones.")),
    ("- **Renewal.\\** Older", None), ("- ** Renewal.** Older", None), ("- **Renewal.**Older", None),
    ("- **Renewal.** ", None), ("- Renewal. Older", None),
], ids=["escaped asterisk", "star bullet with escape", "escaped close", "space first", "no space after", "no sentence",
        "no bold"])
def test_a_highlight_is_split_at_the_end_of_its_bold_keyword(zeile, teile):
    assert M._punkt(zeile) == teile


def test_a_tagline_is_one_run_of_bold_as_the_parser_renders_it():
    """Codex, reading r4 of the slice, P1 3: `** hi **` renders no bold, and a code span holding `**` stays code. Both on
    the page and in the README, read alike: the first refused, the second kept."""
    alt = "**Portable evidence for AI work, verifiable offline. Integrity, not truth**"
    for zeile, soll in (("** hi **", False), ("**Use `**` here**", True), ("**a** **b**", False), ("**a** b", False),
                        ("**a \\* b**", True), ("**a**", True)):
        assert M._ist_leitsatz(zeile) is soll, zeile
    code = "**Portable evidence for AI work, verifiable `**` offline. Integrity, not truth**"
    assert _befunde(_neu().replace(alt, code, 1), readme=README.replace(alt, code, 1)) == []
    leer = "** Portable evidence for AI work, verifiable offline. Integrity, not truth **"
    befunde = _befunde(_neu().replace(alt, leer, 1), readme=README.replace(alt, leer, 1))
    assert any("is not the tagline" in b for b in befunde), befunde
    # Codex, reading r5, P1 6: strong emphasis around HTML alone shows no tagline, on the page and in the README.
    unsichtbar = "**<span></span>**"
    assert not M._ist_leitsatz(unsichtbar) and not M._ist_leitsatz("**` `**") and M._ist_leitsatz("**`x`**")
    befunde = _befunde(_neu().replace(alt, unsichtbar, 1), readme=README.replace(alt, unsichtbar, 1))
    assert any("is not the tagline" in b for b in befunde), befunde


@pytest.mark.parametrize("zeichen", ["\u200b", "\u3164", "\u2800", "\u2060", "\ufeff", "\u00a0", "\u0301", "\u180e",
                                     "\u200b\u200b", ". ,"],
                         ids=["zero width space", "hangul filler", "braille blank", "word joiner", "zero width no-break",
                              "no-break space", "combining mark", "mongolian vowel separator", "two", "punctuation"])
def test_a_part_that_shows_nothing_is_not_read_as_text(zeichen):
    """Codex, reading r6 of the slice, P1 3: `strip()` keeps U+200B, so a zero-width space alone passed as a tagline. What
    shows something is a closed definition, at least one ASCII letter or digit (`_sichtbar`), held for every part the
    house form requires: the tagline on the page and in the README, a highlight's keyword and sentence, a line of text."""
    assert not M._sichtbar(zeichen)
    assert not M._ist_leitsatz(f"**{zeichen}**")
    assert M._punkt(f"- **{zeichen}** One sentence.") is None and M._punkt(f"- **Key** {zeichen}") is None
    assert not M._ist_text(zeichen)
    alt = "**Portable evidence for AI work, verifiable offline. Integrity, not truth**"
    assert alt in _neu() and alt in README
    befunde = _befunde(_neu().replace(alt, f"**{zeichen}**", 1), readme=README.replace(alt, f"**{zeichen}**", 1))
    assert any("is not the tagline" in b for b in befunde), befunde


@pytest.mark.parametrize("ref", ["&#8203;", "&#x200B;", "&ZeroWidthSpace;", "&#12644;", "&nbsp;"],
                         ids=["decimal", "hex", "named", "hangul filler", "nbsp"])
@pytest.mark.parametrize("stelle, alt, neu", [
    ("the lead", "7.0.0 is a major release following 6.6.1", "{r}"),
    ("the box line", "> Some existing calls are refused", "> {r}"),
    ("a cell", "`prereg_document`, the preregistration's exact bytes", "{r}"),
    ("a keyword", "- **Python and Rust.** Our", "- **{r}** Our"),
    ("a sentence", "- **Python and Rust.** Our Python and Rust checkers now agree in more cases.",
     "- **Python and Rust.** {r}."),
], ids=["lead", "box", "cell", "keyword", "sentence"])
def test_a_character_reference_that_renders_nothing_shows_nothing(ref, stelle, alt, neu):
    """Codex, reading r7 of the slice, P1 2: `&#8203;` holds ASCII digits in the source and renders U+200B, and it passed as
    the lead, a box line, a cell, a keyword and a sentence. What shows something is read from the rendered tokens
    (`_zeigt`), each place replaced alone on the page of 7.0.0."""
    assert not M._zeigt(ref) and not M._ist_text(ref)
    seite = _neu()
    zeile = next(z for z in seite.splitlines() if alt in z)
    ersetzt = {"the lead": ref, "the box line": "> " + ref}.get(stelle, zeile.replace(alt, neu.format(r=ref), 1))
    befunde = _befunde(seite.replace(zeile, ersetzt, 1))
    assert befunde, (stelle, ref)


def test_a_reference_or_a_code_span_that_renders_a_letter_still_shows_it():
    assert M._zeigt("&#65;") and M._zeigt("`&#8203;`") and M._zeigt("[x](https://example.org)") and M._zeigt("a&amp;b")
    assert not M._zeigt("<span></span>") and not M._zeigt("[](https://example.org/a1)")


_EINSTIEG = "7.0.0 is a major release following 6.6.1"
_VOR_INSTALL = "The two SVR flags still accept False, their default."


def _ersetze_zeile(seite: str, teil: str, neu: str) -> str:
    zeile = next(z for z in seite.splitlines() if teil in z)
    return seite.replace(zeile, neu, 1)


def test_a_link_reference_definition_is_no_line_of_text():
    """Codex, reading r8 of the slice, P1 2: `[id]: https://example.org` as the lead renders nothing on the page, and it
    passed. A line no rendered block of text covers is no line of text (`_dokument`, `_Leser.text_hier`)."""
    befunde = _befunde(_ersetze_zeile(_neu(), _EINSTIEG, "[id]: https://example.org"))
    assert befunde, befunde
    # The control: in the box the line continues the paragraph of `> [!IMPORTANT]`, and a link reference definition
    # cannot interrupt a paragraph (CommonMark 4.7), so there it renders as text and is a line of text.
    assert _befunde(_ersetze_zeile(_neu(), "> Some existing calls are refused", "> [id]: https://example.org")) == []


def test_a_reference_link_is_read_with_the_definitions_of_its_page():
    """Codex, reading r8 of the slice, P1 2: `[&#8203;][id]` renders a link whose text is U+200B once `[id]` is defined
    elsewhere in the page; read alone it showed the letters of its label. Every inline reading resolves the references of
    the document it stands in, and a visible reference stays visible."""
    with M._dokument("x\n\n[id]: https://example.org\n"):
        assert not M._zeigt("[&#8203;][id]") and not M._zeigt("[&#8203;]")
        assert M._zeigt("[Docs][id]") and M._zeigt("[id]")
    assert M._zeigt("[&#8203;][id]"), "control: read alone, the label shows, which is the gap the context closes"
    seite = _ersetze_zeile(_neu(), _EINSTIEG, "[&#8203;][id]")
    seite = _ersetze_zeile(seite, _VOR_INSTALL, "[id]: https://example.org")
    assert _befunde(seite)


def test_the_closed_definition_keeps_every_part_of_a_valid_page():
    assert M._sichtbar("a") and M._sichtbar("7") and M._ist_leitsatz("**`x`**") and M._punkt("- **K** A sentence.")


def test_a_tagline_with_an_escape_is_read_alike_in_the_readme_and_on_the_page():
    """The neighbour of the class: the tagline is read with the same escape rules on the page and in the README, so an
    escaped asterisk in both keeps them equal, and the README without its tagline is still named."""
    alt = "**Portable evidence for AI work, verifiable offline. Integrity, not truth**"
    neu = "**Portable evidence for AI work \\* verifiable offline. Integrity, not truth**"
    assert alt in README and alt in _neu()
    assert M._ist_leitsatz(neu) and M._ist_leitsatz(alt) and not M._ist_leitsatz("**a\\**") and not M._ist_leitsatz("****")
    assert _befunde(_neu().replace(alt, neu, 1), readme=README.replace(alt, neu, 1)) == []
    assert "the tagline of the head is not the tagline of the README" in _befunde(_neu().replace(alt, neu, 1))


def test_the_collapsed_text_is_read_on_its_own():
    """Three refusals of the collapsed block, each provoked without the byte comparison, which would hide them."""
    neu = _neu()
    leer = neu[: neu.index("</summary>\n\n") + len("</summary>\n\n")] + "\n</details>\n\nAssisted by little helpers.\n"
    assert "the collapsed technical text is empty" in _befunde(leer, technical=None)
    offen = neu.replace("\n\n</details>\n\n[Full changelog]", "\n\n[Full changelog]", 1)
    assert offen != neu
    assert "the collapsed technical text leaves a <details> open or closes one too many" in _befunde(offen, technical=None)
    assert "the page has no technical text to compare" in _befunde(ALT_TEXT)


def test_the_limit_of_400_holds_at_400_and_refuses_401():
    """A cell of exactly 400 characters passes the limit of 400 and one of 401 does not. The head grows past 3500 with
    such a cell, so only the finding of the paragraph limit is read here."""
    for laenge, soll in ((400, False), (401, True)):
        befunde = _befunde(_neu().replace(_ZELLE, "y" * laenge, 1))
        assert any(b.startswith(f"a paragraph, list item or table cell of the head has {laenge} ") for b in befunde) is soll


def test_a_minor_release_without_a_break_needs_neither_box_nor_table():
    """The box and the section belong to a break. A page of a minor release without them holds the form, and so does
    one with a voluntary box alone."""
    t = _neu().replace("7.0.0", "7.1.0")
    ohne_tabelle = re.sub(r"## Before you upgrade\n\n(?:\|[^\n]*\n)+\n[^\n]+\n\n", "", t, count=1)
    assert "Before you upgrade" not in ohne_tabelle.split("## Technical details")[0].replace("[Before you upgrade]", "")
    ohne_tabelle = ohne_tabelle.replace("Check [Before you upgrade](#before-you-upgrade) and", "Check", 1)
    technisch = ALT_TEXT.replace("7.0.0", "7.1.0")
    assert _befunde(ohne_tabelle, "7.1.0", technical=technisch) == []
    ohne_beides = re.sub(r"> \[!IMPORTANT\]\n> [^\n]+\n\n", "", ohne_tabelle, count=1)
    assert _befunde(ohne_beides, "7.1.0", technical=technisch) == []
    assert any("no box" in b for b in _befunde(ohne_beides, "7.1.0", technical=technisch, breaking=True))


#: A major release is read from its release segment (the numbers before any other part), not from a list of spellings: the
#: list named six and missed `8.0.0rc1+build` (Codex riegel_r3). The cases name spellings; the rule is the segment.
@pytest.mark.parametrize("version", ["8.0.0", "8.0.0rc1", "8.0.0.post1", "8.0.0.dev2", "8.0.0-rc.1", "8.0.0+build.5",
                                     "8.0.0rc1+build", "8.0.0rc1+local.7", "08.0.00", "1!8.0.0", "8", "8.0"])
def test_a_major_release_by_its_release_segment_is_a_break(version):
    t = re.sub(r"> \[!IMPORTANT\]\n> [^\n]+\n\n", "", _neu(), count=1)
    assert M.ist_major(version)
    assert any("no box" in b for b in M.hausform_befunde(t, version, README, None))


@pytest.mark.parametrize("version", ["8.0.0.1", "8.1.0", "8.1.0rc1", "7.0.1", "0.0.0", "8.0.1-rc.1"])
def test_a_release_with_another_release_segment_is_no_major(version):
    assert not M.ist_major(version)


def _kleiner_ohne_kasten() -> str:
    t = _neu().replace("7.0.0", "7.1.0")
    t = re.sub(r"## Before you upgrade\n\n(?:\|[^\n]*\n)+\n[^\n]+\n\n", "", t, count=1)
    t = t.replace("Check [Before you upgrade](#before-you-upgrade) and", "Check", 1)
    return re.sub(r"> \[!IMPORTANT\]\n> [^\n]+\n\n", "", t, count=1)


def test_a_break_the_changelog_records_needs_the_box_and_the_table():
    """The workflow reads the break from the CHANGELOG (Codex riegel_r3): a minor release whose section holds a bold label
    with the word breaking needs the box; a bold non-breaking and plain prose do not make a break."""
    t, technisch = _kleiner_ohne_kasten(), ALT_TEXT.replace("7.0.0", "7.1.0")
    mit = "# Changelog\n\n## [7.1.0] - 2026-12-20\n\n- **Breaking for a caller of x.** y\n\n## [7.0.0]\n"
    assert any("no box" in b for b in _befunde(t, "7.1.0", technical=technisch, changelog=mit))
    for ohne in ("# Changelog\n\n## [7.1.0]\n\n- **Additive, non-breaking.** y\n",
                 "# Changelog\n\n## [7.1.0]\n\n- A fix that is not breaking anything.\n",
                 "# Changelog\n\n## [7.1.0]\n\n- **A fix.** Not **bold** and breaking in prose.\n"):
        assert _befunde(t, "7.1.0", technical=technisch, changelog=ohne) == [], ohne
    for mit in ("# Changelog\n\n## [7.1.0]\n\n- __Breaking for a caller of x.__ y\n",
                "# Changelog\n\n## [7.1.0]\n\n- __BREAKING:__ a caller of x has to pass y.\n"):
        assert any("no box" in b for b in _befunde(t, "7.1.0", technical=technisch, changelog=mit)), mit
    for ohne in ("# Changelog\n\n## [7.1.0]\n\n- A fix. `**Breaking for callers.**` is quoted code.\n",
                 "# Changelog\n\n## [7.1.0]\n\n```\n**Breaking for callers.**\n```\n",
                 "# Changelog\n\n## [7.1.0]\n\n- A fix.\n\n## Other\n\n- **Breaking for callers.** of another thing\n"):
        assert _befunde(t, "7.1.0", technical=technisch, changelog=ohne) == [], ohne
    assert "the CHANGELOG has no section ## [7.1.0] to read a break from" in \
        _befunde(t, "7.1.0", technical=technisch, changelog="# Changelog\n\n## [7.0.0]\n")


def test_the_changelog_of_this_tree_records_the_break_of_7_0_0():
    assert M.bruch_im_changelog(CHANGELOG, "7.0.0") is True


def test_the_pypi_badge_reads_a_semver_pre_release_with_its_escaped_dash():
    """Shields writes a dash of a version as `--`; the badge of 8.0.0-rc.1 names that version (Codex riegel_r3)."""
    t = _neu().replace("7.0.0", "8.0.0-rc.1").replace("badge/PyPI-8.0.0-rc.1-", "badge/PyPI-8.0.0--rc.1-")
    assert not [b for b in M.hausform_befunde(t, "8.0.0-rc.1", README, None) if "badge" in b], t[:600]
    anders = t.replace("badge/PyPI-8.0.0--rc.1-", "badge/PyPI-8.0.0--rc.2-")
    assert any("the PyPI badge names" in b for b in M.hausform_befunde(anders, "8.0.0-rc.1", README, None))


def test_a_readme_without_a_centred_head_is_named():
    assert "the README carries no centred image and tagline to compare the head with" in _befunde(_neu(), readme="# r\n")
    # an image and a tagline in a block that is not centred are no head of the README either
    ohne_mitte = README.replace('<div align="center">', "<div>", 1)
    assert ohne_mitte != README
    assert "the README carries no centred image and tagline to compare the head with" in _befunde(_neu(), readme=ohne_mitte)


def test_the_check_runs_through_main(monkeypatch, capsys, tmp_path):
    """The way a caller uses it, through main() and the switches the workflow passes, for each page on its own."""
    technisch = tmp_path / "technical.md"
    technisch.write_bytes(ALT.read_bytes())
    for pfad, rc_soll in ((NEU, 0), (ALT, 1)):
        monkeypatch.setattr(sys, "stdin", io.StringIO(pfad.read_bytes().decode("utf-8")))
        rc = M.main(["--stdin", "--label", pfad.name, "--house-form", "--version", "7.0.0",
                     "--readme", str(REPO / "README.md"), "--technical-text", str(technisch),
                     "--changelog", str(REPO / "CHANGELOG.md")])
        ausgabe = capsys.readouterr().out
        assert rc == rc_soll, ausgabe
        if rc_soll:
            assert "house form: line 1 of the head is not the opening of the centred block" in ausgabe
        else:
            assert "house form 0 finding(s)" in ausgabe


def test_a_technical_text_that_cannot_be_read_is_a_finding(capsys, tmp_path):
    rc = M.main(["--text-file", str(NEU), "--house-form", "--version", "7.0.0", "--readme", str(REPO / "README.md"),
                 "--technical-text", str(tmp_path / "missing.md"), "--changelog", str(REPO / "CHANGELOG.md")])
    assert rc == 1
    assert "cannot be read" in capsys.readouterr().out


def test_without_the_flag_the_tag_text_is_not_held_to_the_page_form(monkeypatch, capsys):
    """The same tool checks the tag text, which is no page. Without --house-form it reads the words alone, as before."""
    monkeypatch.setattr(sys, "stdin", io.StringIO(ALT_TEXT))
    assert M.main(["--stdin", "--label", "old page, words only"]) == 0
    capsys.readouterr()


@pytest.mark.parametrize("argumente", [
    ["--version", "7.0.0"], ["--readme", "README.md"], ["--technical-text", "x.md"], ["--breaking"],
    ["--house-form"], ["--house-form", "--version", "7.0.0"], ["--house-form", "--readme", "README.md"],
    ["--house-form", "--version", "7.0.0", "--readme", "README.md"], ["--changelog", "CHANGELOG.md"],
    ["--house-form", "--version", "7.0.0", "--readme", "README.md", "--technical-text", "x.md"],
])
def test_the_switches_go_together(argumente):
    with pytest.raises(SystemExit) as fehler:
        M.main(["--text-file", str(NEU), *argumente])
    assert fehler.value.code == 2


def test_the_release_workflow_runs_the_check_before_the_draft():
    """The check is wired where the notes are rendered, before the draft step, and its step can neither be skipped nor fail
    softly. Since Way A (17 December 2026) it runs in check-release-page, and the draft publishes the page build-and-attest
    reads again and holds to the digest of this check (tests/test_the_release_page_is_the_file_of_the_tag.py)."""
    wf = (REPO / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    aufruf = re.search(r"python scripts/release_text_hygiene\.py --text-file /tmp/release_notes\.md \\\n"
                       r"\s+--label \"release-notes \$GITHUB_REF_NAME\" --house-form \\\n"
                       r"\s+--version \"\$\{GITHUB_REF_NAME#v\}\" --readme README\.md \\\n"
                       r"\s+--technical-text /tmp/release_notes_technical\.md --changelog CHANGELOG\.md\n", wf)
    assert aufruf, "release.yml does not hold the rendered notes to the house form"
    rendern = wf.index("--aus /tmp/release_notes_technical.md")
    entwurf = wf.index("- name: Create the GitHub Release as a DRAFT")
    assert rendern < aufruf.start() < entwurf
    schritt_anfang = wf.rindex("\n      - name: ", 0, aufruf.start())
    schritt_ende = wf.index("\n      - name: ", aufruf.start())
    schritt = wf[schritt_anfang:schritt_ende]
    assert not re.search(r"^\s+(?:continue-on-error|if):", schritt, re.M), "the step can be skipped or fail softly"
    entwurf_schritt = wf[entwurf:wf.index("\n      - name: ", entwurf + 1)]
    assert re.search(r"^\s+body_path: /tmp/release_notes\.md\s*$", entwurf_schritt, re.M), \
        "the draft does not publish the file the check read"


def test_the_walk_ends_at_the_first_line_out_of_place():
    """After the first line out of place the reader takes no further line: a blank line missing after the opening of the
    centred block halts the walk there, so the image on main after it is not read as the image of the head (its link is
    still a finding of the head, read on its own below the walk)."""
    t = _neu().replace('<div align="center">\n\n', '<div align="center">\n', 1).replace(
        "proofbundle/v7.0.0/assets/", "proofbundle/main/assets/", 1)
    befunde = _befunde(t)
    assert any(b.startswith("line 2 of the head is not a blank line") for b in befunde), befunde
    assert not any("the image of the head points at" in b for b in befunde), befunde


@pytest.mark.parametrize("zeile,zellen", [
    ("| a | b | c |", ["a", "b", "c"]), ("| a | b | c", ["a", "b", "c"]), ("| a \\| b | c |", ["a \\| b", "c"]),
    ("| a \\\\| b | c | d |", ["a \\\\", "b", "c", "d"]), ("| a | | c |", ["a", "", "c"]), ("a | b | c", None),
])
def test_the_cells_of_a_row_as_markdown_reads_them(zeile, zellen):
    """The cell reader on its own, including a line without its leading bar, which is no row of the table."""
    assert M._zellen(zeile) == zellen


#: Codex riegel_r5: bold, code and the end of a section as CommonMark renders them, read from the tokens of the parser.
_CL_KOPF = "# Changelog\n\n## [Unreleased]\n\n- x\n\n## [7.1.0] - 2026-12-13\n\n"
_CL_FUSS = "\n\n## [7.0.0] - 2026-12-11\n\n- **Breaking for callers.** old\n"


@pytest.mark.parametrize("abschnitt,bruch", [
    ("- ``**Breaking for callers.**`` names a label", False),                       # a code span of two backticks
    ("Text.\n\n    **Breaking for callers.**", False),                               # an indented code block
    ("````\n**Breaking for callers.**\n````", False),                                # a fence of four backticks
    ("- \\**Breaking for callers.** is no bold", False),                              # an escaped asterisk
    ("- foo__Breaking__bar", False),                                                 # underscores inside a word
    ("```\n## Example\n```\n\n- **Breaking for callers.** real", True),              # a heading inside a fence ends nothing
    ("- x\n\n  ## Other\n\n- **Breaking for callers.** elsewhere", False),           # an indented ATX heading ends it
    ("- x\n\nOther\n-----\n\n- **Breaking for callers.** elsewhere", False),         # a Setext heading ends it
    ("- **Breaking for callers.** real", True), ("- __Breaking for callers.__ real", True),
    ("- **Additive, non-breaking.** y", False), ("- A fix that is breaking nothing in prose.", False),
    # Codex riegel_r6 finding 4: text on both sides of a code span is no word of its own; code after the word ends nothing
    ("- **Break`x`ing** y", False), ("- **Breaking `x` for callers.** y", True),
], ids=["code_span_two_backticks", "indented_code", "fence_of_four", "escaped_asterisk", "intraword_underscores",
        "heading_in_fence", "indented_atx_heading", "setext_heading", "bold_break", "underscore_bold_break", "non_breaking",
        "prose", "code_inside_the_word", "code_after_the_word"])
def test_a_break_is_read_as_commonmark_renders_the_changelog(abschnitt, bruch):
    assert M.bruch_im_changelog(_CL_KOPF + abschnitt + _CL_FUSS, "7.1.0") is bruch


def test_the_parser_is_named_in_the_extras_the_check_runs_with():
    """The check reads Markdown with markdown-it-py; the extras that run its tests and the release workflow carry it."""
    toml = (REPO / "pyproject.toml").read_text(encoding="utf-8")
    for extra in ("test", "dev"):
        zeilen = re.search(r"^" + extra + r" = \[(.*?)\]$", toml, re.M | re.S)
        assert zeilen and '"markdown-it-py>=3,<5"' in zeilen.group(1), extra
    wf = (REPO / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    einbau = wf.index("python -m pip install --no-deps --require-hashes -r .github/pr-form-requirements.txt")
    assert einbau < wf.index("python scripts/release_text_hygiene.py --text-file /tmp/release_notes.md")
    assert wf.rindex("\n      - name: ", 0, einbau) == wf.rindex("\n      - name: ", 0, wf.index("--house-form \\\n"))


def test_the_release_installs_the_parser_by_hash_in_a_step_without_a_token():
    """Codex, reading r1 of the release page slice, P1 7: the parser was installed without a hash, in a step that held a
    token that can write. It comes from the one file that pins it by hash for pr-form.yml and ci.yml, and the step of the
    check holds no token; none of its programs calls GitHub. Since Way A (17 December 2026) that step stands in
    check-release-page, a job whose permissions are exactly `contents: read`, so no OIDC token can be requested next to it
    (tests/test_the_release_page_is_the_file_of_the_tag.py holds the rule over the whole workflow)."""
    import yaml  # noqa: PLC0415 - as in the other workflow cases of this suite
    pins = [z for z in (REPO / ".github" / "pr-form-requirements.txt").read_text(encoding="utf-8").splitlines()
            if z.strip() and not z.startswith("#")]
    assert {z.split("==")[0] for z in pins} == {"markdown-it-py", "mdurl"}
    assert all(re.fullmatch(r"[A-Za-z0-9_.-]+==[0-9][0-9A-Za-z.]*(?: --hash=sha256:[0-9a-f]{64})+", z) for z in pins), pins
    wf = yaml.safe_load((REPO / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))
    job = wf["jobs"]["check-release-page"]
    assert job["permissions"] == {"contents": "read"}
    schritt = [s for s in job["steps"] if s.get("id") == "notes"][0]
    assert "python -m pip install --no-deps --require-hashes -r .github/pr-form-requirements.txt" in schritt["run"]
    assert not any("token" in str(w).lower() or "secrets." in str(w) for w in (schritt.get("env") or {}).values())
    assert not any("pr-form-requirements" in (s.get("run") or "") for s in wf["jobs"]["build-and-attest"]["steps"])


# ── Codex riegel_r6: link targets as GitHub renders them, and the tags of the collapsed text in their order ─────────────

@pytest.mark.parametrize("zeile,ziele", [
    ("[https://github.com/b7n0de/proofbundle](https://example.org)", ["https://example.org"]),            # finding 1
    ('See <a href="https://github.com/b7n0de/proofbundle/blob/v7.0.0/RELEASE.md">the guide</a>.',
     ["https://github.com/b7n0de/proofbundle/blob/v7.0.0/RELEASE.md"]),                                      # finding 2
    ("See https://github.com/b7n0de/proofbundle/tree/v7.0.0.", ["https://github.com/b7n0de/proofbundle/tree/v7.0.0"]),
    ("(https://github.com/b7n0de/proofbundle/tree/v7.0.0)", ["https://github.com/b7n0de/proofbundle/tree/v7.0.0"]),
    ("See https://github.com/b7n0de/proofbundle/wiki/A_(b).", ["https://github.com/b7n0de/proofbundle/wiki/A_(b)"]),
    ("xhttps://github.com/b7n0de/proofbundle", []), ("`https://github.com/b7n0de/proofbundle`", []),
    ('<!-- <a href="https://github.com/b7n0de/proofbundle"> -->', []),
    ('<a href="https://example.com" href="https://github.com/b7n0de/proofbundle">x</a>', ["https://example.com"]),   # P1 4
    ("See www.github.com/b7n0de/proofbundle/tree/v7.0.0.", ["http://www.github.com/b7n0de/proofbundle/tree/v7.0.0"]),  # P2 8
    ("`www.github.com/b7n0de/proofbundle`", []),
])
def test_the_targets_of_a_line_as_github_renders_them(zeile, ziele):
    assert M._links(zeile) == ziele


@pytest.mark.parametrize("url,ins_repo", [
    ("https://github.com/b7n0de/proofbundle/blob/v7.0.0/RELEASE.md", True),
    ("https://raw.githubusercontent.com/b7n0de/proofbundle/v7.0.0/README.md", True),
    ("https://GitHub.com/B7n0de/ProofBundle/tree/v7.0.0", True),
    ("https://example.org/b7n0de/proofbundle/v7.0.0/doc", False), ("https://github.com/b7n0de/proofbundle-other/x", False),
    ("https://github.com/x/b7n0de/proofbundle", False), ("https://github.com.example.org/b7n0de/proofbundle", False),
])
def test_a_link_into_the_repository_by_host_and_path_segments(url, ins_repo):
    """Codex riegel_r6 finding 1: the repository is read from host and path segments, never as a part of a string."""
    assert M._ins_repo(url) is ins_repo


@pytest.mark.parametrize("roh,ende", [
    ("https://x.org/a.", "https://x.org/a"), ("https://x.org/a?!", "https://x.org/a"), ("https://x.org/a).", "https://x.org/a"),
    ("https://x.org/(a)", "https://x.org/(a)"), ("https://x.org/a&amp;", "https://x.org/a"), ("https://x.org/a.b", "https://x.org/a.b"),
])
def test_the_end_of_a_bare_url_by_the_autolink_rules(roh, ende):
    assert M._autolink_ende(roh) == ende


@pytest.mark.parametrize("zusatz,offen", [
    ("<!-- <details> -->\n\n", False),                                                       # a comment opens nothing
    ("<details open>\n<summary>x</summary>\n\ny\n\n</details>\n\n", False),                  # an attribute hides no tag
    ("</details>\n\n<details>\n\n", True),                                                  # closes the container early
    ("<details>\n\n", True),
    ("<details/>\n\n", True),               # Codex, reading r1 of the slice, P1 6: no void element, the slash closes nothing
    ("<details/>\n\n</details>\n\n", False),
])
def test_the_tags_of_the_collapsed_text_are_read_in_their_order(zusatz, offen):
    """Codex riegel_r6 finding 5: the count of <details> took a comment for a tag and let an early close pass when the
    numbers matched. Each case passes its own technical text, so the byte comparison hides nothing."""
    neu = _neu()
    innen = M.technischer_block(neu)
    i = neu.index(innen)
    seite = neu[:i] + zusatz + innen + neu[i + len(innen):]
    befunde = _befunde(seite, technical=zusatz + innen)
    assert ("the collapsed technical text leaves a <details> open or closes one too many" in befunde) is offen, befunde
    assert [b for b in befunde if "details" not in b] == [], befunde
