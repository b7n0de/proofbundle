#!/usr/bin/env python3
"""Formpruefer ueber RELEASE-NOTIZ und TAG-TEXT — dieselbe Anspruchshygiene wie fuer die Docs.

WARUM ES DIESES WERKZEUG GIBT. Der Release-Standard 6.0.0 (05.09.2026) nennt in seinem
fail-closed-Satz einen „Formpruefer und Benennungs-Gate ueber Release-Notiz und Tag-Text".
GEMESSEN am 2026-09-07: es gab keinen.

  * `scripts/claims_hygiene_check.py` scannt 49 Dokumente — und laeuft in `ci.yml` genau dort.
  * `.github/workflows/release.yml` erzeugt den Release-Text mit ``generate_release_notes: true``,
    also GitHub aus PR-Titeln und Commit-Betreffs. Dieser Text ist KEINE Datei im Baum und stand in
    keiner Scanmenge.
  * Der Tag-Text ebenso wenig.

Damit ging der eine Text, den ein Fremder als ERSTES liest, ungeprueft nach draussen, waehrend
jede README-Zeile durch 37 verbotene Wendungen (gemessen: len(claims_hygiene_check._FORBIDDEN_RE)) muss. Das ist die Luecke, nicht die Regel.

EINE REGELMENGE, ZWEI EINGAENGE. Dieses Werkzeug bringt KEINE eigenen Muster mit. Es ruft
``claims_hygiene_check.scan_text`` — dieselbe Liste, dieselbe Negationsbehandlung, dieselben
Abschnitts-Ausnahmen. Zwei Listen wuerden auseinanderdriften, und dann verbietet die eine Flaeche,
was die andere schreibt.

DREI EINGAENGE, und der erste ist der genaue:

  --stdin        den EXAKTEN Text pruefen. So kommt man an ihn:
                     gh api -X POST repos/<o>/<r>/releases/generate-notes \\
                       -f tag_name=v6.0.0 -f previous_tag_name=v5.1.0 --jq .body \\
                       | python scripts/release_text_hygiene.py --stdin --label release-notes
  --text-file F  eine Datei, etwa die Tag-Nachricht (`git tag -l --format='%(contents)' v6.0.0`)
  --house-form   zusaetzlich die Form einer Release-Seite (Kopf der README, Abschnitte, Grenzen), nur mit --version und
                 --readme; mit --technical-text auch den eingeklappten technischen Text bytegleich. Englisch beschrieben
                 am Kommentarblock THE RELEASE PAGE IN THE FORM OF THE README.
  --since-tag T  VORPRUEFUNG auf die EINGABEN: die Commit-Betreffs seit T, aus denen GitHub den
                 Text spaeter komponiert. EHRLICHE GRENZE: GitHub nimmt PR-Titel, nicht
                 Commit-Betreffs. Bei Squash-Merges sind sie gleich, sonst nur nahe daran — diese
                 Form ist eine Frueherkennung, kein Ersatz fuer `--stdin` auf dem echten Text.

Exit 0 sauber, exit 1 bei jeder Verletzung. Read-only.
"""
from __future__ import annotations

import argparse
import contextlib
import contextvars
import json
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import claims_hygiene_check as chc  # noqa: E402  — nach dem sys.path-Eintrag

SCHEMA = "proofbundle.release_text_hygiene.v1"


def betreffs_seit(tag: str) -> str:
    """Die Commit-Betreffs seit ``tag`` als ein Text. Ein leerer Bereich ist ein FEHLER, keine
    saubere Menge: er hiesse, es gaebe nichts zu veroeffentlichen, und ein Pruefer, der daraus
    „keine Verletzung" macht, bestaende immer."""
    r = subprocess.run(["git", "-C", str(REPO), "log", f"{tag}..HEAD", "--format=%s"],
                       capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        raise SystemExit(f"release-text-hygiene: `git log {tag}..HEAD` schlug fehl: {r.stderr.strip()}")
    text = r.stdout.strip()
    if not text:
        raise SystemExit(
            f"release-text-hygiene: zwischen {tag} und HEAD liegt kein Commit. Das ist kein "
            f"sauberer Lauf, sondern eine leere Menge — ein Pruefer ueber nichts besteht immer.")
    return text


#: THE RELEASE PAGE IN THE FORM OF THE README (2026-12-11). The owner asked three times that every text for human readers
#: on GitHub reads in the form of the README (2026-11-06, 2026-11-28, 2026-12-11), and the page of 7.0.0 still went out in
#: the old form: a lead paragraph of 1664 characters and no head like the README. The checks above read the words of a
#: text, not its form, so the old page passed them. This mode is that check. It reads the form, not the truth of a
#: sentence; that stays with the review of the text.
#:
#: THE HEAD IS WRITTEN AS WHAT IT HOLDS. Two readings of a first version of this check (2026-12-11) each found forms that a
#: recognition by pattern let through: a second intro paragraph, a raw link on main, a highlight continued on a second
#: line, a table separator of one column, a sentence on a banana that ends like the limit of a signature. Each fix named one
#: more form and the next reading found the next; `render_release.py` learnt the same in fifteen readings. So the head is
#: read against a template, line by line, and every line that is not the kind the template expects at that place is
#: refused, whether or not a rule names its form. The template, in this order, each part separated by one blank line:
#:   - the centred block: `<div align="center">`; the image of the README at the tag v<version>; `<h1>proofbundle <version></h1>`;
#:     one line with the badges PyPI <version> and DOI (image and link naming one record); the tagline of the README;
#:     `</div>`;
#:   - the intro: one line, at most two sentences;
#:   - for a break, and on its own otherwise: the box `> [!IMPORTANT]` with one line;
#:   - for a break, and on its own otherwise: `## Before you upgrade` with the table `| If your code | In <version> | Use
#:     instead |`, its separator of three columns and one or more rows of three cells that each show something
#:     (`_zeigt`), then at most one line;
#:   - `## Install`, the house command `python -m pip install --upgrade proofbundle==<version>` alone in a fence of `sh`, then
#:     one line;
#:   - `## What is new`, `### Highlights in short`, one to five items `- **<keyword>** <one sentence>` (or `*`), each on one line,
#:     then at most one line;
#:   - `## Check it yourself`, one to four lines; one of them IS the limit of a signature as the README or the release notes
#:     word it, the whole line and nothing else, and one links the repository at the tag.
#: A line of text is one line: it does not start a block and it is not continued on the next line. Every URL of the head
#: that names b7n0de/proofbundle, in any form and any case, carries the tag v<version> as a segment of its PATH (a query or
#: fragment does not count). A table cell is read as Markdown reads it: an escaped `\|` stays inside its cell, `\\|` is an
#: escaped backslash before a separator, and the closing bar of a row may be left out.
#: WHAT MARKDOWN RENDERS IS READ BY A MARKDOWN PARSER (Codex riegel_r5, five findings of one class): bold, code, headings and
#: links are read from the tokens of markdown-it-py with the CommonMark rules, not with patterns. Four readings in a row each
#: found one more form a pattern got wrong (a cell, bold with underscores, a code span with two backticks, a heading inside a
#: fence, a URL in code taken for a link); a pattern names forms, the parser has the rules. GitHub also links a bare URL in
#: text (its autolink extension), so a URL in a text token counts as a link, a URL in code does not.
#: THE TARGET OF A LINK IS READ AS GITHUB RENDERS IT (Codex riegel_r6, findings 1 to 3 and 5). A bare URL starts at the start
#: of a line, after white space or after one of * _ ~ ( and ends where GitHub's autolink extension ends it: at white space or
#: `<`, without trailing ? ! . , : * _ ~, without a closing bracket it does not open, without a trailing entity. Inside the
#: text of a link nothing is a link of its own. The `href` of an HTML anchor `<a href="...">` is a link. A link points into
#: the repository only when its host is github.com or raw.githubusercontent.com and its path starts with b7n0de/proofbundle,
#: compared segment by segment, never as a part of a string. HTML in the collapsed block is read as tags in their order,
#: with comments and attributes: the container of the technical text may not close before its end. Not modelled: the
#: sanitizer of GitHub, its tables and its other extensions; a page that relies on them is read as plain CommonMark.
#: A break is a major release or a break the CHANGELOG records. A major release is read from the release segment, not from a
#: list of spellings: its numbers before any pre-, post-, dev-, local or build part, the first at least 1 and every other 0
#: (`8`, `8.0.0`, `08.0.00`, `1!8.0.0rc1+local`, `8.0.0-rc.1`; not `8.0.0.1`). The CHANGELOG records a break with a bold
#: label (strong emphasis as CommonMark renders it, never inside code) that holds the word breaking in the section of the
#: version, which ends at the next rendered heading of the first or second level, ATX or Setext, never one inside code (`**Breaking for a caller ...**`, `__BREAKING ...__`). After the head: the heading `## Technical details`, one <details> with one <summary>,
#: the technical text, `</details>` and the disclosure as the last line; with `technical` that text byte for byte.
#: Limits: the head (everything before the line `## Technical details`) has at most 3500 Unicode code points, markup and
#: URLs counted; no line of text, list item or table cell there has more than 400.
HAUSFORM_KOPF_GRENZE = 3500
HAUSFORM_ABSATZ_GRENZE = 400
OFFENLEGUNG = "Assisted by little helpers."
SIGNATURGRENZEN = ("A valid signature binds the signed content to the signing key. It does not make a reported result true.",
                   "A valid signature does not make a reported result true.")
HAUSBEFEHL = "python -m pip install --upgrade proofbundle=={}"
_BILD = re.compile(r'<img [^>]*\bsrc="https://raw\.githubusercontent\.com/b7n0de/proofbundle/([^/"]+)/([^"]+)"')
_BILDZEILE = re.compile(r'<img alt="proofbundle" src="https://raw\.githubusercontent\.com/b7n0de/proofbundle/([^/"]+)/([^"]+)"'
                        r' width="\d{1,4}">')
_TITEL = re.compile(r"<h1>proofbundle ([0-9][^<\s]*)</h1>")
_PLAKETTEN = re.compile(r"\[!\[PyPI ([0-9][^\]\s]*)\]\(https://img\.shields\.io/badge/PyPI-([0-9](?:[0-9A-Za-z.+_]|--)*)-[0-9A-Fa-f]{6}"
                        r"\.svg\)\]\(https://pypi\.org/project/proofbundle/([^/\s)]+)/\) \[!\[DOI\]\(https://zenodo\.org/badge/DOI/"
                        r"10\.5281/zenodo\.(\d+)\.svg\)\]\(https://doi\.org/10\.5281/zenodo\.(\d+)\)")
_TRENNZEILE = re.compile(r"\|\s*:?-{3,}:?\s*\|\s*:?-{3,}:?\s*\|\s*:?-{3,}:?\s*\|")


def _fett_ende(zeile: str, ab: int) -> int:
    """The index of the first `**` at or after `ab` that no backslash escapes, or -1. A backslash escapes the next character,
    so `\\*` is a literal asterisk and `\\\\` a literal backslash (Codex, reading r3 of the release page slice, P1 3: a pattern
    without the escape rules refused a keyword with an escaped asterisk that markdown-it-py renders bold)."""
    i = ab
    while i < len(zeile) - 1:
        if zeile[i] == "\\":
            i += 2
            continue
        if zeile[i] == "`":
            # A CODE SPAN COMES FIRST (Codex, reading r4 of the slice, P1 3; CommonMark, code spans): a run of backticks
            # opens a span that the next run of the same length closes, and asterisks inside it are code. A run without
            # such a closing run is literal.
            lauf = len(zeile[i:]) - len(zeile[i:].lstrip("`"))
            zu = re.search(r"(?<!`)" + "`" * lauf + r"(?!`)", zeile[i + lauf:])
            i = i + lauf + (zu.end() if zu else 0)
            continue
        if zeile[i] == "*" and zeile[i + 1] == "*":
            return i
        i += 1
    return -1


def _punkt(zeile: str) -> "tuple[str, str] | None":
    """(the raw keyword, the sentence after it) of a highlight `- **<keyword>** <sentence>` (or `*`), the end of the keyword
    read with the escape rules (_fett_ende); None for any other line. Whether the keyword renders bold is _stichwort_fett."""
    if zeile[:4] not in ("- **", "* **"):
        return None
    ende = _fett_ende(zeile, 4)
    stichwort, rest = (zeile[4:ende], zeile[ende + 2:]) if ende != -1 else ("", "")
    if not stichwort or stichwort[0].isspace() or not rest.startswith(" ") or not rest[1:2].strip():
        return None
    if not _zeigt(stichwort) or not _zeigt(rest[1:]):   # a keyword and a sentence that render something
        return None
    return stichwort, rest[1:]


def _ist_leitsatz(zeile: str) -> bool:
    """A tagline: the whole line renders as ONE run of strong emphasis, read from the inline tokens of the parser (Codex,
    reading r4 of the slice, P1 3: `** hi **` renders no bold and passed a reading of the delimiters, and ``**Use `**`
    here**`` renders bold and was refused). The line opens with `**`, the strong emphasis the parser opens first closes at
    the last token, nothing stands outside it, and the text and code it renders hold at least one ASCII letter or digit
    (`_sichtbar` over the tokens, as `_zeigt` reads a line). The same reading for the head of the page and for the
    README."""
    if not zeile.startswith("**") or "\n" in zeile:
        return False
    c = [x for x in _inline(zeile) if not (x.type == "text" and x.content == "")]
    if len(c) < 3 or c[0].type != "strong_open" or c[-1].type != "strong_close":
        return False
    tiefe = 0
    for i, x in enumerate(c):
        tiefe += {"strong_open": 1, "strong_close": -1}.get(x.type, 0)
        if tiefe == 0 and i != len(c) - 1:
            return False   # the first run closed before the end: something stands outside it
    # TEXT THAT SHOWS SOMETHING INSIDE IT (Codex, reading r5 of the slice, P1 6: `**<span></span>**` renders strong emphasis
    # around HTML alone; reading r6, P1 3: a zero-width space is not blank to strip()). Read by the closed `_sichtbar`.
    return _sichtbar("".join(x.content for x in c if x.type in ("text", "code_inline")))
_URL = re.compile(r"(?:https?://|www\.)[^\s)<>\]\"']+", re.I)
#: A bare URL as GitHub's autolink extension starts it (Codex riegel_r6 finding 3): at the start, after white space or after
#: * _ ~ (, then a scheme or `www.` (the extended www autolink of GFM, Codex reading r1 of the release page slice, P2 8) and
#: everything up to white space or `<`; its end is cut by _autolink_ende, and a `www.` form links to http://.
_AUTOLINK = re.compile(r"(?:(?<=^)|(?<=[\s*_~(]))((?:https?://|www\.)[^\s<]+)", re.I)
_REPO_HOSTS = {"github.com", "www.github.com", "raw.githubusercontent.com"}
_REPO = re.compile(r"b7n0de/proofbundle\b", re.I)
_KEIN_TEXT = ("#", ">", "|", "-", "*", "+", "<", "```", "~~~", " ", "\t")
#: WHAT SHOWS SOMETHING, A CLOSED DEFINITION (Codex, reading r6 of the slice, P1 3: `strip()` keeps U+200B, so a zero-width
#: space alone passed as a tagline). Every part the house form requires to say something (the tagline, a highlight's
#: keyword and sentence, a line of text, a cell of the upgrade table) RENDERS at least one ASCII letter or digit. The house
#: form writes English, so a valid page holds one in each; an invisible or formatting character alone (U+200B, U+3164,
#: U+2800, a combining mark) holds none, and no list of such characters is kept.
_SICHTBAR = re.compile(r"[A-Za-z0-9]")


def _sichtbar(text: str) -> bool:
    """Whether TEXT, read as the characters it is, holds an ASCII letter or digit."""
    return _SICHTBAR.search(text) is not None


def _zeigt(quelle: str) -> bool:
    """Whether one line of Markdown SOURCE renders an ASCII letter or digit: `_sichtbar` over the text and code of its
    inline tokens as CommonMark reads them, never over the source (Codex, reading r7 of the slice, P1 2: `&#8203;` holds
    ASCII digits in the source and renders U+200B; a link target, an HTML tag and a character reference are source)."""
    return _sichtbar("".join(x.content for x in _inline(quelle) if x.type in ("text", "code_inline")))
_HUELLE = re.compile(r"## Technical details[ \t]*\n\n<details>\n<summary>[^\n<]+</summary>\n\n(.*)\n</details>\n\n"
                     + re.escape(OFFENLEGUNG) + r"[ \t]*\n?\Z", re.S)
_RELEASESEGMENT = re.compile(r"(?:\d+!)?(\d+(?:\.\d+)*)(?![.]?\d)")
_BRUCH = re.compile(r"(?<!non-)(?<!non )\bbreaking\b", re.I)
_MD = None


def _md():
    """The CommonMark parser (markdown-it-py, in the dev and test extras and installed by release.yml). Without it the check
    cannot read the page as GitHub renders it and stops, instead of reading it with patterns."""
    global _MD
    if _MD is None:
        try:
            from markdown_it import MarkdownIt  # noqa: PLC0415
        except ImportError as fehler:
            raise SystemExit(f"release-text-hygiene: markdown-it-py is not installed ({fehler}); the house form reads Markdown "
                             "with its parser, not with patterns") from None
        _MD = MarkdownIt("commonmark")
    return _MD


#: THE DOCUMENT A LINE STANDS IN (Codex, reading r8 of the slice, P1 2: a line read alone is not the line GitHub renders;
#: `[id]: https://example.org` as the lead is a link reference definition and renders nothing, and `[&#8203;][id]` is a
#: link whose text is U+200B once the definition stands elsewhere in the page). While a page or a README is read, this
#: holds its link reference definitions and the indices of its lines that no rendered block of text covers.
_DOKUMENT: "contextvars.ContextVar[tuple | None]" = contextvars.ContextVar("release_text_hygiene_dokument", default=None)


@contextlib.contextmanager
def _dokument(text: str):
    """Read the lines of TEXT in its context: every inline reading resolves the link reference definitions of TEXT, as
    GitHub renders the whole page, and `_Leser` knows the lines that no inline content of a block covers (`stumm`)."""
    env: dict = {}
    toks = _md().parse(text, env)
    gedeckt: set = set()
    for x in toks:
        if x.type == "inline" and x.map:
            gedeckt.update(range(x.map[0], x.map[1]))
    stumm = frozenset(i for i, z in enumerate(text.split("\n")) if i not in gedeckt and z.strip())
    marke = _DOKUMENT.set((env.get("references", {}), stumm))
    try:
        yield
    finally:
        _DOKUMENT.reset(marke)


def _inline(zeile: str) -> list:
    """The inline tokens of one line of Markdown as CommonMark reads them, with the link reference definitions of the
    document it stands in (`_dokument`), so a reference link reads as the link it renders."""
    k = _DOKUMENT.get()
    t = _md().parseInline(zeile, {"references": k[0]} if k else None)
    return t[0].children if t and t[0].children else []


def _text_ohne_code(zeile: str) -> str:
    """The rendered text of one line: text and breaks as they are, a code span as one character, no link target."""
    return "".join(c.content if c.type == "text" else " " if c.type in ("softbreak", "hardbreak") else "x"
                   if c.type == "code_inline" else "" for c in _inline(zeile))


def _stichwort_fett(rest: str, stichwort: str) -> bool:
    """The keyword of a highlight is rendered bold (Codex, reading r1 of the release page slice, P1 5): the inline tokens of
    the item open with strong emphasis that holds exactly the keyword as text, then a text that starts with a space. A
    pattern took `**Signed reports.\**` for a keyword that markdown-it-py renders as plain text."""
    c = [x for x in _inline(rest) if not (x.type == "text" and x.content == "")]   # the parser opens with an empty text
    if len(c) < 4 or c[0].type != "strong_open":
        return False
    j = next((i for i, x in enumerate(c) if x.type == "strong_close"), None)
    # The keyword is compared as the parser reads it, entities and escapes resolved (Codex, reading r2 of the slice, P1 5:
    # `**Python &amp; Rust.**` renders `Python & Rust.` in strong emphasis and was refused against the raw Markdown).
    vorlage = [x for x in _inline(stichwort) if not (x.type == "text" and x.content == "")]
    if j is None or not all(x.type == "text" for x in c[1:j]) or not all(x.type == "text" for x in vorlage):
        return False
    if "".join(x.content for x in c[1:j]) != "".join(x.content for x in vorlage):
        return False
    return j + 1 < len(c) and c[j + 1].type == "text" and c[j + 1].content.startswith(" ")


def _autolink_ende(url: str) -> str:
    """A bare URL cut where GitHub's autolink extension ends it: no trailing ? ! . , : * _ ~, no closing bracket it does not
    open, no trailing entity reference such as `&amp;`."""
    while True:
        vorher = url
        url = url.rstrip("?!.,:*_~")
        if url.endswith(")") and url.count(")") > url.count("("):
            url = url[:-1]
        e = re.search(r"&[A-Za-z0-9]+;$", url)
        if e:
            url = url[:e.start()]
        if url == vorher:
            return url


def _html_hrefs(html: str) -> list:
    """The `href` of each HTML anchor in a piece of HTML, read as tags (comments and other tags link nothing)."""
    from html.parser import HTMLParser  # noqa: PLC0415

    class _A(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.hrefs = []

        def handle_starttag(self, tag, attrs):
            # THE FIRST href COUNTS (Codex, reading r1 of the release page slice, P1 4): the HTML parsing standard drops a
            # repeated attribute of a start tag, so a second href never is the target. html.parser keeps every one.
            if tag == "a":
                self.hrefs += [str(w or "") for k, w in attrs if k == "href"][:1]
    a = _A()
    a.feed(html)
    a.close()
    return a.hrefs


def _links(zeile: str) -> list:
    """The targets a line links as GitHub renders them (Codex riegel_r5 and r6): the target of each Markdown link or
    autolink, the `href` of each HTML anchor, and each bare URL of a text token outside any link, bounded by the autolink
    rules of GitHub (_AUTOLINK, _autolink_ende). The text of a link links nothing of its own, and a URL in code links nothing."""
    out, im_link = [], 0
    for c in _inline(zeile):
        if c.type == "link_open":
            out.append(str(c.attrs.get("href") or ""))
            im_link += 1
        elif c.type == "link_close":
            im_link -= 1
        elif c.type == "html_inline":
            hrefs = _html_hrefs(c.content)
            out += hrefs
            if re.match(r"<a\b", c.content, re.I):
                im_link += 1
            elif re.match(r"</a\s*>", c.content, re.I):
                im_link -= 1
        elif c.type == "text" and im_link <= 0:
            out += [("http://" + u if u[:4].lower() == "www." else u)
                    for u in (_autolink_ende(u) for u in _AUTOLINK.findall(c.content))]
    return out


def _ins_repo(url: str) -> bool:
    """The link points into the repository: host github.com (or www) or raw.githubusercontent.com, and its path starts with
    the segments b7n0de and proofbundle, in any case. A part of a string or another host is no link into it (r6 finding 1)."""
    from urllib.parse import urlsplit  # noqa: PLC0415
    try:
        teile = urlsplit(url)
    except ValueError:
        return False
    seg = [x for x in teile.path.split("/")]
    return (teile.scheme.lower() in ("http", "https") and (teile.hostname or "").lower() in _REPO_HOSTS
            and len(seg) >= 3 and seg[0] == "" and seg[1].lower() == "b7n0de" and seg[2].lower() == "proofbundle")


def ist_major(version: str) -> bool:
    """A major release by its release segment: the numbers before any other part, the first at least 1, every other 0."""
    m = _RELEASESEGMENT.match(version)
    if not m:
        return False
    zahlen = [int(x) for x in m.group(1).split(".")]
    return zahlen[0] >= 1 and not any(zahlen[1:])


def bruch_im_changelog(changelog: str, version: str) -> "bool | None":
    """Whether the section of `version` in the CHANGELOG records a break; None when it has no such section. Read from the
    tokens of the parser (Codex riegel_r5): the section starts at the rendered heading of level 2 `[<version>]` and ends
    at the next rendered heading of level 1 or 2; a break is the word breaking in the text of strong emphasis, never in
    code, never in a heading inside a fence."""
    toks = _md().parse(changelog)
    anfang = ende = None
    for i, t in enumerate(toks):
        if t.type != "heading_open":
            continue
        stufe, inhalt = int(t.tag[1]), toks[i + 1].content if i + 1 < len(toks) else ""
        if anfang is None and stufe == 2 and re.match(r"\[" + re.escape(version) + r"\]", inhalt):
            anfang = i + 3
        elif anfang is not None and stufe <= 2:
            ende = i
            break
    if anfang is None:
        return None
    for t in toks[anfang:ende]:
        if t.type != "inline" or not t.children:
            continue
        tiefe, stueck = 0, ""
        for c in t.children:
            if c.type == "strong_open":
                tiefe, stueck = tiefe + 1, stueck if tiefe else ""
            elif c.type == "strong_close":
                tiefe -= 1
                if tiefe == 0 and _BRUCH.search(stueck):
                    return True
            elif tiefe and c.type == "text":
                stueck += c.content
            elif tiefe and c.type in ("softbreak", "hardbreak", "code_inline", "html_inline", "image"):
                # Codex riegel_r6 finding 4: the word search stops at code, HTML and an image; text on both sides of a
                # code span is no word of its own (`**Break`x`ing**` names no break)
                stueck += " "
    return False


def _am_tag(url: str, version: str) -> bool:
    """The URL carries the tag v<version> as a segment of its path; a query or a fragment does not count."""
    from urllib.parse import urlsplit  # noqa: PLC0415
    return f"v{version}" in urlsplit(url).path.split("/")


def _mitte(text: str) -> "tuple[str, str] | None":
    """(the centred block, the rest) when `text` opens with `<div align="center">` and closes it; otherwise None."""
    if not text.startswith('<div align="center">\n'):
        return None
    ende = text.find("\n</div>\n")
    return None if ende == -1 else (text[:ende], text[ende + len("\n</div>\n"):])


def readme_kopf(readme: str) -> "tuple[str | None, str | None]":
    """(path of the image under the repository, tagline) of the README: the first <img> of its centred block that points
    into the repository, and its first bold line. None for what the README does not carry."""
    m = _mitte(readme)
    if m is None:
        return None, None
    bild = _BILD.search(m[0])
    with _dokument(readme):   # the tagline is read with the link reference definitions of the README
        leitsatz = next((z for z in m[0].split("\n") if _ist_leitsatz(z)), None)
    return (bild.group(2) if bild else None), leitsatz


def _saetze(text: str) -> int:
    """The sentences of a line of text: each . ! or ? before white space or the end, outside code spans and link targets,
    with the abbreviations e.g., i.e., etc., vs. and cf. not counted."""
    ohne = _text_ohne_code(text)    # code spans and link targets as the parser reads them (Codex riegel_r5)
    ohne = re.sub(r"\b(?:e\.g|i\.e|etc|vs|cf)\.", "x", ohne, flags=re.I)
    return len(re.findall(r"[.!?](?=\s|$)", ohne.strip()))


def _ist_text(zeile: str) -> bool:
    """A line of text: it renders something (`_zeigt`) and is not the start of a block (heading, quote, table, list, HTML,
    fence, indentation)."""
    return not zeile.startswith(_KEIN_TEXT) and _zeigt(zeile)


def _zellen(zeile: str) -> "list[str] | None":
    """The cells of a table row as Markdown reads them (Codex riegel_r3 and r4): a bar is a separator unless a backslash
    escapes it, and a backslash escapes the next character, so `\\|` is an escaped backslash before a separator. The
    closing bar may be left out. A row starts with its bar; anything else is no row of the table."""
    z = zeile.strip()
    if not z.startswith("|"):
        return None
    zellen, jetzt, i = [], "", 1
    while i < len(z):
        c = z[i]
        if c == "\\" and i + 1 < len(z):
            jetzt += z[i:i + 2]
            i += 2
            continue
        if c == "|":
            zellen.append(jetzt.strip())
            jetzt = ""
        else:
            jetzt += c
        i += 1
    if jetzt.strip():
        zellen.append(jetzt.strip())
    return zellen


class _Leser:
    """Walks the lines of the head against the template; the first line out of place ends the walk with one finding."""

    def __init__(self, zeilen: "list[str]"):
        self.z, self.i, self.halt = [z.rstrip(" \t") for z in zeilen], 0, None
        k = _DOKUMENT.get()
        self.stumm = k[1] if k else frozenset()   # lines no rendered block of text covers (`_dokument`)

    def text_hier(self, zeile: str) -> bool:
        """Whether the current line is a line of text as the page renders it: `_ist_text`, and covered by a block that
        renders inline content, so a link reference definition is no line of text."""
        return self.i not in self.stumm and _ist_text(zeile)

    def jetzt(self) -> str:
        return self.z[self.i] if self.i < len(self.z) else "<end of the head>"

    def fehl(self, was: str) -> None:
        if self.halt is None:
            self.halt = f"line {self.i + 1} of the head is not {was}: {self.jetzt()[:60]!r}"

    def nimm(self, pruefe, was: str) -> "str | None":
        if self.halt is not None:
            return None
        if self.i < len(self.z) and pruefe(self.z[self.i]):
            self.i += 1
            return self.z[self.i - 1]
        self.fehl(was)
        return None

    def leer(self) -> None:
        self.nimm(lambda z: z == "", "a blank line")

    def ist(self, zeile: str) -> bool:
        return self.halt is None and self.i < len(self.z) and self.z[self.i] == zeile

    def texte(self, hoechstens: int) -> "list[str]":
        """Up to `hoechstens` lines of text, each followed by a blank line."""
        out = []
        while self.halt is None and len(out) < hoechstens and self.i < len(self.z) and self.text_hier(self.z[self.i]):
            out.append(self.z[self.i])
            self.i += 1
            self.leer()
        return out


def hausform_befunde(text: str, version: "str | None" = None, readme: "str | None" = None,
                     technical: "str | None" = None, breaking: bool = False,
                     changelog: "str | None" = None) -> "list[str]":
    """Every finding against the house form of a release page; an empty list when the page holds it. `version` binds the
    head to one release; `readme` gives the image and the tagline; `technical` is the technical text the collapsed block
    must hold byte for byte; `breaking` marks a break that the version does not show; `changelog` is the CHANGELOG whose
    section of the version may record a break. Every line is read in the context of the whole page (`_dokument`)."""
    if "\r" in text:
        return ["the page holds a carriage return"]
    with _dokument(text):
        return _hausform_befunde(text, version, readme, technical, breaking, changelog)


def _hausform_befunde(text: str, version: "str | None", readme: "str | None", technical: "str | None",
                      breaking: bool, changelog: "str | None") -> "list[str]":
    befunde: "list[str]" = []
    if "\r" in text:
        return ["the page holds a carriage return"]
    if text.rstrip("\n").split("\n")[-1].rstrip() != OFFENLEGUNG:
        befunde.append(f"the last line is not {OFFENLEGUNG!r}")
    td = re.search(r"\n## Technical details[ \t]*\n", text)
    if td is None:
        befunde.append("the page has no line '## Technical details'")
    kopf = text[:td.start() + 1] if td else text
    v = version or "<version>"
    bruch = breaking or (version is not None and ist_major(version))
    if changelog is not None and version is not None:
        im_changelog = bruch_im_changelog(changelog, version)
        if im_changelog is None:
            befunde.append(f"the CHANGELOG has no section ## [{version}] to read a break from")
        bruch = bruch or bool(im_changelog)
    r_bild, r_leitsatz = readme_kopf(readme) if readme is not None else (None, None)
    if readme is not None and (r_bild is None or r_leitsatz is None):
        befunde.append("the README carries no centred image and tagline to compare the head with")
    L = _Leser(kopf.split("\n")[:-1] if kopf.endswith("\n") else kopf.split("\n"))
    texte: "list[str]" = []
    punkte: "list[str]" = []
    zellen: "list[str]" = []
    L.nimm(lambda z: z == '<div align="center">', 'the opening of the centred block <div align="center">')
    L.leer()
    bild = L.nimm(lambda z: _BILDZEILE.fullmatch(z) is not None, "the image of the repository")
    if bild:
        m = _BILDZEILE.fullmatch(bild)
        if version is not None and m.group(1) != f"v{version}":
            befunde.append(f"the image of the head points at {m.group(1)}, not at the tag v{version}")
        if r_bild and m.group(2) != r_bild:
            befunde.append("the image of the head is not the image of the README")
    L.leer()
    titel = L.nimm(lambda z: _TITEL.fullmatch(z) is not None, "the title <h1>proofbundle <version></h1>")
    if titel and version is not None and _TITEL.fullmatch(titel).group(1) != version:
        befunde.append(f"the title names {_TITEL.fullmatch(titel).group(1)}, the release is {version}")
    L.leer()
    plak = L.nimm(lambda z: _PLAKETTEN.fullmatch(z) is not None, "the line of the badges PyPI and DOI")
    if plak:
        m = _PLAKETTEN.fullmatch(plak)
        if len({m.group(1), m.group(2).replace("--", "-").replace("__", "_"), m.group(3)}) != 1:
            befunde.append(f"the PyPI badge names {m.group(1)}, shows {m.group(2)} and links {m.group(3)}")
        elif version is not None and m.group(2).replace("--", "-").replace("__", "_") != version:
            befunde.append(f"the PyPI badge names {m.group(2)}, the release is {version}")
        if m.group(4) != m.group(5):
            befunde.append(f"the DOI badge shows zenodo.{m.group(4)} and links zenodo.{m.group(5)}")
    L.leer()
    leitsatz = L.nimm(_ist_leitsatz, "the tagline")
    if leitsatz and r_leitsatz and leitsatz != r_leitsatz:
        befunde.append("the tagline of the head is not the tagline of the README")
    L.leer()
    L.nimm(lambda z: z == "</div>", "the end of the centred block </div>")
    L.leer()
    einstieg = L.nimm(L.text_hier, "the intro, one line of text")
    L.leer()
    if einstieg:
        texte.append(einstieg)
        if _saetze(einstieg) > 2:
            befunde.append(f"the intro has {_saetze(einstieg)} sentences, at most 2")
    kasten = L.ist("> [!IMPORTANT]")
    if kasten:
        L.i += 1
        box = L.nimm(lambda z: z.startswith("> ") and L.text_hier(z[2:]), "the one line of the box")
        if box:
            texte.append(box[2:])
        L.leer()
    elif bruch and L.halt is None:
        befunde.append("the release breaks existing use, and the head has no box > [!IMPORTANT]")
    upgrade = L.ist("## Before you upgrade")
    if upgrade:
        L.i += 1
        L.leer()
        L.nimm(lambda z: z == f"| If your code | In {v} | Use instead |", f"the header | If your code | In {v} | Use instead |")
        L.nimm(lambda z: _TRENNZEILE.fullmatch(z) is not None, "the separator of a table of three columns")
        zeilen = 0
        while L.halt is None and L.i < len(L.z) and L.z[L.i].startswith("|"):
            c = _zellen(L.z[L.i])
            if c is None or len(c) != 3 or not all(_zeigt(x) for x in c):
                L.fehl("a row of three cells that each show something")
                break
            zellen += c
            zeilen += 1
            L.i += 1
        if L.halt is None and zeilen == 0:
            L.fehl("a row of the table")
        L.leer()
        texte += L.texte(1)
    elif bruch and L.halt is None:
        befunde.append("the release breaks existing use, and the head has no section '## Before you upgrade'")
    L.nimm(lambda z: z == "## Install", "the section ## Install")
    L.leer()
    L.nimm(lambda z: z == "```sh", "the opening of the fence ```sh")
    L.nimm(lambda z: z == HAUSBEFEHL.format(v) if version else z.startswith("python -m pip install --upgrade proofbundle=="),
           f"the house command {HAUSBEFEHL.format(v)}")
    L.nimm(lambda z: z == "```", "the end of the fence")
    L.leer()
    texte += L.texte(1)
    L.nimm(lambda z: z == "## What is new", "the section ## What is new")
    L.leer()
    L.nimm(lambda z: z == "### Highlights in short", "the heading ### Highlights in short")
    L.leer()
    while L.halt is None and L.i < len(L.z) and L.z[L.i][:2] in ("- ", "* "):
        m = _punkt(L.z[L.i])
        if m and not _stichwort_fett(L.z[L.i][2:], m[0]):
            m = None
        if not m:
            L.fehl("a highlight - **<keyword>** <one sentence>")
            break
        punkte.append(L.z[L.i])
        if _saetze(m[1]) != 1:
            befunde.append(f"highlight {len(punkte)} has {_saetze(m[1])} sentences after its keyword, one")
        L.i += 1
    if L.halt is None and not 1 <= len(punkte) <= 5:
        befunde.append(f"Highlights in short lists {len(punkte)} items, one to five")
    L.leer()
    texte += L.texte(1)
    L.nimm(lambda z: z == "## Check it yourself", "the section ## Check it yourself")
    L.leer()
    pruefen = L.texte(4)
    texte += pruefen
    if L.halt is None and L.i != len(L.z):
        L.fehl("the end of the head before ## Technical details")
    if L.halt is None:
        if not any(z in SIGNATURGRENZEN for z in pruefen):
            befunde.append("the section Check it yourself does not state the limit of a signature in the words of the README "
                           "or the release notes")
        if version is not None and not any(_ins_repo(u) and _am_tag(u, version)
                                           for z in pruefen for u in _links(z)):   # a rendered link (Codex riegel_r5, r6)
            befunde.append(f"the section Check it yourself links nothing of the repository at the tag v{version}")
    else:
        befunde.append(L.halt)
    if version is not None:
        # every URL that names the repository, in any form, read with the end GitHub gives a bare URL (r6 finding 3); this
        # reading stays wider than _links, so a URL in code or in the text of a link is held to the tag as well
        for u in sorted({_autolink_ende(u) for u in _URL.findall(kopf) if _REPO.search(u)}):
            if not _am_tag(u, version):
                befunde.append(f"a link of the head into the repository does not carry the tag v{version}: {u[:80]}")
    if td is not None:
        huelle = _HUELLE.match(text, td.start() + 1)
        if not huelle:
            befunde.append("Technical details is not the heading, one <details> with a <summary>, the technical text, "
                           "</details> and the disclosure as the last line")
        else:
            innen = huelle.group(1)
            if not innen.strip():
                befunde.append("the collapsed technical text is empty")
            if not _details_geschlossen(innen):   # tags in their order, comments and attributes read (Codex riegel_r6)
                befunde.append("the collapsed technical text leaves a <details> open or closes one too many")
            if technical is not None and innen != technical:
                befunde.append("the collapsed technical text is not the technical text byte for byte")
    elif technical is not None:
        befunde.append("the page has no technical text to compare")
    if len(kopf) > HAUSFORM_KOPF_GRENZE:
        befunde.append(f"the head has {len(kopf)} characters, at most {HAUSFORM_KOPF_GRENZE}")
    for a in texte + punkte + zellen:
        if len(a) > HAUSFORM_ABSATZ_GRENZE:
            befunde.append(f"a paragraph, list item or table cell of the head has {len(a)} characters, at most "
                           f"{HAUSFORM_ABSATZ_GRENZE}: {a[:60]!r}")
    return befunde


def _details_geschlossen(innen: str) -> bool:
    """Whether the HTML of the collapsed text opens and closes <details> in order (Codex riegel_r6 finding 5): its HTML as
    the parser reads it, in the order of the text, read as tags, so a comment opens nothing, an attribute does not hide a
    tag, and a closing tag before its opening one would close the container of the technical text early."""
    from html.parser import HTMLParser  # noqa: PLC0415

    class _D(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.tiefe, self.zu_frueh = 0, False

        def handle_starttag(self, tag, attrs):
            self.tiefe += tag == "details"

        def handle_startendtag(self, tag, attrs):
            # `<details/>` OPENS (Codex, reading r1 of the release page slice, P1 6): details is no void element, and the
            # HTML syntax ignores the slash of a start tag that is not one, so it opens like `<details>`.
            self.handle_starttag(tag, attrs)

        def handle_endtag(self, tag):
            if tag == "details":
                self.tiefe -= 1
                self.zu_frueh |= self.tiefe < 0
    stuecke = []
    for t in _md().parse(innen):
        if t.type == "html_block":
            stuecke.append(t.content)
        elif t.type == "inline":
            stuecke += [c.content for c in (t.children or []) if c.type == "html_inline"]
    d = _D()
    d.feed("".join(stuecke))
    d.close()
    return d.tiefe == 0 and not d.zu_frueh


def technischer_block(text: str) -> "str | None":
    """The collapsed technical text of a page in the house form, or None. Its sha256 binds the old block on its own."""
    td = re.search(r"\n## Technical details[ \t]*\n", text)
    m = _HUELLE.match(text, td.start() + 1) if td else None
    return m.group(1) if m else None


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    q = p.add_mutually_exclusive_group(required=True)
    q.add_argument("--stdin", action="store_true", help="den exakten Text von stdin lesen")
    q.add_argument("--text-file", type=Path, help="den Text aus einer Datei lesen")
    q.add_argument("--since-tag", help="Vorpruefung: die Commit-Betreffs seit diesem Tag")
    p.add_argument("--label", default=None, help="Name des Textes in der Meldung")
    p.add_argument("--json", action="store_true")
    p.add_argument("--house-form", action="store_true",
                   help="also hold the text to the house form of a release page (head of the README, sections, limits)")
    p.add_argument("--version", default=None, help="with --house-form: the release the page is for")
    p.add_argument("--readme", type=Path, default=None,
                   help="with --house-form: the README whose image and tagline the head must carry")
    p.add_argument("--technical-text", type=Path, default=None,
                   help="with --house-form: the technical text the collapsed block must hold byte for byte")
    p.add_argument("--breaking", action="store_true",
                   help="with --house-form: the release breaks existing use although its version is no major")
    p.add_argument("--changelog", type=Path, default=None,
                   help="with --house-form: the CHANGELOG whose section of the version may record a break")
    args = p.parse_args(argv)
    if (args.version or args.readme or args.technical_text or args.breaking or args.changelog) and not args.house_form:
        p.error("--version, --readme, --technical-text, --changelog and --breaking belong to --house-form")
    if args.house_form and not (args.version and args.readme and args.technical_text and args.changelog):
        # Without them the check would skip the version binding, the break, the tag links, the README head or the technical
        # text, and its PASS would read like one over the whole form (counter-readings of 2026-12-11 and 2026-12-12).
        p.error("--house-form needs --version, --readme, --technical-text and --changelog")

    if args.stdin:
        text, label = sys.stdin.read(), args.label or "<stdin>"
    elif args.text_file:
        # With --house-form the bytes are read as they are: a carriage return is part of the page GitHub stores, and a
        # reading with universal newlines would hide it.
        text = (args.text_file.read_bytes().decode("utf-8") if args.house_form
                else args.text_file.read_text(encoding="utf-8"))
        label = args.label or str(args.text_file)
    else:
        text, label = betreffs_seit(args.since_tag), args.label or f"commit-subjects {args.since_tag}..HEAD"

    if not text.strip():
        # LEER IST NICHT SAUBER. Ein Formpruefer, der ueber einen leeren Text „bestanden" meldet,
        # ist genau die leer-wahre Zusicherung, gegen die dieses Repo sonst antritt.
        raise SystemExit(f"release-text-hygiene: der Text {label!r} ist leer — nichts zu pruefen "
                         f"ist kein Bestehen, sondern ein fehlender Eingang.")

    violations = chc.scan_text(text, label)
    form: "list[str]" = []
    if args.house_form:
        technisch = None
        if args.technical_text is not None:
            try:
                technisch = args.technical_text.read_bytes().decode("utf-8")
            except (OSError, UnicodeDecodeError) as fehler:
                form.append(f"the technical text {args.technical_text} cannot be read ({type(fehler).__name__})")
        form += hausform_befunde(text, args.version, args.readme.read_text(encoding="utf-8") if args.readme else None,
                                 technisch, args.breaking, args.changelog.read_text(encoding="utf-8"))
    out = {"schema": SCHEMA, "verdict": "FAIL" if violations or form else "PASS",
           "label": label, "chars": len(text), "violations": violations}
    if args.house_form:
        import hashlib  # noqa: PLC0415
        block = technischer_block(text)
        out["house_form"] = form
        out["sha256"] = hashlib.sha256(text.encode("utf-8")).hexdigest()
        out["technical_sha256"] = hashlib.sha256(block.encode("utf-8")).hexdigest() if block is not None else None
    if args.json:
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        print(f"[release-text-hygiene] {out['verdict']} · {label} · {len(text)} Zeichen · "
              f"{len(violations)} Verletzung(en)" + (f" · house form {len(form)} finding(s)" if args.house_form else ""))
        for v in violations:
            print(f"  Zeile {v['line']}: '{v['match']}' ({v['phrase']})  — {v['sentence']}")
        for b in form:
            print(f"  house form: {b}")
    return 1 if violations or form else 0


if __name__ == "__main__":
    sys.exit(main())
