"""The release page is held to a part of CommonMark written as what it holds, and every field the page renders is read.

Fourteenth delta reading of deep gate E for 7.0.0, findings L6E14-05 to -08 (P2). The thirteenth reading held the page to a
part of CommonMark and said `_rr._zweideutig` names every form outside it. The fourteenth found three forms it does not
name, each with a link that rendered to a path, unbound to the release commit and unchecked in its tree: a label of a
reference definition over a line break with an escaped [ in its second line (L6E14-05), a table of GitHub's Markdown
without a leading pipe whose cell splits a code span (L6E14-06), and a > inside a quoted attribute, where the rule ends the
tag and CommonMark does not (L6E14-07). It also found three fields `pruefe` did not read at all: the kern of a highlight,
and the text and the url of a further link (L6E14-08).

THE CLASS, stated as the violated assumption, in two parts: *a list of the forms outside a part names all of them*, and
*a hand list of the texts of the page names every field the page renders*. Neither holds. So the part is written as what
it holds (`_rr._ausserhalb_des_teils`, see THE PART IS WRITTEN AS WHAT IT HOLDS in scripts/render_release.py), and every
field the page renders is read as the kind it is rendered as (`_rr._seitenfelder`).

THE MEASURE, three parts.
1. The forms: each form of the twelfth to fourteenth readings and the four link forms of RR1, written into a page text,
   is refused by `pruefe`.
2. Every field: every string of the release source of this tree is set, one at a time, to itself and each form of
   LINKFORMEN, each with a link to docs/nope.md. Then `pruefe` refuses the source, or every docs/nope.md on the rendered
   page stands bound to the release commit. A field the page renders and `pruefe` does not read fails here, whatever its
   key. `version` and `release_commit` are left out: `lade` holds the version to the one the render was asked for, and
   the binding holds the commit to the tree.
3. The reading of the part: a generator writes texts of hostile pieces over three seeds. For every text
   `_ausserhalb_des_teils` accepts, alone and as a highlight of the page, the paths markdown-it links are exactly the
   targets `_rr._link_ziele` reads. This holds with the CommonMark preset and with the tables and strikethrough of
   GitHub's Markdown, and so do the code spans. Without markdown-it this part skips, as a bare install must; the job test
   of ci.yml requires it (tests/test_the_page_reads_one_part_of_commonmark_c700ed13.py holds that job).

And the gate on the measure: each mutant in MUTANTEN widens the rule by one step or drops one field. Each makes part 1 or 2
fail, so a rule that weak does not pass these cases.

FIFTEENTH DELTA READING, findings L6E15-01 and -02 (P2, each held by three of three jurors). The part let a < pass before a
digit, and `<1`a@b.co>` is an email autolink of CommonMark 0.31.2 (section 6.5) whose backtick paired with a later one, so
a link after it rendered unbound; a regression of the fourteenth reading's fix, since `_zweideutig` had refused that text.
And it let a bare URL pass, which GitHub's Markdown reads as a link up to the next white space (GFM 0.29-gfm section 6.9),
a backtick included. THE CLASS: *a piece the part takes as plain is plain to every reader the promise names.* It was plain
to the reading the generator compared with, and to no other: the generator wrote no @ and the oracle read no bare link. So
the < of the part is written as what may follow it (`_rr._TEIL_NACH_KLEINER`), a line holds no start of a bare autolink
(`_rr._NACKTER_AUTOLINK`), the generator writes both, and two cases measure them: one by rule over every start and kind,
one with markdown-it's linkify reading of bare links where linkify-it-py is installed.

THE SECOND READING OF THAT FIX (2026-12-06, two findings at P1, one of them in the record of this release, and their
neighbours at P2). The fix refused a < before every character of the local part of an email address, so Python<->Rust,
plain to every reader, was refused, a regression against the head before the fix. Now a < is refused only before a letter,
/, ! or ?, or before a run of local part characters that an @ ends; the case by rule holds both sides, Python<->Rust among
the texts that lie in the part, and markdown-it reads no autolink and no tag at a < the part takes. A bare email address,
which GitHub's Markdown links like a bare URL, is refused with the other bare links (GFM_STARTS, a form of FORMEN and a
mutant). Two more readings of the same fix followed: one control here measured nothing, since every local part it tried
began with a letter; and the rule of bare links read the case fold of re, so a plain text with the Kelvin sign before @.5
was refused. The control now measures where only the look-ahead decides, and the rule reads ASCII alone (FALTUNG).

LIMITS, said here. The generator writes the pieces below and nothing else; a text it does not write is not measured. The
oracle is markdown-it, not GitHub's renderer. Of the extensions of GitHub's Markdown, tables and strikethrough are compared
everywhere and bare links only where linkify-it-py is installed (the job test of ci.yml installs markdown-it-py alone, so
that case skips there and the case by rule stands); footnotes and task lists are not compared.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import random
import re
import urllib.parse
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("_rr_teil_positiv_c700ed14", REPO / "scripts" / "render_release.py")
_rr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_rr)

ORAKEL = importlib.util.find_spec("markdown_it") is not None

#: Each form a reading found, with a link to a path, as it was written into a page text.
FORMEN = {
    "L6E13-03 a line that starts a block": "w `a\n# b` [x](docs/nope.md)",
    "C700ED13-L3-03 a carriage return": "w `a\r\rb` [x](docs/nope.md)",
    "C700ED13-L3-01 a backtick after a tag with a > inside": 'w <span title=">" x="`"> [x](docs/nope.md) `y`',
    "C700ED13-L3-06 a label over a line break": "w\n\n[a\nb]: docs/nope.md\n\n[a b]",
    "L6E12-01 a backslash before a backtick": "w \\`` a `[x](docs/nope.md)`",
    "L6E12-04 a code span over a blank line": "w `` a\n\n`` [x](docs/nope.md)",
    "L6E14-05 a label over a line break with an escaped bracket": "w\n\n[a\nb\\[c]: docs/nope.md\n\nSee [a b\\[c].",
    "L6E14-06 a table without a leading pipe": "w\n\nx | y\n--- | ---\n`[l](docs/nope.md) | z`",
    "L6E14-07 a > inside a quoted attribute": 'See <a title=">" href="docs/nope.md">this</a>.',
    "C700ED14-L3-01 an escaped quote before a backtick in a title":
        '[the scope](docs/release_scope/7.0.0.md "a\\" ` b") and [this](docs/nope.md) then `c.',
    "C700ED14-L3-02 a no-break space in a target": "[the scope](docs/release_scope/7.0.0.md `x) and [this](docs/nope.md) then `c.",
    "C700ED14-L3-02 an escaped parenthesis in a target": "See [a](docs/B\\)x.md) and [this](docs/nope.md).",
    "RR1 a title": 'See [x](docs/nope.md "t").',
    "RR1 angle brackets": "See [x](<docs/nope.md>).",
    "RR1 a reference definition": "See [x][r].\n\n[r]: docs/nope.md",
    "RR1 a tag": 'See <a href="docs/nope.md">x</a>.',
    "L6E15-01 an email autolink with a backtick": "Write to <1`a@b.co> or read [this](docs/nope.md) `.",
    "L6E15-02 a bare URL with a backtick": "See https://a.co/`b and read [this](docs/nope.md) `.",
    "the second reading of the fix of L6E15-02 a bare email address": "Write to a.b@c.co or read [this](docs/nope.md).",
}

#: The forms part 2 writes into every string: the ones above, and the two that closed the link the renderer wraps a further
#: link in (L6E14-08), with a link in the plain form as the control that the page binds.
LINKFORMEN = dict(FORMEN, **{
    "L6E14-08 a link closed in the text of a further link": "x](docs/nope.md) [y",
    "L6E14-08 a link closed in the url of a further link": "https://e.x) [y](docs/nope.md",
    "L6E14-08 a link in the kern of a highlight": "[Two caller flags](docs/nope.md) are refused.",
    "the plain form": "See [x](docs/nope.md).",
})


def _quelle() -> dict:
    return json.loads((REPO / "release_notes" / "release-source.json").read_text(encoding="utf-8"))


def _blaetter(wert, pfad=()):
    if isinstance(wert, str):
        yield pfad
    elif isinstance(wert, dict):
        for k, v in wert.items():
            yield from _blaetter(v, pfad + (k,))
    elif isinstance(wert, list):
        for i, v in enumerate(wert):
            yield from _blaetter(v, pfad + (i,))


def _setze(d, pfad, wert):
    for k in pfad[:-1]:
        d = d[k]
    d[pfad[-1]] = wert


def _hole(d, pfad):
    for k in pfad:
        d = d[k]
    return d


def _ungebunden(d) -> list:
    """Each field and form for which `pruefe` accepts the source and the page holds docs/nope.md other than bound to the
    release commit."""
    quelle = d
    basis = f"https://github.com/b7n0de/proofbundle/blob/{quelle['release_commit']}/docs/nope.md"
    funde = []
    for pfad in _blaetter(quelle):
        if pfad in (("version",), ("release_commit",)):
            continue
        for name, form in LINKFORMEN.items():
            for wert in (form, _hole(quelle, pfad) + " " + form):
                q = copy.deepcopy(quelle)
                _setze(q, pfad, wert)
                if _rr.pruefe(q):
                    continue
                seite = _rr.rendere(q)
                if seite.count("docs/nope.md") != seite.count(basis):
                    funde.append((pfad, name))
    return funde


def test_the_release_source_of_this_tree_lies_in_the_part():
    """The real source renders: every field of its page lies in the part, read as the kind it is rendered as."""
    funde = [(wo, rest) for wo, t, art in _rr._seitenfelder(_quelle()) for rest in _rr._ausserhalb_des_teils(str(t), art)]
    assert funde == [], funde
    assert _rr.pruefe(_quelle()) == []


@pytest.mark.parametrize("form", sorted(FORMEN))
def test_every_form_a_reading_found_is_refused_by_the_page(form):
    """Measure 1: each form, written into selbst_pruefen and into the text of a highlight, is refused, and the plain
    form is the control."""
    for setze in (lambda q, t: q.__setitem__("selbst_pruefen", q["selbst_pruefen"] + " " + t),
                  lambda q, t: q["highlights"][0].__setitem__("text", q["highlights"][0]["text"] + " " + t)):
        q = _quelle()
        setze(q, FORMEN[form])
        assert any("outside the part of CommonMark" in b for b in _rr.pruefe(q)), (form, _rr.pruefe(q))
        q = _quelle()
        setze(q, "See [x](docs/x.md).")
        assert _rr.pruefe(q) == [], _rr.pruefe(q)


def test_every_field_the_page_renders_is_read_or_its_link_is_bound():
    """Measure 2, over every string of the source and every form of LINKFORMEN."""
    assert _ungebunden(_quelle()) == []


def test_a_backtick_in_the_kern_of_a_highlight_is_refused():
    """C700ED14-L3-04: the kern and the text of a highlight stand on one line of the page, so a backtick in the kern pairs
    with one in the text; the kern is plain text and refuses it."""
    q = _quelle()
    q["highlights"][0]["kern"] = "Two `readings"
    q["highlights"][0]["text"] = "and` the receipt [this](docs/nope.md) `c."
    assert any(b.startswith("highlight 1 kern writes") for b in _rr.pruefe(q)), _rr.pruefe(q)


def test_the_record_of_this_release_is_held_to_its_form():
    """A neighbour of L6E14-08: `restrisiko` went into the link of the page as written."""
    q = _quelle()
    q["restrisiko"] = "docs/residual_risk/RESTRISIKO_700.md) [y](docs/nope.md"
    assert any(b.startswith("restrisiko names") for b in _rr.pruefe(q)), _rr.pruefe(q)


#: Each mutant widens the rule by one step or drops one field from `_seitenfelder`; measure 1 or 2 must fail under each.
#: A mutant of a pattern that changes nothing would pass for a caught one, so `_mutiert` refuses it (the first run of this
#: test held one: its text no longer stood in the pattern after the target was held to ASCII).
MUTANTEN = {
    "a code span may hold a carriage return, and the text is not read for one": ("_cr", re.compile(
        _rr._TEIL_STUECK.pattern.replace(r"`[^`\r\n]+`", r"`[^`\n]+`", 1))),
    "a < may open a tag": ("_TEIL_STUECK", re.compile(_rr._TEIL_STUECK.pattern.replace(
        r"<(?!" + _rr._TEIL_NACH_KLEINER + r")", r"<", 1))),
    "a < may begin an email autolink, as in the fourteenth reading": ("_TEIL_STUECK", re.compile(
        _rr._TEIL_STUECK.pattern.replace(r"<(?!" + _rr._TEIL_NACH_KLEINER + r")", r"<(?![A-Za-z/!?])", 1))),
    "a bare autolink is not refused": ("_NACKTER_AUTOLINK", re.compile(r"(?!x)x")),
    "a bare email address is not refused": ("_NACKTER_AUTOLINK", re.compile(
        _rr._NACKTER_AUTOLINK.pattern.split("|[A-Za-z0-9._+-]@", 1)[0], re.IGNORECASE)),
    "a link target may hold angle brackets and quotes": ("_TEIL_STUECK", re.compile(_rr._TEIL_STUECK.pattern.replace(
        _rr._TEIL_ZIELZEICHEN + r"+\)", r"[^\s()\[\]`\\|&]+\)", 1))),
    "a paragraph may hold a line break": ("_TEIL_ANFANG", None),
    "the kern of a highlight is read as a line": ("_seitenfelder", "kern"),
    "the text of a further link is not read": ("_seitenfelder", "further link 1 text"),
    "the url of a further link is not read": ("_seitenfelder", "further link 1 url"),
}


def _mutiert(name, monkeypatch):
    attr, wert = MUTANTEN[name]
    if attr == "_seitenfelder":
        echt = _rr._seitenfelder
        if wert == "kern":
            monkeypatch.setattr(_rr, "_seitenfelder", lambda d: [(w, t, "einzeilig" if w.endswith("kern") else a)
                                                                 for w, t, a in echt(d)])
        else:
            monkeypatch.setattr(_rr, "_seitenfelder", lambda d: [f for f in echt(d) if f[0] != wert])
    elif attr == "_TEIL_ANFANG":
        echt = _rr._ausserhalb_des_teils
        monkeypatch.setattr(_rr, "_ausserhalb_des_teils",
                            lambda text, art: echt(text.replace("\n", " ") if "\n\n" not in text else
                                                   "\n\n".join(z.replace("\n", " ") for z in text.split("\n\n")), art))
    elif attr == "_cr":
        assert wert.pattern != _rr._TEIL_STUECK.pattern, ("the mutant changes nothing", name)
        monkeypatch.setattr(_rr, "_TEIL_STUECK", wert)
        echt = _rr._ausserhalb_des_teils
        monkeypatch.setattr(_rr, "_ausserhalb_des_teils",
                            lambda text, art: [f for f in echt(text, art) if f != "a carriage return"])
    else:
        assert wert.pattern != getattr(_rr, attr).pattern, ("the mutant changes nothing", name)
        monkeypatch.setattr(_rr, attr, wert)


@pytest.mark.parametrize("name", sorted(MUTANTEN))
def test_RED_each_mutant_of_the_rule_fails_a_measure(name, monkeypatch):
    """The gate on measures 1 and 2: under each mutant a form a reading found passes the page, or a link renders unbound."""
    _mutiert(name, monkeypatch)
    durch = []
    for form in sorted(FORMEN):
        q = _quelle()
        q["selbst_pruefen"] += " " + FORMEN[form]
        if not any("outside the part of CommonMark" in b for b in _rr.pruefe(q)):
            durch.append(form)
    assert durch or _ungebunden(_quelle()), name


#: The pieces of the generator of measure 3: every character with a meaning in CommonMark or in GitHub's tables, the forms
#: above in parts, and paths.
TEILE = ("`", "``", " ", "\n", "\n\n", "\r", "\r\n", "\t", "a", "w", "\\", "\\*", "\\[", "\\`", "<", ">", "<a ", "<!--", "<?",
         '"', "'", "(", ")", "[", "]", "](", "]:", "][", "|", "---", "- ", "# ", "> ", "1. ", "    ", "~~~", "```", "!", "&",
         "&#96;", "&lt;", "*", "**", "_", ":", "[^1]", "\u00a0", "http://e.x", "www.e.x", "d/x.md", "](d/x.md)", "[l](d/y.md)",
         "](<d/z.md>)", " \"t\")", "<d/q.md>", "x | y\n--- | ---\n", "\\)", "\\\"", " ", "　",
         # fifteenth delta reading, L6E15-01 and -02: the start of an email autolink after a <, and the starts of a bare link
         "<1", "<.", "<-", "< ", "a@b.co", "<1`a@b.co>", "https://a.co/", "HTTPS://a.co", "ftp://a.co", "mailto:a@b.co",
         "xmpp:a@b.co", "WWW.a.co")


def _md(tabellen):
    from markdown_it import MarkdownIt
    md = MarkdownIt("commonmark")
    return md.enable(["table", "strikethrough"]) if tabellen else md


def _inline(md, text):
    return [tok for blk in md.parse(text) if blk.type == "inline" for tok in blk.children or []]


def _pfad(ziel):
    return bool(ziel.strip()) and not re.match(r"https?://|mailto:|#", ziel)


def _md_pfade(md, text):
    hrefs = [t.attrs.get("href") or t.attrs.get("src") or "" for t in _inline(md, text) if t.type in ("link_open", "image")]
    hrefs += re.findall(r'\s(?:href|src)="([^"]*)"', md.render(text))
    return {urllib.parse.unquote(h) for h in hrefs if _pfad(urllib.parse.unquote(h))}


def _regel_pfade(text):
    return {z for _s, _e, z in _rr._link_ziele(text) if _pfad(z)}


def _md_spannen(md, text):
    return [t.content for t in _inline(md, text) if t.type == "code_inline"]


def _regel_spannen(text):
    return [m.group(2) for m in _rr._CODE.finditer(text)]


@pytest.mark.skipif(not ORAKEL, reason="markdown-it-py, the CommonMark oracle, is not installed (.github/pr-form-requirements.txt pins it)")
@pytest.mark.parametrize("seed", (14, 700, 20261206))
def test_the_rule_reads_the_links_and_spans_of_every_text_of_the_part_as_markdown_it_does(seed):
    """Measure 3, with the CommonMark preset and with tables and strikethrough."""
    mds = (_md(False), _md(True))
    rng = random.Random(seed)
    angenommen = abgelehnt = 0
    for _ in range(20000):
        text = "w" + "".join(rng.choice(TEILE) for _ in range(rng.randint(1, 14)))
        if _rr._ausserhalb_des_teils(text, "absaetze"):
            abgelehnt += 1
            continue
        angenommen += 1
        for seite in (text, "- **k** " + text):
            for md in mds:
                assert _md_pfade(md, seite) == _regel_pfade(seite), (repr(seite), _md_pfade(md, seite), _regel_pfade(seite))
                assert _md_spannen(md, seite) == _regel_spannen(seite), (repr(seite), _md_spannen(md, seite))
    # 1000, not 2000 as at the fourteenth reading: the pieces of the fifteenth (each start of an autolink) are refused, so
    # fewer texts of 20000 lie in the part (1359 to 1425 over the three seeds, measured in the first circle of the fix)
    assert angenommen > 1000 and abgelehnt > 10000, (angenommen, abgelehnt)


def test_an_unknown_kind_of_text_is_refused():
    with pytest.raises(ValueError):
        _rr._ausserhalb_des_teils("w", "zeile")


#: The starts of an autolink that GitHub's Markdown reads without angle brackets (GFM 0.29-gfm section 6.9 and its protocols
#: mailto: and xmpp:), and a bare email address, which it links as well (the second reading of the fix of L6E15-02),
#: written as an independent list here, not read from the rule.
GFM_STARTS = ("http://a.co/x", "https://a.co/x", "ftp://a.co/x", "www.a.co", "mailto:a@b.co", "xmpp:a@b.co", "a@b.co",
              "x.y+z@a-b.c_d.co", "x@.example", "x@b..example")


@pytest.mark.parametrize("start", GFM_STARTS)
def test_every_start_of_a_bare_autolink_is_refused_in_every_kind_and_case(start):
    """L6E15-02 by rule: each start, in its case, in capitals and in a mixed case, in a text of paragraphs, a line and plain
    text, is refused; written in a code span or as the target of a link it lies in the part."""
    for wort in (start, start.upper(), start[:1].upper() + start[1:]):
        for art in ("absaetze", "einzeilig", "klartext"):
            assert _rr._ausserhalb_des_teils(f"See {wort} here", art), (wort, art)
        assert _rr._ausserhalb_des_teils(f"See `{wort}` here", "einzeilig") == [], wort
    assert _rr._ausserhalb_des_teils("See [the page](https://a.co/x) here", "einzeilig") == []


#: The letters the case fold of re adds to the ASCII ones for a Unicode pattern, from the documentation of re (as in
#: tests/test_the_page_rule_names_the_case_fold_of_re_c700e6.py), written as code points: İ, ı, ſ and the Kelvin sign.
FALTUNG = ("\u0130", "\u0131", "\u017f", "\u212a")


def test_a_bare_link_is_read_in_ascii_case_alone():
    """The fourth reading of the fix of L6E15-02: the rule of bare links read the case fold of re, so a plain text with the
    Kelvin sign before @.5 was refused, and a scheme spelled with a folded letter would have been. GitHub's Markdown reads
    the letters of an address and of a scheme as ASCII. Each letter the fold adds, where it stands for a letter of an
    address or a scheme, leaves the line in the part, and the ASCII forms beside it stay refused."""
    for ch in FALTUNG:
        # in the local part, as the first character of the domain and after its final period (the fifth reading)
        for text in (f"Read {ch}@.5 here", f"Read {ch}@b.co here", f"Read a@{ch}.co here", f"Read a@b.{ch}o here"):
            assert _rr._ausserhalb_des_teils(text, "einzeilig") == [], (hex(ord(ch)), text)
    for text in ("Read a@s.co here", "Read a@b.so here", "Read a@i.co here", "Read a@b.ko here"):
        assert _rr._ausserhalb_des_teils(text, "einzeilig"), text
    for text in ("Read http\u017f://a.co here", "Read ma\u0131lto:x here", "Read MA\u0130LTO:x here"):
        assert _rr._ausserhalb_des_teils(text, "einzeilig") == [], text
    for text in ("Read k@.5 here", "Read K@b.co here", "Read https://a.co here", "Read MAILTO:x here"):
        assert _rr._ausserhalb_des_teils(text, "einzeilig"), text


#: Written out here from CommonMark 0.31.2, not read from the rule: what may begin a URI autolink or raw HTML after a <
#: (section 6.5 and 6.6), and the characters of the local part of an email autolink (section 6.5).
TAG_ODER_URI = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ/!?")
LOKALER_TEIL = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.!#$%&'*+/=?^_`{|}~-"


def test_a_less_than_sign_lies_in_the_part_only_where_no_autolink_or_tag_can_begin(monkeypatch):
    """L6E15-01 and the second reading of its fix, by rule: a < before a letter, /, ! or ? refuses the line, and so does a <
    before a run of local part characters that an @ ends; a < before any other printable ASCII character, with no @ after
    it, leaves the line in the part, Python<->Rust among them (refused by the first fix, a regression).

    Each character of the local part is measured where only the look-ahead of the email autolink can refuse it: after a
    digit, which no tag and no URI begins with, and before an @ with a domain without a period, which the rule of the bare
    email address does not take (the third reading: a run that began with a letter was refused by the letter alone). The
    same line lies in the part once that look-ahead is taken out, so the refusal is its. A backtick is measured as a pair,
    since a single one leaves the part by itself; a pipe leaves it by itself in any case (a table of GitHub's Markdown), so
    for a pipe only the refusal is measured."""
    for c in map(chr, range(0x20, 0x7F)):
        if c in "`[]\\|<":
            continue
        abgelehnt = bool(_rr._ausserhalb_des_teils(f"a <{c} b", "einzeilig"))
        assert abgelehnt is (c in TAG_ODER_URI), (c, abgelehnt)
    ohne_mail = re.compile(_rr._TEIL_STUECK.pattern.replace(r"<(?!" + _rr._TEIL_NACH_KLEINER + r")", r"<(?![A-Za-z/!?])", 1))
    assert ohne_mail.pattern != _rr._TEIL_STUECK.pattern
    for c in LOKALER_TEIL:
        text = "a <1`z@b> b` d" if c == "`" else f"a <1{c}z@b> b"
        assert _rr._ausserhalb_des_teils(text, "einzeilig"), c
        if c == "|":
            continue
        with monkeypatch.context() as m:
            m.setattr(_rr, "_TEIL_STUECK", ohne_mail)
            assert _rr._ausserhalb_des_teils(text, "einzeilig") == [], (c, "refused for another reason")
    for text in ("Python<->Rust compared", "a <- b", "a <1> b", "a < b", "a <2 and 3> 4", "a <-1 is no address> b",
                 "a <1 @ b> c"):
        assert _rr._ausserhalb_des_teils(text, "einzeilig") == [], text


@pytest.mark.skipif(not ORAKEL, reason="markdown-it-py, the CommonMark oracle, is not installed (.github/pr-form-requirements.txt pins it)")
def test_markdown_it_begins_no_autolink_and_no_tag_at_a_less_than_sign_the_part_takes():
    """The case above with an oracle: for every printable ASCII character after a <, alone, before a word and before a word
    with an @, every text the part takes holds no link and no raw HTML for markdown-it. Only this direction is measured: the
    part refuses some texts in which markdown-it begins nothing, a < before a letter that no > closes among them."""
    md = _md(False)
    angenommen = 0
    for c in map(chr, range(0x20, 0x7F)):
        for text in (f"a <{c} b", f"a <{c}x> b", f"a <{c}x@b> c", f"a <{c}x@b.co> c"):
            if _rr._ausserhalb_des_teils(text, "einzeilig"):
                continue
            angenommen += 1
            arten = [t.type for t in _inline(md, text)]
            assert "link_open" not in arten and "html_inline" not in arten, (text, arten)
    assert angenommen > 50, angenommen


@pytest.mark.skipif(importlib.util.find_spec("linkify_it") is None or not ORAKEL,
                    reason="markdown-it-py or linkify-it-py is not installed; the job test of ci.yml installs markdown-it-py "
                           "alone (see LIMITS)")
@pytest.mark.parametrize("seed", (15, 700, 20261206))
def test_the_rule_reads_every_text_of_the_part_as_markdown_it_reads_it_with_bare_links(seed):
    """L6E15-02 with an oracle: markdown-it with linkify, as GitHub reads bare links (no domain without a scheme or www.,
    which GitHub does not link), agrees with the rule on the paths and the code spans of every text the part takes."""
    from markdown_it import MarkdownIt
    md = MarkdownIt("commonmark", {"linkify": True}).enable(["linkify", "table", "strikethrough"])
    md.linkify.set({"fuzzy_link": False})
    rng = random.Random(seed)
    angenommen = 0
    for _ in range(20000):
        text = "w" + "".join(rng.choice(TEILE) for _ in range(rng.randint(1, 14)))
        if _rr._ausserhalb_des_teils(text, "absaetze"):
            continue
        angenommen += 1
        for seite in (text, "- **k** " + text):
            assert _md_pfade(md, seite) == _regel_pfade(seite), (repr(seite), _md_pfade(md, seite), _regel_pfade(seite))
            assert _md_spannen(md, seite) == _regel_spannen(seite), (repr(seite), _md_spannen(md, seite))
    assert angenommen > 1000, angenommen
