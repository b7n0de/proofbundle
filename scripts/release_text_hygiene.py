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
#: text, not its form, so the old page passed them. A word of the owner about form that no check holds is not a rule; this
#: mode is that check. It reads the form, not the truth of a sentence; that stays with the review of the text.
#:
#: WHAT IT HOLDS, rule by rule (house standard for release pages, rules 1 and 2, with the external review of 2026-12-11):
#:   - The head of the README, centred: the image of the README (the same file; with a version, at the tag v<version>), a
#:     title <h1>proofbundle <version></h1>, a PyPI badge that shows and links the version, a DOI badge whose image and link
#:     name one record, and the tagline of the README.
#:   - An intro of at most two sentences in all, from the centred block to the first box or heading.
#:   - A break: a major release under SemVer (X.0.0, also as a pre-release or post-release of it) or `breaking=True`. A
#:     break needs a box `> [!IMPORTANT]` and a section `## Before you upgrade` before `## Install`, with a table of three
#:     columns and one or more rows whose cells are not empty. Without a break the box and the section may stand alone.
#:   - The sections Install (a fenced pip command for proofbundle==<version>), What is new (`### Highlights in short`: one to
#:     five list items, each a bold keyword and one sentence) and Check it yourself, then Technical details, in this order and
#:     each once. A heading inside a fenced code block is no section.
#:   - Check it yourself states the limit of a signature (a sentence on the signature that ends in "does not make a reported
#:     result true", as the README and the release notes word it) and, with a version, links the repository at the tag; every
#:     link of the head into the repository points at the tag.
#:   - Technical details is exactly: the heading, a blank line, <details>, one <summary> line, a blank line, the technical
#:     text, a line feed, </details>, a blank line and "Assisted by little helpers." as the last line. With `technical` the
#:     technical text must equal it byte for byte, so a page that keeps the heading but drops the text is refused.
#:   - Limits: the head (everything before the line "## Technical details") has at most 3500 Unicode code points, markup and
#:     URLs counted. No prose paragraph (a block between blank lines, whatever its source lines), no list item and no table
#:     cell of the head has more than 400. A whole list or table is not one paragraph.
HAUSFORM_KOPF_GRENZE = 3500
HAUSFORM_ABSATZ_GRENZE = 400
OFFENLEGUNG = "Assisted by little helpers."
_SIGNATURGRENZE = re.compile(r"\b[Ss]ignature\b[^\n]{0,120}?\bdoes not make a reported result true\.")
_ABSCHNITTE_DER_HAUSFORM = ("## Install", "## What is new", "## Check it yourself", "## Technical details")
_REPO_LINK = re.compile(r"https?://(?:www\.)?github\.com/b7n0de/proofbundle/(?:blob|tree|raw|blame)/([^/\s)#?]+)", re.I)
_BILD = re.compile(r'<img [^>]*\bsrc="https://raw\.githubusercontent\.com/b7n0de/proofbundle/([^/"]+)/([^"]+)"')
_PYPI_PLAKETTE = re.compile(r"\[!\[PyPI[^\]]*\]\(https://img\.shields\.io/badge/PyPI-([0-9][0-9A-Za-z.+]*)-[0-9A-Fa-f]{6}\.svg\)\]"
                            r"\(https://pypi\.org/project/proofbundle/([^/\s)]+)/\)")
_DOI_PLAKETTE = re.compile(r"\[!\[DOI\]\(https://zenodo\.org/badge/DOI/10\.5281/zenodo\.(\d+)\.svg\)\]"
                           r"\(https://doi\.org/10\.5281/zenodo\.(\d+)\)")
_HUELLE = re.compile(r"## Technical details[ \t]*\n\n<details>\n<summary>[^\n<]+</summary>\n\n(.*)\n</details>\n\n"
                     + re.escape(OFFENLEGUNG) + r"\n?\Z", re.S)
_LISTENPUNKT = re.compile(r"[ \t]*(?:[-*+]|\d{1,9}[.)])[ \t]")
_MAJOR = re.compile(r"[1-9]\d*\.0\.0(?:(?:a|b|rc)\d+)?(?:\.post\d+)?(?:\.dev\d+)?")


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
    leitsatz = re.search(r"^\*\*[^*\n]+\*\*$", m[0], re.M)
    return (bild.group(2) if bild else None), (leitsatz.group(0) if leitsatz else None)


def _ohne_code(text: str) -> str:
    """`text` with every line inside a fenced code block blanked, line for line, so a heading in a code example is no
    section and positions stay the same."""
    zeilen, im_code = text.split("\n"), False
    for i, z in enumerate(zeilen):
        if z.lstrip().startswith(("```", "~~~")):
            im_code = not im_code
            continue
        if im_code:
            zeilen[i] = " " * len(z)
    return "\n".join(zeilen)


def _absaetze(kopf: str) -> "list[str]":
    """The units the limit of 400 applies to: each prose paragraph (a block between blank lines, whatever its source lines),
    each list item and each table cell. A fenced code block counts as one unit."""
    teile: "list[str]" = []
    for block in re.split(r"\n[ \t]*\n", kopf):
        zeilen = [z for z in block.split("\n") if z.strip()]
        if not zeilen:
            continue
        if zeilen[0].lstrip().startswith(("```", "~~~")):
            teile.append(block.strip())
        elif all(z.lstrip().startswith("|") for z in zeilen):
            for z in zeilen:
                teile += [c.strip() for c in z.strip().strip("|").split("|")]
        elif _LISTENPUNKT.match(zeilen[0]):
            punkte: "list[str]" = []
            for z in zeilen:
                if _LISTENPUNKT.match(z) or not punkte:
                    punkte.append(z)
                else:
                    punkte[-1] += "\n" + z
            teile += punkte
        else:
            teile.append(block.strip())
    return teile


def _saetze(text: str) -> int:
    """The sentences of a text: each . ! or ? before white space or the end, outside code spans and link targets."""
    ohne = re.sub(r"`[^`\n]*`", "x", text)
    ohne = re.sub(r"\]\([^)\s]*\)", "]", ohne)
    ohne = re.sub(r"\b(?:e\.g|i\.e|etc|vs|cf)\.", "x", ohne, flags=re.I)
    return len(re.findall(r"[.!?](?=\s|$)", ohne.strip()))


def _abschnitt(text: str, ohne: str, kopfzeile: str) -> "tuple[int, str] | None":
    """(position, body) of the section under `kopfzeile` (a line of its own outside code), up to the next heading of the
    same or a higher level; None when the page has no such section."""
    m = re.search(r"(?:^|\n)" + re.escape(kopfzeile) + r"[ \t]*\n", ohne)
    if not m:
        return None
    anfang = m.end()
    ebene = len(kopfzeile) - len(kopfzeile.lstrip("#"))
    weiter = re.compile(r"\n#{1," + str(ebene) + r"} ")
    n = weiter.search(ohne, anfang - 1)
    return m.start(), text[anfang:n.start() + 1 if n else len(text)]


def stellen_install(ohne: str) -> int:
    """Where the section Install begins in the reading of a page, or -1."""
    m = re.search(r"(?:^|\n)## Install[ \t]*\n", ohne)
    return m.start() if m else -1


def hausform_befunde(text: str, version: "str | None" = None, readme: "str | None" = None,
                     technical: "str | None" = None, breaking: bool = False) -> "list[str]":
    """Every finding against the house form of a release page, all of them rather than the first one; an empty list when
    the page holds the form. `version` binds the title, the badge, the pip command, the image and the links of the head to
    one release; `readme` is the text of the README, whose image and tagline the head must carry; `technical` is the
    technical text the collapsed block must hold byte for byte; `breaking` marks a break that the version does not show."""
    befunde: "list[str]" = []
    if "\r" in text:
        befunde.append("the page holds a carriage return")
    if text.rstrip("\n").split("\n")[-1].rstrip() != OFFENLEGUNG:
        befunde.append(f"the last line is not {OFFENLEGUNG!r}")
    ohne = _ohne_code(text)
    tdm = re.search(r"\n## Technical details[ \t]*\n", ohne)
    td = tdm.start() if tdm else -1
    kopf = text if td == -1 else text[:td + 1]
    kopf_ohne = ohne if td == -1 else ohne[:td + 1]
    mitte = _mitte(text)
    if mitte is None:
        befunde.append('the page does not open with the head of the README (<div align="center"> ... </div>)')
        block, nach = "", text
    else:
        block, nach = mitte
    bild = _BILD.search(block)
    titel = re.search(r"^<h1>proofbundle ([0-9][^<\s]*)</h1>$", block, re.M)
    pypi, doi = _PYPI_PLAKETTE.search(block), _DOI_PLAKETTE.search(block)
    leitsatz = re.search(r"^\*\*[^*\n]+\*\*$", block, re.M)
    if not bild:
        befunde.append("the head carries no image of the repository")
    elif version is not None and bild.group(1) != f"v{version}":
        befunde.append(f"the image of the head points at {bild.group(1)}, not at the tag v{version}")
    if not titel:
        befunde.append("the head carries no title <h1>proofbundle <version></h1>")
    if not pypi:
        befunde.append("the head carries no PyPI badge with a version")
    elif pypi.group(1) != pypi.group(2):
        befunde.append(f"the PyPI badge shows {pypi.group(1)} and links {pypi.group(2)}")
    if not doi:
        befunde.append("the head carries no DOI badge")
    elif doi.group(1) != doi.group(2):
        befunde.append(f"the DOI badge shows zenodo.{doi.group(1)} and links zenodo.{doi.group(2)}")
    if not leitsatz:
        befunde.append("the head carries no tagline")
    if version is not None:
        if titel and titel.group(1) != version:
            befunde.append(f"the title names {titel.group(1)}, the release is {version}")
        if pypi and pypi.group(1) != version:
            befunde.append(f"the PyPI badge names {pypi.group(1)}, the release is {version}")
    if readme is not None:
        r_bild, r_leitsatz = readme_kopf(readme)
        if r_bild is None or r_leitsatz is None:
            befunde.append("the README carries no centred image and tagline to compare the head with")
        if bild and r_bild and bild.group(2) != r_bild:
            befunde.append("the image of the head is not the image of the README")
        if leitsatz and r_leitsatz and leitsatz.group(0) != r_leitsatz:
            befunde.append("the tagline of the head is not the tagline of the README")
    # The intro: everything from the centred block to the first box or heading, at most two sentences in all.
    nach_ohne = _ohne_code(nach)
    grenze = re.search(r"(?:^|\n)(?:> \[!|#)", nach_ohne)
    einstieg = nach[:grenze.start() if grenze else len(nach)].strip()
    if not einstieg:
        befunde.append("the head has no intro paragraph after the centred block")
    elif _saetze(einstieg) > 2:
        befunde.append(f"the intro has {_saetze(einstieg)} sentences, at most 2")
    bruch = breaking or (version is not None and _MAJOR.fullmatch(version) is not None)
    km = re.search(r"\n> \[!IMPORTANT\][ \t]*\n", kopf_ohne)
    kasten = km is not None
    if "<!--" in kopf_ohne:
        # A comment hides what stands in it from the reader but not from a pattern (counter-reading of 2026-12-11, P2 2).
        befunde.append("the head holds an HTML comment")
    if km and stellen_install(ohne) != -1 and km.start() > stellen_install(ohne):
        befunde.append("the box > [!IMPORTANT] stands after Install; it belongs before Install")
    upgrade = _abschnitt(kopf, kopf_ohne, "## Before you upgrade")
    stellen = {}
    for name in _ABSCHNITTE_DER_HAUSFORM:
        n = len(re.findall(r"(?:^|\n)" + re.escape(name) + r"[ \t]*\n", ohne))
        if n == 0:
            befunde.append(f"the page has no section {name!r}")
        elif n > 1:
            befunde.append(f"the page has the section {name!r} more than once")
        m = re.search(r"(?:^|\n)" + re.escape(name) + r"[ \t]*\n", ohne)
        stellen[name] = m.start() if m else -1
    gefunden = [stellen[n] for n in _ABSCHNITTE_DER_HAUSFORM if stellen[n] != -1]
    if gefunden != sorted(gefunden):
        befunde.append("the sections are not in the order " + ", ".join(_ABSCHNITTE_DER_HAUSFORM))
    if bruch and not kasten:
        befunde.append("the release breaks existing use, and the head has no box > [!IMPORTANT]")
    if upgrade is None:
        if bruch:
            befunde.append("the release breaks existing use, and the head has no section '## Before you upgrade'")
    else:
        if stellen["## Install"] != -1 and upgrade[0] > stellen["## Install"]:
            befunde.append("the section '## Before you upgrade' stands after Install; it belongs before Install")
        tab = re.match(r"\n*(\|[^\n]*\|)\n(\|[- :|]+\|)\n((?:\|[^\n]*\|\n)+)", upgrade[1])
        zeilen = tab.group(3).rstrip("\n").split("\n") if tab else []
        if not tab or len([c for c in tab.group(1).strip("|").split("|")]) != 3:
            befunde.append("the section 'Before you upgrade' carries no table of three columns")
        elif any(not c.strip() for z in zeilen for c in z.strip().strip("|").split("|")) or any(
                len(z.strip().strip("|").split("|")) != 3 for z in zeilen):
            befunde.append("a row of the table 'Before you upgrade' has an empty or a missing cell")
    install = _abschnitt(kopf, kopf_ohne, "## Install")
    if install:
        pip = re.search(r"\n```[a-z]*\n(?:\$ )?(?:python3? -m |uv )?pip install [^\n]*?[\"']?proofbundle(?:\[[^\]\n]*\])?=="
                        r"([0-9][^\s\"'\n]*)[\"']?[^\n]*\n```", install[1])
        if not pip:
            befunde.append("the section Install carries no fenced pip command for proofbundle==<version>")
        elif version is not None and pip.group(1) != version:
            befunde.append(f"the pip command installs {pip.group(1)}, the release is {version}")
    hl = _abschnitt(kopf, kopf_ohne, "### Highlights in short")
    if hl is None or stellen["## What is new"] == -1 or hl[0] < stellen["## What is new"]:
        befunde.append("the section What is new has no '### Highlights in short'")
    else:
        punkte = [z for z in hl[1].split("\n") if _LISTENPUNKT.match(z) and not z[:1].isspace()]
        if not 1 <= len(punkte) <= 5:
            befunde.append(f"Highlights in short lists {len(punkte)} items, one to five")
        for i, p in enumerate(punkte, 1):
            m = re.match(r"(?:[-*+]|\d{1,9}[.)]) \*\*([^*\s][^*]*)\*\* (\S.*)$", p)
            if not m:
                befunde.append(f"highlight {i} does not open with a bold keyword")
            elif _saetze(m.group(2)) != 1:
                befunde.append(f"highlight {i} has {_saetze(m.group(2))} sentences after its keyword, one")
    pruefen = _abschnitt(kopf, kopf_ohne, "## Check it yourself")
    if pruefen:
        if not _SIGNATURGRENZE.search(pruefen[1]):
            befunde.append("the section Check it yourself does not state the limit of a signature "
                           "('... does not make a reported result true.')")
        if version is not None and not any(m.group(1) == f"v{version}" for m in _REPO_LINK.finditer(pruefen[1])):
            befunde.append(f"the section Check it yourself links nothing of the repository at the tag v{version}")
    if version is not None:
        for ref in sorted({m.group(1) for m in _REPO_LINK.finditer(kopf)} - {f"v{version}"}):
            befunde.append(f"a link of the head points at {ref}, not at the tag v{version}")
    if td != -1:
        huelle = _HUELLE.match(text, td + 1)
        if not huelle:
            befunde.append("Technical details is not the heading, one <details> with a <summary>, the technical text, "
                           "</details> and the disclosure as the last line")
        else:
            innen = huelle.group(1)
            if not innen.strip():
                befunde.append("the collapsed technical text is empty")
            ohne_spans = re.sub(r"`[^`\n]*`", "", innen)
            if ohne_spans.count("<details>") != ohne_spans.count("</details>"):
                befunde.append("the collapsed technical text leaves a <details> open or closes one too many")
            if technical is not None and innen != technical:
                befunde.append("the collapsed technical text is not the technical text byte for byte")
    elif technical is not None:
        befunde.append("the page has no technical text to compare")
    if len(kopf) > HAUSFORM_KOPF_GRENZE:
        befunde.append(f"the head has {len(kopf)} characters, at most {HAUSFORM_KOPF_GRENZE}")
    for a in _absaetze(kopf):
        if len(a) > HAUSFORM_ABSATZ_GRENZE:
            befunde.append(f"a paragraph, list item or table cell of the head has {len(a)} characters, at most "
                           f"{HAUSFORM_ABSATZ_GRENZE}: {a[:60]!r}")
    return befunde


def technischer_block(text: str) -> "str | None":
    """The collapsed technical text of a page in the house form, or None. Its sha256 binds the old block on its own."""
    tdm = re.search(r"\n## Technical details[ \t]*\n", _ohne_code(text))
    m = _HUELLE.match(text, tdm.start() + 1) if tdm else None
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
    args = p.parse_args(argv)
    if (args.version or args.readme or args.technical_text or args.breaking) and not args.house_form:
        p.error("--version, --readme, --technical-text and --breaking belong to --house-form")
    if args.house_form and not (args.version and args.readme):
        # Without them the check would skip the version binding, the break, the tag links and the README head, and its
        # PASS would read like one over the whole form (counter-reading of 2026-12-11, finding P1 3).
        p.error("--house-form needs --version and --readme")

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
                                 technisch, args.breaking)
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
