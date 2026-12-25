#!/usr/bin/env python3
"""Render a release body from the versioned content source, deterministically.

WHY A SOURCE AND NOT A TITLE PREFIX. The grouping of a release comes from
``release_notes/release-source.json``, a file that is reviewed and versioned like any other, not
from the conventional-commit prefix of a pull request title. Owner word of 2026-09-23: prefixes
such as ``feat``, ``docs`` and ``fix`` "are not on their own a reliable statement about whether an
entry concerns the verifier, the CI, or an internal review process". Measured over all 48 entries of this
release: five prefixes span more than one group, and ``fix`` alone spans three — the prefix
separates none of them.

WHAT THE SOURCE KEEPS. Every entry carries the editorial short form AND the original title, author
and URL. A short form that replaces its original loses the only thing a reader can check it
against, and the set of pull requests stops being traceable the moment nobody can say where it came
from.

WHY IT IS BOUND TO ONE VERSION. This renderer refuses to run unless the source declares the version
it was asked for. It is not a general generator: the 6.1.0 source carries 6.1.0 statements, and
copying them into a later tag would restate an audit status that was measured for a different tree.
Owner word of 2026-09-23, in translation: for future releases the example script must not be
wired in unchanged as a general generator; it binds deliberately to one version and carries an
explicit version check for that reason.

DETERMINISM IS A PROPERTY, NOT A HOPE. Two runs over the same source produce byte-identical output:
no timestamps, no set iteration, no locale-dependent sorting. The entry order is the order in the
source, because the source is the reviewed artefact.

No network. No packages beyond the standard library. Python 3.10 or newer.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

REPO = Path(__file__).resolve().parents[1]
QUELLE = REPO / "release_notes" / "release-source.json"

#: The five groups a complete source carries.
#:
#: THIS IS A DELIBERATE SECOND STATEMENT, and an adversarial counter-reading was right to call it
#: duplication before accepting the reason. The names also live in the source, so adding a group
#: there means changing this tuple too. That friction is the point: without it, `pruefe` would read
#: the group set FROM the source and a source that had silently lost four of five groups would pass
#: every check, because it would be measured against itself. A release note listing one group
#: instead of five is exactly the failure nobody notices.
#:
#: The rendered ORDER comes from the source, not from here. This tuple decides membership only.
ERWARTETE_GRUPPEN = (
    "Verifier and receipt formats",
    "Build, CI and test infrastructure",
    "Audit and evidence",
    "Documentation and interoperability",
    "Dependencies",
)

#: The forms a source may declare in `form`. A source without the key is the grouped form of 6.1.0
#: and 6.2.0. Owner decision of 2026-10-09: from 6.2.1 the release page reads in two levels, a short
#: top for every reader and every fix as one line further down, and it names no internal process.
FORMEN = ("gruppen", "zwei_ebenen")

#: The section headings of one CHANGELOG version (Keep a Changelog 1.1.0), in its order. A two-level
#: source of a release that adds or changes as well as fixes lists its entries by these sections in
#: `abschnitte`, each line byte for byte as in the CHANGELOG; a release of fixes alone keeps `fixes`.
#: Owner decision of 2026-10-12 for 6.3.0, a feature release whose reviewed entries carry no bold lead.
ABSCHNITTE = ("Added", "Changed", "Deprecated", "Removed", "Fixed", "Security")

#: The fields that only the grouped form renders. A two-level source that carries one of them would
#: render without it, so a reviewed text would be dropped with nothing refusing it.
NUR_GRUPPEN = ("gruppen", "sicherheit", "was_sich_aenderte", "vor_dem_upgrade", "auditstatus", "danke")

#: Texts a two-level source MAY carry. Owner decision of 2026-10-13 on the text review of 6.3.0:
#: `frueherer_risikobericht` names the residual-risk record of an earlier release, linked beside the
#: record of this one; `referenzmessung` carries the values of the budget measurement on the reference
#: machine, which RELEASE.md asks the release notes to state. A source without them renders as before.
OPTIONALE_TEXTE = ("frueherer_risikobericht", "referenzmessung")

#: What a public two-level page must not name: the internal process behind a fix. Each entry is a
#: shape and the reason it is refused, so a finding says what it found.
INTERNE_MARKEN = (
    (re.compile(r"\bZ\d{3}\b"), "an order line of the maintainer's process"),
    (re.compile(r"\bOA-[0-9a-f]{10}\b"), "an owner card"),
    (re.compile(r"\bCodex\b", re.IGNORECASE), "a named review tool"),
    (re.compile(r"\bjurors?\b|\bjury\b|\bdeep gate\b", re.IGNORECASE), "a juror or the review gate"),
    (re.compile(r"\breview rounds?\b|\brounds? of (?:the )?(?:external )?review\b"
                r"|\bclass search(?:es)?\b|\bcounter-reading\b", re.IGNORECASE),
     "a review round or class search"),
)

#: THE SHAPE OF AN ID, READ THE OTHER WAY ROUND (third delta reading of deep gate E for 7.0.0, findings L6E3-01,
#: C700ED3-L3-01, -02 and -03). Until this reading three branches of INTERNE_MARKEN told a review finding id from a
#: technical term by its form, and three readings fixed them one form at a time: each found ids that passed (RT-04,
#: R-B4, F-6, S120, L4 in earlier sections of the CHANGELOG) and terms that refused a page (the advisory
#: ICSA-24-030-01, the ciphersuite P256-SHA256 and the SLSA range L1-L3 after the word finding). A pattern cannot tell
#: an id from a term; there is no oracle for that. So the rule does not try any more: every word in the shape of an
#: id refuses the page unless FACHWOERTER names it, with the source that defines it. A technical term that is not on
#: the list refuses the page until it is named there. That strictness is the point, and it is said here.
#:
#: WHAT THE RULE PROMISES, AND NO MORE. Five counter-readings of this rule (PB584-SEITENREGEL-R1 to R5) each found new
#: edges of a recognition by form, and an edge of a pattern is not closed by one more pattern. So the promise is cut to
#: what the code does, and the regular expressions below decide: the sentences here and in THE CONTEXT OF A FINDING
#: describe them with examples and do not replace them. The rule refuses a page for
#:   1. each match of INTERNE_MARKEN;
#:   2. each match of KENNUNGSFORM for which ist_kennungsform() holds and which FACHWOERTER does not name;
#:   3. each such match that FACHWOERTER names, where im_fundkontext() holds, in the three forms and within the bounds
#:      THE CONTEXT OF A FINDING below gives.
#: It promises nothing beyond these, in either direction:
#: - NOT EVERY ID IS CAUGHT. An id outside the shape passes, such as one of small letters only ("finding abc-1") or one
#:   with five capitals or more before its digits ("finding ABCDE1"), and one without a dash whose capitals and digits
#:   alternate ("finding L6E3"). Both forms of KENNUNGSFORM need a word boundary
#:   of Python's re at their ends, so a word character right beside an id, such as an underscore or a letter outside
#:   ASCII that the Unicode database of the interpreter running the rule knows (``unicodedata.unidata_version``),
#:   keeps it from matching ("finding G5_extra", "finding éG5"); a letter that a later version of Unicode added is no
#:   word character to that re, so the boundary stands and the id is caught: U+10D50, unassigned in the databases of
#:   Python 3.10 to 3.13, right after G5 refuses the page for G5 (eleventh delta reading of deep gate E for 7.0.0,
#:   finding C700ED11-L3-02). Beside an id of several parts such a word character can instead
#:   leave a shorter run of its parts in the shape, which is then caught ("finding C700E-L1-01_x" refuses the page for
#:   C700E-L1). The parts are joined by the ASCII hyphen-minus alone, so an id written with another dash, such as
#:   U+2010 HYPHEN, U+2011 NON-BREAKING HYPHEN or U+2013 EN DASH, is not in the shape as a whole; each part between
#:   such dashes is a word of its own, which passes or refuses the page by these rules alone ("finding RT‐04" passes,
#:   "finding C700E‐L1‐01" refuses it for C700E and L1; fifth delta reading of deep gate E for 7.0.0, findings L6E5-02
#:   and C700ED5-L3-01: this sentence said such an id passes).
#:   An id with the letters of a listed term passes outside the three forms and their bounds, such as "finding 'G5'",
#:   "finding #G5" and the second id of "findings G5 and F95".
#: - NO SPELLING IS READ THAT THE PATTERNS DO NOT NAME. Each pattern reads its characters as they stand in it, and a
#:   pattern compiled with re.IGNORECASE reads each letter in any case as Python's re module folds it: that fold also
#:   reads the dotless ı and the dotted capital İ as i and the long ſ as s, so "the fındıng G5" and "(revıew of the
#:   release, G5)" refuse the page (sixth delta reading of deep gate E for 7.0.0, finding C700ED6-L3-01). Another
#:   apostrophe, other white space between two words of a pattern, another dash between the parts of an id is not
#:   read as the one written there. So "the lens’s G5" with U+2019 is not in the form FUNDWORT_DAVOR, and "deep gate"
#:   with U+00A0, two spaces or a line break between its words is neither a review word of INTERNE_MARKEN nor the
#:   start of PRUEFKLAMMER_DAVOR, so "(deep gate E, G5)" written so passes the page whole (fifth delta reading,
#:   findings C700ED5-L3-02 and -03). A capital in KENNUNGSFORM is a capital A to Z in both forms, so "finding É5"
#:   passes; a digit is one of the digits 0 to 9 in the first form and, in the second, every decimal digit that the
#:   Unicode database of the interpreter running the rule knows (\d of Python's re, category Nd), so "finding S١٢٠" refuses the page and "finding AB-١٢" passes (ninth delta
#:   reading of deep gate E for 7.0.0, finding C700ED9-L3-03); a decimal digit that a later version of Unicode added is no
#:   digit to the rule (eleventh delta reading, finding C700ED11-L3-01: this sentence said every decimal digit of
#:   Unicode). The examples here are named, not the bound.
#: - NOT EVERY ORDINARY WORD PASSES. A match can be the head of a longer word joined by dashes, so
#:   "Ed25519-Key-based authentication" refuses the page for Ed25519-Key; and the letters of a review word can begin a
#:   longer word, so "(reviewer prefers SHA-1)" refuses the page for SHA-1. Such a refusal is on the safe side. The
#:   author can reword a sentence so that the unwanted match no longer occurs; for a listed term refused in a finding
#:   context, the author can instead word it outside that context. An unlisted technical term outside that context can
#:   be named in FACHWOERTER when a source defines it; listing a term does not exempt it in a finding context.
#: The tests check the listed limit examples against fixed results and verify that those strings appear in the promise
#: comment. They also exercise selected context cases; they do not check both sides of every stated bound or prove that
#: the comments describe every edge correctly.
#: The shape: a capital A to Z, then capitals, small letters a to z or digits 0 to 9, then one or more parts after a dash
#: that each begin with a capital A to Z or a digit 0 to 9 (C700E-L1-01, RT-04, F-9, SHA-1, ML-DSA-65, L3-620v6-T15,
#: R6b-1, Abc-1); or one to four capitals A to Z, then one or more decimal digits of any script that the
#: interpreter's Unicode database knows, then one letter a to z
#: or A to Z at most (S120, L4, R6b, ES256, OP17), in this order: a word
#: without a dash that has a capital after its digits and digits after that capital is no match (NOT EVERY ID IS
#: CAUGHT above, "finding L6E3"; fourth delta reading of deep gate E for 7.0.0, finding C700ED4-L3-01). A match with a
#: dash counts
#: only as ist_kennungsform() says: its first part is capitals and digits, or the word itself carries a digit. So
#: URL-safe, Arabic-Indic, Public-Key and Ed25519-only are ordinary words, and SHA256SUMS has no shape at all. The
#: digit is looked for in the matched word alone; the counter-reading of this rule found a look-ahead that missed Abc-1
#: and saw a digit after Public-Key in "Public-Key-based-20". A match ends where the pattern ends, which can be inside a
#: longer word joined by dashes (NOT EVERY ORDINARY WORD PASSES above).
KENNUNGSFORM = re.compile(r"\b[A-Z][A-Za-z0-9]*(?:-[A-Z0-9][A-Za-z0-9]*)+\b|\b[A-Z]{1,4}\d+[A-Za-z]?\b")


def ist_kennungsform(wort: str) -> bool:
    """A match of KENNUNGSFORM has the shape of an id: it has no dash, or its first part is capitals and digits, or it
    carries a digit."""
    return ("-" not in wort or re.fullmatch(r"[A-Z][A-Z0-9]*", wort.split("-", 1)[0]) is not None
            or any(z.isdigit() for z in wort))


#: THE CONTEXT OF A FINDING, in these three forms and within these bounds, and in no other. The same letters can name a
#: technical term and a finding, and the text around them says which. Where a word in the shape of an id stands in one
#: of these forms, it refuses the page whether FACHWOERTER names it or not:
#: - FUNDWORT_DAVOR: one of the words finding, findings, lens, lens's (with the apostrophe U+0027), lenses, register
#:   row, juror, re-gate, probe, item, row, card or order, in any case as the re module folds it (see above) and as a
#:   whole word, stands before it. After the word come, in this order:
#:   optional white space, line breaks included, of any length; at most one colon or opening parenthesis; optional
#:   white space; and at most one backtick right before the id ("finding G5", "finding: G5", "finding `G5",
#:   "lens\nF95"). "finding ` G5" is not this form. The whole text before the word is read, not a window. Its end is
#:   read with `$`, which also matches right before a final line break, so one line break may also stand between the
#:   last of these characters and the id.
#: - SCHWERE_DANACH: right after it come, in this order: at most one backtick, at most one comma, optional white space,
#:   and an opening parenthesis followed by a severity P0, P1, P2 or P3, in capitals and bounded as a word. At most
#:   40 characters may precede the severity after the opening parenthesis, and none of those characters may be a
#:   closing parenthesis ("G5 (P1)", "G5, (as P2)", "G5`, (P3)"). "G5 , (P1)" is not this form.
#: - PRUEFKLAMMER_DAVOR: it stands after an opening parenthesis that begins with the letters deep gate, review, lens,
#:   delta reading or run, in any case as the re module folds it, the two words of deep gate and of delta reading
#:   joined by one space U+0020,
#:   with at most 80 characters between those letters and the word and no
#:   parenthesis among them ("(review of the release, G5)"). The letters may begin a longer word. As above, `$` lets
#:   one line break stand right before the word, outside the count of 80.
#: The case over the release texts in tests/test_render_release.py reads ids with patterns of its own (KONTEXT); they
#: overlap with these three forms and are not the same. Strict on purpose: "No finding SHA-1 collision is known."
#: refuses the page; "No SHA-1 collision is known." does not.
FUNDWORT_DAVOR = re.compile(r"\b(?:findings?|lens(?:'s)?|lenses|register row|juror|re-gate|probe|item|row|card|order)"
                            r"\s*[:(]?\s*`?$", re.IGNORECASE)
PRUEFKLAMMER_DAVOR = re.compile(r"\((?:deep gate|review|lens|delta reading|run)[^()]{0,80}$", re.IGNORECASE)
SCHWERE_DANACH = re.compile(r"`?,?\s*\((?:P[0-3]|[^)]{0,40}\bP[0-3])\b")


def im_fundkontext(text: str, treffer: "re.Match") -> bool:
    """Whether the word of `treffer` stands in the context of a finding in `text`: in one of the three forms of THE
    CONTEXT OF A FINDING above, within its bounds. The whole text before the word is read, not a window."""
    davor = text[:treffer.start()]
    return bool(FUNDWORT_DAVOR.search(davor) or PRUEFKLAMMER_DAVOR.search(davor) or SCHWERE_DANACH.match(text, treffer.end()))


#: The technical terms a page may name although they have the shape of an id, each with the source that defines it.
#: An entry stands here because a release page of this tree names the term, the page of the source or the page of an
#: earlier release kept under tests/fixtures/release_page_v*/, never only so that a test passes; a test holds that each
#: entry is on such a page and has a source, and reads a source that names a vector of a test package
#: against the cases of that package in interop/, by their ids and the draft each case names, its author included
#: (fourth delta reading of deep gate E for 7.0.0, finding L6E4-01: OP17 and OP20 stood here with the test package of a
#: draft that holds neither; fifth, finding C700ED5-L3-04: the author was not read).
FACHWOERTER = {
    "AVX-512": "Intel 64 and IA-32 Architectures Software Developer's Manual: the AVX-512 instruction set extensions",
    "AVX2": "Intel 64 and IA-32 Architectures Software Developer's Manual: Intel Advanced Vector Extensions 2",
    "ES256": "RFC 7518, section 3.1: ECDSA using P-256 and SHA-256",
    "ES384": "RFC 7518, section 3.1: ECDSA using P-384 and SHA-384",
    "F95": "draft-gruszka-audit-decision-receipts-07, its test package: vector F95",
    "G5": "tools/scitt_ccf_external/SECTION4_WGLC.md of this repository: rule G5",
    "I-JSON": "RFC 7493, The I-JSON Message Format",
    "ML-DSA": "FIPS 204, Module-Lattice-Based Digital Signature Standard",
    "ML-DSA-65": "FIPS 204, section 4: the parameter set ML-DSA-65",
    "RUSTSEC-2023-0071": "RustSec Advisory Database: RUSTSEC-2023-0071 (rsa)",
    "RUSTSEC-2026-0620": "RustSec Advisory Database: RUSTSEC-2026-0620 (curve25519-dalek)",
    "SHA-1": "FIPS 180-4, Secure Hash Standard",
}


def interne_marken(text: str) -> List[tuple]:
    """(what, word) for every internal marker in `text`, in this order: each match of INTERNE_MARKEN, then each word in
    the shape of an id (KENNUNGSFORM and ist_kennungsform) that does not span exactly a match of INTERNE_MARKEN: one that
    stands in the context of a finding (im_fundkontext), whether or not FACHWOERTER names it, and any other that
    FACHWOERTER does not name. This is all it finds; WHAT THE RULE PROMISES, AND NO MORE above names what it does not.
    An owner card or an order line is so named once, by what it is; a longer id that holds one is named as well (the
    counter-reading found Z123-ABC named as Z123 alone)."""
    funde, belegt = [], set()
    for muster, was in INTERNE_MARKEN:
        for m in muster.finditer(text):
            funde.append((was, m.group(0)))
            belegt.add(m.span())
    for m in KENNUNGSFORM.finditer(text):
        if m.span() in belegt or not ist_kennungsform(m.group(0)):
            continue
        if im_fundkontext(text, m):
            funde.append(("a word in the shape of an id in the context of a finding", m.group(0)))
        elif m.group(0) not in FACHWOERTER:
            funde.append(("a word in the shape of an id that is not a named technical term", m.group(0)))
    return funde


class QuellenFehler(ValueError):
    """The source cannot carry this release. Refused rather than rendered around."""


def lade(pfad: Path, version: str) -> Dict[str, Any]:
    """Read the source and REFUSE unless it declares the version that was asked for.

    The version check is the whole reason this refuses instead of adapting: a source that says
    6.1.0 carries an audit status measured on the 6.1.0 tree, and rendering it under another tag
    would publish a statement about a tree nobody examined.
    """
    if not pfad.is_file():
        raise QuellenFehler(f"no content source at {pfad}")
    try:
        daten = json.loads(pfad.read_text(encoding="utf-8"))
    except json.JSONDecodeError as fehler:
        raise QuellenFehler(f"{pfad} is not readable JSON: {fehler}") from None
    if not isinstance(daten, dict):
        raise QuellenFehler(f"{pfad} holds {type(daten).__name__}, expected an object")
    erklaert = daten.get("version")
    if erklaert != version:
        raise QuellenFehler(
            f"the source declares version {erklaert!r}, the render was asked for {version!r} — "
            f"refusing, because a source carries statements measured for ONE tree and reusing them "
            f"under another tag would publish a claim about a tree nobody examined")
    return daten


def kopf_des_baums(repo: Path) -> str | None:
    """The commit this tree is checked out at, or None when that is not measurable.

    None is NOT the same as "matches". The caller treats it as a finding, because a note that
    cannot say which tree it describes is the defect this function exists for.
    """
    import subprocess  # noqa: PLC0415 — only the CLI path needs it
    try:
        r = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                           capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return None
    kopf = r.stdout.strip()
    return kopf if r.returncode == 0 and len(kopf) == 40 else None


#: What may differ between the tree the notes describe and the tagged tree: paths the package does not
#: ship. MANIFEST.in never lists `release_notes/` and prunes `audit_artifacts/`, and the wheel is
#: built from `src/`, so a difference confined to these two leaves the shipped package unchanged.
NICHT_AUSGELIEFERT = ("release_notes/", "audit_artifacts/")


def _git(repo: Path, *args: str) -> str | None:
    """git's output decoded as Python decodes a file name: a strict text decoder raised
    `UnicodeDecodeError` on a name that is not UTF-8, which the handler below does not catch
    (counter-reading of pull request 375, F11)."""
    import os  # noqa: PLC0415
    import subprocess  # noqa: PLC0415 — only the CLI path needs it
    try:
        r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return None
    return os.fsdecode(r.stdout) if r.returncode == 0 else None


def liefert_dasselbe_paket(repo: Path, erklaert: str, kopf: str) -> str | None:
    """None when `erklaert` is an ancestor of `kopf` and every path that differs between them lies
    under `NICHT_AUSGELIEFERT`; otherwise the reason it does not.

    A SOURCE CANNOT NAME THE COMMIT THAT CARRIES IT. The release workflow renders in the checkout of
    the tag and compared the source's `release_commit` with that checkout's HEAD. The source is a
    file of the tagged commit, and a commit cannot hold its own id: measured on 2026-09-28, three
    rounds of writing HEAD into the source and committing gave three new heads and three refusals.

    THE FIRST FIX OF THIS WAS TOO NARROW. It accepted one single-parent commit on top of the described
    tree that changed only `release_notes/`. `v6.1.0` points at a merge commit (pull request 244, the
    receipt ceremony) whose first parent is the frozen head, with only `audit_artifacts/` between them,
    and that rule refused it. What the binding has to mean is that the tagged tree ships the package
    the notes describe, which is the line the tree digest already draws for the receipt and the
    readiness evidence: evidence stays out of the tree it binds.
    """
    ist_vorfahre = _git(repo, "merge-base", "--is-ancestor", erklaert, kopf)
    if ist_vorfahre is None:
        return f"the described tree {erklaert[:12]} is not an ancestor of HEAD, or this clone lacks it"
    geaendert = _git(repo, "diff", "--name-only", "--no-renames", "-z", erklaert, kopf)
    if geaendert is None:
        return "the change from the described tree to HEAD cannot be read"
    fremd = [p for p in geaendert.split("\0")
             if p and not any(p.startswith(n) for n in NICHT_AUSGELIEFERT)]
    if fremd:
        return (f"HEAD changes {len(fremd)} path(s) outside {' and '.join(NICHT_AUSGELIEFERT)} "
                f"against the described tree ({', '.join(fremd[:3])})")
    return None


def pruefe(daten: Dict[str, Any], kopf: str | None = None,
           baum: Path | None = None) -> List[str]:
    """Structural findings, all of them, rather than the first one.

    A renderer that stops at the first problem makes a caller fix them one run at a time.

    `kopf` is the commit of the tree being rendered IN. Pass it and the source's own
    `release_commit` is checked against it. See the block at that check for why.
    """
    form = daten.get("form", "gruppen")
    if form == "zwei_ebenen":
        return (_pruefe_zwei_ebenen(daten) + _pruefe_bindung(daten, kopf, baum)
                + (pruefe_verlinkte_dateien(daten, baum) if baum is not None else []))
    if form != "gruppen":
        return [f"the source declares the form {form!r}; this renderer knows {', '.join(FORMEN)}"]
    befunde: List[str] = []
    gruppen = daten.get("gruppen")
    if not isinstance(gruppen, list) or not gruppen:
        return ["the source carries no groups"]

    namen = [g.get("name") for g in gruppen if isinstance(g, dict)]
    fehlend = [n for n in ERWARTETE_GRUPPEN if n not in namen]
    if fehlend:
        befunde.append(f"group(s) missing from the source: {', '.join(fehlend)}")
    fremd = [n for n in namen if n not in ERWARTETE_GRUPPEN]
    if fremd:
        befunde.append(f"group(s) the renderer does not know: {', '.join(str(x) for x in fremd)}")
    # A MEMBERSHIP CHECK DOES NOT COUNT, and the two above are membership checks. Codex, review of
    # 2026-09-23 on PR 256: appending a second empty group with an ALREADY KNOWN name passes both —
    # nothing is missing and nothing is unknown — so `pruefe` reported no findings, the CLI exited 0,
    # and the rendered note carried that section TWICE. Reproduced before this line went in.
    #
    # The shape was already right one level down, where `nr in gesehen` counts pull requests instead
    # of testing membership. This is the same rule at the group level, and it is the one that matters
    # more: the five groups ARE the declared boundary of the release, so a sixth section widens what
    # the note claims to cover without anything refusing it.
    doppelt = sorted({str(n) for n in namen if namen.count(n) > 1})
    if doppelt:
        befunde.append(f"group name(s) declared more than once: {', '.join(doppelt)}")

    # THE SAME RULE IN THE OTHER DIRECTION (adversarial reading of 2026-10-13): the grouped form renders
    # neither optional text of the two-level form, so a grouped source carrying one would drop it.
    nur_zwei = [k for k in OPTIONALE_TEXTE if k in daten]
    if nur_zwei:
        befunde.append(f"the grouped source carries fields only the two-level form renders, which would be "
                       f"dropped: {', '.join(nur_zwei)}")

    befunde += _pruefe_bindung(daten, kopf, baum)

    s = daten.get("sicherheit")
    if s is not None:
        # A finding without its affected versions or its fix tells a user nothing to act on.
        if not isinstance(s, dict) or not all(s.get(f) for f in ("titel", "einleitung", "schluss")):
            befunde.append("the security section needs a titel, an einleitung and a schluss")
        zeilen = s.get("zeilen") if isinstance(s, dict) else None
        if not isinstance(zeilen, list) or not zeilen:
            befunde.append("the security section carries no rows")
        else:
            for i, z in enumerate(zeilen, 1):
                for feld in ("befund", "betroffen", "wirkung", "behoben"):
                    if not (isinstance(z, dict) and z.get(feld)):
                        befunde.append(f"security row {i} lacks {feld}")

    gesehen: Dict[int, str] = {}
    for g in gruppen:
        if not isinstance(g, dict):
            befunde.append("a group is not an object")
            continue
        for e in g.get("eintraege") or []:
            nr = e.get("nr") if isinstance(e, dict) else None
            if not isinstance(nr, int):
                befunde.append(f"an entry in {g.get('name')!r} carries no pull request number")
                continue
            if nr in gesehen:
                # EVERY PULL REQUEST EXACTLY ONCE. A number in two groups makes the total larger
                # than the set, and the total is what a reader takes for the size of the release.
                befunde.append(
                    f"#{nr} appears in {gesehen[nr]!r} and again in {g.get('name')!r}")
            gesehen[nr] = g.get("name")
            for feld in ("kurz", "originaltitel", "autor", "url"):
                if not e.get(feld):
                    befunde.append(f"#{nr} lacks {feld}")
    return befunde


def _pruefe_bindung(daten: Dict[str, Any], kopf: str | None, baum: Path | None) -> List[str]:
    """The tree binding, shared by both forms: a note of either form describes one tree."""
    befunde: List[str] = []
    # THE SOURCE NAMED THE TREE AND NOTHING COMPARED IT. Codex, review of 2026-09-23 on PR 256:
    # `release_commit` has always carried the commit the 48 entries describe, and the render bound
    # the VERSION and never the TREE. Measured on this branch at the time of the finding: HEAD sat
    # 12 commits beyond `dcac5aee`, including the first-parent merges #245, #247 and #253, the source
    # names none of the three, and the render exited 0 all the same. The workflow triggers on a tag
    # push, so a tag pushed from such a tree would ship those descendants while publishing "All
    # changes" and detail links for the older one.
    #
    # It is the same class as the digest this pull request already fixed one layer up: a value was
    # recorded and nothing checked it. A recorded commit nobody compares is not a binding.
    erklaert = daten.get("release_commit")
    if kopf is not None:
        if not isinstance(erklaert, str) or len(erklaert) != 40:
            befunde.append("the source declares no 40-character release_commit, so the notes cannot "
                           "say which tree they describe")
        elif erklaert != kopf:
            # With the tree at hand, HEAD may be a descendant that differs only in paths the package
            # does not ship (`liefert_dasselbe_paket`); a stated head without a tree keeps the exact
            # comparison.
            grund = (liefert_dasselbe_paket(baum, erklaert, kopf) if baum is not None
                     else "no tree was given to read the commit between them")
            if grund is not None:
                befunde.append(
                    f"the source describes tree {erklaert[:12]} but the render is running in "
                    f"{kopf[:12]} — the notes would describe a different tree than the artefacts "
                    f"({grund})")
    return befunde


def _pruefe_abschnitte(abschnitte: Any) -> List[str]:
    """Structural findings of `abschnitte`: known headings, each once, each with one or more single lines.
    Whether they are the CHANGELOG's sections is measured against the described tree
    (`pruefe_verlinkte_dateien`)."""
    if not isinstance(abschnitte, list) or not abschnitte:
        return ["the two-level source lists no abschnitte"]
    befunde: List[str] = []
    titel = [a.get("titel") if isinstance(a, dict) else None for a in abschnitte]
    for i, (a, t) in enumerate(zip(abschnitte, titel), 1):
        if t not in ABSCHNITTE:
            befunde.append(f"abschnitt {i} is titled {t!r}; a CHANGELOG section is one of {', '.join(ABSCHNITTE)}")
            continue
        zeilen = a.get("zeilen")
        if not isinstance(zeilen, list) or not zeilen or not all(
                isinstance(z, str) and z.strip() and "\n" not in z for z in zeilen):
            befunde.append(f"abschnitt {t} is not a list of one or more CHANGELOG lines")
    doppelt = sorted({str(t) for t in titel if t is not None and titel.count(t) > 1})
    if doppelt:
        befunde.append(f"abschnitt(e) declared more than once: {', '.join(doppelt)}")
    return befunde


def _zeilen_der_quelle(daten: Dict[str, Any]) -> List[str]:
    """Every entry line the page lists, in page order, whichever of the two keys carries them."""
    if "abschnitte" in daten:
        return [z for a in daten.get("abschnitte") or [] if isinstance(a, dict)
                for z in a.get("zeilen") or [] if isinstance(z, str)]
    return [f for f in daten.get("fixes") or [] if isinstance(f, str)]


def _text(daten: Dict[str, Any], feld: str) -> bool:
    return isinstance(daten.get(feld), str) and bool(daten[feld].strip())


def _pruefe_zwei_ebenen(daten: Dict[str, Any]) -> List[str]:
    """Structural findings of a two-level source, all of them."""
    befunde: List[str] = []
    for feld in ("kopfsatz", "selbst_pruefen", "nicht_bewiesen", "restrisiko", "schlusssatz"):
        if not _text(daten, feld):
            befunde.append(f"the two-level source needs a non-empty {feld}")
    # OPTIONAL, BUT NEVER EMPTY. A key that is present and empty would render a link without a target or
    # a section without a sentence, and nothing would refuse it.
    for feld in OPTIONALE_TEXTE:
        if feld in daten and not _text(daten, feld):
            befunde.append(f"the two-level source carries {feld}, and it is empty")
    # THE EARLIER RECORD IS A RESIDUAL-RISK RECORD OF ANOTHER RELEASE. It is linked as a bare path, so a
    # directory, another document or the record of this release would render a link that says
    # "Earlier risk record" and is not one.
    frueher = daten.get("frueherer_risikobericht")
    if _text(daten, "frueherer_risikobericht"):
        if not re.fullmatch(r"(?:" + re.escape(RISIKO_ORDNER) + r"/)?RESTRISIKO_\d+\.md", frueher):
            befunde.append(f"frueherer_risikobericht names {frueher!r}, not a residual-risk record "
                           f"RESTRISIKO_<digits>.md or {RISIKO_ORDNER}/RESTRISIKO_<digits>.md")
        elif frueher.rpartition("/")[2] == _restrisiko(daten).rpartition("/")[2]:
            befunde.append("frueherer_risikobericht names the record of this release")
    # THE RECORD OF THIS RELEASE IS RENDERED INTO A LINK AS WELL (fourteenth delta reading, L6E14-08, a neighbour): its name
    # went into the link as written, so it is held to the same form as the earlier one.
    eigener = daten.get("restrisiko")
    if eigener is not None and not (isinstance(eigener, str) and re.fullmatch(
            r"(?:" + re.escape(RISIKO_ORDNER) + r"/)?RESTRISIKO_\d+\.md", eigener)):
        befunde.append(f"restrisiko names {eigener!r}, not a residual-risk record RESTRISIKO_<digits>.md or "
                       f"{RISIKO_ORDNER}/RESTRISIKO_<digits>.md")
    hl = daten.get("highlights")
    if not isinstance(hl, list) or not 3 <= len(hl) <= 4:
        befunde.append("the two-level source needs three or four highlights")
    else:
        for i, h in enumerate(hl, 1):
            for feld in ("kern", "text"):
                if not (isinstance(h, dict) and _text(h, feld)):
                    befunde.append(f"highlight {i} lacks {feld}")
    fixes = daten.get("fixes")
    if "abschnitte" in daten:
        if fixes is not None:
            befunde.append("the two-level source lists fixes and abschnitte; it lists exactly one of them")
        befunde += _pruefe_abschnitte(daten.get("abschnitte"))
    elif not isinstance(fixes, list) or not fixes:
        befunde.append("the two-level source lists no fixes")
    else:
        for i, f in enumerate(fixes, 1):
            if not (isinstance(f, str) and f.startswith("**") and "\n" not in f):
                befunde.append(f"fix {i} is not one CHANGELOG line that opens with its bold sentence")
    links = daten.get("weitere_links", [])
    if not isinstance(links, list) or not all(
            isinstance(x, dict) and _text(x, "text") and str(x.get("url", "")).startswith("https://")
            for x in links):
        befunde.append("weitere_links lists objects with a text and an https url")
    # A CODE SPAN CAN BE READ ONE WAY ONLY (twelfth delta reading, L6E12-04; thirteenth, L6E13-03 and C700ED13-L3-01 to -06;
    # fourteenth, L6E14-05 to -08): a text outside the part of CommonMark the page is held to could hide a link from the
    # binding and the check, so it is refused. Every field the page renders is read, each as the kind it is rendered as, and
    # the part is written as what it holds, so a form outside it is refused whether or not it has a name.
    for wo, t, art in _seitenfelder(daten):
        for rest in _ausserhalb_des_teils(str(t), art):
            befunde.append(f"{wo} writes {rest!r}, outside the part of CommonMark this renderer reads, where CommonMark "
                           f"may read a code span or a link otherwise, so a link beside it could stay unbound; reword it")
    # A LINK WITHOUT A TARGET POINTS NOWHERE, in every form (6.3.1, RR1).
    for t in _seitentexte(daten):
        for _s, _e, ziel in _link_ziele(str(t)):
            if not ziel.strip():
                befunde.append(f"a link on the page has no target: {str(t)[:60]!r}")
    fremd = [k for k in NUR_GRUPPEN if k in daten]
    if fremd:
        befunde.append(f"the two-level source carries fields only the grouped form renders, which "
                       f"would be dropped: {', '.join(fremd)}")
    if not befunde:
        # THE RULE IS MEASURED ON THE RENDERED PAGE, not on the fields one by one, so a marker in any
        # text of the source is found wherever it sits.
        seite = _rendere_zwei_ebenen({**daten, "release_commit": daten.get("release_commit") or ""})
        for was, wort in interne_marken(seite):
            befunde.append(f"the page names {was}: {wort!r}")
    return befunde


#: A link whose target is a path. On a release page such a link resolves against the page, not the
#: repository, so it would point nowhere; the renderer binds it to the described commit.
#:
#: EVERY LINK FORM, NOT ONE (6.3.1, RR1). Until 6.3.1 one expression stood for all links, and it saw only
#: `[text](path)`: a title after the target, a target in angle brackets, a reference definition and an
#: HTML `href` were neither bound to the described commit nor checked in its tree, so such a link pointed
#: at the release page itself and a missing file passed the check. `_link_ziele` finds the target of each
#: form and the span it is written in; `_binde` and `verlinkte_ziele` both read it, so what is bound is
#: what is checked. A target that is a URL, a mail address or an anchor of the page is not a path.
#:
#: A CODE SPAN AS COMMONMARK READS IT (twelfth delta reading of deep gate E for 7.0.0, findings L6E12-04 and L6E12-01).
#: `_CODE` reads a code span as CommonMark 0.31.2 section 6.1 does inside one paragraph: a backtick string that no backtick
#: precedes or follows opens it, the next such string of the same length closes it, line breaks included. Until that reading
#: it had no look-behind before the opener, so the second backtick of an unmatched `` opened a span, and it knew no escape:
#: a link after such a string was blanked as code, left unbound and unchecked, while CommonMark renders it as a link.
#:
#: A SUBSET OF COMMONMARK, NOT ALL OF IT (thirteenth delta reading, findings L6E13-03, C700ED13-L3-01, -02, -03 and -06). Three
#: readings in a row found a form where CommonMark reads a code span or a link otherwise than these expressions: an escape,
#: a tag, a blank line; then a tag or comment with a > inside it, a line that starts a block, a blank line written with CR,
#: a reference definition over two lines or inside a list item, a backtick in the title of a link. Each fix named one more
#: form, and the next reading found the next. An expression cannot follow the whole grammar, so the texts of the page and of
#: its source were held to a part of it instead, and `_zweideutig` names the forms outside it that these readings found:
#: a carriage return; a line that begins with white space or starts a block (a heading, a block quote, a list item, a code
#: fence, a thematic break or setext underline, an HTML block, a line that starts with a pipe); a backslash right before a
#: backtick; a backtick after the start of raw HTML or an autolink outside a code span, or between a < and the next >; a
#: backtick in the destination or title of a link or a reference definition; a label of a reference definition over a line
#: break whose second line holds no [ before its ]:; and a code span over a blank line. tests/test_the_release_source_names_
#: code_by_its_function.py refuses a field of the source that holds one of them.
#:
#: THE PART IS WRITTEN AS WHAT IT HOLDS, NOT AS WHAT IT LEAVES OUT (fourteenth delta reading of deep gate E for 7.0.0,
#: findings L6E14-05 to -08). The thirteenth reading said `_zweideutig` names every form outside the part. The fourteenth
#: found three it does not name, each with a link that rendered unbound and unchecked: a label over a line break with an
#: escaped [ in its second line, a table of GitHub's Markdown without a leading pipe, and a > inside a quoted attribute of a
#: tag. It also found three fields `pruefe` did not read at all: the kern of a highlight, and the text and the url of a
#: further link. A list of the forms outside a part is one form short each time, as the list of the forms inside was. So
#: `_ausserhalb_des_teils` accepts a text only where it is made of the pieces below and nothing else. Whatever is left is
#: outside the part and refused, whether or not a form names it.
#: - The pieces of a line: a code span of one backtick on each side, with no backtick and no line ending inside; a link
#:   `[text](target)` whose text holds no bracket, parenthesis, backtick, angle bracket, backslash, pipe or line break and
#:   whose target is printable ASCII without the space and without any of ()<>[]`'"\|&; a pair of brackets around the same
#:   kind of text that no (, [ or : follows; a < at which no autolink, email autolink or raw HTML can begin
#:   (_TEIL_NACH_KLEINER: not before a letter, /, ! or ?, and not before a run of the characters of the local part of an
#:   email address that an @ ends); a backslash right before * or _; and any one character other than a backtick, a
#:   bracket, a <, a backslash, a pipe or a line ending.
#: - Outside a code span and the target of a link, a line holds no autolink that GitHub's Markdown reads without angle
#:   brackets (_NACKTER_AUTOLINK: the start http://, https://, ftp://, www., mailto: or xmpp:, in any case, and a bare
#:   email address).
#: - A text of paragraphs (`absaetze`) is such lines, one paragraph each, separated by exactly one blank line. The text of a
#:   highlight and an entry line (`einzeilig`) are one such line. Each line starts with an ASCII letter, (, [, a backtick, or **
#:   that no third * follows; a line that starts with another letter, such as É, lies outside the part.
#: - The kern of a highlight and the text of a further link (`klartext`) hold no backtick, bracket, angle bracket,
#:   backslash, pipe, * or line ending, and no start of such an autolink.
#: - The url of a further link (`url`) is https:// and then a run of the characters a target may hold.
#: So the page holds no link title, no target in angle brackets, no reference definition and no raw HTML. RR1 of 6.3.1 bound
#: and checked each of them; now each is refused, which keeps its promise that no link of the page stays unbound or
#: unchecked. `_seitenfelder` names every field the two-level page renders and the kind it is held to. The release source of
#: 7.0.0 lies in the part. tests/test_the_page_part_is_written_positively_c700ed14.py measures the reading of the part with
#: markdown-it, with the CommonMark preset and with the tables of GitHub's Markdown, over a generator of hostile pieces, alone
#: and as a highlight of the page, and with its linkify reading of bare links where linkify-it-py is installed. It also sets
#: every string of the source to every form and requires that the page refuses it or does not render it. That is the measure
#: of the promise; it promises nothing about a text the generator does not write, and GitHub's own renderer is not run.
#:
#: TWO READERS THE PART WAS NOT CLOSED AGAINST (fifteenth delta reading, findings L6E15-01 and -02). A < before a digit lay in
#: the part, and `<1`a@b.co>` is an email autolink of CommonMark whose backtick paired with a later one, so a link after it
#: was read as code by the rule and rendered unbound; the thirteenth reading's `_zweideutig` had refused that text. And a bare
#: URL lay in the part, which GitHub's Markdown reads as a link up to the next white space, a backtick included. Both pieces
#: are now written as what may follow a < and what a line may hold, and the generator writes each start of an autolink.
#:
#: THE SECOND READING OF THAT FIX (2026-12-06, two findings at P1 and their neighbours). The fix refused a < before any
#: character of the local part of an email address, so a text as plain as Python<->Rust was refused where no autolink can
#: begin, and the source of 7.0.0 had to be reworded. A < is now refused only where CommonMark can begin something at it: a
#: URI autolink or raw HTML (a letter, /, ! or ?), or an email autolink, which needs a run of local part characters and an
#: @. And a bare email address, which GitHub's Markdown links as it links a bare URL, is refused with the other bare links.
_NICHT_IM_BAUM = re.compile(r"https?://|mailto:|#")
_REFERENZ_DEFINITION = re.compile(r"^ {0,3}\[(?:[^\]\\\n]|\\.)+\]:[ \t]*(?:\n[ \t]*)?(?:<([^<>\n]*)>|(\S+))", re.M)
_HTML_TAG = re.compile(r"<[A-Za-z][A-Za-z0-9-]*(?:\s[^<>]*)?>")
_HTML_ZIEL = re.compile(r"""\s(?:href|src)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""", re.I)
_CODE = re.compile(r"(?<!`)(`+)(?!`)(.*?)(?<!`)\1(?!`)", re.S)
#: Two forms outside the part (see above): a backslash right before a backtick, and a backtick between a < and the next >.
_ZWEIDEUTIG = re.compile(r"\\`|<[^<>]*`[^<>]*>")
#: A blank line, which ends a paragraph; a code span over one is outside the part.
_LEERZEILE = re.compile(r"\n[ \t]*\n")
#: A line outside the part: one that begins with white space, and one that CommonMark 0.31.2 may read as the start of a block
#: (sections 4.1 to 4.7 and 5.1 to 5.3): an ATX heading, a block quote, a bullet or an ordered list item, a code fence, a
#: thematic break or a setext underline, an HTML block, and a table row of the Markdown GitHub renders the page with.
_BLOCKBEGINN = re.compile(r"^(?:[ \t]|#{1,6}(?:[ \t]|$)|>|[*+-](?:[ \t]|$)|\d{1,9}[.)](?:[ \t]|$)|```|~~~"
                          r"|(?:[*_-][ \t]*){3,}$|=+[ \t]*$|-+[ \t]*$|<|\|)", re.M)
#: The start of what CommonMark may read as raw HTML or a URI autolink (sections 6.5 and 6.6): a < before a letter, a slash,
#: an exclamation mark or a question mark. `_zweideutig` reads it. An email autolink may also start with a digit or another
#: character of its local part (fifteenth delta reading, L6E15-01); the part refuses a < before a run of them that an @
#: ends, see _TEIL_NACH_KLEINER below.
_HTML_OEFFNER = re.compile(r"<[A-Za-z/!?]")
#: The characters of the local part of an email autolink, CommonMark 0.31.2 section 6.5.
_LOKALER_TEIL = r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]"
#: What may not follow a < of the part, as a look-ahead: a character with which CommonMark 0.31.2 may begin a URI autolink
#: (a letter) or raw HTML, a comment, declaration or processing instruction (a letter, /, ! or ?); or a run of the
#: characters of the local part that an @ ends, with which an email autolink begins (section 6.5). A < passes before
#: anything else: a space, a digit or - that no @ follows, as in Python<->Rust. The fifteenth delta reading found a < before
#: a digit in the part (L6E15-01: `<1`a@b.co>` is an email autolink whose backtick paired with a later one); its first fix
#: refused a < before every character of the local part, and the second reading of that fix found that it refused plain
#: text where no autolink can begin. The look-ahead refuses a little more than CommonMark links: a run and an @ with no
#: domain or no > after it.
_TEIL_NACH_KLEINER = r"[A-Za-z/!?]|" + _LOKALER_TEIL + r"+@"
#: The autolinks that GitHub's Markdown reads without angle brackets (GFM 0.29-gfm section 6.9, autolinks extension, and
#: the protocols mailto: and xmpp: of it): the start of a link, which runs to the next white space or <, a backtick
#: included, so a code span or a link after it is read otherwise (fifteenth delta reading, L6E15-02); and a bare email
#: address, characters of its local part (a letter, a digit, ., -, _ or +), an @ and a domain of letters, digits, -, _
#: and periods with a period before a letter or a digit (the second reading of that fix; the third added a domain that
#: starts with a period or holds two in a row, which GitHub's scan of an address takes as well). In any ASCII case, as
#: GitHub compares the scheme without case and reads the letters of an address as ASCII: re.ASCII with re.IGNORECASE. The
#: case fold of re alone also matches the dotted capital İ and the dotless ı as i, the long ſ as s and the Kelvin sign
#: (U+212A) as k in [A-Za-z]; in the schemes above, the folds for i and s apply where those letters occur. It refused a
#: plain text such as the Kelvin sign before @.5 (the fourth reading of the fix). The address is refused a little more often than GitHub links it: also where its last character is - or _.
#: Refused in the plain text of a line of the part, outside a code span and the target of a link.
_NACKTER_AUTOLINK = re.compile(r"(?:https?|ftp)://|www\.|mailto:|xmpp:|[A-Za-z0-9._+-]@[A-Za-z0-9._-]*\.[A-Za-z0-9]",
                               re.ASCII | re.IGNORECASE)
#: The pieces of a line of the part (see THE PART IS WRITTEN AS WHAT IT HOLDS above), in this order: a code span, a link, a
#: pair of brackets that no (, [ or : follows, a < before which no autolink or tag may begin, an escaped * or _, and any
#: other single character.
#: A link target and the rest of a url are printable ASCII without the space and without any of ()<>[]`'"\|&: no character
#: whose kind depends on the Unicode database of the interpreter, so the rule ends a target where CommonMark does
#: (fourteenth delta reading, C700ED14-L3-02: a target ended at any character str.isspace() reads, U+00A0 among them).
_TEIL_ZIELZEICHEN = r"[!#$%*-;=?@A-Z^_a-z{}~]"
_TEIL_STUECK = re.compile(r"`[^`\r\n]+`"
                          r"|\[[^\[\]()`<>\\|\r\n]+\]\(" + _TEIL_ZIELZEICHEN + r"+\)"
                          r"|\[[^\[\]()`<>\\|\r\n]*\](?![(\[:])"
                          r"|<(?!" + _TEIL_NACH_KLEINER + r")"
                          r"|\\[*_]"
                          r"|[^`\[\]<\\|\r\n]")
#: How a line of the part starts: an ASCII letter, (, [, a backtick, or ** that no third * follows (the fifth reading of the
#: fixes of the fifteenth delta reading: this comment said a letter, and a line that starts with É is refused).
_TEIL_ANFANG = re.compile(r"[A-Za-z(\[`]|\*\*(?!\*)")
_TEIL_KLARTEXT = re.compile(r"[^`\[\]<>\\|*\r\n]+")
_TEIL_URL = re.compile(r"https://" + _TEIL_ZIELZEICHEN + r"+")
#: The kinds of text `_ausserhalb_des_teils` reads.
TEXTARTEN = ("absaetze", "einzeilig", "klartext", "url")


def _zweideutig(text: str) -> List[str]:
    """Each form in `text` that the twelfth and thirteenth readings found where CommonMark may read a code span or a link
    otherwise (see A SUBSET OF COMMONMARK above), as written or by the line it stands on: a carriage return, a line that
    begins with white space or starts a block, a backslash right before a backtick, a backtick between a < and the next >, a
    backtick after the start of raw HTML or an autolink outside a code span, a backtick in the destination or title of a link
    or of a reference definition, a label of a reference definition over a line break whose second line holds no [ before
    its ]:, and a code span over a blank line. These are not all the forms outside the part (fourteenth delta reading,
    L6E14-05 to -07). The page is held to the part by `_ausserhalb_des_teils`, not by this list. Until the fifteenth delta
    reading this docstring said the part refuses each of these forms as well; it let a backtick between a < and the next >
    pass where the < began an email autolink (L6E15-01). The part now refuses every < before which an autolink or a tag may
    begin; a backtick between a < before a space and the next > lies in it, where neither can begin."""
    funde = ["a carriage return"] if "\r" in text else []
    zeilen = text.split("\n")
    funde += [zeilen[text.count("\n", 0, m.start())][:60] for m in _BLOCKBEGINN.finditer(text)]
    funde += [m.group(0) for m in _ZWEIDEUTIG.finditer(text)]
    spannen = [(m.start(), m.end()) for m in _CODE.finditer(text)]
    funde += [text[m.start():m.start() + 60] for m in _HTML_OEFFNER.finditer(text)
              if "`" in text[m.end():] and not any(a <= m.start() < e for a, e in spannen)]
    funde += [text[a:e][:60] for a, e in _ziel_und_titel(text) if "`" in text[a:e]]
    for n, zeile in enumerate(zeilen):
        i = zeile.find("]:")
        if i != -1 and "[" not in zeile[:i] and n > 0:
            funde.append(zeile[:60])
    funde += [m.group(0) for m in _CODE.finditer(text) if _LEERZEILE.search(m.group(0))]
    return funde


def _rest_der_zeile(zeile: str) -> str | None:
    """None when `zeile` is made of the pieces of `_TEIL_STUECK` alone, read from the left; otherwise the text from the first
    place no piece starts at."""
    i = 0
    while i < len(zeile):
        m = _TEIL_STUECK.match(zeile, i)
        if m is None:
            return zeile[i:]
        i = m.end()
    return None


def _klartext_der_zeile(zeile: str) -> str:
    """The text of a line of the part that GitHub's Markdown reads as text, piece by piece: a code span and the target of a
    link are left out, each replaced by a line feed, so no word of the text joins across them; the text of a link and every
    other piece are kept. Read from the left, up to the first place no piece starts at."""
    teile, i = [], 0
    while i < len(zeile):
        m = _TEIL_STUECK.match(zeile, i)
        if m is None:
            break
        stueck = m.group(0)
        if stueck.startswith("`"):
            teile.append("\n")
        elif stueck.startswith("[") and stueck.endswith(")") and "](" in stueck:
            teile.append(stueck[:stueck.index("](") + 1] + "\n")
        else:
            teile.append(stueck)
        i = m.end()
    return "".join(teile)


def _ausserhalb_des_teils(text: str, art: str) -> List[str]:
    """What in `text`, read as the kind `art` (one of TEXTARTEN), lies outside the part of CommonMark the page is held to
    (see THE PART IS WRITTEN AS WHAT IT HOLDS above): each line that does not start as a line of the part, or the rest of
    it from the first place no piece of the part starts at; an empty paragraph; a carriage return. An empty list when the
    whole text lies in the part."""
    if art not in TEXTARTEN:
        raise ValueError(f"no kind of text {art!r}; the kinds are {', '.join(TEXTARTEN)}")
    if art == "klartext":
        return [] if _TEIL_KLARTEXT.fullmatch(text) and not _NACKTER_AUTOLINK.search(text) else [text[:60]]
    if art == "url":
        return [] if _TEIL_URL.fullmatch(text) else [text[:60]]
    funde = ["a carriage return"] if "\r" in text else []
    for zeile in (text.split("\n\n") if art == "absaetze" else [text]):
        if not zeile:
            funde.append("an empty paragraph")
        elif "\n" in zeile or not _TEIL_ANFANG.match(zeile):
            funde.append(zeile[:60])
        else:
            rest = _rest_der_zeile(zeile)
            if rest is not None:
                funde.append(rest[:60])
                continue
            klar = _klartext_der_zeile(zeile)
            funde += [klar[m.start():m.start() + 60] for m in _NACKTER_AUTOLINK.finditer(klar)]
    return funde


def _seitenfelder(daten: Dict[str, Any]) -> List[tuple]:
    """(where, text, kind) for every field of a two-level source that the page renders as text, in page order, each with
    the kind of `_ausserhalb_des_teils` it is held to. `_rendere_zwei_ebenen` writes no other field of the source as text;
    the record names are held to their own form in `_pruefe_zwei_ebenen`, and `version` and `release_commit` to the
    binding."""
    felder: List[tuple] = [("kopfsatz", daten.get("kopfsatz", ""), "absaetze")]
    for i, h in enumerate(daten.get("highlights") or [], 1):
        if isinstance(h, dict):
            felder += [(f"highlight {i} kern", h.get("kern", ""), "klartext"),
                       (f"highlight {i} text", h.get("text", ""), "einzeilig")]
    felder += [(feld, daten.get(feld, ""), "absaetze") for feld in ("selbst_pruefen", "nicht_bewiesen")]
    if "referenzmessung" in daten:
        felder.append(("referenzmessung", daten.get("referenzmessung", ""), "absaetze"))
    felder += [("an entry line", z, "einzeilig") for z in _zeilen_der_quelle(daten)]
    for i, x in enumerate(daten.get("weitere_links") or [], 1):
        if isinstance(x, dict):
            felder += [(f"further link {i} text", x.get("text", ""), "klartext"),
                       (f"further link {i} url", x.get("url", ""), "url")]
    felder.append(("schlusssatz", daten.get("schlusssatz", ""), "absaetze"))
    return felder


def _ziel_und_titel(text: str) -> List[tuple]:
    """(start, end) of the destination and the title of every inline link `](...)` and every reference definition
    `[label]: ...` in `text`, as CommonMark section 6.3 and 4.7 read them, or up to the end of the text where a title is not
    closed: after `](` or `]:` optional white space with at most one line break, the destination in angle brackets or a run
    without white space and with balanced parentheses, optional white space with at most one line break, and a title in
    double or single quotes or in parentheses."""
    teile: List[tuple] = []
    for m in re.finditer(r"\]\(|\]:", text):
        a = j = m.end()
        while j < len(text) and text[j] in " \t":
            j += 1
        if text.startswith("\n", j):
            j += 1
            while j < len(text) and text[j] in " \t":
                j += 1
        if text.startswith("<", j):
            k = text.find(">", j)
            j = len(text) if k == -1 else k + 1
        else:
            tiefe = 0
            while j < len(text) and not text[j].isspace():
                if text[j] == "(":
                    tiefe += 1
                elif text[j] == ")":
                    if tiefe == 0:
                        break
                    tiefe -= 1
                j += 1
        k = j
        while k < len(text) and text[k] in " \t":
            k += 1
        if text.startswith("\n", k):
            k += 1
            while k < len(text) and text[k] in " \t":
                k += 1
        if k < len(text) and text[k] in "\"'(":
            zu = ")" if text[k] == "(" else text[k]
            e = text.find(zu, k + 1)
            j = len(text) if e == -1 else e + 1
        teile.append((a, j))
    return teile


def _link_ziele(text: str) -> List[tuple]:
    """(start, end, target) of every link target in `text`, in text order: an inline link or image,
    `[t](target)` or `[t](target "title")`, the target bare or in angle brackets; a reference definition
    `[label]: target`, bare or in angle brackets; an HTML `href` or `src`, quoted or not, in a tag that `_HTML_TAG` reads,
    which ends at the first >, also one inside a quoted value (fourteenth delta reading, L6E14-07). A link inside a code
    span is code, not a link, a code span as `_CODE` reads it. `pruefe` refuses a page text outside the part
    (`_ausserhalb_des_teils`), which holds no title, no angle brackets, no reference definition and no tag, so the reading
    here that counts is the one of the part, measured against markdown-it on the texts the generators of
    tests/test_the_page_reads_one_part_of_commonmark_c700ed13.py and tests/test_the_page_part_is_written_positively_c700ed14.py
    write (see THE PART IS WRITTEN AS WHAT IT HOLDS above). An empty target is returned with an empty span, so it can be
    named."""
    roh = _CODE.sub(lambda m: " " * len(m.group(0)), text)
    ziele: List[tuple] = []
    i = roh.find("](")
    while i != -1:
        j = i + 2
        while j < len(roh) and roh[j] in " \t":
            j += 1
        if roh.startswith("\n", j):
            j += 1
            while j < len(roh) and roh[j] in " \t":
                j += 1
        ende = roh.find(">", j + 1) if roh.startswith("<", j) else -1
        if ende != -1 and not any(c in roh[j + 1:ende] for c in "<\n"):
            ziele.append((j + 1, ende, text[j + 1:ende]))
        else:
            k, tiefe = j, 0
            while k < len(roh) and not roh[k].isspace():
                if roh[k] == "(":
                    tiefe += 1
                elif roh[k] == ")":
                    if tiefe == 0:
                        break
                    tiefe -= 1
                k += 1
            ziele.append((j, k, text[j:k]))
        i = roh.find("](", i + 2)
    for m in _REFERENZ_DEFINITION.finditer(roh):
        g = 1 if m.group(1) is not None else 2
        ziele.append((m.start(g), m.end(g), text[m.start(g):m.end(g)]))
    for tag in _HTML_TAG.finditer(roh):
        for m in _HTML_ZIEL.finditer(tag.group(0)):
            g = next(n for n in (1, 2, 3) if m.group(n) is not None)
            s, e = tag.start() + m.start(g), tag.start() + m.end(g)
            ziele.append((s, e, text[s:e]))
    return sorted(ziele)


def _ist_pfad(ziel: str) -> bool:
    return bool(ziel.strip()) and not _NICHT_IM_BAUM.match(ziel)


def _binde(text: str, basis: str) -> str:
    for s, e, ziel in reversed(_link_ziele(text)):
        if _ist_pfad(ziel):
            text = f"{text[:s]}{basis}/{ziel}{text[e:]}"
    return text


#: Where the residual-risk records live since they left the root. A two-level source that names its
#: record keeps that name; one that does not gets the record of its version in this folder. The record
#: of a release is linked at the release commit, so the sources of releases cut before the move keep
#: their bare names (RESTRISIKO_661.md), and those of later releases name the folder. The grouped form
#: (6.1.0 and 6.2.0, both cut before the move) keeps the root, see `rendere`.
RISIKO_ORDNER = "docs/residual_risk"


def _restrisiko(q: Dict[str, Any]) -> str:
    # The two-level source names its record (owner decision of 2026-10-09: RESTRISIKO_620.md for 6.2.1).
    return q.get("restrisiko") or (f"{RISIKO_ORDNER}/RESTRISIKO_" + q["version"].replace(".", "") + ".md")


def verlinkte_ziele(daten: Dict[str, Any]) -> List[str]:
    """Every target in the tree a two-level page links, `path` or `path#anchor`, in page order, once."""
    frueher = daten.get("frueherer_risikobericht")
    ziele = ["CHANGELOG.md", _restrisiko(daten), frueher if isinstance(frueher, str) else "",
             f"docs/release_scope/{daten['version']}.md"]
    for t in _seitentexte(daten):
        ziele += [z for _s, _e, z in _link_ziele(str(t)) if _ist_pfad(z)]
    return list(dict.fromkeys(z for z in ziele if z))


def _seitentexte(daten: Dict[str, Any]) -> List[Any]:
    """Every text of the source that `_binde` renders onto a two-level page."""
    texte = [daten.get("kopfsatz", ""), daten.get("selbst_pruefen", ""),
             daten.get("nicht_bewiesen", ""), daten.get("referenzmessung", ""),
             daten.get("schlusssatz", "")]
    texte += [h.get("text", "") for h in daten.get("highlights") or [] if isinstance(h, dict)]
    return texte + _zeilen_der_quelle(daten)


def _anker(ueberschrift: str) -> str:
    """The anchor GitHub gives a markdown heading: lower case, punctuation dropped, spaces to hyphens."""
    s = ueberschrift.strip().lower()
    s = re.sub(r"[^\w\- ]", "", s)
    return s.replace(" ", "-")


def _fixed_des_changelog(changelog: str, version: str) -> List[str] | None:
    """The bullets under `### Fixed` of `## [version]`, each without its `- `, or None without the section."""
    m = re.search(rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## \[|\Z)", changelog, re.M | re.S)
    if m is None:
        return None
    f = re.search(r"^### Fixed\n\n(.*?)(?=^### |\Z)", m.group(1), re.M | re.S)
    if f is None:
        return None
    return [z[2:] for z in f.group(1).splitlines() if z.startswith("- ")]


def _abschnitte_des_changelog(changelog: str, version: str) -> List[tuple] | None:
    """[(heading, [bullets])] of `## [version]`, in order, each bullet without its `- `; None without the
    section."""
    m = re.search(rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## \[|\Z)", changelog, re.M | re.S)
    if m is None:
        return None
    return [(k.group(1), [z[2:] for z in k.group(2).splitlines() if z.startswith("- ")])
            for k in re.finditer(r"^### ([^\n]+)\n(.*?)(?=^### |\Z)", m.group(1), re.M | re.S)]


def pruefe_verlinkte_dateien(daten: Dict[str, Any], baum: Path) -> List[str]:
    """A LINK TO A FILE THE TREE LACKS IS A PROMISE NOBODY CHECKED. Every path a two-level page links
    must exist in the commit the page describes, and every anchor must name a heading of that file;
    the grouped form linked `RESTRISIKO_610.md` from every later body until a reader noticed.

    THE DETAILS ARE THE CHANGELOG LINES, BYTE FOR BYTE (owner decision of 2026-10-09). The fixes of the
    source must be the bullets under `### Fixed` of this version's CHANGELOG section in the described
    tree, in the same order, so the page cannot say one thing and the CHANGELOG another."""
    commit = daten.get("release_commit")
    if not (isinstance(commit, str) and len(commit) == 40):
        return []  # the binding check already names a missing or malformed release_commit
    befunde: List[str] = []
    for ziel in verlinkte_ziele(daten):
        pfad, _, anker = ziel.partition("#")
        inhalt = _git(baum, "show", f"{commit}:{pfad}")
        if inhalt is None:
            befunde.append(f"the page links {pfad}, which the described tree {commit[:12]} does not carry")
            continue
        if anker and anker not in {_anker(z.lstrip("#")) for z in inhalt.splitlines()
                                   if re.match(r"^#{1,6} ", z)}:
            befunde.append(f"the page links {ziel}, and {pfad} at {commit[:12]} has no heading with "
                           f"that anchor")
    changelog = _git(baum, "show", f"{commit}:CHANGELOG.md")
    if "abschnitte" in daten:
        # EVERY SECTION, NOT ONLY ITS LINES. A source that leaves a whole section out lists the lines it
        # keeps byte for byte and still drops what the CHANGELOG says, so the set and order of the
        # headings are compared as well.
        soll = _abschnitte_des_changelog(changelog or "", daten["version"])
        ist = [(a.get("titel"), a.get("zeilen")) for a in daten.get("abschnitte") or []
               if isinstance(a, dict)]
        if soll is None:
            befunde.append(f"CHANGELOG.md at {commit[:12]} has no section `## [{daten['version']}]`")
        elif ist != soll:
            befunde.append(f"the abschnitte of the source are not the sections of {daten['version']} in "
                           f"CHANGELOG.md at {commit[:12]}, byte for byte and in order")
        return befunde
    zeilen = _fixed_des_changelog(changelog or "", daten["version"])
    if zeilen is None:
        befunde.append(f"CHANGELOG.md at {commit[:12]} has no `### Fixed` under `## [{daten['version']}]`")
    elif zeilen != list(daten.get("fixes") or []):
        befunde.append(f"the fixes of the source are not the `### Fixed` lines of {daten['version']} in "
                       f"CHANGELOG.md at {commit[:12]}, byte for byte and in order")
    return befunde


def _rendere_zwei_ebenen(q: Dict[str, Any]) -> str:
    """The two-level page: what the release brings and how to install it, three or four highlights,
    how to verify it and what a receipt does not prove, the reference measurement when the source
    carries one, then every fix as its CHANGELOG line, then the links and the closing sentence."""
    basis = f"https://github.com/b7n0de/proofbundle/blob/{q['release_commit']}"
    n = len(_zeilen_der_quelle(q))
    teile: List[str] = [_binde(q["kopfsatz"], basis), "", "```",
                        f"python -m pip install --upgrade proofbundle=={q['version']}", "```", "",
                        "## Highlights", ""]
    teile += [f"- **{h['kern']}** {_binde(h['text'], basis)}" for h in q["highlights"]]
    teile += ["", "## Verify this release yourself", "", _binde(q["selbst_pruefen"], basis), "",
              "## What a receipt still does not prove", "", _binde(q["nicht_bewiesen"], basis), ""]
    if q.get("referenzmessung"):
        teile += ["## Measured on the reference machine", "", _binde(q["referenzmessung"], basis), ""]
    teile += ["## Details", "", "<details>"]
    if "abschnitte" in q:
        teile += [f"<summary>All {n} entr{'ies' if n != 1 else 'y'}, one line each, as in the "
                  f"CHANGELOG</summary>"]
        for a in q["abschnitte"]:
            teile += ["", f"### {a['titel']}", ""]
            teile += [f"- {_binde(z, basis)}" for z in a["zeilen"]]
    else:
        teile += [f"<summary>All {n} fix{'es' if n != 1 else ''}, one line each, as in the "
                  f"CHANGELOG</summary>", ""]
        teile += [f"- {_binde(f, basis)}" for f in q["fixes"]]
    # TWO RECORDS NEED TWO NAMES. Beside an earlier record, "Known limitations" alone would not say which
    # release a link speaks for, so both carry their scope; a source without the earlier one keeps the
    # single link of 6.2.1.
    risiko = ([f"[Known limitations for {q['version']}]({basis}/{_restrisiko(q)})",
               f"[Earlier risk record]({basis}/{q['frueherer_risikobericht']})"]
              if q.get("frueherer_risikobericht") else
              [f"[Known limitations]({basis}/{_restrisiko(q)})"])
    links = [f"[Full changelog]({basis}/CHANGELOG.md)", *risiko,
             f"[Release scope]({basis}/docs/release_scope/{q['version']}.md)"]
    links += [f"[{x['text']}]({x['url']})" for x in q.get("weitere_links", [])]
    teile += ["", "</details>", "", " · ".join(links), "", _binde(q["schlusssatz"], basis)]
    return "\n".join(teile) + "\n"


def _zeile(e: Dict[str, Any]) -> str:
    return f"- {e['kurz']}. [#{e['nr']}]({e['url']})."


def rendere(daten: Dict[str, Any]) -> str:
    """The body. Order comes from the source; nothing here sorts or dedupes behind the reader."""
    if daten.get("form") == "zwei_ebenen":
        return _rendere_zwei_ebenen(daten)
    q = daten
    commit = q["release_commit"]
    basis = f"https://github.com/b7n0de/proofbundle/blob/{commit}"
    teile: List[str] = [q["kopfsatz"], ""]

    # THE RECORD IS NAMED AFTER ITS VERSION. This link was the literal `RESTRISIKO_610.md`, so every
    # later body would have pointed at the residual-risk record of 6.1.0.
    # IT STAYS AT THE ROOT. The grouped form carries 6.1.0 and 6.2.0 only (from 6.2.1 every release is of
    # the two-level form), the link is bound to the release commit, and at those commits the record stood
    # at the root. The folder form here would link a path those commits do not carry, and `pruefe` reads
    # no linked file of a grouped source, so nothing would refuse it.
    restrisiko = "RESTRISIKO_" + q["version"].replace(".", "") + ".md"
    teile.append(
        f"[Changelog]({basis}/CHANGELOG.md) · "
        f"[Known limitations]({basis}/{restrisiko}) · "
        f"[Release scope]({basis}/docs/release_scope/{q['version']}.md)")
    s = q.get("sicherheit")
    if s:
        # Owner decision of 2026-09-28 (Z296, option A): affected versions, effect and fix per
        # finding of a released version. Optional, so a source without it renders as before.
        teile += ["", f"## {s['titel']}", "", s["einleitung"], "",
                  "| Finding | Affected | Effect | Fixed by |", "|---|---|---|---|"]
        for z in s["zeilen"]:
            teile.append(f"| **{z['befund']}** | {z['betroffen']} | {z['wirkung']} | {z['behoben']} |")
        teile += ["", s["schluss"]]
    teile += ["", "## What changed", "", "| Area | Change | Evidence |", "|---|---|---|"]
    for z in q["was_sich_aenderte"]:
        teile.append(f"| **{z['bereich']}** | {z['aenderung']} | {z['beleg']} |")

    teile += ["", "## Before upgrading", ""]
    for v in q["vor_dem_upgrade"]:
        teile.append(f"- **{v['titel']}** {v['text']}")

    teile += ["", "<details>", "<summary>Audit status and known limitations</summary>", "",
              q["auditstatus"], "", "</details>", "", "## All changes", ""]
    gesamt = sum(len(g["eintraege"]) for g in q["gruppen"])
    teile += [f"{gesamt} pull requests, grouped by area. Shortened descriptions link to the "
              f"original discussions.", ""]
    for g in q["gruppen"]:
        n = len(g["eintraege"])
        teile += ["<details>",
                  f"<summary>{g['name']} · {n} pull request{'s' if n != 1 else ''}</summary>", ""]
        teile += [_zeile(e) for e in g["eintraege"]]
        teile += ["", "</details>", ""]

    danke = " and ".join(
        f"[@{a}](https://github.com/{'apps/' if a == 'dependabot' else ''}{a})" for a in q["danke"])
    teile += ["## Contributors", "", f"Thanks to {danke}.", "",
              f"[Full comparison {q['vorheriger_tag']}...{q['tag']}]"
              f"(https://github.com/b7n0de/proofbundle/compare/{q['vorheriger_tag']}...{q['tag']})"]
    return "\n".join(teile) + "\n"


def main(argv: List[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--version", required=True, help="the version the source must declare")
    p.add_argument("--quelle", type=Path, default=QUELLE)
    p.add_argument("--aus", type=Path, help="write here instead of stdout")
    p.add_argument("--baum", type=Path, default=Path(__file__).resolve().parents[1],
                   help="the tree whose HEAD the source's release_commit is checked against")
    p.add_argument("--kopf", help="state that HEAD instead of measuring it; for cases that must "
                                  "exercise both directions from one checkout")
    a = p.parse_args(argv)

    try:
        daten = lade(a.quelle, a.version)
    except QuellenFehler as fehler:
        print(f"  REFUSED: {fehler}", file=sys.stderr)
        return 2
    # A HEAD THAT CANNOT BE READ IS NOT A HEAD THAT MATCHES. `pruefe` checks the binding only when a
    # head is given, and this call passed `kopf_des_baums`'s None straight through, so a render
    # outside a git checkout skipped the binding and exited 0 (measured 2026-09-28 with the 6.1.0
    # source: 48 pull requests rendered). The docstring of `kopf_des_baums` already promised this.
    kopf = a.kopf or kopf_des_baums(a.baum)
    if kopf is None:
        print(f"  REFUSED: the HEAD of {a.baum} cannot be measured, so which tree the notes "
              f"describe cannot be checked", file=sys.stderr)
        return 2
    befunde = pruefe(daten, kopf=kopf, baum=None if a.kopf else a.baum)
    if befunde:
        print(f"  REFUSED: the source is not renderable ({len(befunde)} finding(s)):",
              file=sys.stderr)
        for b in befunde:
            print(f"    - {b}", file=sys.stderr)
        return 2

    text = rendere(daten)
    if a.aus:
        a.aus.write_text(text, encoding="utf-8")
        umfang = (f"{len(_zeilen_der_quelle(daten))} {'entries' if 'abschnitte' in daten else 'fixes'}"
                  if daten.get("form") == "zwei_ebenen" else
                  f"{sum(len(g['eintraege']) for g in daten['gruppen'])} pull requests")
        print(f"  {a.aus} · {len(text)} characters · {umfang}")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
