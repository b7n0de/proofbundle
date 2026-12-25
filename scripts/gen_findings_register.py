#!/usr/bin/env python3
"""Ceremony: build the structured findings register — and let SOMEBODY ELSE sign it.

WHAT THIS FILE IS FOR. The register is the SINGLE STRUCTURED SOURCE for "how many open P0/P1"
(RT-10 / PB-2026-0718-14). It replaced a lexical "0 open P0/P1" substring scan of a stale .md that
granted a FALSE PASS in ``audit_candidate_matrix`` C12.2 while current open P0/P1 existed. It
carries, per finding, STRUCTURED fields (id, severity, status, superseded_by) plus an ed25519
signature over the canonical (RFC-8785 / JCS) bytes of the register WITHOUT its signature block.

NO PRIVATE KEY IS READ OR CREATED IN THIS FILE (Teil F, 2026-09-06). This is the same fix that
``scripts/sign_readiness_artifact.py`` received under Auflage C9, applied to the neighbour that
still carried the defect — closing a class at one surface while its twin keeps it is how a
capability moves one file over instead of going away.

  Until 2026-09-06 this script called ``_load_or_create_key()``: it read
  ``audit_artifacts/.findings_register_key.ed25519`` or, if that file was absent, GENERATED a fresh
  private key and wrote it to disk — and then signed, in the same process that had just built the
  body. That is self-certification: a signature means "an independent party attests this" only when
  the party holding the key is not the party that shaped what gets signed. It had a second, quieter
  failure mode: run from a tree without the key file, it silently minted a NEW key, so the register
  was validly signed and rejected by the trust anchor, and the message said nothing about why.

  The owner's signing policy (card OA-e10ba2ba39, 2026-09-06) is explicit: the anchor key signs
  "the three readiness artefacts AND THE REGISTER BODY … the private half stays with the owner on
  the Mac, nothing of it on the farmer". So the build host emits, the owner signs, the build host
  assembles — and ``scripts/findings_register.py`` verifies against the ANCHOR, not against a
  second pin of its own.

TWO MODES, the same signed body in both:

  emit      --emit-payload P --context-out C: write the canonical bytes to P and the body to C.
            The key holder signs P out of band; the build host then assembles.
  assemble  --assemble --context-in C --sig-file S --signer-pubkey B --out A: wrap body +
            signature. Self-checks the signature and REFUSES on a mismatch, so a bad pair never
            reaches disk.

Usage:
  python scripts/gen_findings_register.py --emit-payload /tmp/reg.bin --context-out /tmp/reg.json
  # ... the owner signs /tmp/reg.bin on the Mac, producing sig.b64 ...
  python scripts/gen_findings_register.py --assemble --context-in /tmp/reg.json \\
      --sig-file sig.b64 --signer-pubkey <base64 pubkey> --out audit_artifacts/findings_register_361.json
"""
from __future__ import annotations

import argparse
import pathlib
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from proofbundle import canonical  # noqa: E402

REGISTER_REL = "audit_artifacts/findings_register_361.json"

# ── REGISTERFORM 6.1 (v2), Owner-Entscheid OA-714de2fcdd vom 2026-09-12 ────────────────────
#
# "1A, zusammen mit 3C als Grundlage … die v2-Form wird auf scripts/gen_findings_register.py
#  gebaut und nicht daneben, die vorhandene Mechanik bleibt … Ausdrueckliches Verbot, kein
#  zweiter Erzeuger, zwei Werkzeuge fuer dieselbe Frage driften."
#
# Deshalb steht die v2-Form HIER und nicht in einer neuen Datei. Die v1-Mechanik darunter
# bleibt unberuehrt: derselbe emit/assemble-Weg, dieselbe JCS-Kanonisierung, derselbe
# Grundsatz, dass der private Schluessel am Mac bleibt.

RESTRISIKO_REL = "RESTRISIKO_600.md"
OBJEKTKLASSEN_REL = "RESTRISIKO_600_OBJEKTKLASSEN.json"
EVIDENZ_REL = "audit_artifacts/600/register_evidence"
V2_REL = "audit_artifacts/600/findings_register_v2.json"
ANSICHTEN_REL = "audit_artifacts/600/views"

#: TWO LINES, ONE PRODUCER. Owner decision OA-714de2fcdd forbids a second producer in so many
#: words ("two tools for the same question drift apart"), and a second LINE is not a second
#: question, it is the same question over a different cut. So it lives HERE as data rather than
#: as a copy beside it. The default stays 600, so no existing call moves.
LINIEN = {
    "600": {"fassung": "6.0.0",
            # THE LANGUAGE OF THE QUOTED SOURCES IS A PROPERTY OF THE LINE, measured per line.
            # Line 600 quotes German headings; line 610 quotes an English sheet. The first version
            # carried the 600 statement over to 610 unchanged, and a lens measured that all five
            # 610 titles are English while the carrier declared them German.
            "sprache_blaetter": "de", "sprache_objektklassen": "de",
            "restrisiko": "RESTRISIKO_600.md",
            "objektklassen": "RESTRISIKO_600_OBJEKTKLASSEN.json",
            "evidenz": "audit_artifacts/600/register_evidence",
            "v2": "audit_artifacts/600/findings_register_v2.json",
            "ansichten": "audit_artifacts/600/views"},
    "610": {"fassung": "6.1.0",
            "sprache_blaetter": "en", "sprache_objektklassen": "de",
            "restrisiko": "RESTRISIKO_610.md",
            "objektklassen": "RESTRISIKO_610_OBJEKTKLASSEN.json",
            "evidenz": "audit_artifacts/610/register_evidence",
            "v2": "audit_artifacts/610/findings_register_v2.json",
            "ansichten": "audit_artifacts/610/views"},
}


def waehle_linie(name: str) -> None:
    """Set the line ONCE, before the build. One run speaks about exactly one cut.

    The paths are module-level because a dozen functions name them inside their own reason texts
    (`source in RESTRISIKO_600.md`); threading them through as a parameter would have produced the
    same statement in twelve places. One run, one line, one set of paths.
    """
    global RESTRISIKO_REL, OBJEKTKLASSEN_REL, EVIDENZ_REL, V2_REL, ANSICHTEN_REL, V2_FASSUNG
    global _SPRACHE_DER_RISIKOBLAETTER, _SPRACHE_DER_QUELLE
    linie = LINIEN[name]
    # THE VERSION BELONGS TO THE LINE, not to the module. The first run of line 610 wrote
    # "Known issues, 6.0.0" over a list that carries nothing but findings of the 6.1.0 cut. The
    # number came from `VERSION`, which speaks about the v1 list FINDINGS. A carrier naming the
    # wrong version is exactly the defect the comment at `VERSION` warns about, the other way
    # round: there the list without the number, here the number without the list.
    V2_FASSUNG = linie["fassung"]
    _SPRACHE_DER_RISIKOBLAETTER = linie["sprache_blaetter"]
    _SPRACHE_DER_QUELLE = linie["sprache_objektklassen"]
    RESTRISIKO_REL = linie["restrisiko"]
    OBJEKTKLASSEN_REL = linie["objektklassen"]
    EVIDENZ_REL = linie["evidenz"]
    V2_REL = linie["v2"]
    ANSICHTEN_REL = linie["ansichten"]

LUECKENWOERTER = {"NOT MEASURED", "NOT MEASURABLE", "NOT APPLICABLE"}
VEX_STATUS = {"affected", "not_affected", "fixed", "under_investigation"}
QUAL_STATUS = {"open", "fixed", "not_a_defect", "under_investigation"}
ABHILFE = {"none_available", "vendor_fix", "workaround", "no_fix_planned"}
PLANUNG = {"planned", "deferred", "undecided", None}
BELEGROLLE = {"historical_record", "measurement", "catch_proof", "decision"}

#: THE IDENTIFIER ALPHABET, WRITTEN ONCE, ABOVE EVERY READER THAT NEEDS IT.
#:
#: This constant has now been the subject of two review rounds, and the second one is the reason
#: it stands here rather than three hundred lines further down.
#:
#: Round six: the foreign-identifier guard compared identifiers by containment, was repaired to
#: compare with boundaries, and the repair typed the alphabet out a SECOND time as `0-9A-Za-z_-`,
#: the same set minus the dot. With `N1` and `N1.foo` both declared, `N1` was still found inside
#: `N1.foo` and the longer entry was dropped from the carrier. The fix made one constant and two
#: readers, and the round was answered as if the class were closed.
#:
#: Round seven measured that it was not. The alphabet had FOUR readers, not two. `_kopf_muster`
#: below and the heading boundary in `schneide_beleg` each carried `(?![0-9A-Za-z])`, so
#: `schneide_beleg("## N1.foo — open…", "N1")` and the same call for `N1.foo` returned the SAME
#: byte range, the carrier emitted two records backed by one heading, and `N1` was given the
#: title `.foo — open`. A fifth reader sat in the contract, an ASCII shape rule that rejected
#: `N1.foo`, `n1` and `N_1` although this house admits all three.
#:
#: THE LESSON IS ABOUT THE SWEEP, NOT ABOUT THE DOT. Unifying the two readers I could see and
#: calling the class closed is the same move as fixing an instance: the neighbours have to be
#: found by asking what ELSE reads this alphabet, repository-wide, in the same pass. So the
#: constant sits above all of its readers, and the contract imports this rule instead of
#: restating it.
_KENNUNG_ZEICHEN = "A-Za-z0-9._-"

#: WHERE AN IDENTIFIER ENDS, and this is NOT a second spelling of the alphabet above.
#:
#: The two answer different questions. `_KENNUNG_ZEICHEN` says what an identifier may CONTAIN,
#: and it is ASCII on purpose. This one says what may not FOLLOW one, and the right answer there
#: is wider: a word character of Python's re in any script, as the Unicode database of the
#: interpreter running this script knows it, plus the punctuation an identifier may carry. A letter
#: that a later version of Unicode added is no word character to an older interpreter, so it ends
#: the identifier there: `## N1` followed by U+0870, a letter since Unicode 14.0, is cut as `N1`
#: under Python 3.10 and not under 3.11 to 3.14, and followed by U+10D50, a letter since Unicode
#: 16.0, under 3.10 to 3.13 and not under 3.14, measured with this boundary under each (twelfth
#: delta reading of deep gate E for 7.0.0, findings L6E12-03 and C700ED12-L3-04).
#:
#: The cross-reading asked for the case and it fell: with an ASCII-only boundary, `## N1<umlaut>`
#: was cut as evidence for `N1`, although that heading names a token which is not `N1` and which
#: the form rule does not admit at all. The dot defect of round six is the same shape one
#: character class narrower, so this is the general form rather than another instance.
#:
#: MEASURED over both shipped sheets before widening it: what follows a complete identifier in a
#: heading is a space (123 times) or a comma (9 times, `### S22, Nachtrag vom ...`). Both stay
#: outside `\w`, so both keep working; the digits and letters that also appear in that tally come
#: from SHORTER identifiers matching inside LONGER ones, which is exactly what this lookahead is
#: here to stop.
_GRENZE_ZEICHEN = r"\w.\-"

_KENNUNG_KOPF = None  # lazy, siehe _kopf_muster()


def _kopf_muster():
    """Headings that can open a record, captured with the SHARED alphabet.

    Round seven repaired the BOUNDARY of this pattern and left the CAPTURE at `[A-Z]\\d+`. Round
    eight measured what that costs, and the case is the one I had listed and then not tried:
    `n1` and `n2` are both admitted by `_kennung_form`, and
    `schneide_beleg("## n1 ...\\n\\n### n2 ...", "n1")` returned the WHOLE text, so the evidence
    for one finding swallowed another. My own counter-measurement had used capitals throughout
    and therefore could not reach it.

    Capturing by shape alone is not enough either: this alphabet also admits ordinary words, so a
    prose heading would count as a record opener and cut evidence short. `schneide_beleg`
    therefore takes the DECLARED identifiers where it has them, and the shape below is only the
    candidate sieve.
    """
    global _KENNUNG_KOPF
    if _KENNUNG_KOPF is None:
        import re  # noqa: PLC0415
        _KENNUNG_KOPF = re.compile(
            rf"^(#{{2,4}}) ([A-Za-z0-9][{_KENNUNG_ZEICHEN}]*)(?![{_GRENZE_ZEICHEN}])", re.M)
    return _KENNUNG_KOPF


def schneide_beleg(text: str, kennung: str, bekannte: frozenset | set | None = None):
    """Der byte-genaue Bereich der Fundstelle EINER Kennung. -> (von, bis, fundart) | None.

    DREI FASSUNGEN, und die ersten beiden waren falsch — beide nur durch Messen gefunden:

      1. Die erste nahm die ERSTE gefundene Ueberschriftenebene. Fuer S102 traf sie den
         Sammelkopf "## S102 bis S114" und schnitt 24160 B mit DREIZEHN Kennungen darin.
         Ein Beleg, der dreizehn Funde enthaelt, belegt keinen.
      2. Die zweite nahm die engste Ebene, endete aber erst an der naechsten Ueberschrift
         GLEICHER oder hoeherer Ebene — und schnitt damit den Nachtrag einer FREMDEN
         Kennung mit: "### S22, Nachtrag" liegt innerhalb von "## S24", "### Z2" in
         "## S58". Vier Belege trugen so einen fremden Fund. Gemessen ueber alle 142.
      3. Diese endet an der naechsten Ueberschrift, die eine ANDERE Kennung eroeffnet,
         auch wenn die tiefer liegt. Ergebnis ueber alle 142: null Ueberlappungen,
         Median 1627 B, groesster Schnitt 7750 B.

    Zwei Fundarten, wie RESTRISIKO_600_OBJEKTKLASSEN.json sie deklariert: Ueberschrift
    (S/R/G/Z) und Tabellenzeile mit der Kennung in Spalte 1 (N/A).
    """
    import re  # noqa: PLC0415
    # THE DECLARED IDENTIFIERS ARE REQUIRED, because without them this question has no answer.
    #
    # A heading ends this evidence when it OPENS ANOTHER RECORD, and a record exists exactly when
    # its identifier is declared. Every shape-only guess is wrong in one direction or the other,
    # and round eight measured both directions within one hour:
    #
    #   narrow shape `[A-Z]\d+`   the pair `## n1` / `### n2` never terminates, so the evidence
    #                             of one finding swallows another. That was the reported defect.
    #   shared alphabet, no set   `### Notes on the above` terminates, and a finding loses the
    #                             rest of its own section: measured (0, 35) where it had been
    #                             (0, 74). The cross-reading asked for exactly this case before
    #                             the repair shipped, and it was the repair that introduced it.
    #
    # So the caller states which identifiers exist. `baue_v2` has that set; a caller without one
    # is told so rather than handed a plausible wrong answer.
    if bekannte is None:
        raise SystemExit(
            "build refused: schneide_beleg needs the declared identifiers. Whether a heading "
            "ends this evidence depends on whether it opens another record, and that is a "
            "question about the declared set and not about the shape of a word")

    # VIERTE FASSUNG, Fund der Fremdfamilie (Codex r3999820860, 13.09.2026). Die dritte suchte von
    # der TIEFSTEN Ebene aufwaerts (4, 3, 2) und nahm damit bei neun Kennungen einen spaeteren
    # `### <K>, Nachtrag` statt der HAUPTSTELLE `## <K>`. Gemessen an der erzeugten Belegdatei:
    # `audit_artifacts/600/register_evidence/S35.md`, 3755 B und committet, trug AUSSCHLIESSLICH
    # den ersten Nachtrag; die Hauptstelle fehlte vollstaendig, der zweite Nachtrag ebenso.
    #
    # Der Selbsttest der Funktion mass "keine Ueberlappung", nie "richtiger Abschnitt" — deshalb
    # rutschte der Fehler durch zwei vorherige Haertungen hindurch. Eine Eigenschaft, die niemand
    # prueft, haelt nur zufaellig.
    #
    # GESUCHT WIRD JETZT VON DER FLACHSTEN EBENE ABWAERTS, weil die Hauptstelle die flachste ist.
    # AUSNAHME, und sie ist GEMESSEN statt vermutet: eine Ueberschrift, die eine SPANNE eroeffnet
    # (`## S102 bis S114`), gehoert mehreren Kennungen und darf nicht der Beleg EINER sein — dort
    # ist die tiefere Ebene die richtige, und das ist die dokumentierte Absicht der zweiten
    # Fassung. Ueber alle 132 Ueberschriften des Bestands gemessen: NEUN Kennungen haben mehrere
    # Ueberschriften, GENAU EINE davon eroeffnet eine Spanne.
    #
    # Die Spannenform ist eng gefasst, `bis`/`to` plus Kennung. Eine erste, weitere Fassung nahm
    # auch einen Gedankenstrich vor einer Kennung und hielt damit S21, S24, S49 und Z5
    # faelschlich fuer Sammelkoepfe — dort steht nach dem Strich nur der erste Satz.
    for ebene in (2, 3, 4):
        m = re.search(
            rf"^({'#' * ebene}) {re.escape(kennung)}(?![{_GRENZE_ZEICHEN}])",
            text, re.M)
        if not m:
            continue
        zeilenende = text.find("\n", m.end())
        rest = text[m.end():zeilenende if zeilenende != -1 else len(text)]
        if re.match(rf"^\s*(?:bis|to)\s+[A-Za-z0-9][{_KENNUNG_ZEICHEN}]*\b", rest):
            continue                      # Sammelkopf einer Spanne, die tiefere Ebene gilt
        ende = len(text)
        for n in _kopf_muster().finditer(text, m.end()):
            # A HEADING ENDS THIS EVIDENCE WHEN IT OPENS ANOTHER RECORD.
            #
            # Where the declared identifiers are known, that is exactly what is asked. Shape
            # alone is not enough: the shared alphabet also admits ordinary words, and a prose
            # heading would then cut the evidence short.
            if bekannte is not None and n.group(2) not in bekannte:
                continue
            if len(n.group(1)) <= ebene or n.group(2) != kennung:
                ende = n.start()
                break
        tiefer = re.search(rf"^#{{2,{ebene}}} ", text[m.end():], re.M)
        if tiefer:
            ende = min(ende, m.end() + tiefer.start())
        return (len(text[:m.start()].encode()), len(text[:ende].encode()), "ueberschrift")
    m = re.search(rf"^\|\s*{re.escape(kennung)}\s*\|", text, re.M)
    if m:
        ze = text.find("\n", m.start())
        ze = len(text) if ze == -1 else ze
        return (len(text[:m.start()].encode()), len(text[:ze].encode()), "tabelle_spalte1")
    return _zusage_als_fundstelle(text, kennung)


#: THE PROMISE ITSELF IS A FIND SITE — the third find form, 2026-09-20.
#:
#: Line 610 carries five identifiers that have NEITHER a heading NOR a table row in the source.
#: They stand in a sentence: "Register entry `<ID>`, target 6.2.0." Measured over both risk
#: sheets: five such sentences, each alone in its paragraph.
#:
#: That is exactly the place that MAKES the promise, and therefore the right find site: a reader
#: following the evidence lands on the sentence that promised the register entry. Inventing a
#: heading for it would be the other way round, bending the document to the tool instead of the
#: tool to what the document says.
#:
#: THE PARAGRAPH IS THE UNIT, and it is REFUSED when it carries more than one promise. The second
#: version of `schneide_beleg` learned that in 2026-09: evidence containing thirteen findings
#: proves none of them. Here the same rule stands BEFORE the first damage instead of after it.
_ZUSAGE = None


def _zusage_muster():
    global _ZUSAGE
    if _ZUSAGE is None:
        import re  # noqa: PLC0415
        # THE SIBLING OF THE CONTRACT PATTERN, swept in the same pass. It carried both an
        # alphabet and a length prefilter, so a promise for a short or unusually spelled
        # identifier was invisible to the producer exactly as it was to the guard. The
        # token is captured as it stands; which identifier a run is looking for is decided
        # by the caller, which compares the capture against the name it was given.
        _ZUSAGE = re.compile(r"Register entry[:\s]+`([^`\s]+)`")
    return _ZUSAGE


def _zusage_als_fundstelle(text: str, kennung: str):
    """The paragraph promising the register entry for THIS identifier. -> (from, to, form) | None."""
    muster = _zusage_muster()
    treffer = [m for m in muster.finditer(text) if m.group(1) == kennung]
    if len(treffer) != 1:
        return None                       # no promise, or several — neither is evidence
    m = treffer[0]
    a, e = _absatzgrenzen(text, m.start(), m.end())
    if len({x.group(1) for x in muster.finditer(text[a:e])}) != 1:
        return None                       # the paragraph promises something to several identifiers
    # A NEGATED SENTENCE IS NOT A PROMISE, and the first version read one as one. Measured by a
    # review lens: "there is no Register entry `X` for it" produced a record whose TITLE was the
    # sentence denying it. The window is small and the direction is safe: a refusal drops the
    # identifier into `identifiers_without_evidence`, where it is visible, instead of into a
    # record that says the opposite of the source.
    #
    # HONEST LIMIT, stated rather than papered over: this catches the negations the sheets
    # actually use. A sentence that denies the promise in some other wording still passes, and no
    # amount of further word lists would change that — deciding whether prose asserts or denies is
    # not a job for a pattern.
    if _verneint_muster().search(text[max(a, m.start() - 40):m.start()]):
        return None
    return (len(text[:a].encode()), len(text[:e].encode()), "prosa_zusage")


#: A paragraph boundary is a blank line, and a line carrying only whitespace IS blank.
#:
#: MEASURED 2026-09-20 by a review lens, twice. With CRLF line endings the literal `"\n\n"` never
#: occurs, so the search fell through to the file bounds and handed the WHOLE 371 KB source
#: document to one identifier as its evidence — accepted by `pruefe_v2`, whose range check only
#: asks whether the range is inside the file. And a separator line carrying spaces let two
#: paragraphs merge, so one finding's evidence swallowed its neighbour's sentence.
#:
#: Both are the same root: a boundary measured as a character sequence instead of as the property
#: "a line with nothing on it".
_ABSATZGRENZE = None


def _absatzgrenzen(text: str, von: int, bis: int) -> tuple[int, int]:
    """The paragraph around [von, bis) — start index and end index into `text`."""
    global _ABSATZGRENZE
    if _ABSATZGRENZE is None:
        import re  # noqa: PLC0415
        _ABSATZGRENZE = re.compile(r"\r?\n[ \t]*\r?\n")
    a = 0
    for g in _ABSATZGRENZE.finditer(text, 0, von):
        a = g.end()
    g = _ABSATZGRENZE.search(text, bis)
    return a, (g.start() if g else len(text))


#: Negation directly before a promise. Deliberately short and deliberately incomplete.
_VERNEINT = None


def _verneint_muster():
    global _VERNEINT
    if _VERNEINT is None:
        import re  # noqa: PLC0415
        _VERNEINT = re.compile(r"\b(?:no|not|never|without|neither|nor)\b[^.]{0,40}\Z", re.I)
    return _VERNEINT


#: The state also stands in the SECTION heading, and only in its house form.
#:
#: MEASURED 2026-09-20 over RESTRISIKO_610.md: four of the five promises sit under a heading
#: "## Open — …", the fifth does not. Narrowed to exactly that form: `Open` as the first word
#: after the hashes. The sheets also carry sections "## Named state, not a backlog item — …", and
#: those must NOT be read as open; they say the opposite, that no work item is open. Searching for
#: the word anywhere in the heading would turn "not a backlog item" into a backlog item.
_ABSCHNITT_OFFEN = r"^#{2,4}\s+Open\b"


def _status_aus_abschnitt(text: str, byte_von: int) -> str | None:
    """`open` when the nearest section above the find site carries the house form `## Open`."""
    import re  # noqa: PLC0415
    muster = re.compile(_ABSCHNITT_OFFEN)
    vor = text.encode()[:byte_von].decode("utf-8", errors="ignore")
    # THE ENCLOSING SECTION, not the next line that starts with a hash. Measured by a lens: with
    # a `###` sub heading between the find site and its `## Open` section this returned None, and
    # a real open finding fell silently to NOT MEASURED, and with it out of `known_issues.md`. It
    # does not happen today because both sheets carry level two only; one sub heading in a later
    # version would have been enough.
    ebene = None
    for zeile in reversed(vor.splitlines()):
        if not zeile.startswith("#"):
            continue
        tiefe = len(zeile) - len(zeile.lstrip("#"))
        if ebene is not None and tiefe >= ebene:
            continue                      # eine Unterueberschrift derselben Sektion
        ebene = tiefe
        if muster.match(zeile):
            return "open"
        if tiefe <= 2:
            return None                   # die umschliessende Sektion sagt nichts
    return None


#: Die Fassung, ueber die dieses Register spricht. Sie MUSS der ausliefernden Identitaet
#: entsprechen — `findings_register._version_binding_error` weist alles andere fail-closed ab, und
#: genau daran fiel C12.2 am 2026-09-06: ein gueltig signiertes Register auf `3.6.1` entschied ueber
#: 6.0.0. Wer diese Zahl aendert, aendert auch FINDINGS; ein Register mit neuer Version und alten
#: Funden waere dieselbe Luege eine Ebene tiefer.
VERSION = "7.0.1"

#: The version the SELECTED v2 line speaks about. The default is the one of the v1 register; line
#: 610 sets it to its own cut. The v1 path (emit/assemble) stays bound to `VERSION`.
V2_FASSUNG = VERSION

#: The language of the sources the selected line QUOTES from. Defaults to the 600 line.
_SPRACHE_DER_RISIKOBLAETTER = "de"
_SPRACHE_DER_QUELLE = "de"

#: THE LANGUAGE IS A PROPERTY OF THE FILE, not of the line that happens to read it.
#:
#: A lens measured the first defect here: the 610 carrier declared its quoted titles German
#: because the block was copied from the 600 line. Setting one language per LINE repaired that
#: and left the next instance standing — line 610 quotes titles from BOTH sheets, and they are
#: not in the same language. A statement about "the source" is only checkable when it names each
#: source it is about.
SPRACHE_JE_BLATT = {"RESTRISIKO_600.md": "de", "RESTRISIKO_610.md": "en"}

#: THE RULE IS PER FIND FORM, because the derivation is — and the first version said otherwise.
#:
#: A review round on 2026-09-20 found that the binding for a title accepted any SUBSTRING of the
#: flattened source, so a title could detach from its evidence while the provenance guard reported
#: success. Verifying that finding turned up the deeper one: `_titel` carries THREE branches and
#: the single declared rule described ONE of them. Measured over both carriers, 145 of 150 titles
#: come from a heading or a table cell and are cut HARD at 200 characters, with no word boundary
#: and no ellipsis; only the five prose promises are cut the way the rule claimed for all of them.
#: The declaration was not merely incomplete, it was wrong for 145 of 150 values.
#:
#: The contract that was supposed to catch this asked whether the declared sentence CONTAINS the
#: words "wrap" and "cut" — a keyword check, which is the same defect class one level up: a claim
#: about a derivation checked by a proxy instead of by performing the derivation. The binding now
#: RE-DERIVES each title from the bytes of its own evidence and demands exact equality.
#: The column names that carry a title, by NAME rather than by position.
_TITELSPALTEN_NAMEN = ("Finding", "In one line", "What it is", "Title")

NORMALISIERUNG_JE_FUNDART = {
    "ueberschrift": {
        "sourceUnit": "the first line of the evidence",
        "flattenWhitespace": False,
        "takeFirstSentence": False,
        "strip": ["headingMarks", "identifier", "oneLeadingPunctuation"],
        "keep": "prefix", "maxLength": 200, "cut": "hard", "ellipsis": False,
    },
    "tabelle_spalte1": {
        "sourceUnit": "the title column of the table row",
        "flattenWhitespace": False,
        "takeFirstSentence": False,
        "columnNames": list(_TITELSPALTEN_NAMEN),
        "columnFallbackIndex": 1,
        "keep": "prefix", "maxLength": 200, "cut": "hard", "ellipsis": False,
    },
    "prosa_zusage": {
        "sourceUnit": "the paragraph",
        "flattenWhitespace": True,
        "takeFirstSentence": True,
        "keep": "prefix", "maxLength": 200, "cut": "wordBoundary", "ellipsis": True,
    },
}


#: THE DOMAIN OF EVERY DECLARED FIELD, so an unknown VALUE is refused exactly like an unknown FORM.
#:
#: Round nine measured what the round-seven repair left standing. That repair made an unknown find
#: FORM a typed refusal and made `_titel` execute all seven declared FIELDS — and then trusted every
#: field's VALUE. Measured on this head: setting `ellipsis` to the string `"mystery"` leaves every
#: derived title byte-identical and the contract reports nothing, because `regel.get("ellipsis")` asks
#: whether the value is truthy and never whether it is the value the rule admits. The same surface
#: carries `flattenWhitespace` and `takeFirstSentence`; `keep` and `cut` are worse still, because an
#: unknown value there does not do nothing, it silently selects the OTHER branch — `keep="mystery"`
#: cut a 250 character title to its LAST 200 characters while the carrier published `keep: prefix`.
#:
#: THE CLASS, named rather than the instance: a declaration is only a rule when every one of its
#: values is checked against the set the producer can actually execute. Truthiness is not a domain.
#:
#: CHECKED BEFORE ANY TITLE IS DERIVED, not while deriving one. `_kuerzen` returns early for a title
#: shorter than `maxLength`, so a bad `keep`, `cut` or `ellipsis` in a corpus of short titles is
#: reachable by no title at all — the declaration would ship unexecuted and unchecked. The rules are
#: therefore judged as DECLARATIONS, once, and a form that no record uses is judged too: a carrier
#: that publishes a rule for a form it never applied publishes a rule for nothing.
_REGEL_DOMAENEN = {
    "sourceUnit": ("the first line of the evidence", "the title column of the table row",
                   "the paragraph"),
    "keep": ("prefix", "suffix"),
    "cut": ("hard", "wordBoundary"),
}
#: Fields that are a TRUTH VALUE and nothing else — `isinstance(x, bool)`, never `if x`.
_REGEL_WAHRHEITSWERTE = ("ellipsis", "flattenWhitespace", "takeFirstSentence")
#: The strip steps `_titel` can apply. It refuses an unknown one when it REACHES it; this list
#: refuses it when it is DECLARED, which is earlier and does not depend on the corpus.
_STRIP_SCHRITTE = ("headingMarks", "identifier", "oneLeadingPunctuation")
#: Fields that belong to the table form only.
_SPALTEN_FELDER = ("columnNames", "columnFallbackIndex")


def _pruefe_regel(fundart: str, regel: dict) -> None:
    """One declared title rule against its domain. Raises SystemExit naming the field and the value.

    A FIELD NOBODY EXECUTES IS REFUSED TOO, and that is the other half of the round-seven finding.
    There the declaration carried seven fields and the producer executed three, so the carrier
    shipped a rule it did not follow. The reverse — a field the declaration carries and nothing
    here reads — has the same shape: it reads like a promise and changes nothing. Both directions
    are closed by naming the admissible set and refusing everything outside it.
    """
    if not isinstance(regel, dict):
        raise SystemExit(
            f"build refused: the title rule of the find form {fundart!r} is {type(regel).__name__}, "
            f"not a mapping of declared fields")
    erlaubt = set(_REGEL_DOMAENEN) | set(_REGEL_WAHRHEITSWERTE) | {"maxLength", "strip"} \
        | set(_SPALTEN_FELDER)
    unbekannt = sorted(set(regel) - erlaubt)
    if unbekannt:
        raise SystemExit(
            f"build refused: the title rule of {fundart!r} declares {unbekannt}, and nothing in "
            f"this producer reads those fields. A declared field that no step executes reads like "
            f"a promise and changes nothing")
    for feld, werte in _REGEL_DOMAENEN.items():
        if feld not in regel:
            raise SystemExit(
                f"build refused: the title rule of {fundart!r} declares no {feld!r}; the producer "
                f"branches on it, so its absence picks a branch nobody declared")
        if regel[feld] not in werte:
            raise SystemExit(
                f"build refused: the title rule of {fundart!r} declares {feld}={regel[feld]!r}, "
                f"which is not one of {list(werte)}. An unknown value here does not do nothing — "
                f"it selects the other branch silently")
    for feld in _REGEL_WAHRHEITSWERTE:
        if feld not in regel:
            raise SystemExit(
                f"build refused: the title rule of {fundart!r} declares no {feld!r}; the producer "
                f"reads it, and a missing truth value reads as false without saying so")
        if not isinstance(regel[feld], bool):
            raise SystemExit(
                f"build refused: the title rule of {fundart!r} declares {feld}={regel[feld]!r}, "
                f"which is {type(regel[feld]).__name__} and not a truth value. The producer asks "
                f"whether it is truthy, so every non-empty value would act as true")
    grenze = regel.get("maxLength")
    if isinstance(grenze, bool) or not isinstance(grenze, int) or grenze <= 0:
        raise SystemExit(
            f"build refused: the title rule of {fundart!r} declares maxLength={grenze!r}; a bound "
            f"that is not a positive whole number cannot cut anything")
    schritte = regel.get("strip") or []
    if not isinstance(schritte, list) or any(x not in _STRIP_SCHRITTE for x in schritte):
        raise SystemExit(
            f"build refused: the title rule of {fundart!r} declares strip={schritte!r}; the steps "
            f"this producer can apply are {list(_STRIP_SCHRITTE)}")
    if regel["sourceUnit"] == "the title column of the table row":
        namen = regel.get("columnNames")
        if not isinstance(namen, list) or not namen or not all(
                isinstance(x, str) and x for x in namen):
            raise SystemExit(
                f"build refused: the title rule of {fundart!r} cuts a table column but declares "
                f"columnNames={namen!r}; without names the column is chosen by position, and a "
                f"column read by position is eventually the wrong column")
        i = regel.get("columnFallbackIndex")
        if isinstance(i, bool) or not isinstance(i, int) or i < 0:
            raise SystemExit(
                f"build refused: the title rule of {fundart!r} declares "
                f"columnFallbackIndex={i!r}, which is not a column number")
    else:
        vorhanden = [f for f in _SPALTEN_FELDER if f in regel]
        if vorhanden:
            raise SystemExit(
                f"build refused: the title rule of {fundart!r} cuts {regel['sourceUnit']!r} and "
                f"still declares {vorhanden}; a field that this source unit never reads is a "
                f"statement about a step that does not run")


def pruefe_titelregeln(regeln: dict | None = None) -> None:
    """EVERY declared rule, including the ones no record used. See `_pruefe_regel` for why."""
    for fundart, regel in (regeln if regeln is not None else NORMALISIERUNG_JE_FUNDART).items():
        _pruefe_regel(fundart, regel)


def regel_als_satz(regel: dict) -> str:
    """The human sentence RENDERED from the rule, so the two cannot drift apart.

    A review round on 2026-09-20 measured the drift before it could happen: with the declared
    sentence changed to say the LAST 200 characters are kept, all 24 cases of the contract stayed
    green, because the contract carried its own hard-wired copy of the rule and never read the
    declaration. A sentence beside a rule is a second source of truth; rendered from it, it is a
    view of the first.
    """
    teile = [regel["sourceUnit"]]
    if regel.get("columnNames"):
        teile.append("chosen by column name (" + ", ".join(regel["columnNames"])
                     + f"), falling back to column {regel['columnFallbackIndex'] + 1}")
    if regel.get("strip"):
        namen = {"headingMarks": "the heading marks", "identifier": "the identifier",
                 "oneLeadingPunctuation": "one leading dash, colon or comma"}
        teile.append("with " + ", ".join(namen[x] for x in regel["strip"]) + " removed")
    if regel.get("flattenWhitespace"):
        teile.append("flattened to single spaces")
    if regel.get("takeFirstSentence"):
        teile.append("reduced to its first sentence")
    schnitt = ("cut at a word boundary and marked with a trailing ellipsis"
               if regel["cut"] == "wordBoundary" and regel["ellipsis"]
               else "cut hard, with no word boundary and no ellipsis")
    # THE DIRECTION IS NAMED, because the review round changed exactly that word. A
    # sentence saying the LAST characters are kept, beside a rule that keeps the first,
    # is a false sentence that no length or cut check would have noticed.
    richtung = "first" if regel["keep"] == "prefix" else "last"
    teile.append(f"of which the {richtung} {regel['maxLength']} characters are kept, "
                 f"{schnitt} beyond that")
    return "; ".join(teile[:-1]) + " " + teile[-1]

#: The sentence that stands with every quoted source, pointing at the rules rather than restating
#: one of them. A group names a SOURCE, and one source can be cut by several find forms.
NORMALISIERUNG_DER_TITEL = (
    "a title is DERIVED from the bytes of its own evidence by the rule of its find form; the find "
    "form of a record stands in `evidence[].fundart` and the rules stand per form under "
    "`language_scope.title_derivation`. Applying the rule of that form to the evidence bytes "
    "reproduces the title exactly — it is a derivation, not a verbatim line of the source.")

#: THE HONEST STATE OF THE 6.2.0 FINDINGS. Two sources, named per entry, nothing from memory:
#:
#:   * `N1`..`N21`, carried over from the 6.0.0 register, which derived them from the table rows of
#:     `RESTRISIKO_600.md`. `tests/test_register_population_gegen_restrisiko.py` compares the two
#:     populations rather than deriving one from the other. One of them changed state with the 6.1.0
#:     cut: `N16` is closed for the tree and its note says what still ships the old form.
#:   * the five class entries the risk sheets PROMISE in prose (`Register entry <id>`), four in
#:     `RESTRISIKO_610.md` and one in `RESTRISIKO_600.md`, cut out there and carried by the line
#:     610 object class file. Owner word of 2026-09-20 for the 6.1.0 register: the carried 6.0.0
#:     findings plus those five, nothing from the 6.2.0 scope.
#:     `tests/test_register_610_carries_what_the_sheets_promise.py` binds both directions.
#:
#: FOR 6.2.0 THE POPULATION IS UNCHANGED AND THREE STATES MOVE. `RESTRISIKO_620.md` promises no
#: new `Register entry <id>`, so no entry is added, and its section "Closed in 6.2.0 — the open
#: items of the 6.1.0 record" names three of the five above as closed, each with the tree it was
#: measured on. Those three are closed here, and their notes quote that measurement rather than a
#: new one; the other two stay open and their notes no longer name 6.2.0 as their target. Which
#: entries this register carries is the owner's call at signing, as it was for 6.1.0.
#:
#: SEVERITY FOLLOWS IMPACT, not wish. The gate reads {P0, P1} as release-deciding; rating a finding
#: lower so that the gate turns green would be exactly the false PASS this register is built
#: against. For the carried entries the "Wirkung" column of the 600 risk sheet is decisive, word for
#: word. The five promised entries have no severity column in their source, so each note states in
#: its own words that the producer assigned the severity from the sheet's stated reach and that no
#: tool measured it; the owner's signature over the register is what endorses that assignment.
FINDINGS = [
    {"id": "N1", "severity": "P3", "status": "closed",
     "note": "flip oracle of the A5 corpus test read one field; fixed to require ok (bc95dd6). The "
             "wider class — narrow-scope comparison oracles — is not swept repo-wide"},
    {"id": "N2", "severity": "P3", "status": "closed",
     "note": "corpus input key serialised the whole params; fixed to the keys the runner reads, "
             "meta test both ways (bc95dd6)"},
    {"id": "N3", "severity": "P2", "status": "closed",
     "note": "the Receipt: line of a published disclosure block is the file hash, not "
             "receipt_digest(); documented in 6.0.0 rather than changed, because two published "
             "receipts carry it. Can mislead a reader who copies the line into priorDigest"},
    {"id": "N4", "severity": "P3", "status": "closed",
     "note": "POLICY_NOT_EVALUATED and AGENT_REVIEW_LEGACY_V01 moved from reason_codes to "
             "advisory_codes; no released build carried either code before 6.0.0"},
    {"id": "N5", "severity": "P2", "status": "closed",
     "note": "agent-review/v0.2 emits only selfDeclared assurance; a witness outside the agent "
             "workspace is not provided — documented honest limit"},
    {"id": "N6", "severity": "P3", "status": "closed",
     "note": "the time block of a policy file is evaluated only when present; the shipped standard "
             "policy carries none (time_policy_decision: null)"},
    {"id": "N7", "severity": "P3", "status": "closed",
     "note": "the skipped set of the PR-185 full run was not enumerated; the freeze audit run "
             "(pytest -rs) enumerates it and the receipt README lists it"},
    {"id": "N8", "severity": "P3", "status": "closed",
     "note": "C12.1 reports not-applicable on a pull request and absent on main until the signed "
             "6.0.0 receipt exists — the gate at work, not a defect"},
    {"id": "N9", "severity": "P3", "status": "closed",
     "note": "the relative CHANGELOG.md link in the new README section was dead in the sdist; "
             "fixed to an absolute URL (72c21e7)"},
    {"id": "N10", "severity": "P3", "status": "closed",
     "note": "CAP-1 coverage (feat/cap1-abdeckung, target 6.1.0) is not part of 6.0.0 by decision; "
             "the branch is not in the frozen tree"},
    {"id": "N11", "severity": "P2", "status": "closed",
     "note": "the canonical full mutation run was started on 658ed063 before this file existed; "
             "the byte-identity of src/, tests/ and scripts/ against the frozen head is measured "
             "and recorded, or the run is repeated"},
    {"id": "N12", "severity": "P2", "status": "closed",
     "note": "the learned-class ledger replay cannot finish inside the 240 s default window its "
             "runner carries (182 nodes measured 479 s); measured to completion under a wide "
             "window it reports pass. A property of the release-side replay runner, not of shipped "
             "code"},
    {"id": "N13", "severity": "P2", "status": "closed",
     "note": "the replay set contains at least one node whose result depends on runtime state "
             "OUTSIDE the tree under test (tests/test_warte_riegel.py in the 2bedone repository); "
             "recorded because it can decide this package's gate verdict"},
    # ── DIE ZWEI, DIE OFFEN BLEIBEN, und sie stehen als offen da, weil sie es sind ─────────────
    {"id": "N14", "severity": "P2", "status": "open",
     "note": "CLASS: a signing path in the shipped tree. sign_readiness_artifact.py is CLOSED (no "
             "code path loads a private key, measured by AST); pre_tag_receipt.py is DEFUSED, not "
             "closed — excluded from the sdist file by file and refusing to run inline without "
             "PB_INLINE_SIGNING=1, never on an automated build host. The CLASS — a build host that "
             "can reach a private key at all — is carried to 6.1 with the separate signing "
             "principal, so this entry stays OPEN until then. Owner decision 2026-09-06, card "
             "OA-8b1a31cc4f"},
    {"id": "N15", "severity": "P2", "status": "open",
     "note": "the wheel of 6.0.0 is bit-reproducible in both directions and also built from the "
             "shipped sdist; the sdist is not. Cause measured to the byte: the sdist path of "
             "setuptools 84.0.0 does not honour SOURCE_DATE_EPOCH, so each archive carries a pax "
             "header with the wall clock. The CONTENT of both builds is identical. Owner decision "
             "2026-09-06: 6.0.0 ships with this sdist and the non-reproducibility is named rather "
             "than played down; the build-backend change is a 6.1 item"},
    # ── DIE DREI FUNDE DES ADVERSARIAL DEEP GATE, LAUF 5 (2026-09-06) ──────────────────────────
    #
    # SCHWEREGRAD IST HIER NICHT GEWAEHLT, SONDERN UEBERNOMMEN. Alle drei tragen P2, weil die
    # dreikoepfige Jury des Laufs sie so bewertet hat — nicht, weil P2 das Tor gruen laesst. Der
    # Unterschied ist wichtig genug, ihn hinzuschreiben: der Kommentar oben warnt genau davor,
    # einen Fund herunterzustufen, damit C12.2 durchgeht, und wer diese Zeilen liest, soll die
    # Herkunft der Zahl pruefen koennen statt sie glauben zu muessen. Verdikt des Laufs:
    # FIX_FIRST. Fuer 6.0.0 wird KEIN WITHSTANDS_DEEPGATE behauptet.
    #
    # N17 and N18 stay OPEN: owner decision OA-b4489d0204 of 2026-09-06, below the holding
    # threshold for 6.0.0, closed in a collective release. N16 is CLOSED for the 6.1.0 tree since
    # 1fa05c2 (2026-09-20); what still ships the old form is in its note, not hidden by the state.
    {"id": "N16", "severity": "P2", "status": "closed",
     "note": "deep gate run 5, L6-02: action/action.yml interpolated ${{ inputs.version }} and "
             "${{ inputs.extras }} directly into a run: shell body while inputs.command travelled "
             "through env:, a class fix applied to one of three inputs of one file. FIXED IN THIS "
             "TREE: since 1fa05c2 (2026-09-20) all three inputs travel through env: with a "
             "whole-value shape check, and tests/test_action_input_injection.py holds the rule "
             "with a planted injection that has to be caught. WHAT SHIPS TODAY IS OLDER: the "
             "published Action tag v6.0.0 still splices both inputs into the script text, so "
             "anyone pinning b7n0de/proofbundle@v6.0.0 runs the unfixed form until a new Action "
             "tag exists, which is an outward act behind the 6.1.0 tag with its own go-ahead. "
             "Closed as a defect of this tree; RESTRISIKO_610.md names the published-tag state "
             "under 'N16 is fixed on main and open in the published Action tag'"},
    {"id": "N17", "severity": "P2", "status": "open",
     "note": "deep gate run 5, L5-G8-01: scripts/rust_parity_gate.py:124 swallows an unparseable "
             "or unreadable source file (except (SyntaxError, OSError): continue), and "
             "registry_integrity_ok derives its verdict as ok = not (untracked or orphaned or "
             "stale) — an assertion from ABSENT complaint over the resulting population. The "
             "consumers c8_1_registry_integrity and c8_3_pending_documented are RELEASE-DECIDING "
             "(measured: neither is in _INFORMATIVE_CHECKS, audit_candidate_matrix.py:84). "
             "MEASURED LIMIT on this candidate: the population is COMPLETE — 68 of 68 .py under "
             "src/ parse and are readable — so no verdict of this release rests on a narrowed "
             "set; the finding is the CAPABILITY of a false pass, not its occurrence. The same "
             "class is already closed in the neighbour (type_confusion_gate.py:487-499, which "
             "names rust_parity_gate.py:124 verbatim as the defect site), and the docstring of "
             "the defective function itself lists FOUR narrowings of this class lifted on "
             "2026-08-26; this branch survived that sweep and carries no test (no occurrence of "
             "SyntaxError or OSError in tests/test_rust_parity_gate.py). Owner decision "
             "OA-b4489d0204: below the hold threshold for 6.0.0, closed in the collection release "
             "following the pattern the neighbour already carries, with a catch-proof"},
    {"id": "N18", "severity": "P2", "status": "open",
     "note": "deep gate run 5, L6-01: pip install <sdist> && pytest WITHOUT the [test] extras is "
             "RED, not skipped, while the shipped pyproject.toml promises a bare [eval] install "
             "'degrades to clean skips'. Measured: 1 failed, 3075 passed, 482 skipped; the red "
             "node is tests/test_ausfuehrung_aus_quelltext_l5_g7_04.py::"
             "test_gate_meta_koexistenz_im_selben_job_reicht_nicht_mehr, which reaches PyYAML "
             "INDIRECTLY through scripts/audit_candidate_matrix.py:1395 and therefore does not "
             "carry the module's own @_braucht_yaml guard — the guard sits where the import is "
             "VISIBLE, not where the dependency IS. Introduced by this candidate's own commit "
             "1311498. Additionally measured: the CI step whose own comment claims to pin exactly "
             "this property (published-artifact-gate.yml:83-84, 'Stops the invariant from "
             "drifting false again') installs [test] into the same venv at line 86 before the "
             "suite starts at line 92 — the bare path is exercised NOWHERE; and the guard built "
             "for the earlier instance of this class (L6-F1-SDIST-PYYAML, 2026-08-25) is scaled "
             "to a single file (tests/test_sdist_selftest_optional_deps.py:35), while the "
             "regression landed in its sibling. Owner decision OA-b4489d0204, Auflage 4: own "
             "register entry and named in the release note; in the collection release the promise "
             "is either honoured or reworded in pyproject.toml"},
    # ── DIE MESSGRENZEN DER STUFE-6-EVIDENZ, Owner-Auflage vom 2026-09-06 ──────────────────────
    {"id": "N19", "severity": "P3", "status": "open",
     "note": "the mutation gate collects its test population with unittest discover and therefore "
             "measures a SUBSET: measured on this candidate, unittest discover runs 2537 tests "
             "while pytest collects 3702, and 59 of 252 test files carry only pytest functions and "
             "are invisible to that collector. Every stage-6 statement of this release is bounded "
             "by that subset: SURVIVED means 'no unittest-visible test catches this'. Of the 100 "
             "operators, 91 were killed, 7 survived only because the gate cannot see the test that "
             "kills them (each proven by running pytest against the MEASURED covering file), 1 is "
             "not measurable (N20), 1 is a documented equivalent expected to survive — and ZERO "
             "are real gaps. Sibling scope figures of this release: the learned-class ledger "
             "replay ran 94 of 182 classes (the other 88 carry no evidence in either direction), "
             "the Python/Rust parity gate saw 68 of 68 source files. Closing action after the tag: "
             "move the gate to a collector that sees every test, with a catch-proof"},
    {"id": "N20", "severity": "P3", "status": "open",
     "note": "one mutation operator is NOT MEASURABLE rather than killed or survived: 'budget: "
             "data_digests-Schranke praktisch entfernt' removes the very resource ceiling under "
             "test, and the mutated run reached 116519388 kB RSS (111 GiB, 88.3 % of memory, 1 GiB "
             "free) before it was stopped deliberately rather than left to the OOM killer, whose "
             "choice of victim would not have been the same process. An earlier attempt ended at "
             "signal 9. Neither outcome is a test verdict — what stopped the run was the kernel, "
             "not an assertion — so it is counted in neither sort. This is evidence that the "
             "ceiling the operator removes does its job, not a defect of the candidate"},
    # N21 FEHLTE HIER BIS 2026-09-08, und die Luecke war strukturell unsichtbar: C12.2 zaehlt
    # OFFENE P0/P1 im signierten Register, und eine FEHLENDE Zeile kann dort nicht offen sein. Das
    # Restrisiko-Register fuehrte N1..N21, dieses hier N1..N20, und audit_artifacts/600/README.md
    # zaehlte ausdruecklich „R1-R7 and N1-N21" — drei Dokumente, zwei Zahlen, kein Vergleich. Der
    # Riegel dagegen ist jetzt tests/test_register_population_gegen_restrisiko.py: er VERGLEICHT
    # die beiden Populationen, statt die eine aus der anderen abzuleiten. Owner-GO 08.09.2026.
    {"id": "N21", "severity": "P3", "status": "open",
     "note": "the release-deciding check C12.2 flips PASS to FAIL on 2027-09-07 BY DESIGN, and this "
             "line exists so that a gate which turns red on a calendar date is written down BEFORE "
             "it does, not explained afterwards. The closing-round fix makes an expired anchor key "
             "authorise nothing NOW, and the sole key carries not_after=2027-09-06; an empty "
             "authorised set is FAIL, not DATA_BLOCKED (only an unreadable anchor is the latter). "
             "From that day the audit matrix goes red until the key is rotated. Intended behaviour "
             "of a validity window, not a defect of the candidate. Closing action: rotate the key "
             "before 2027-09-06, or accept the red"},
    # ── THE FIVE ENTRIES THE RISK SHEETS PROMISE (cut of 2026-09-19, register of 2026-09-21) ────
    #
    # Each of these identifiers stands in a shipped risk sheet as `Register entry <id>`, and until
    # this list carried them the promise had a carrier only in the unsigned v2 line 610. The
    # sources have no severity column, so the severity here is ASSIGNED by the producer from the
    # reach the sheet states, and every note says so; a reader who wants the measured part reads
    # the sheet, which each note names. None of them is P0 or P1: the sheet itself states for each
    # why it does not hold the tag, and the owner's cut decision of 2026-09-20 ships 6.1.0 with
    # them open, target 6.2.0. For 6.2.0 three of them are closed, each on the measurement
    # `RESTRISIKO_620.md` records under "Closed in 6.2.0"; the severity stays as assigned.
    {"id": "COMMIT-PATTERN-DOMAIN-NOT-AT-VERIFY-BOUNDARY-01", "severity": "P2", "status": "closed",
     "note": "promised in RESTRISIKO_610.md, section 'Open — the two commitment patterns at the "
             "verify boundary': schemas/eval_claim_v0_1.schema.json documents ^sha256:[0-9a-f]{64}$ "
             "for model_id_commit and dataset_id_commit, and decode_eval_claim did not enforce "
             "it, so a signed claim carrying an arbitrary string in either field decoded. CLOSED "
             "IN 6.2.0 by pull request 300. RESTRISIKO_620.md, section 'Closed in 6.2.0', records "
             "the measurement: emit_eval_receipt with model_id_commit='sha256:x' signs on main "
             "31816e08 and 86671552 and is refused with EvalClaimError at the heads of the fix, "
             "493c2f86 and 657cc67c, measured on 2026-09-27 and 2026-09-28 before the freeze; the "
             "closing round repeats it on the frozen tree. Severity P2 as assigned by the producer "
             "for 6.1.0 from the sheet's stated reach, unchanged, not measured by a tool"},
    {"id": "SMALL-ORDER-KEY-AT-CARRIER-SIGNATURE-01", "severity": "P2", "status": "closed",
     "note": "promised in RESTRISIKO_610.md, section 'Open — two findings this cut made and "
             "deliberately did not close': _signatur_lage in scripts/gen_findings_register.py "
             "delegated verification to cryptography, and the project's Ed25519 profile accepts "
             "small-order components, so a small-order key with a matching signature verified and "
             "the generated views would have shown such a carrier to a reviewer as signed. CLOSED "
             "IN 6.2.0 by pull request 293: the register exit has the state KEY_REFUSED, which "
             "pruefe_v2 counts as an error. RESTRISIKO_620.md, section 'Closed in 6.2.0', records "
             "the measurement over 16 bodies: on main 31816e08 the identity point with R = "
             "identity, S = 0 came back VERIFIZIERT 16 of 16 times and 32 zero bytes as key "
             "with 64 as signature 2 of 16 times; at the head of the fix, 06f84b88, on main "
             "86671552 and "
             "at 657cc67c both are KEY_REFUSED 16 of 16 times, measured on 2026-09-27 and "
             "2026-09-28 before the freeze. The AGT signer, the register view and the "
             "--expect-issuer pin were not measured again there; the closing round measures them "
             "on the frozen tree. Severity P2 as assigned by the producer for 6.1.0 from the "
             "sheet's stated reach, unchanged, not measured by a tool"},
    {"id": "SHIPPED-TOOL-VERDICT-NOT-RE-RUN-01", "severity": "P3", "status": "open",
     "note": "promised in RESTRISIKO_610.md, same section as the previous entry: pyproject.toml "
             "states that eight mypy versions and six ruff versions exit 0 over this tree, and "
             "tests/test_shipped_comment_numbers.py binds the number of FILES each claim ranges "
             "over without re-running the tools, because that means eight interpreter-bound "
             "toolchains and minutes per run. Bound is the size of the set, unbound is the verdict "
             "over it, and the case's docstring states the split rather than blurring it. Severity "
             "P3 assigned by the producer from the sheet's stated reach — a shipped comment could "
             "overstate a tool verdict, no verifier path depends on it — not measured by a tool. "
             "Not closed in 6.2.0: f544df74 raised the mypy file count in pyproject.toml to 72, "
             "re-ran mypy 2.3.0 over the 72 files and not the other seven versions, and names this "
             "entry as the boundary it leaves in place. RESTRISIKO_620.md does not carry the "
             "entry; docs/release_scope/6.3.0.md carries it as line R-B3, which is where its "
             "target moved"},
    {"id": "DREI-VERBRAUCHER-COERCEN-PASSED-DOKUMENTIERT-IST-EINER-01", "severity": "P2",
     "status": "closed",
     "note": "promised in RESTRISIKO_610.md, section 'Open — three public exporters coerce the "
             "verdict field, and A-15 fixes the boundary, not them': to_test_result_statement, "
             "to_eval_result_predicate and svr_properties in src/proofbundle/intoto.py coerced "
             "claim['passed'] with bool() or truthiness, so a correctly signed claim whose passed "
             "field is the string 'false' gave 'PASSED', passed: true and the threshold-met "
             "property when those functions were called directly by a library caller. "
             "RESTRISIKO_610_NACHTRAG_20260924.md counts five sites rather than three "
             "(to_intoto_statement at intoto.py:99, and :251 as a read of its own) and records "
             "all five and the A-15 boundary routed through one predicate, _membership.is_bool. "
             "CLOSED IN 6.2.0, before the cut and not with a branch of it. RESTRISIKO_620.md, "
             "section "
             "'Closed in 6.2.0', records the measurement: passed='false' is refused with "
             "BundleFormatError (passed must be a boolean) at all three on main 31816e08, measured "
             "on 2026-09-27, and the same on main 86671552 and at 657cc67c on 2026-09-28, where "
             "the control passed=False gives FAILED; the closing round repeats it on the frozen "
             "tree. "
             "Severity P2 as assigned by the producer for 6.1.0 from the sheet's stated reach, "
             "unchanged, not measured by a tool"},
    {"id": "ZAHL-IM-TEXT-STATT-PLATZHALTER-VERALTET-STILL-01", "severity": "P3", "status": "open",
     "note": "promised in RESTRISIKO_600.md, paragraph 'A number in this section that a later "
             "commit makes stale' of the receipt-binding section: a head written into prose is "
             "stale the moment the commit carrying it exists, so the sheet states such figures as "
             "a measurement with date and object rather than as a claim about the current head. "
             "The class recurs: audit_artifacts/600/README.md caught itself twice (49 against 53 "
             "scanned docs, 20 against 21 register entries), and "
             "tests/test_die_zahlen_neben_dem_register_werden_nachgerechnet.py now recomputes the "
             "register figures beside the register instead of trusting them. Open, because a "
             "guard exists for two numbers and the class lives in every number written into "
             "prose. Severity P3 assigned by the producer from the sheet's stated reach — a stale "
             "number misleads a reader, it decides nothing — not measured by a tool. Its state is "
             "'open' by the producer's reading of the paragraph, which names no state of its own"},
    {"id": "CODEX-630-K1", "severity": "P1", "status": "closed", "note": "found by the Codex defect search on the 6.3.0 candidate 98b168b9 on 2026-10-12 (CODEX-DEFEKTSUCHE-630-KANDIDAT-01), which rated it P1 under the contract of that search: the eval-result v0.2 verifier accepted evidence whose sha3_224, sha512_224 or sha512_256 digest did not match the supplied content, because the shape table knew those algorithms and the content check did not. CLOSED before the tag by pull request 346"},
    {"id": "CODEX-630-K2", "severity": "P1", "status": "closed", "note": "found by the Codex defect search on the 6.3.0 candidate 98b168b9 on 2026-10-12 (CODEX-DEFEKTSUCHE-630-KANDIDAT-01), which rated it P1 under the contract of that search: the pytest plugin rounded the pass rate to six decimals before the threshold comparison, so two of three tests passed a threshold of 0.666667 and the signed claim said passed. CLOSED before the tag by pull request 347"},
    {"id": "CODEX-630-K3", "severity": "P2", "status": "closed", "note": "found by the Codex defect search on the 6.3.0 candidate 98b168b9 on 2026-10-12 (CODEX-DEFEKTSUCHE-630-KANDIDAT-01), which rated it P1 under the contract of that search: tools/pilot/github_write_profile.py reads payload again through an overridable __getitem__ after verification, so a dict subtype can make a refused outcome read as accepted; the outer envelope of tools/merkle_accumulator/accumulator.py has the same class. It lies outside the installed package, and the owner's triage of 2026-10-12 moves it to 6.3.1; severity P2 by that triage, not measured by a tool. CLOSED in 6.3.1 by pull request 393, measured with tests/test_one_reading_of_the_checked_objects.py, which fails 4 cases at v6.3.0 06d2021a and passes at the release candidate 56eb5a6f"},
    {"id": "CODEX-630-K4", "severity": "P2", "status": "closed", "note": "found by the Codex defect search on the 6.3.0 candidate 98b168b9 on 2026-10-12 (CODEX-DEFEKTSUCHE-630-KANDIDAT-01), which rated it P1 under the contract of that search: examples/verdict_contract/check_example.py takes publickey.hex from the directory it checks as its pin, so a set issued under another key passes with exit 0. It lies outside the installed package, and the owner's triage of 2026-10-12 moves it to 6.3.1; severity P2 by that triage, not measured by a tool. CLOSED in 6.3.1 by pull request 393, measured with tests/test_verdict_contract_example_pins_its_key.py, which fails 2 cases at v6.3.0 06d2021a and passes at the release candidate 56eb5a6f"},
    {"id": "CODEX-630-K5", "severity": "P2", "status": "closed", "note": "found by the Codex defect search on the 6.3.0 candidate 98b168b9 on 2026-10-12 (CODEX-DEFEKTSUCHE-630-KANDIDAT-01), which rated it P1 under the contract of that search: the same example checker parses the envelope with json.loads, so a duplicated payload member is dropped before the strict check and the set passes with exit 0. It lies outside the installed package, and the owner's triage of 2026-10-12 moves it to 6.3.1; severity P2 by that triage, not measured by a tool. CLOSED in 6.3.1 by pull request 393, measured with tests/test_verdict_contract_example_reads_strict_json.py, which fails 2 cases at v6.3.0 06d2021a and passes at the release candidate 56eb5a6f"},
    {"id": "CODEX-630-K6", "severity": "P2", "status": "closed", "note": "found by the Codex defect search on the 6.3.0 candidate 98b168b9 on 2026-10-12 (CODEX-DEFEKTSUCHE-630-KANDIDAT-01), which rated it P1 under the contract of that search: scripts/core_layer_gate.py resolves earlier calls against the last import alias of a name, so an environment read before a later rebinding of the alias stays green. It lies outside the installed package, and the owner's triage of 2026-10-12 moves it to 6.3.1; severity P2 by that triage, not measured by a tool. CLOSED in 6.3.1 by pull request 393, measured with tests/test_core_layer_gate_judges_every_binding.py, which fails 13 cases at v6.3.0 06d2021a and passes at the release candidate 56eb5a6f"},
    {"id": "CODEX-630-K7", "severity": "P2", "status": "closed", "note": "found by the Codex defect search on the 6.3.0 candidate 98b168b9 on 2026-10-12 (CODEX-DEFEKTSUCHE-630-KANDIDAT-01), which rated it P1 under the contract of that search: scripts/rust_parity_gate.py takes an empty coverage report as no evidence needed and still reports the binary and the registry as sound. It lies outside the installed package, and the owner's triage of 2026-10-12 moves it to 6.3.1; severity P2 by that triage, not measured by a tool. CLOSED in 6.3.1 by pull request 393, measured with tests/test_rust_parity_gate_refuses_invalid_coverage_evidence.py, which fails 5 cases at v6.3.0 06d2021a and passes at the release candidate 56eb5a6f"},
    {"id": "CODEX-630-K8", "severity": "P2", "status": "closed", "note": "found by the Codex defect search on the 6.3.0 candidate 98b168b9 on 2026-10-12 (CODEX-DEFEKTSUCHE-630-KANDIDAT-01), which rated it P1 under the contract of that search: scripts/b7_pr_form_gate.py reads Markdown paragraphs as separate runs, so the same rendered attribution is refused as HTML and passes as Markdown; the gate is advisory. It lies outside the installed package, and the owner's triage of 2026-10-12 moves it to 6.3.1; severity P2 by that triage, not measured by a tool. CLOSED in 6.3.1 by pull request 393, measured with tests/test_pr_form_gate_reads_one_rendered_sequence.py, which fails 6 cases at v6.3.0 06d2021a and passes at the release candidate 56eb5a6f"},
    {"id": "CODEX-630-K9", "severity": "P2", "status": "closed", "note": "found by the Codex defect search on the 6.3.0 candidate 98b168b9 on 2026-10-12 (CODEX-DEFEKTSUCHE-630-KANDIDAT-01), which rated it P1 under the contract of that search: interop/acde_01/acde01/reconcile.py filters a requested scope down to the population it knows, so an unknown scope member yields PASS and FULLY_SUPPORTED. It lies outside the installed package, and the owner's triage of 2026-10-12 moves it to 6.3.1; severity P2 by that triage, not measured by a tool. CLOSED in 6.3.1 by pull request 393, measured with tests/test_acde01_claim_scope_members_are_resolved.py, which fails 4 cases at v6.3.0 06d2021a and passes at the release candidate 56eb5a6f"},
    {"id": "CODEX-630-K10", "severity": "P2", "status": "closed", "note": "found by the Codex defect search on the 6.3.0 candidate 98b168b9 on 2026-10-12 (CODEX-DEFEKTSUCHE-630-KANDIDAT-01), which rated it P1 under the contract of that search: interop/acde_01/acde01/report_check.py takes draft_equation_holds from the report it checks and accepts an unknown instruction class, so a report that breaks its conservation equation passes. It lies outside the installed package, and the owner's triage of 2026-10-12 moves it to 6.3.1; severity P2 by that triage, not measured by a tool. CLOSED in 6.3.1 by pull request 393, measured with tests/test_acde01_report_check_recomputes_conservation.py, which fails 3 cases at v6.3.0 06d2021a and passes at the release candidate 56eb5a6f"},
    # Three explicit additions for release 6.4.0.
    # These entries correspond to the three Register entry references in RESTRISIKO_640.md.
    # This block is not an exhaustive index of that document or of earlier open findings.
    # Severity is triage for each stated scope; it is not a tool-measured impact bound.
    {"id": "R640-B10-1", "severity": "P3", "status": "open",
     "note": "Recorded in RESTRISIKO_640.md, section 'A startup module of a uv environment runs "
             "before the third-party receipt verifier'. In the measurement of 2026-10-26, the "
             "environment made by uv 0.12.24 with Python 3.10.12 carried _virtualenv.pth, whose "
             "startup module imported contextlib. Without -I and with PYTHONPATH naming a checkout "
             "directory, a planted contextlib ran before scripts/verify_pre_tag_receipt.py. The "
             "marker-only plant caused a traceback and exit 1, also the verifier's NOT VERIFIED "
             "exit code; it did not produce exit 0. With the documented python -I command, the "
             "same plant did not run. This observation concerns the measured environment and does "
             "not bound what other code executed before the verifier could do. Two cases of "
             "tests/test_verify_pre_tag_receipt_third_party.py failed in that environment because "
             "they assumed that startup did not import contextlib. Severity P3 is a triage of "
             "the test and diagnostic gap for this non-isolated invocation, not a measurement of "
             "the impact of arbitrary startup code. Changes to those tests and the verifier's "
             "exit-code distinction for this case remain outside 6.4.0"},
    {"id": "BUILD-PATH-TEST-READS-WORKFLOW-TEXT-01", "severity": "P3", "status": "open",
     "note": "Recorded in RESTRISIKO_640.md, section 'Repository tools'. "
             "tests/test_every_build_path_pins_its_backend.py inspects recognized run-step text "
             "in .yml and .yaml workflow files. Its contract tests cover supported command forms "
             "and reject the unmeasured uv build and pipx run build paths. Other forms, including "
             "pyproject-build, pip wheel and setup.py bdist_wheel, remain outside recognition. "
             "The tests do not establish execution of a conditional step, failure propagation "
             "through an allowed failure, or resolution of every reusable-workflow call. Severity "
             "P3 concerns this test-coverage limit, not a proof that every future publishing path "
             "uses the pinned backend. The wheel-build steps in release.yml and "
             "reusable-build-attest.yml perform the generator read-back. Open"},
    {"id": "LOCAL-BUILD-COMMANDS-WITHOUT-PIN-01", "severity": "P3", "status": "open",
     "note": "Recorded in RESTRISIKO_640.md, section 'Repository tools'. The local equality-check "
             "commands in docs/readiness_pack/REPRODUCTION_RUNBOOK.md do not set PIP_CONSTRAINT "
             "or read back a backend version. Their results alone do not bind their build inputs "
             "or artifact hashes to the frozen release candidate. The hint in "
             "scripts/audit_candidate_matrix.py has been corrected to install the pinned "
             "frontend and build both distributions with the wheel's generator checked. Severity "
             "P3 concerns the remaining local equality-check instructions, not a publishing "
             "workflow. Open"},
    # Two explicit additions for release 6.5.0.
    # These entries correspond to the two Register entry references in RESTRISIKO_650.md.
    # This block is not an exhaustive index of that document or of earlier open findings.
    # Severity is triage for each stated scope; it is not a tool-measured impact bound.
    {"id": "EXPIRED-RECEIPT-OUTSIDE-POLICY-EXITS-3-01", "severity": "P3", "status": "open",
     "note": "Recorded in RESTRISIKO_650.md, section 'An expired receipt with a policy failure "
             "returns exit 3'. In the measurement on 2026-11-05 at an unpublished local candidate "
             "that merged pull request 482 at 28bce567 into main at 43544e21, "
             "proofbundle decision verify on vector F3 of Appendix A.5 of "
             "draft-gruszka-audit-decision-receipts-05, called with --strict and --policy but "
             "without --verification-time, reported both errors, the expired receipt and the "
             "decisionMaker.id that the test policy does not bind to the signing key, set "
             "freshness_ok to false and returned exit 3, with and without --json. A caller that "
             "branches only on the exit code sees the policy-failure code and must not infer "
             "that the receipt passed the freshness check. Both codes are non-zero, so neither "
             "result accepts the receipt. The code keeps exit 3 for this combination on purpose, "
             "as the Rust verifier does. Severity P3 is a triage of this gap between the "
             "documentation and the exit code, not a measurement of its effect on every caller. "
             "Defining and documenting a general precedence rule remains outside 6.5.0"},
    {"id": "PIN-CASE-RED-FROM-TAG-UNTIL-PIN-COMMIT-01", "severity": "P3", "status": "closed",
     "note": "Recorded in RESTRISIKO_650.md, section 'main fails the plugin pin case from the "
             "tag until the pin commit'. By the owner choice of 2026-11-05 the plugin keeps "
             "pinning 6.4.0 until 6.5.0 is on PyPI, and "
             "tests/test_plugin_pin_is_the_newest_release.py reads the release in preparation "
             "until the tag. Once the tag v6.5.0 stands, the case reads 6.5.0 as the newest "
             "release and fails on main, in every checkout that holds the tag, until the commit "
             "that moves the plugin's pins to 6.5.0 lands. That commit is a pull request of its "
             "own, outside 6.5.0. A checkout without tags reads the release as in preparation "
             "and passes with a warning, so it does not show this window. Severity P3 is a "
             "triage of a known window in which a repository test is red, not of a defect in "
             "the shipped package. Closed: the window ended when pull request 494, which moves "
             "the plugin's pins to 6.5.0, was merged into main on 2026-11-08 at 21:30:39Z"},
    # One closing and one addition for release 6.6.0.
    # The window of 6.5.0 above has closed; the same window opens again with the tag v6.6.0.
    # The addition corresponds to the Register entry reference in RESTRISIKO_660.md.
    {"id": "PIN-CASE-RED-FROM-TAG-UNTIL-PIN-COMMIT-02", "severity": "P3", "status": "closed",
     "note": "Recorded in RESTRISIKO_660.md, section 'main may fail the plugin pin case from the "
             "tag until the pin commit'. By the owner choice of 2026-11-12, plugin 0.4.1 follows "
             "the main tag, so the plugins keep pinning 6.5.0 until 6.6.0 is on PyPI. "
             "tests/test_plugin_pin_is_the_newest_release.py accepts pins to the preceding "
             "release only while the clone holds no tag of the version of the tree. Once the tag "
             "v6.6.0 stands, the case is expected to read 6.6.0 as the newest release and to fail "
             "on main, in every checkout that holds the tag, until the commit that moves the "
             "plugin's pins to 6.6.0 lands. That commit is a pull request of its own, outside "
             "6.6.0. Expected from the rule the test states, not measured. Severity P3 is a "
             "triage of a known window in which a repository test is red, not of a defect in "
             "the shipped package. Closed: the window ended when pull request 533, which moves "
             "the plugins' pins to 6.6.0, was merged into main on 2026-11-17 at 02:41:54Z"},
    # One closing and nine additions for release 6.6.1.
    # The window of 6.6.0 above has closed; the same window opens again with the tag v6.6.1.
    # Each addition corresponds to a Register entry reference in RESTRISIKO_661.md. Six of them came with the
    # fixes and readings of 2026-11-23: three closed for this tree, three open with 6.7.0 as their release.
    {"id": "PIN-CASE-RED-FROM-TAG-UNTIL-PIN-COMMIT-03", "severity": "P3", "status": "closed",
     "note": "Recorded in RESTRISIKO_661.md, section 'main may fail the plugin pin case from the "
             "tag until the pin commit'. The plugins pin 6.6.0 in the tree of 6.6.1, landed with "
             "pull request 533. tests/test_plugin_pin_is_the_newest_release.py accepts pins to "
             "the preceding release only while the clone holds no tag of the version of the "
             "tree. Once the tag v6.6.1 stands, the case is expected to read 6.6.1 as the newest "
             "release and to fail on main, in every checkout that holds the tag, until the "
             "commit that moves the plugins' pins to 6.6.1 lands. That commit is a pull request "
             "of its own, outside 6.6.1, after 6.6.1 is on PyPI. Expected from the rule the test "
             "states, not measured. Severity P3 is a triage of a known window in which a "
             "repository test is red, not of a defect in the shipped package. Closed: the window "
             "ended when pull request 558, which moves the plugins' pins to 6.6.1, was merged into "
             "main on 2026-11-25 at 09:46:53Z"},
    {"id": "RUST-SDJWT-ISSUER-ES256-REFUSED-01", "severity": "P3", "status": "open",
     "note": "Recorded in RESTRISIKO_661.md, section 'Findings of a reading of the signature "
             "verification paths at bb018ea6'. Python accepts EdDSA and ES256 as the algorithm of "
             "an SD-JWT issuer (src/proofbundle/sdjwt.py line 69); pb_verify_rs verify-bundle "
             "accepts only EdDSA (tools/pb_verify_rs/src/main.rs line 1063). Measured on "
             "2026-11-21 at bb018ea6 with one bundle on the built programs, by one reader, and not "
             "run again on the release candidate: proofbundle verify ended with exit 0, "
             "pb_verify_rs verify-bundle with FAIL and exit 1. The Rust verifier refuses here what "
             "Python accepts; in the fourteen cases of the probe it accepted nothing Python "
             "refused. Severity P3 is a triage of a difference in which the second implementation "
             "is the stricter one. Planned for 6.7.0, and not changed in 7.0.0 (RESTRISIKO_700.md line 17)"},
    {"id": "RUST-TRUST-PACK-PQ-ROOT-NOT-COUNTED-01", "severity": "P3", "status": "open",
     "note": "Recorded in RESTRISIKO_661.md, section 'The Rust verifier counts only Ed25519 root "
             "keys of a Trust Pack'. pb_verify_rs verify-trust-pack-threshold skips a root key "
             "whose alg is mldsa65 or hybrid-ed25519-mldsa65 and names it in its output "
             "(tools/pb_verify_rs/src/main.rs lines 1659 to 1663); the Python verifier counts it. "
             "Measured on 2026-11-21 at bb018ea6 on the built programs, by one reader, and not run "
             "again on the release candidate: for a pack with one such root key at threshold 1, "
             "Python met the threshold and the Rust verifier ended with FAIL "
             "root_threshold_met=false signers=0 threshold=1 skipped_non_ed25519=1 and exit 1. The "
             "Rust verifier refuses here what Python accepts. CROSS_IMPLEMENTATION_REPORT.md lines "
             "142 to 148 declare these root keys as not reproduced by the second implementation. "
             "Severity P3 is a triage of a declared gap of the second implementation. No release "
             "is set for ML-DSA in the Rust verifier"},
    {"id": "SDJWT-CNF-NOT-READABLE-READ-AS-NO-BINDING-01", "severity": "P1", "status": "closed",
     "note": "Recorded in RESTRISIKO_661.md, section 'Releases through 6.6.0 read a `cnf` "
             "they cannot read as no binding'. 6.6.0 treats a cnf that is not an "
             "OKP/Ed25519 cnf.jwk of 32 bytes as absent. Measured on 2026-11-22 at 6.6.0 "
             "from the package index, for a cnf.jwk on EC P-256, RSA 2048 and Ed448, an "
             "Ed25519 x of 31 bytes and a cnf with only a kid: a bundle with such an "
             "SD-JWT, a valid issuer signature and no Key Binding JWT gave verify_bundle "
             "ok, and verify_key_binding accepted a Key Binding JWT signed by a third "
             "party when the caller supplied that party's key as holder_pubkey. A second "
             "session reproduced the finding with scripts of its own. Closed for the tree "
             "of 6.6.1: in a bundle and wherever a caller asks for key binding "
             "(verify_key_binding, and verify_sdjwt_vc with key binding required), a cnf "
             "member in the issuer-signed payload requires the Key Binding JWT, and one "
             "the verifier cannot read fails the sd-jwt-key-binding check with or without "
             "one; verify_sdjwt_vc with requireKeyBinding set to false checks no binding, "
             "by the owner's choice of 2026-11-23. Two limits stay as this fix holds them, "
             "and the owner took note of them on 2026-11-23: a cnf Disclosure that the "
             "holder withholds is visible to no verifier, and wherever key binding is "
             "checked and the issuer-signed payload holds no readable cnf.jwk, a presented "
             "Disclosure that gives the payload a top-level cnf claim fails the binding "
             "and is not read; "
             "tests/test_a_cnf_the_verifier_cannot_read_still_binds_the_holder.py carries "
             "the cases. A release is not changed after it is published, so 6.6.0 keeps "
             "the old behaviour; releases before 6.6.0 were not measured. Severity P1 "
             "assigned by the producer from the sheet's stated reach, a credential that "
             "could be presented without the holder key, not measured by a tool"},
    {"id": "SDJWT-ISSUER-PIN-ACTED-ONLY-BESIDE-A-VALUE-RULE-01", "severity": "P1", "status": "closed",
     "note": "Recorded in RESTRISIKO_661.md, section 'Releases through 6.6.0 read a `cnf` "
             "they cannot read as no binding'. Measured on 2026-11-23 on the prepared tree "
             "and at 6.6.0 from the package index, for a bundle whose SD-JWT is validly "
             "signed under a key the presenter chooses: a policy that pinned another "
             "issuer key through sd_jwt.issuer_key_pin passed, alone and beside "
             "sd_jwt.require_key_binding_when_cnf_present, and failed beside "
             "sd_jwt.expected_vct and beside sd_jwt.require_nonce. In 6.6.0 the pin acts "
             "only beside a rule that reads a value of the SD-JWT; earlier releases were "
             "not measured for it. Closed for the tree of 6.6.1: the pin is a rule of its "
             "own, policy:sd_jwt_issuer_pinned, and where the bundle carries an SD-JWT and "
             "the policy sets sd_jwt.issuer_key_pin, a verifying key other than the pin "
             "fails the policy, while without a pin the rule adds nothing; "
             "tests/test_an_issuer_pin_refuses_an_sd_jwt_under_another_key.py carries the "
             "cases. A release is not changed after it is published. Severity P1 assigned "
             "by the producer from the sheet's stated reach, a policy that passed for a "
             "key it did not pin, not measured by a tool"},
    {"id": "SDJWT-DISCLOSURE-AT-NO-PLACE-ACCEPTED-01", "severity": "P1", "status": "closed",
     "note": "Recorded in RESTRISIKO_661.md, section 'Releases through 6.6.0 read a `cnf` "
             "they cannot read as no binding'. verify_sd_jwt accepted a Disclosure that is "
             "committed by digest and stands at no place, for an object under _sd with an "
             "_sd of its own and for a ... key in an object, and a bundle that presented a "
             "cnf Disclosure that way verified with no Key Binding JWT. Measured on "
             "2026-11-23 on the prepared tree and at 6.6.0 from the package index; "
             "pb_verify_rs was not measured for it. Only an issuer can write such a "
             "payload. Closed for the tree of 6.6.1: verify_sd_jwt refuses a presentation "
             "in which a presented Disclosure is committed by digest and stands at no "
             "place, and the walk that places Disclosures no longer descends under a ... "
             "key of an object, a form a second reading found; where the check reads such "
             "a key, a digest of a presented Disclosure that it finds below it in the form "
             "of a place refuses the presentation, and the walk of 6.6.0 treated such an "
             "occurrence as a place like any other, so a second one was a ground for a "
             "refusal there; "
             "tests/test_a_presented_disclosure_has_a_place.py carries the cases. A "
             "release is not changed after it is published. Severity P1 assigned by the "
             "producer from the sheet's stated reach, a presentation the verifier accepted "
             "with a Disclosure at no place, not measured by a tool"},
    {"id": "KBJWT-DISCLOSURE-HASHED-BEFORE-LENGTH-BOUND-01", "severity": "P2", "status": "open",
     "note": "Recorded in RESTRISIKO_661.md, section 'Releases through 6.6.0 read a `cnf` "
             "they cannot read as no binding'. The search for a presented cnf Disclosure "
             "can hash a presented segment before any bound on its length "
             "(src/proofbundle/kbjwt.py line 224, in the loop of lines 222 to 232; lines "
             "204 to 221 and line 180 say when the loop is reached). Read by two readers on "
             "2026-11-23, not timed; the work is linear in a presentation the verifier "
             "already holds, and the second reader named it work and memory for an "
             "overlong input and no binding error. Severity P2 by both readers. Not "
             "changed in 6.6.1; planned for 6.7.0, and not changed in 7.0.0 (RESTRISIKO_700.md line 17)"},
    {"id": "KB-CHECK-DETAIL-NAMES-A-BOUND-KEY-WHERE-NONE-IS-READ-01", "severity": "P2", "status": "open",
     "note": "Recorded in RESTRISIKO_661.md, section 'Releases through 6.6.0 read a `cnf` "
             "they cannot read as no binding'. The detail of the failed sd-jwt-key-binding "
             "check says that the issuer bound a holder key also where the cnf member is "
             "null or holds no key (src/proofbundle/bundle.py line 719); that sentence, "
             "and the one for a missing issuer key, name a cnf also where a binding is "
             "only not ruled out (more than 256 Disclosures, an _sd_alg under which no "
             "digest can be computed). The finding concerns the text of the detail, not "
             "the verdict of the check. Read on 2026-11-23, P2 by the first reader and P3 "
             "by the second; this entry carries the higher. Not changed in 6.6.1; planned "
             "for 6.7.0, and not changed in 7.0.0 (RESTRISIKO_700.md line 17)"},
    {"id": "KB-POLICY-TEST-DOCSTRING-SAYS-NO-CNF-IS-READ-01", "severity": "P3", "status": "open",
     "note": "Recorded in RESTRISIKO_661.md, section 'Releases through 6.6.0 read a `cnf` "
             "they cannot read as no binding'. A docstring of "
             "tests/test_a_cnf_the_verifier_cannot_read_still_binds_the_holder.py (lines "
             "177 to 178) says that the rule policy:key_binding_present reads no cnf where "
             "the crypto result carries no key-binding line. Since the step of 2026-11-23 "
             "the rule reads the payload there, so the sentence is stale; the case it "
             "stands over holds what verify_bundle does. Read on 2026-11-23, P3 by the "
             "reader. Not changed in 6.6.1, because the mutation run measures the tree "
             "with the files under tests/ as they are; planned for 6.7.0, and not changed in 7.0.0 (RESTRISIKO_700.md line 17)"},
    # One closing and one addition for release 7.0.0.
    # The window of 6.6.1 above has closed; the same window opens again with the tag v7.0.0.
    # The addition corresponds to the Register entry reference in RESTRISIKO_700.md.
    {"id": "PIN-CASE-RED-FROM-TAG-UNTIL-PIN-COMMIT-04", "severity": "P3", "status": "open",
     "note": "Recorded in RESTRISIKO_700.md, section 'main may fail the plugin pin case from the "
             "tag until the pin commit'. The plugins pin 6.6.1 in the tree of 7.0.0, landed with "
             "pull request 558. tests/test_plugin_pin_is_the_newest_release.py accepts pins to "
             "the preceding release only while the clone holds no tag of the version of the "
             "tree. Once the tag v7.0.0 stands, the case is expected to read 7.0.0 as the newest "
             "release and to fail on main, in every checkout that holds the tag, until the "
             "commit that moves the plugins' pins to 7.0.0 lands. That commit is a pull request "
             "of its own, outside 7.0.0, after 7.0.0 is on PyPI. Expected from the rule the test "
             "states, not measured. Severity P3 is a triage of a known window in which a "
             "repository test is red, not of a defect in the shipped package. Open by design"},
    # Owner items 1 to 3 of the release plan, closed by pull requests 573, 575 and 574. The 6.6.1
    # record names item 1 with the stages of its readers and items 2 and 3 without one; the entries of
    # items 2 and 3 carry the severity a reading of the release pull request assigned on 2026-11-30,
    # because no earlier source states one and the register admits no entry without a known severity.
    {"id": "UNWRITABLE-INTEGER-ESCAPES-A-RESULT-SURFACE-01", "severity": "P2", "status": "closed",
     "note": "Recorded in RESTRISIKO_661.md, section 'An integer that cannot be written raises "
             "where a result is promised'. One re-reading of the 6.6.1 fix found the class at "
             "four more surfaces, each called directly with a dict or an argument: "
             "persample.verify_sample_opening, evalclaim.check_freshness with the values "
             "policy.evaluate_policy hands it and writes with repr, evidence_pack."
             "verify_evidence_pack, each P2, and public_transparency.evaluate_public_transparency, "
             "P3; a third reader confirmed P2 for the first three, and this entry carries the "
             "higher. Not changed in 6.6.1 by the owner's choice of 2026-11-22. Closed in 7.0.0 by "
             "pull request 573 (RESTRISIKO_700.md line 15): a property over every base case of "
             "tests/test_a_verdict_surface_holds_its_verdict_at_every_argument.py holds the four "
             "surfaces and a fifth it found, the producer sdjwt_issue.present_with_key_binding; "
             "the verdict surfaces write such an integer through budget.render_safe, and the "
             "producer refuses it with its own ValueError"},
    {"id": "SCITT-MATCH-SIGNATURE-CHECKED-UNDER-ANY-HEADER-ALG-01", "severity": "P2", "status": "closed",
     "note": "Recorded in RESTRISIKO_661.md, section 'Findings of a reading of the signature verification "
             "paths at bb018ea6'. The signature axis of the EXPERIMENTAL proofbundle scitt match checked a "
             "candidate's signature with Ed25519 under the supplied key, whatever algorithm label 1 of its "
             "protected header named (src/proofbundle/scitt_statement_id.py lines 224 to 231 at v6.6.1); the "
             "module says that nothing in it is a verify path (lines 1 and 5 to 6 at v6.6.1). Measured at "
             "bb018ea6: a candidate whose header named -7 or -35 and whose signature was an Ed25519 signature "
             "under the supplied key reported signature true, and a candidate with a real ES256 signature "
             "reported it false. Severity P2 by a reading of the release pull request on 2026-11-30, below the "
             "line that reserves P0 and P1 for the shipped verifier (RESTRISIKO_661.md line 72): the output of a "
             "shipped module could mislead, and the module is no verify path of the package and no trust "
             "decision. Not changed in 6.6.1 by the owner's choice of 2026-11-21. Closed in 7.0.0 by pull "
             "request 575 (RESTRISIKO_700.md line 15, CHANGELOG.md line 43): signature is the library's result "
             "only where label 1 of the protected header names -19 or -8 "
             "(src/proofbundle/scitt_statement_id.py lines 93 to 117 and 258 to 271); ref_usable, match, "
             "is_scitt and the exit code are unchanged"},
    {"id": "SVR-CALLER-FLAGS-SIGNED-AS-CHECKED-PROPERTIES-01", "severity": "P2", "status": "closed",
     "note": "Recorded in RESTRISIKO_661.md, section 'Two caller flags put a property into a signed SVR', "
             "which named the finding without a register entry by the owner's choice of 2026-11-22. "
             "intoto.svr_properties and export_svr_dsse took prereg_verified and anchor_verified from the "
             "caller and verified neither an anchor nor a preregistration (src/proofbundle/intoto.py lines "
             "1997 to 2000 and 2088 at v6.6.1); both docstrings called the properties caller-attested. "
             "Measured on 2026-11-22: for a receipt whose claim carries no anchor, export_svr_dsse with "
             "anchor_verified=True signed an SVR with PROOFBUNDLE_ANCHOR_VALID, and prereg_verified=True "
             "signed PROOFBUNDLE_PREREG_BOUND where the claim carried a prereg_sha256, without checking that "
             "hash against a preregistration. Severity P2 by a reading of the release pull request on "
             "2026-11-30, below the line that reserves P0 and P1 for the shipped verifier (RESTRISIKO_661.md "
             "line 72): an overstatement in a signed artifact the package produces, not a security property of "
             "the shipped verifier; the docstrings named the caller's responsibility and did not keep a later "
             "reader of the signed SVR from taking the properties as checked. Closed in 7.0.0 by pull request "
             "574 (RESTRISIKO_700.md lines 15 and 45, CHANGELOG.md lines 21 and 22): the package checks both "
             "properties itself, against prereg_document and rp_trust, and both functions reject either True "
             "flag with a BundleFormatError when execution reaches the flag check (src/proofbundle/intoto.py "
             "lines 223 to 234, 2084 to 2085 and 2231 to 2232). A previously successful caller passing True "
             "must change its call to use the replacement arguments in 7.0.0"},
    {"id": "ED25519-SMALL-ORDER-CLASS-ACCEPTED-01", "severity": "P1", "status": "closed",
     "note": "Recorded in RESTRISIKO_701.md, section 'What this release closes'. Until 7.0.0 "
             "signature.verify_ed25519 answered True for the identity point as public key with the signature "
             "R = identity, S = 0 for every message, and for signatures made with no private key under each of "
             "the fourteen 32-byte spellings of the eight points of small order (measured on 7.0.0 on "
             "2026-12-17 with generated vectors and an independent RFC 8032 oracle). verify_ed25519_pinned and "
             "every trust-anchor path refused those keys, but none refused a key of mixed order: a signature the "
             "holder of the secret made under such a key verified in dsse.verify_envelope, decision verify, the "
             "bundle's own key, a witness cosignature and pb_verify_rs verify-dsse and verify-bundle, and two "
             "mixed-order variants of one key met a quorum of two. Every release tag from 0.1.0 to 7.0.0 is "
             "affected. Severity P1 by the preparer of 7.0.1: the finding changes a verdict and a security "
             "property of the shipped verifier; the owner's signature over the register is what endorses that "
             "assignment. Closed in 7.0.1 by the preparation pull request (CHANGELOG.md, entry "
             "'signature.verify_ed25519 refuses the small-order class'): one decision, "
             "signature._ed25519_profile_verdict, for the package, for its Rust mirror in pb_verify_rs and for "
             "the six standalone verifiers of the repository, whose vendored copies "
             "tests/test_vendored_ed25519_profile.py pins to signature.py"},
]


# ── DER v2-TRAEGER: aus gemessenen Groessen, nicht aus dem Gedaechtnis ─────────────────────

def _tabellenkopf(text: str, byte_von: int) -> list[str]:
    """Die Spaltennamen der Tabelle, in der eine Zeile steht — nach oben gesucht.

    GEMESSEN: die Quelle fuehrt DREI Tabellenformate, nicht eines.
        | Id | Finding | Class | Funnel verdict |              (N-Funde)
        | Id | In one line | Closed where |                    (Nachtragsliste)
        | Id | Severity | Assurance touched | What it is | State |   (A-Funde)
    Die erste Fassung nahm blind Spalte 2 und gab A1 den Titel "P2" — das ist dort die
    SCHWERE. Wer eine Spalte nach Position liest statt nach Namen, liest irgendwann die
    falsche.
    """
    vor = text.encode()[:byte_von].decode("utf-8", errors="ignore")
    for zeile in reversed(vor.splitlines()):
        z = zeile.strip()
        if z.startswith("|") and "Id" in z:
            return [t.strip() for t in z.strip("|").split("|")]
        if z.startswith("#"):
            break
    return []


#: Spaltennamen, die den Titel eines Fundes tragen — nach Namen, nicht nach Position.
#: ONE source, two readers. The rule above names this same list instead of copying it.
_TITELSPALTEN = _TITELSPALTEN_NAMEN


def _kuerzen(wert: str, regel: dict) -> str:
    """Shorten one title by the DECLARED bound, cut and ellipsis rather than by literals.

    The numbers live in `NORMALISIERUNG_JE_FUNDART` and nowhere else. See `_titel` for why.
    """
    grenze = regel["maxLength"]
    if len(wert) <= grenze:
        return wert
    roh = wert[:grenze] if regel["keep"] == "prefix" else wert[-grenze:]
    if regel["cut"] == "wordBoundary":
        # AT A WORD BOUNDARY, not at the bound itself. The first run cut "pull reques", and a cut
        # off word reads like a data defect rather than like a shortening.
        roh = (roh.rsplit(" ", 1)[0] if regel["keep"] == "prefix"
               else roh.split(" ", 1)[-1]) or roh
    return roh + (" …" if regel["ellipsis"] else "")


def _titel(stueck: str, kennung: str, fundart: str, kopf: list[str] | None = None) -> str:
    """The title of ONE finding, cut from its own bytes.

    THE DECLARED RULE IS THE RULE, not a description of this function written beside it.

    Found by sweeping this branch for the class two review rounds had already hit: a second source
    of truth that a test keeps in agreement. The carrier declares `maxLength`, `keep`, `cut`,
    `ellipsis` and `columnFallbackIndex` per find form, and the contract executes that declaration
    against the produced titles — but this function used to hard-wire every one of those values,
    `200` six times over. So the declaration described the producer, it did not drive it: changing
    a declared bound moved the contract and not the output, and the contract could only report
    that the two disagreed, never which of them was meant.

    That is the same class as the two lists that drifted over the identifier alphabet, one level
    up. The parameters are now read from the declaration, so they exist once. The ALGORITHM stays
    written twice on purpose: the contract's reader is an independent implementation, and an
    oracle that shares its code with the thing it measures agrees with it by construction.
    """
    import re  # noqa: PLC0415
    # AN UNKNOWN FIND FORM IS REFUSED, not defaulted and not raised as a KeyError.
    #
    # Both neighbours of this line were measured while it was written. Before the rule was read
    # from the declaration, an unknown form fell through to the heading branch, which turns an
    # unmeasured case into a passing one. Reading the declaration turned that into `KeyError`,
    # which is the traceback-instead-of-verdict shape this very round reported one function away.
    # The third option is the right one and it is the house form.
    regel = NORMALISIERUNG_JE_FUNDART.get(fundart)
    if regel is None:
        raise SystemExit(
            f"build refused: the find form {fundart!r} has no declared title rule. A title "
            f"derived by a rule nobody declared cannot be checked against the declaration the "
            f"carrier ships")
    # THE RULE IS JUDGED BEFORE IT IS APPLIED. `baue_v2` judges every declared rule up front; this
    # call covers the direct caller, which a contract is. Checking twice costs three comparisons
    # and removes the question of which entry point a rule came in through.
    _pruefe_regel(fundart, regel)
    # EVERY DECLARED FIELD IS EXECUTED, not only the numbers.
    #
    # Round eight measured the remainder of the previous repair: reading `maxLength`, `cut` and
    # `ellipsis` from the declaration left `sourceUnit`, `strip`, `flattenWhitespace` and
    # `takeFirstSentence` hard-wired per find form. Setting `takeFirstSentence` to false still
    # produced a first-sentence title, and the carrier then SHIPPED that title beside the
    # declaration that says otherwise, with the checker reporting nothing. A rule that is obeyed
    # in three of its seven fields is not the rule the carrier ships.
    zeilen = stueck.splitlines()
    einheit = regel["sourceUnit"]
    if einheit == "the first line of the evidence":
        wert = zeilen[0] if zeilen else ""
    elif einheit == "the title column of the table row":
        erste = zeilen[0] if zeilen else ""
        spalten = [t.strip() for t in erste.strip().strip("|").split("|")]
        wert = None
        for name in regel.get("columnNames") or _TITELSPALTEN:
            if kopf and name in kopf:
                i = kopf.index(name)
                if i < len(spalten):
                    wert = spalten[i]
                    break
        if wert is None:
            r = regel["columnFallbackIndex"]
            wert = spalten[r] if r < len(spalten) else ""
    elif einheit == "the paragraph":
        wert = "\n".join(zeilen)
    else:
        raise SystemExit(
            f"build refused: the find form {fundart!r} declares the source unit {einheit!r}, "
            f"and nothing here knows how to cut it")

    for was in regel.get("strip") or []:
        if was == "headingMarks":
            wert = re.sub(r"^#+\s*", "", wert)
        elif was == "identifier":
            wert = re.sub(rf"^\s*{re.escape(kennung)}\s*", "", wert)
        elif was == "oneLeadingPunctuation":
            wert = re.sub(r"^[·\-—,:]\s*", "", wert.strip())
        else:
            raise SystemExit(
                f"build refused: the find form {fundart!r} declares the strip step {was!r}, "
                f"and nothing here knows how to apply it")

    if regel.get("flattenWhitespace"):
        # THE FIRST SENTENCE OF THE PARAGRAPH, not its first LINE. Markdown wraps paragraphs; the
        # first line ends mid sentence and would have cut the title where the line break sits,
        # which is a property of the wrapping and not of the finding.
        wert = " ".join(x.strip() for x in wert.splitlines()).strip()
    else:
        wert = wert.strip()
    if regel.get("takeFirstSentence"):
        teile = re.split(r"(?<=[.!?])\s+", wert)
        wert = teile[0] if teile else wert
    return _kuerzen(wert, regel)


def _severity_aus_tabelle(stueck: str, kopf: list[str]) -> str | None:
    """Eine Schwere, die in der Tabelle STEHT — messbar, nicht geraten."""
    import re  # noqa: PLC0415
    if not kopf or "Severity" not in kopf:
        return None
    spalten = [t.strip() for t in stueck.splitlines()[0].strip().strip("|").split("|")]
    i = kopf.index("Severity")
    if i < len(spalten) and re.fullmatch(r"P[0-3]", spalten[i]):
        return spalten[i]
    return None


def _severity(kennung: str, aus_tabelle: str | None = None) -> dict:
    """Schwere nur, wo sie STEHT: im signierten v1-Register oder in der Severity-Spalte der
    Quelle. Sonst eine Luecke MIT Grund — nie eine geratene Einstufung, denn der Gate liest
    {P0,P1} als freigabeentscheidend, und ein herabgestufter Fund waere genau der falsche
    PASS, gegen den dieses Register gebaut ist."""
    for f in FINDINGS:
        if f["id"] == kennung:
            # DAS ETIKETT SAGTE "signiert" UND LAS DEN SPEICHER (Codex r3999796578). FINDINGS ist
            # eine Python-Liste in DIESER Datei; eine Aenderung daran aendert die veroeffentlichte
            # Schwere, und das Ergebnis wies sich als signierte Evidenz aus. Der Weg ist derselbe
            # geblieben, die AUSSAGE darueber ist jetzt wahr: die Liste wird genannt, wie sie ist,
            # und ob sie mit dem signierten Register uebereinstimmt, prueft
            # tests/test_register_gegen_erzeuger.py als eigene Zusicherung — nicht dieses Etikett.
            # ERZEUGTE PROSA, ALSO IN DER DEKLARIERTEN SPRACHE. Dieses Feld ist heute
            # hinzugekommen und trug deutschen Text — derselbe Fund eine Runde spaeter am eigenen
            # Zusatz. Was der Erzeuger selbst schreibt, folgt `language`; was er zitiert, behaelt
            # seine Sprache und steht im `language_scope`.
            return {"value": f["severity"],
                    "source": "FINDINGS in scripts/gen_findings_register.py",
                    "source_state": "NOT CHECKED AGAINST THE SIGNED ARTIFACT",
                    "source_reason": ("the list lives in the producer, not in the signed register; "
                                      "their agreement is a separate assurance and not a property "
                                      "of this field")}
    if aus_tabelle:
        return {"value": aus_tabelle, "source": f"severity column in {RESTRISIKO_REL}"}
    return {"value": None, "state": "NOT MEASURED",
            "reason": ("this identifier appears neither in the signed v1 register nor in a "
                       "table with a severity column; setting a severity here would be a "
                       "rating without evidence")}


def _bewertungsgrenze(ok: dict):
    """Der Tag, bis zu dem der Bestand GEMESSEN ist — aus der Quelle, nie aus der Uhr des Laufs.

    Drei Zustaende. Ein lesbares Kalenderdatum; sonst ein Lueckenwort MIT Grund. Ein Platzhalter
    wie `2026-09-13T0?:??Z` zaehlt ausdruecklich als lesbar, soweit sein DATUMSteil es ist — die
    Stunde fehlt dort, der Tag nicht, und der Tag ist die Groesse, um die es hier geht.
    """
    import datetime as _dt  # noqa: PLC0415
    import re  # noqa: PLC0415
    roh = str(((ok.get("gemessen_an") or {}).get("utc")) or "")
    m = re.match(r"(\d{4}-\d{2}-\d{2})", roh)
    if m:
        # DIE ZIFFERNFORM IST NICHT DAS DATUM (Codex 4000140173). Der Ausdruck oben prueft vier
        # Ziffern, zwei Ziffern, zwei Ziffern — mehr nicht. GEMESSEN: `gemessen_an.utc` auf
        # "2026-99-99T00:00:00Z" gesetzt und neu gebaut endet mit 0, meldet gruen und schreibt
        # `assessment_cutoff: "2026-99-99"`; `pruefe_v2` findet null Fehler, weil es dort nur
        # gegen eine nichtleere Zeichenkette prueft. Monat 99, Tag 99 — eine Bewertungsgrenze,
        # die es im Kalender nicht gibt, wurde als erfolgreich geprueft veroeffentlicht.
        #
        # GEPRUEFT WIRD MIT DEM KALENDER, nicht mit einem zweiten Ausdruck: `date.fromisoformat`
        # kennt Schaltjahre und Monatslaengen, ein Regex kennt sie nie. Ein unmoegliches Datum ist
        # danach NICHT MESSBAR mit Grund — nicht etwa die Uhr dieses Laufs, denn die wuerde den
        # gemessenen Stand vordatieren.
        try:
            _dt.date.fromisoformat(m.group(1))
        except ValueError:
            return {"state": "NOT MEASURED",
                    "value": None,
                    "reason": (f"`gemessen_an.utc` starts with {m.group(1)!r}, which has the shape "
                               f"of a date but is not one in the calendar; the assessment boundary "
                               f"is NOT derived from the time of this run, because that would "
                               f"predate the measured state")}
        return m.group(1)
    return {"state": "NOT MEASURED",
            "reason": ("the object class file carries no readable calendar date under "
                       "`gemessen_an.utc`; the assessment boundary is NOT derived from the time "
                       "of this run, because that would predate the measured state")}


def _status_aus_tabelle(stueck: str, kopf: list) -> str | None:
    """Ein Zustand, der in der Tabelle STEHT. Spalte nach NAMEN, nicht nach Position."""
    if not kopf or "State" not in kopf:
        return None
    spalten = [x.strip() for x in stueck.splitlines()[0].strip().strip("|").split("|")]
    i = kopf.index("State")
    return spalten[i][:80] if i < len(spalten) and spalten[i] else None


#: DER ZUSTAND STEHT AUCH IN DER UEBERSCHRIFT (Codex 4000140162). Die Quelle fuehrt ihre Funde in
#: ZWEI Gestalten: als Tabellenzeile mit Zustandsspalte und als Ueberschrift, deren Text den
#: Zustand nach einem Gedankenstrich nennt ("… — open, reproduced …", "… — CLOSED, and …").
#: Gelesen wurde nur die erste. GEMESSEN ueber die Quelle: 50 Ueberschriften tragen eine Kennung,
#: 12 nennen darin `open`, 5 `closed`, 33 nennen nichts. Die 17 mit Zustand kamen als NOT MEASURED
#: heraus und fielen damit aus `known_issues.md` — S5 steht in der Quelle ausdruecklich offen und
#: fehlte in der Ansicht der offenen Punkte.
#:
#: ENG GEFASST, UND DIE GRENZE IST GEMESSEN: erkannt wird das Zustandswort NACH einem
#: Gedankenstrich, also die Hausform der Ueberschrift. Das trifft 15 der 17. Die zwei uebrigen
#: (S1, S11) tragen "CLOSED" mitten im Satz; sie bleiben NOT MEASURED, weil ein Muster, das jedes
#: `open` irgendwo im Titel als Zustand liest, aus "opened the file" einen Fund macht. Lieber eine
#: benannte Luecke als ein geratener Zustand — die zwei sind als eigener Posten vermerkt.
#: `re` wird in dieser Datei bewusst LOKAL importiert; das Muster wird deshalb im Aufruf gebaut
#: und nicht auf Modulebene. Es steht hier als Zeichenkette, damit die Form lesbar bleibt.
_ZUSTAND_IN_UEBERSCHRIFT = r"[—–-]{1,2}\s*\**(open|closed)\b"


def _status_aus_ueberschrift(stueck: str, kennung: str) -> str | None:
    """Das Zustandswort aus der Ueberschrift DIESER Kennung — oder None."""
    import re  # noqa: PLC0415
    muster = re.compile(_ZUSTAND_IN_UEBERSCHRIFT, re.I)
    for zeile in stueck.splitlines():
        z = zeile.strip()
        if not z.startswith("#") or kennung not in z:
            continue
        m = muster.search(z)
        if m:
            return m.group(1).lower()
    return None


def _status(kennung: str, aus_tabelle: str | None = None,
            aus_ueberschrift: str | None = None, aus_abschnitt: str | None = None,
            fundart: str | None = None) -> dict:
    """Der Zustand eines Fundes, GELESEN statt geraten.

    Codex r3999621596: `_offen` fiel fuer jede Kennung, die nicht in FINDINGS steht, auf
    `bool(severity) and record_role == "finding"` zurueck und las den Zustand der Quelle NIE.
    Gemessen trat das ein: A4 steht in der Quelltabelle ausdruecklich als `closed` und erschien in
    der erzeugten Ansicht `known_issues.md` als offener P1. Ein Zustand, der aus Schwere und Rolle
    GERATEN wird, ist keine Auskunft ueber den Fund, sondern ueber die Form seines Datensatzes.

    Drei Zustaende, nie zwei: aus der Liste des Erzeugers, aus der Zustandsspalte der Quelle, oder
    NOT MEASURED mit Grund.
    """
    for f in FINDINGS:
        if f["id"] == kennung:
            return {"value": f["status"],
                    "source": "FINDINGS in scripts/gen_findings_register.py"}
    if aus_tabelle:
        return {"value": "closed" if aus_tabelle.lower().startswith("closed") else "open",
                "source": f"state column in {RESTRISIKO_REL}", "wortlaut": aus_tabelle}
    if aus_ueberschrift:
        return {"value": aus_ueberschrift,
                "source": f"state word in the heading in {RESTRISIKO_REL}"}
    if aus_abschnitt:
        # FOURTH SOURCE, and it is read rather than guessed: the section the finding sits under
        # carries the house form `## Open — …`. That is a statement of the document about its own
        # section, not a derivation from severity or role.
        return {"value": aus_abschnitt,
                "source": f"state word in the enclosing section heading in {RESTRISIKO_REL}"}
    # THE REASON NAMES THE SOURCES THAT WERE ACTUALLY ASKED, and that is a repair.
    #
    # MEASURED 2026-09-20 by a review lens: the first version listed all four sources
    # unconditionally, including "nor under a section heading in the house form `## Open`". That
    # fourth source is consulted ONLY for the find form `prosa_zusage` (see `baue_v2`), so for the
    # 105 records of line 600 that carry the heading form it named a check that structurally never
    # ran. A reason that reports an unperformed step as performed is the same defect this whole
    # file is built against, written into 105 places at once.
    gefragt = ["the producer list", "a heading that names its state after a dash"]
    if fundart == "tabelle_spalte1":
        gefragt.insert(1, "a table with a state column")
    if fundart == "prosa_zusage":
        gefragt.append("a section heading in the house form `## Open`")
    return {"value": None, "state": "NOT MEASURED",
            "sources_asked": gefragt,
            "reason": ("no source that was asked carries a state for this identifier. Asked: "
                       + ", ".join(gefragt)
                       + ". Setting a state here would be a guess, and naming a source that was "
                         "not asked would be worse")}


#: What an identifier may look like. It is a FILE NAME the moment a piece of evidence is written.
#:
#: MEASURED 2026-09-20 by a review lens: an entry whose `kennung` is
#: `../../../../tmp/<name>` produced a record that `pruefe_v2` accepted with zero errors, and the
#: evidence write landed OUTSIDE the evidence directory and outside the repository. Nothing in the
#: chain asked what characters an identifier carries — the producer took the object class file at
#: its word, and that file is data.
_KENNUNG_FORM = None


def _kennung_form():
    global _KENNUNG_FORM
    if _KENNUNG_FORM is None:
        import re  # noqa: PLC0415
        _KENNUNG_FORM = re.compile(rf"\A[A-Za-z0-9][{_KENNUNG_ZEICHEN}]{{0,120}}\Z")
    return _KENNUNG_FORM


def baue_v2(repo, generated_at: str, revision: int = 0) -> dict:
    """Der Traeger der Registerform 6.1 aus drei gemessenen Quellen.

    MIGRATION NACH 1A (Owner-Entscheid OA-3c501b246f/OA-714de2fcdd): echte Artefakte
    wandern, der Rest traegt NOT MEASURED MIT GRUND. Was hier steht, ist entweder aus der
    Quelle geschnitten, aus dem signierten v1-Register uebernommen oder als Luecke benannt.
    Nichts wird erfunden, damit eine Spalte voll aussieht.
    """
    import hashlib
    import json as _json  # noqa: PLC0415
    import re  # noqa: PLC0415
    quelle = repo / RESTRISIKO_REL
    roh = quelle.read_bytes()
    text = roh.decode("utf-8")
    qd = hashlib.sha256(roh).hexdigest()
    ok = _json.loads((repo / OBJEKTKLASSEN_REL).read_text(encoding="utf-8"))
    # BEFORE ANY TITLE IS DERIVED. A declared rule that no title is long enough to exercise would
    # otherwise ship unchecked; see `_pruefe_regel`.
    pruefe_titelregeln()

    # THE SOURCE OF AN ENTRY IS ITS OWN, and that is not convenience.
    #
    # Line 610 carries five identifiers, and one of them
    # (`ZAHL-IM-TEXT-STATT-PLATZHALTER-VERALTET-STILL-01`) stands in RESTRISIKO_600.md, not in
    # RESTRISIKO_610.md. The obvious remedy would have been to copy the sentence into the 610
    # sheet, and then the promise sits in two places and the evidence file points at the copy
    # instead of the original. An identifier has ONE find site; which file carries it is said by
    # the entry. `evidence[].source_path` carries that statement per record anyway.
    _quellen: dict[str, tuple[bytes, str, str]] = {RESTRISIKO_REL: (roh, text, qd)}

    def _quelle_von(rel):
        """The bytes of ONE source, and it lies INSIDE the tree being measured.

        The P1 of round eight, measured: with `"quelle": "../outside.md"` and a matching heading
        in that sibling file, the generator built a record from bytes OUTSIDE the tree, recorded
        `../outside.md` as its provenance and copied the slice into the repository. A carrier
        built that way can no longer be rechecked from a clean checkout, and that is precisely
        the promise of this artefact. A path that comes from data is not a path until somebody
        has asked where it points.

        The type is judged BEFORE the lookup rather than after it: a list as `quelle` raised
        `TypeError: unhashable type` at the dictionary key, a mapping the same class, and an
        integer one line further on at `repo / rel`; none of them reached the typed refusal
        beside it, because that catches only `OSError`. This is the sibling of the identifier
        defect of the same round.
        """
        if not isinstance(rel, str) or not rel:
            raise SystemExit(
                f"build refused: the source of an entry is {rel!r}, which is not a path. A "
                f"source that is not text cannot be read, and a build that ends in a traceback "
                f"has told nobody what it refused")
        # AN ABSOLUTE PATH IS REFUSED, not quietly rewritten — round nine, and it is the NEIGHBOUR
        # of the P1 above rather than a new question.
        #
        # That P1 asked whether the source lies inside the tree, and the repair answered it by
        # resolving the path. Measured on the repaired head: `"quelle": "/abs/path/to/repo/R.md"`
        # passes, because its RESOLVED target is inside the root — and the ABSOLUTE spelling is then
        # published verbatim in `evidence[].source_path` and in `inventory.source_documents`. Move
        # that clean checkout anywhere else and the carrier is unverifiable, while a stale file left
        # at the old absolute location is still the one consulted. Containment was checked; portable
        # provenance was not, and provenance is what this artefact is for.
        #
        # Refused rather than normalised, because an absolute path in the object class file is a
        # defect of the DATA — it carries one machine's layout into a document that ships. Silently
        # relativising it would hide exactly that.
        if pathlib.PurePosixPath(rel).is_absolute():
            raise SystemExit(
                f"build refused: the source of an entry is the absolute path {rel!r}. Evidence "
                f"provenance is recorded repository-relative, so that a clean checkout anywhere "
                f"can recheck it; an absolute path names one machine's layout and travels with "
                f"the document as if it named the file")
        ziel = (repo / rel).resolve()
        wurzel = pathlib.Path(repo).resolve()
        if ziel != wurzel and wurzel not in ziel.parents:
            raise SystemExit(
                f"build refused: the source {rel!r} resolves to {ziel}, which lies outside the "
                f"tree being measured. Evidence cut from outside the tree cannot be rechecked "
                f"from a clean checkout, which is the whole promise of this artefact")
        # ONE FILE, ONE KEY. The second half of the same class, and it is measured rather than
        # anticipated: with `R.md` on one entry and `./R.md` on another, the two spellings became
        # two `_quellen` entries, so `inventory.source_documents` listed the SAME file twice, each
        # time claiming one of the two identifiers. The inventory then reports two sources where
        # the tree has one, and neither row carries the true count. The recorded key is therefore
        # the canonical repository-relative path, derived from the resolved target, not the
        # spelling the data happened to use.
        schluessel = ziel.relative_to(wurzel).as_posix()
        if schluessel not in _quellen:
            b = ziel.read_bytes()
            _quellen[schluessel] = (b, b.decode("utf-8"), hashlib.sha256(b).hexdigest())
        return (*_quellen[schluessel], schluessel)

    # DIE DEKLARIERTE AUSNAHME, EINMAL GELESEN. Nur wer hier steht — mit Grund UND Beleg, das
    # verlangt tests/test_objektklassen_gegen_das_register.py — gilt als "gemessen, nichts
    # vorgefunden" und damit als KEIN Defekt. Alles andere bleibt ein Defekt, auch wenn es aus
    # Zaehlgruenden nicht zur Fundsumme beitraegt.
    _aus = (ok.get("ausnahmen_von_der_klasse") or {}).get("messung_ohne_fund") or {}
    _belege = _aus.get("beleg") or {}
    _OHNE_FUND = {kx: (_belege.get(kx) or _aus.get("warum") or "declared without a reason")
                  for kx in (_aus.get("kennungen") or [])}

    records, ohne_fundstelle = [], []
    # THE TYPE BOUNDARY COMES FIRST, because collecting is already processing.
    #
    # Measured in round seven: an entry with `"kennung": ["N1"]` raised `TypeError: unhashable
    # type: 'list'` inside the set comprehension that used to stand here, so the `isinstance`
    # refusal three lines below never ran and the generator ended in a traceback instead of its
    # typed verdict. A validation placed after the step that can already fail is not a boundary,
    # it is a comment. Every identifier is judged before any of them is collected.
    for _e in ok["eintraege"]:
        _q = _e.get("quelle")
        if _q is not None and not (isinstance(_q, str) and _q):
            raise SystemExit(
                f"build refused: the source of an entry is {_q!r}, which is not a path. Every "
                f"field that becomes a lookup key is judged before any of them is used")
        _k = _e.get("kennung")
        if not (isinstance(_k, str) and _kennung_form().match(_k)):
            raise SystemExit(
                f"build refused: the identifier {_k!r} carries characters an identifier must "
                f"not carry. It becomes a FILE NAME, and a file name built from unchecked data "
                f"writes wherever that data points")
    alle_kennungen = {e["kennung"] for e in ok["eintraege"]}
    for e in ok["eintraege"]:
        k = e["kennung"]
        if not (isinstance(k, str) and _kennung_form().match(k)):
            raise SystemExit(
                f"build refused: the identifier {k!r} carries characters an identifier must "
                f"not carry. It becomes a FILE NAME, and a file name built from unchecked data "
                f"writes wherever that data points")
        e_rel = e.get("quelle") or RESTRISIKO_REL
        try:
            # THE RECORDED KEY COMES BACK FROM THE READER, so what is written into the carrier is
            # the canonical path the reader actually opened — never the spelling from the data.
            e_roh, e_text, e_qd, e_rel = _quelle_von(e_rel)
        except OSError as exc:
            # A TYPED VERDICT, not a raw traceback. A gate that ends in a stack trace has no
            # NOT MEASURABLE path at all.
            raise SystemExit(
                f"Erzeugung abgebrochen: die Quelle {e_rel!r} des Eintrags {k!r} ist nicht "
                f"lesbar ({type(exc).__name__}: {exc})") from None
        t = schneide_beleg(e_text, k, alle_kennungen)
        if t is None:
            ohne_fundstelle.append(k)
            continue
        von, bis, fundart = t
        stueck = e_roh[von:bis]
        # EVIDENCE THAT NAMES A FOREIGN FINDING DOES NOT PROVE THIS ONE. The lesson the second
        # version of `schneide_beleg` learned ("evidence containing thirteen findings proves
        # none") carried to the third find form: the paragraph of a promise can mention another
        # identifier in prose, and counting PROMISES does not see that. Measured by a lens on a
        # built counter-example.
        # ONLY FOR THE PROSE PROMISE, and the narrowness is measured rather than chosen out of
        # caution. The first attempt checked every find form and broke line 600: a section in
        # HEADING form regularly and rightly names other identifiers in its text ("see S22",
        # "as in N16"), and a cross reference is not foreign evidence. In the paragraph of a
        # promise it is, because the paragraph is three sentences long and the promise owns it.
        if fundart == "prosa_zusage":
            # IDENTIFIER IDENTITY, NOT CHARACTER CONTAINMENT.
            #
            # A review round measured what containment costs here: with `N1` and `N10` both
            # declared, the paragraph promising `N10` contains the characters of `N1`, so `N1`
            # counted as a foreign identifier in it, `N10` was refused and landed in
            # `identifiers_without_evidence` although its promise was found. A substring standing
            # in for identifier identity does not merely weaken a check here, it drops a valid
            # entry from the generated carrier.
            _text = stueck.decode("utf-8", "ignore")
            fremd = sorted(x for x in alle_kennungen
                           if isinstance(x, str) and x != k
                           and re.search(
                               rf"(?<![{_GRENZE_ZEICHEN}]){re.escape(x)}"
                               rf"(?![{_GRENZE_ZEICHEN}])", _text))
            if fremd:
                ohne_fundstelle.append(k)
                continue
        kopf = _tabellenkopf(e_text, von) if fundart == "tabelle_spalte1" else []
        records.append({
            "id": k,
            "record_revision": revision,
            "record_role": "finding" if e.get("zaehlt_als_fund") else "boundary",
            # ZWEI GRUENDE, EIN FELD — und deshalb ein zweites (Codex 4000176743).
            #
            # `record_role: boundary` heisst nur `zaehlt_als_fund: false`, und das beantwortet eine
            # ZAEHLFRAGE: traegt der Eintrag zur Fundsumme bei? Es beantwortet NICHT die Frage, ob
            # ein Defekt vorliegt. GEMESSEN am Bestand tragen ACHT Grenzen den Zustand offen, und
            # sie zerfallen in zwei Mengen:
            #   N21 ist in der Objektklassen-Datei als `messung_ohne_fund` DEKLARIERT — die Quelle
            #       sagt ausdruecklich, dass nichts vorliegt. Das gehoert nicht unter die offenen
            #       Punkte.
            #   R1 bis R7 sind `nachgemessene_fassung_einer_runde`: sie zaehlen nicht mit, weil man
            #       sonst DIESELBE Runde mehrfach zaehlte — aber die Defekte sind offen und echt
            #       ("contradicts the shipped code", "raises a raw exception", "three numbers are
            #       wrong").
            #
            # Die naheliegende Abhilfe — Grenzen aus der Ansicht nehmen — haette daher SIEBEN echte
            # offene Funde versteckt. Entschieden wird deshalb an der DEKLARIERTEN Ausnahme, nicht
            # an der Rolle: nur wer im Block `messung_ohne_fund` steht, mit Grund und Beleg, ist
            # kein Defekt. Der Vertrag zu diesem Block verlangt beides seit heute frueh.
            # EIN FELD, EINE HERKUNFT — und das war beim ersten Anlauf nicht so. Der Riegel
            # `test_die_sprachangabe_deckt_was_sie_sagt.py` wies ihn zurueck: dasselbe Feld trug
            # bei 142 Saetzen eine ERZEUGTE englische Begruendung und bei drei ein deutsches
            # ZITAT. Eine Herkunftsangabe, die fuer ein Feld gilt, muss fuer ALLE seine Werte
            # gelten. Das Zitat heisst deshalb `beleg` und steht nur da, wo es eines gibt; der
            # verneinte Fall traegt gar keine Prosa, denn "nichts deklariert" braucht keinen Satz.
            "not_a_defect": ({"value": True,
                              "source": ("declared exception `messung_ohne_fund` in "
                                         + OBJEKTKLASSEN_REL),
                              "beleg": _OHNE_FUND.get(k)}
                             if k in _OHNE_FUND else {"value": False}),
            # ART NICHT GERATEN. Die Objektklassen unterscheiden nach HERKUNFT
            # (S/N/A/R/Z/G), nicht nach security/quality: `fund_sicherheit_und_korrektheit`
            # mischt beides, `fund_nachtrag` sagt ueber die Art nichts. Die erste Fassung
            # leitete `kind` daraus ab und machte N16 — eine Shell-Injection — zu `quality`.
            # Nach 1A wandert, was gemessen ist; der Rest traegt NOT MEASURED mit Grund.
            "kind": None,
            "kind_state": "NOT MEASURED",
            # DIE SPRACHE DES TRAEGERS IST DIE, DIE ER DEKLARIERT (Codex r3999621601). Er fuehrt
            # `language: en` und trug hier deutsche Prosa. Gemessen waren es sechs Feldarten;
            # eine davon rendert in zwei der drei Ansichten, fuenf in keiner — aber der Traeger
            # selbst wird gelesen, also zaehlt jede. Wer ein Dokument nach seiner Sprachangabe
            # auswaehlt, bekam etwas anderes, als die Angabe sagt.
            "kind_reason": ("the object classes separate by origin, not by kind; no source "
                            "carries a security or quality assignment, and it is decided per "
                            "finding rather than derived"),
            "title": _titel(stueck.decode("utf-8"), k, fundart, kopf),
            "class_id": None,
            "class_state": "NOT MEASURED",
            "class_reason": "the source carries no class identifiers",
            "objektklasse": e.get("klasse"),
            "objektklasse_begruendung": e.get("warum_diese_klasse"),
            "severity": _severity(k, _severity_aus_tabelle(stueck.decode("utf-8"), kopf)
                                  if fundart == "tabelle_spalte1" else None),
            "status": _status(k,
                              _status_aus_tabelle(stueck.decode("utf-8"), kopf)
                              if fundart == "tabelle_spalte1" else None,
                              _status_aus_ueberschrift(stueck.decode("utf-8"), k),
                              _status_aus_abschnitt(e_text, von)
                              if fundart == "prosa_zusage" else None,
                              fundart),
            "evidence": [{
                "path": f"{EVIDENZ_REL}/{k}.md",
                "sha256": hashlib.sha256(stueck).hexdigest(),
                "role": "historical_record",
                "source_path": e_rel,
                "source_sha256": e_qd,
                "byte_range": [von, bis],
                "fundart": fundart,
            }],
            "last_measured": None,
            "last_measured_state": "NOT MEASURED",
            "last_measured_reason": ("the source names the day it was produced, not the time "
                                     "each finding was last measured"),
        })

    luecken = []
    for name, g in (ok.get("luecken_in_der_nummernfolge") or {}).items():
        if name.startswith("_") or not isinstance(g, dict):
            continue
        luecken.append({"range": name.replace("_bis_", " bis "), "count": g.get("anzahl"),
                        "state": g.get("marke"), "reason": g.get("grund")})

    return {
        "schema": "proofbundle.findings_register.v2",
        "profile_version": "0.1",
        "document_id": f"urn:b7n0de:findings-register:{V2_FASSUNG.replace('.', '')}",
        "register_revision": revision,
        "issuer": "b7n0de",
        # DIE SPRACHANGABE WAR EINE HALBE WAHRHEIT (Codex r3999621601). Der Traeger fuehrte
        # `language: en` und trug deutsche Prosa; wer ein Dokument nach dieser Angabe auswaehlt,
        # bekam etwas anderes, als sie sagt.
        #
        # UEBERSETZEN IST HIER KEINE OPTION, und das ist der Kern. Gemessen stammen 79 Titel und
        # 33 Klassenbegruendungen WORTWOERTLICH aus `RESTRISIKO_600.md`, einer deutschen Quelle,
        # und die Belegdateien sind byte-gepinnt: `pruefe_v2` rechnet ihren Digest gegen genau
        # diese Bytes. Eine Uebersetzung waere eine Faelschung der Evidenz. Ein Zitat behaelt seine
        # Sprache; das ist keine Schwaeche des Dokuments, sondern die Bedingung dafuer, dass es
        # nachrechenbar bleibt.
        #
        # Deshalb wird die Angabe WAHR gemacht statt der Inhalt passend: `language` beschreibt die
        # ERZEUGTE Prosa dieses Traegers, und die ist jetzt durchgaengig englisch. Was zitiert ist,
        # steht daneben mit seiner eigenen Sprache und seiner Quelle. Eine Angabe, die ihren
        # Geltungsbereich nennt, sagt mehr als eine, die ihn verschweigt.
        "language": "en",
        "language_scope": {
            "generated_prose": "en",
            # THE FORMS ACTUALLY USED, DERIVED — never a hand kept list beside the data.
            #
            # A carrier that names a find form it did not use publishes a rule for nothing, and one
            # that omits a form it DID use leaves those titles without a declared derivation while
            # looking complete. Both are the class this block exists against, so the set is read
            # off the records rather than written down: exactly the forms that produced a title
            # here, each with the rule the producer applied.
            # THE RULE IS DATA, AND NOTHING RESTATES IT HERE.
            #
            # Two review rounds took the same wrong turn out of me. The first carrier declared the
            # rule as one English sentence, and the contract asked whether that sentence contains
            # the words `wrap` and `cut`; it did, and the rule was wrong for 145 of 150 values.
            # The repair made the rule structured data and kept a rendered sentence beside it in
            # `inWords`, and the next round changed that sentence to say `never marked with a
            # trailing ellipsis` while the rule still said `ellipsis: true`. All 28 cases stayed
            # green, because a keyword check accepts a word inside its own negation.
            #
            # A longer phrase would have been defeated by other wording, so the answer is not a
            # better lexical check. A free-text field beside structured data is a SECOND source of
            # truth, and two sources drift; the carrier therefore stores the rule and nothing
            # else. Prose for a human is RENDERED where it is displayed, by `regel_als_satz`, from
            # this same data. A sentence that is not stored cannot contradict the rule.
            "title_derivation": {fa: NORMALISIERUNG_JE_FUNDART[fa] for fa in sorted(
                {r["evidence"][0]["fundart"] for r in records})},
            # JE QUELLE EIN EINTRAG, und das ist eine Korrektur an der ersten Fassung dieses
            # Blocks. Sie nannte EINE Quelle fuer Felder aus ZWEI Dateien — gemessen kommen 145
            # Titel aus dem Quellregister und 153 weitere Zeichenketten aus der
            # Objektklassen-Datei. Eine Herkunftsangabe, die auf die falsche Datei zeigt, ist
            # nicht nachrechenbar, und nachrechenbar ist der ganze Zweck dieses Blocks.
            # `tests/test_die_sprachangabe_deckt_was_sie_sagt.py` rechnet ihn jetzt nach: jedes
            # als zitiert deklarierte Feld MUSS in seiner genannten Quelle woertlich vorkommen.
            "quoted_from_source": [
                # ONE ENTRY PER SHEET ACTUALLY QUOTED FROM. `_quellen` carries exactly the files
                # evidence was cut out of, so the block cannot name fewer than it used.
                *({"language": SPRACHE_JE_BLATT.get(rel, _SPRACHE_DER_RISIKOBLAETTER),
                   "source": rel,
                   "fields": ["records[].title"],
                   # THE CLAIM SAYS WHAT THE VALUE IS, and the first version said more.
                   #
                   # A review round on 2026-09-20 put it plainly: a normalised, shortened title is
                   # not a verbatim quotation, and calling it one publishes provenance a reader
                   # cannot check against the named source. My own first answer to that was the
                   # wrong way round — I made the CHECKER tolerant instead of making the CLAIM
                   # accurate. A check bent to fit a claim measures the claim, not the source.
                   #
                   # So the normalisation is DECLARED, here, in the same block that names the
                   # source. A reader applies it and gets the source bytes back; the contract
                   # applies exactly this rule and nothing wider.
                   "normalisation": NORMALISIERUNG_DER_TITEL,
                   "why": ("headings taken from the source register and normalised by the rule "
                           "named above; the evidence files are byte pinned and digest checked, "
                           "so translating them would falsify the evidence they exist to "
                           "reproduce")}
                  for rel in sorted(_quellen)),
                {"language": _SPRACHE_DER_QUELLE, "source": OBJEKTKLASSEN_REL,
                 "fields": ["records[].objektklasse_begruendung",
                            "records[].not_a_defect.beleg",
                            "inventory.coverage_gaps[].reason",
                            "inventory.cross_count._auflage",
                            "inventory.cross_count.warum_zu_viel_je_kennung.*"],
                 "why": ("reasons carried over verbatim from the object class file, which is "
                         "itself digest bound to the source register")},
            ],
        },
        "issued_at": generated_at[:10],
        "generated_at": generated_at,
        "release_subject": {"name": "proofbundle", "version": V2_FASSUNG,
                            "tag": f"v{V2_FASSUNG}"},
        # DIE BEWERTUNGSGRENZE IST KEINE EIGENSCHAFT DES ERZEUGUNGSLAUFS (Codex r4000054881).
        # Sie stand auf `generated_at`, also auf dem Zeitpunkt, an dem dieser Befehl lief. Gemessen:
        # `baue_v2(..., "2099-01-01T00:00:00Z")` meldet null Fehler und laesst beide Ansichten eine
        # Bewertungsgrenze von 2099 behaupten, obwohl kein Eintrag in 2099 nachgemessen wurde. Ein
        # spaeteres Neuerzeugen haette die oeffentliche Grenze allein durch das Datum vorgerueckt.
        #
        # Sie kommt jetzt aus dem Stand, ueber den das Register spricht: dem Messzeitpunkt der
        # Quelle, wie die Objektklassen-Datei ihn fuehrt. Laesst er sich nicht lesen, steht NOT
        # MEASURED mit Grund — nie ein Rueckfall auf die Uhr des Laufs, denn das war der Fehler.
        "assessment_cutoff": _bewertungsgrenze(ok),
        "inventory": {
            # EVERY source used stands here, not only the one of the line. An inventory that
            # keeps quiet about a file evidence was cut from is not an inventory.
            "source_documents": [{"path": rel, "sha256": _quellen[rel][2],
                                  "identifiers": sum(
                                      1 for r in records
                                      if r["evidence"][0]["source_path"] == rel)}
                                 for rel in sorted(_quellen)]
            + [{"path": OBJEKTKLASSEN_REL,
                "sha256": hashlib.sha256(
                    (repo / OBJEKTKLASSEN_REL).read_bytes()).hexdigest(),
                "identifiers": len(ok["eintraege"])}],
            "identifiers_total": len(ok["eintraege"]),
            "identifiers_in_this_register": len(records),
            "identifiers_without_evidence": ohne_fundstelle,
            "coverage_gaps": luecken,
            "cross_count": _gegenrechnung(ok, records, repo),
            "assurance_checks": _zusicherungen(text, records),
        },
        "records": records,
        # NICHT ANWENDBAR WAR DAS FALSCHE WORT (Codex 3999796576). Es liest sich wie "eine Signatur
        # ist hier ohne Bedeutung", und genau das Gegenteil stimmt: dieser Traeger IST fuer den
        # Signierweg gebaut, er ist nur noch nicht durch ihn gegangen. GEMESSEN: der `--v2`-Lauf
        # schreibt Traeger und Ansichten und endet mit 0, ohne `emit` oder `assemble` je zu rufen.
        # Ein Leser konnte den Aussteller damit nicht pruefen und las im selben Feld, das sei
        # bauartbedingt so.
        #
        # DER ZUSTAND HEISST JETZT, WAS ER IST, und er sagt beides: was FEHLT und was es BRAEUCHTE.
        # Signieren selbst bleibt eine Owner-Tuer — der private Schluesselteil liegt beim Owner, und
        # diese Sitzung hat ihn nicht. Was in ihrer Macht steht, ist die ehrliche Auskunft.
        "signature": {"state": "UNSIGNED",
                      "reason": ("this carrier has NOT been through the signing path; it was "
                                 "written by the generator alone, so the issuer named above is "
                                 "asserted by the document and not attested by anyone"),
                      "what_would_change_it": ("running the emit and assemble path over the "
                                               "canonical bytes of this body, with the private "
                                               "half of the key that stays with the owner"),
                      "consequence_for_the_reader": ("treat this as an unauthenticated record; a "
                                                     "coordinated change of register and evidence "
                                                     "cannot be detected from the document alone")},
    }


def _zusicherungen(text: str, records: list) -> list:
    """Die Zusicherungen der Quelle gegen ihre eigenen Daten gerechnet.

    WOZU. Die Prosa sagt ueber der A-Tabelle: "None of them changes the assurance
    0 open P0/P1: that count speaks about P0 and P1, and EVERY ENTRY HERE IS P2 OR P3."
    Gemessen an derselben Tabelle: A4 traegt P1. Die Zusicherung STIMMT — der einzige P1
    der ganzen Quelle ist `closed` —, aber ihre BEGRUENDUNG ist von der eigenen Tabelle
    drei Zeilen darunter widerlegt. Wuerde A4 je wieder geoeffnet, bliebe der Satz stehen
    und waere dann doppelt falsch: die Begruendung schon heute, die Zusicherung dann auch.

    Deshalb wird die Zusicherung hier GERECHNET statt zitiert, mit der Prosa-Begruendung
    als eigenem Feld daneben.
    """
    import re  # noqa: PLC0415
    # UEBER DIE DATENSAETZE, NICHT UEBER EINEN REGEX AUF DEN ROHTEXT (Codex r3999820857).
    #
    # Die alte Fassung suchte `| <Kennung> | P0/P1 | … |` — also ausschliesslich Zeilen der
    # A-Tabelle, weil nur dort die Schwere in Spalte zwei steht. Gemessen sind das 1 von 145
    # Datensaetzen; alle Funde in UEBERSCHRIFTENFORM (S, R, Z, G) und alle Eintraege aus der Liste
    # des Erzeugers waren strukturell unsichtbar. Ein offener P0 oder P1 aus diesen Mengen haette
    # `holds` nicht beruehrt, und die Zusicherung "0 open P0/P1" haette weiter gehalten.
    #
    # Der Fund nennt das eine Faehigkeit; gemessen am heutigen Bestand tritt sie NICHT ein, denn
    # kein Eintrag ausserhalb der A-Tabelle traegt heute P0 oder P1. Das ist genau der Unterschied
    # zwischen einem falschen Bestehen und der MOEGLICHKEIT eines falschen Bestehens, und beides
    # gehoert benannt.
    #
    # Gerechnet wird jetzt ueber die Datensaetze, die Schwere UND Zustand je aus einer benannten
    # Quelle tragen. Damit zaehlt dieselbe Menge, ueber die das Register spricht.
    hoch = []
    for r in records:
        sev = (r.get("severity") or {}).get("value")
        if sev not in ("P0", "P1"):
            continue
        st = r.get("status") or {}
        hoch.append({"id": r["id"], "severity": sev,
                     "state": st.get("value") or st.get("state") or "NOT MEASURED",
                     "state_source": st.get("source") or st.get("reason", "")[:60]})
    # EIN UNBEKANNTER ZUSTAND IST NICHT "GESCHLOSSEN". Die alte Fassung fragte, ob der Zustandstext
    # mit "closed" beginnt — was jeden nicht gemessenen Zustand stillschweigend als offen zaehlte
    # und umgekehrt jede fremde Schreibweise als offen. Hier zaehlt nur, was ausdruecklich zu ist.
    offen = [h for h in hoch if h["state"] != "closed"]
    anmerkung = None
    if re.search(r"every entry here is P2 or P3", text) and hoch:
        # ERZEUGTE PROSA, ALSO IN DER DEKLARIERTEN SPRACHE — und dieses Feld war der eine
        # Rueckstand der Sprachrunde. Es stand als ZITAT deklariert, war aber selbst geschrieben;
        # eine Deklaration, die mehr behauptet, als sie traegt, ist genau die Klasse, gegen die
        # der Sprachblock gebaut wurde. Gemessen: 153 der 154 deutschen Zeichenketten sind
        # woertliche Zitate, diese eine nicht.
        anmerkung = ("the prose above the severity table justifies '0 open P0/P1' with "
                     "'every entry here is P2 or P3'. Measured against that same table: "
                     + ", ".join(f"{h['id']} carries {h['severity']}" for h in hoch)
                     + ". The assurance holds because that entry is closed, not for the reason "
                       "the sentence gives. A sentence that justifies a true statement with a "
                       "false premise survives the change that makes it false.")
    # DIE UEBERSPRUNGENEN GEHOEREN IN DIE ZUSICHERUNG (Codex 4000140168).
    #
    # Die Schleife oben ueberspringt jeden Datensatz, dessen Schwere NICHT P0 oder P1 ist — und
    # damit auch jeden, dessen Schwere GAR NICHT GEMESSEN ist. Beides sah gleich aus. GEMESSEN am
    # Bestand: 120 von 145 Datensaetzen tragen in Schwere UND Zustand NICHT MESSBAR, waehrend die
    # Zusicherung ueber die verbleibende Handvoll rechnete und `holds: true` meldete. Eine Aussage
    # ueber "0 offene P0/P1" spricht aber ueber die GANZE Menge, nicht ueber die Teilmenge, die
    # sich einstufen liess.
    #
    # NICHT EINGESTUFT IST WEDER HOCH NOCH NIEDRIG. Wer die Ungemessenen als "nicht P0/P1"
    # verbucht, hat sie stillschweigend freigesprochen; wer sie als offen zaehlt, erfindet Funde.
    # Der dritte Zustand ist der ehrliche: die Zusicherung ist UNBESTIMMT, und die Zahl der
    # Ungemessenen steht daneben. `holds` traegt dann None — kein `true`, das mehr behauptet, als
    # die Datenlage hergibt, und kein `false`, das einen Fund erfindet.
    ohne_einstufung = [r["id"] for r in records
                       if (r.get("severity") or {}).get("value") is None]
    bestimmbar = not ohne_einstufung
    grundgesamtheit = {
        "records_gesamt": len(records),
        "mit_schwere": len(records) - len(ohne_einstufung),
        "ohne_schwere": len(ohne_einstufung),
        "ohne_schwere_beispiele": ohne_einstufung[:8],
    }
    return [{
        "claim": "0 open P0/P1",
        "computed": {"p0_p1_total": len(hoch), "p0_p1_open": len(offen),
                     "entries": hoch, "open_entries": [h["id"] for h in offen],
                     "population": grundgesamtheit},
        "holds": (not offen) if bestimmbar else None,
        "holds_state": "MEASURED" if bestimmbar else "INDETERMINATE",
        "holds_reason": None if bestimmbar else (
            f"{len(ohne_einstufung)} of {len(records)} records carry no measured severity, so they "
            f"can be shown to be neither P0/P1 nor anything else; a claim about the whole "
            f"population cannot be established from the {len(records) - len(ohne_einstufung)} that "
            f"could be classified"),
        "prose_rationale_state": "REFUTED" if anmerkung else "NOT MEASURED",
        "prose_rationale_note": anmerkung,
    }]


def _gegenrechnung(ok: dict, records: list, repo=None) -> dict:
    """Die Fremdzaehlung GERECHNET — und gegen die Handzaehlung derselben Datei gehalten.

    DER DEFEKT, gemessen 2026-09-13. ``RESTRISIKO_600_OBJEKTKLASSEN.json`` traegt ZWEI
    richtige Zahlen: den historischen Stand der Fremdzaehlung (140 gleich, 0 fehlt, 2 zu
    viel — richtig fuer den 12.09. 13:16Z) und darunter ``gegen_den_heutigen_bestand``
    (140/0/5, richtig fuer heute, mit Begruendung je Kennung). Dieser Erzeuger reichte den
    OBEREN durch:

        "cross_count": ok.get("gegenrechnung_gegen_die_sollliste")

    Damit veroeffentlichten der Traeger und BEIDE Ansichten "2 extra", waehrend die
    aktuelle Zahl eine Ebene tiefer in derselben Datei stand. Nicht die Daten waren
    veraltet — der Leser griff in das falsche Fach. Die Probe, die es zeigt, ist eine
    Addition: 140 + 2 = 142, das Register traegt 145.

    ZWEITER TEIL DESSELBEN DEFEKTS, in der Ansicht: an die Liste war fest verdrahtet
    "named boundaries, not findings". Fuer G1/G2 stimmt das (zaehlt_als_fund = false);
    S121-S123 tragen zaehlt_als_fund = TRUE. Waere nur die Zahl korrigiert worden, haette
    der Satz drei FUNDE zu Grenzen erklaert. Eine Begruendung, die an einer variablen
    Liste klebt, wird irgendwann fuer etwas ausgesprochen, das sie nicht meint.

    DIE BAUART. Gerechnet wird aus der Kennungsliste der Fremdzaehlung, die die Eingabe
    mitfuehrt (``sollliste_kennungen``, gebunden ueber den bereits gefuehrten sha256).
    Die handgefuehrte Zahl ``gegen_den_heutigen_bestand`` bleibt stehen und wird NICHT
    ersetzt, sondern als ZWEITER LESER derselben Quelle dagegen gehalten: stimmen beide
    nicht ueberein, ist das Ergebnis ROT. Zwei Ableitungen mit verschiedener
    Fehlergeometrie sind billiger als eine Zahl, der man glauben muss — und das ist
    dieselbe Methode, die diesen Defekt gefunden hat.

    FAIL-CLOSED: fehlt die Kennungsliste, gibt es keine gerechnete Zahl, sondern
    NOT MEASURED mit Grund — nie ein stiller Rueckfall auf das historische Fach.
    """
    ein = ok.get("gegenrechnung_gegen_die_sollliste") or {}
    hand = ein.get("gegen_den_heutigen_bestand") or {}
    kopf = {
        "_auflage": ein.get("_auflage"),
        "quelle": ein.get("quelle"),
        "sha256_der_sollliste": ein.get("sha256_der_sollliste"),
        "stand_der_fremdzaehlung": ein.get("stand_der_fremdzaehlung"),
        "historisch": {k: ein.get(k) for k in ("gemessen_utc", "gleich", "fehlt", "zu_viel",
                                               "zu_viel_welche")},
    }
    soll = ein.get("sollliste_kennungen")
    if not isinstance(soll, list) or not soll:
        # ENGLISH, because this reason is GENERATED PROSE and the carrier declares `language:
        # en`. It never appeared in an output before 2026-09-20: line 600 carries the tally
        # block, so this branch was unreachable there. Line 610 has no external tally, the
        # branch fires, and the German sentence would have shipped into a view that says it is
        # English. A field is only as honest as the path nobody walked yet.
        return {**kopf, "state": "NOT MEASURED",
                "reason": ("the input carries no list `sollliste_kennungen`; without it there is "
                           "nothing to COMPUTE against the independent tally, and the historical "
                           "block would be a quotation from an earlier state")}
    # LINSE 1, Nebenfund 13.09.2026: `sorted()` ueber eine Menge mit unvergleichbaren Typen
    # (None neben str, int neben str) warf einen ROHEN TypeError — und zwar in `baue_v2`, also
    # VOR `pruefe_v2`. Ein Riegel, der mit einem Traceback endet statt mit einem Urteil, hat
    # keinen NOT-MEASURED-Pfad; er hat gar keinen. Eine Kennung ist eine Zeichenkette, und was
    # keine ist, wird BENANNT statt stillschweigend zu einer gemacht.
    fremd = [x for x in soll if not isinstance(x, str)] + \
            [r.get("id") for r in records if not isinstance(r.get("id"), str)]
    if fremd:
        return {**kopf, "state": "NOT MEASURED",
                "reason": (f"{len(fremd)} Kennung(en) sind keine Zeichenketten "
                           f"({[type(x).__name__ for x in fremd[:4]]}); eine Gegenrechnung ueber "
                           f"gemischte Typen ist keine Messung, sondern ein Zufall der Sortierung")}
    # DER DIGEST DER SOLLLISTE WURDE DURCHGEREICHT, NIE GEPRUEFT (Codex r3999944593). Der Block
    # nennt `quelle` und `sha256_der_sollliste` nebeneinander, und beides las sich wie eine
    # gepruefte Herkunft. Gemessen: die Funktion oeffnet keine Datei. Wer die eingebettete Liste
    # aendert und den Digest stehen laesst, bekommt eine gruene Herkunftsaussage ueber Bytes, die
    # niemand gesehen hat.
    #
    # EHRLICH IST HIER DREI ZUSTAENDE, nicht zwei. Die genannte Quelle liegt in einem ANDEREN
    # Repository (globe/staging/incoming/… des Hauses), von hier aus also nicht erreichbar. Eine
    # Pruefung, die nicht stattfinden kann, darf nicht wie eine bestandene aussehen: liegt die
    # Datei vor, wird gerechnet; liegt sie nicht vor, steht NICHT MESSBAR mit Grund; weicht sie ab,
    # ist es ein Fehler.
    import hashlib as _h  # noqa: PLC0415
    _quelle = ein.get("quelle")
    _soll_digest = ein.get("sha256_der_sollliste")
    _p = (repo / _quelle) if (repo is not None and _quelle) else None
    if not _soll_digest:
        herkunft = {"zustand": "NICHT MESSBAR",
                    "grund": "the input block names no sha256 for the tally list"}
    elif _p is None or not _p.is_file():
        herkunft = {"zustand": "NICHT MESSBAR", "quelle": _quelle, "erwartet": _soll_digest,
                    "grund": ("the named source is not reachable from this repository; the "
                              "digest is therefore NOT presented as verified but passed on as "
                              "unverified")}
    else:
        _ist = _h.sha256(_p.read_bytes()).hexdigest()
        herkunft = ({"zustand": "GEPRUEFT", "quelle": _quelle, "sha256": _ist}
                    if _ist == _soll_digest else
                    {"zustand": "ABWEICHEND", "quelle": _quelle,
                     "erwartet": _soll_digest, "gemessen": _ist,
                     "grund": "the named source carries different bytes than the block claims"})
    soll_ids, reg_ids = set(soll), {r["id"] for r in records}
    zu_viel, fehlt = sorted(reg_ids - soll_ids), sorted(soll_ids - reg_ids)
    gruende = hand.get("zu_viel_welche_grund") or {}
    gerechnet = {
        "gerechnet_aus": {"sollliste": len(soll_ids), "register": len(reg_ids)},
        "gleich": len(soll_ids & reg_ids),
        "fehlt": len(fehlt), "fehlt_welche": fehlt,
        "zu_viel": len(zu_viel), "zu_viel_welche": zu_viel,
        "warum_zu_viel_je_kennung": {k: gruende.get(k) or "NOT EXPLAINED" for k in zu_viel},
    }
    # ZWEITER LESER: die handgefuehrte Zahl derselben Datei, gegen die gerechnete gehalten.
    abweichung = None
    if hand:
        anders = [f for f in ("gleich", "fehlt", "zu_viel")
                  if hand.get(f) != gerechnet[f]]
        wl = set(hand.get("zu_viel_welche") or [])
        if wl != set(zu_viel):
            anders.append("zu_viel_welche")
        abweichung = anders or None
    # DER ZWEITE LESER IST EIN ZUSTAND, KEIN None. Linse 2 hat am 13.09.2026 gezeigt, warum:
    # fehlte `gegen_den_heutigen_bestand`, stand hier `uebereinstimmung: None`, `pruefe_v2` prueft
    # auf `is False` — und BEIDE Ansichten meldeten "145 equal, 0 missing, 0 extra", ohne mit
    # einem Wort zu sagen, dass der zweite Leser nie lief. Die Abwesenheit einer Pruefung sah
    # aus wie ihr Bestehen. Genau die Klasse, gegen die dieses Feld gebaut ist.
    if not hand:
        zweiter = {"zustand": "FEHLT",
                   "grund": ("die Eingabe fuehrt keinen Block `gegen_den_heutigen_bestand`; diese "
                             "Zahl hat damit nur EINEN Leser und ist nicht gegengerechnet")}
    elif abweichung:
        zweiter = {"zustand": "UNEINIG", "abweichende_felder": abweichung,
                   "grund": "gerechnet und handgezaehlt sagen Verschiedenes"}
    else:
        zweiter = {"zustand": "EINIG", "abweichende_felder": None}
    return {**kopf, **gerechnet, "zweiter_leser": zweiter, "herkunft_der_sollliste": herkunft}


def pruefe_belege_auf_platte(doc, repo) -> list[str]:
    """Die Datei unter `path` oeffnen und gegen `sha256` halten. Leer heisst gruen.

    WARUM ES DIESE FUNKTION GIBT, gemessen 13.09.2026 beim Nachmessen von Feld 5 des
    Zitatpakets G1 (Auftrag `20260912T1242Z`): `pruefe_v2` rechnete den Digest gegen
    `quelle[von:bis]` und OEFFNETE DIE DATEI NIE, die der Traeger unter `path` nennt. Ein
    geloeschter oder veraenderter Beleg blieb gruen. Und weil `schreibe_v2` der Datei einen
    Herkunftskopf voranstellte, stimmte `sha256sum <path>` bei KEINEM der 145 Belege mit
    dem Feld daneben — 145 von 145 gemessen. Der Owner-Auftrag verlangt das Gegenteil:
    "Der Digest muss nach der Veroeffentlichung mit 6.1 von jedem nachrechenbar sein, ohne
    dass wir ihm erklaeren muessen, was wir gehasht haben."

    Deshalb traegt die Belegdatei jetzt GENAU die Bytes ihres Bereichs und nichts sonst.
    Die Herkunft steht im Traeger — in `source_path`, `source_sha256`, `byte_range` und
    `fundart` —, wo sie ohnehin schon stand. Zwei Traeger derselben Angabe driften; einer,
    der sich nachrechnen laesst, tut es nicht.
    """
    import hashlib  # noqa: PLC0415
    fehler = []
    for r in doc["records"]:
        for b in r.get("evidence", []):
            p = repo / b["path"]
            if not p.is_file():
                fehler.append(f"{r['id']}, Belegdatei fehlt: {b['path']}")
                continue
            ist = hashlib.sha256(p.read_bytes()).hexdigest()
            if ist != b["sha256"]:
                fehler.append(
                    f"{r['id']}, Belegdatei traegt einen anderen Digest als das Feld: "
                    f"Feld {b['sha256'][:12]}, Datei {ist[:12]}")
    return fehler


def _signatur_lage(doc) -> tuple[str, str]:
    """Der EINE Ausgang fuer die Frage, ob dieser Traeger echt ist.

    ANWESENHEIT IST KEINE PRUEFUNG, und genau das stand hier (Codex r4001142831, P2, am Kopf
    fc2bdc57 nachgestellt). `pruefe_v2` verlangte bei vorhandenem `sig_b64` nur, dass `alg` und
    `public_key_b64` DA sind, und `_signaturzeile` schrieb daraufhin "Signed, ed25519.".
    Gemessen: mit dem Block {"alg": "ed25519", "public_key_b64": "not base64",
    "sig_b64": "not a signature"} meldete der Pruefer NULL Fehler und die Ansicht nannte den
    Traeger signiert. Eine Faelschung aenderte kein einziges Urteil.

    Warum ein gemeinsamer Ausgang und nicht zwei Pruefungen. Pruefer und Ansicht beantworteten
    dieselbe Frage getrennt, und nur einer von beiden wurde spaeter geschaerft — das ist dieselbe
    Klasse eine Ebene hoeher. Wer hier etwas aendert, aendert es fuer beide.

    FAIL-CLOSED bei fehlender Bibliothek. Ohne `cryptography` ist die Signatur NICHT PRUEFBAR,
    und das ist ein Fehler, kein Bestehen. Ein Pruefer, der bei fehlendem Werkzeug gruen meldet,
    behauptet das Gegenteil dessen, was er gemessen hat.

    THE KEY IS JUDGED BEFORE THE SIGNATURE (SPEC section 4b; register entry
    `SMALL-ORDER-KEY-AT-CARRIER-SIGNATURE-01`, target 6.2.0). This exit delegated to the SPEC
    section 4a profile, which accepts small-order components, so under a low-order key a signature
    made with no private key verified. Measured on 126ed1dc: the identity point `0100..00` as key
    with the signature R = identity, S = 0 came back `VERIFIZIERT`, and both generated views printed
    "Signed and verified against the canonical body, ed25519."; 32 zero bytes as key and 64 as
    signature came back `VERIFIZIERT` for 7 of 16 bodies of the line-610 carrier
    (`register_revision` 0..15). A key the trust-anchor rule refuses is now `KEY_REFUSED`:
    `pruefe_v2` counts it as an error and the views say the carrier is unauthenticated. The
    carrier's key is no in-band exception here, because
    nothing pins it: this exit is the only check between that key and the word "verified".

    Returns (state, detail). The state is `FEHLT`, `UNSIGNED`, `VERIFIZIERT`, `GEBROCHEN`,
    `KEY_REFUSED` or `NICHT_PRUEFBAR`.
    """
    import binascii  # noqa: PLC0415
    s = doc.get("signature")
    if not isinstance(s, dict) or not s:
        return "FEHLT", "der Traeger sagt ueber seine Echtheit gar nichts"
    if not s.get("sig_b64"):
        return "UNSIGNED", str(s.get("state") or "UNKNOWN")
    if not (s.get("alg") and s.get("public_key_b64")):
        return "NICHT_PRUEFBAR", ("eine Signatur ohne Verfahren oder oeffentlichen Schluessel "
                                  "ist nicht pruefbar")
    if s.get("alg") != "ed25519":
        return "NICHT_PRUEFBAR", f"unbekanntes Verfahren: {s.get('alg')!r}"
    try:
        from proofbundle._wire_b64 import decode_b64  # noqa: PLC0415
        from proofbundle.signature import (  # noqa: PLC0415
            TRUST_ANCHOR_REFUSAL, ed25519_trust_anchor_weakness, verify_ed25519_pinned)
    except ImportError as e:
        return "NICHT_PRUEFBAR", (f"die Signaturbibliothek fehlt ({e.name}) — NICHT GEMESSEN, "
                                  f"und nicht gemessen ist keine Freigabe")
    try:
        schluessel = decode_b64(s["public_key_b64"])
        roh = decode_b64(s["sig_b64"])
    except (binascii.Error, ValueError) as e:
        return "GEBROCHEN", f"Signatur oder Schluessel ist kein kanonisches base64 ({e})"
    grund = ed25519_trust_anchor_weakness(schluessel)
    if grund == "malformed":
        # Before the rule this length failure surfaced from the key constructor as GEBROCHEN, and
        # it stays GEBROCHEN: a key of the wrong length is a broken block, not a weak key.
        return "GEBROCHEN", f"the public key is {len(schluessel)} bytes, not the 32 of an Ed25519 key"
    if grund is not None:
        return "KEY_REFUSED", (f"the public key is a {grund} Ed25519 key, refused as a trusted key: "
                               f"{TRUST_ANCHOR_REFUSAL[grund]}")
    if not verify_ed25519_pinned(schluessel, roh, canonical_bytes(doc)):
        return "GEBROCHEN", "die Signatur haelt ueber den kanonischen Rumpf nicht"
    return "VERIFIZIERT", str(s.get("alg"))


def pruefe_v2(doc, repo) -> list[str]:
    """STABILE CODES statt Prosa fuer die Gegenrechnungs-Meldungen (`[GR-...]`).

    Gemessen 13.09.2026 an einem eigenen Fehler: der Vertrag filterte mit
    `"tragfaehige Begruendung" in f` — einem Satzfragment. Beim naechsten Umbau aenderte sich
    der Satz, der Filter traf nichts mehr, und der Test meldete daraufhin „alle Platzhalter
    bestehen den Boden", obwohl der Boden sie fing. **Ein Orakel, das an Prosa haengt, misst die
    Schreibweise seines Gegenstands statt dessen Verhalten** — dieselbe Klasse, gegen die dieses
    Modul in derselben Nacht mehrfach umgebaut wurde. Wer die Meldungstexte aendert, darf die
    Codes NICHT aendern; sie sind der Vertrag, der Satz ist die Erklaerung.

    Die Regeln, die der Erzeuger erzwingt. Leer heisst, die Ausgabe darf entstehen.

    Uebernommen aus dem Strukturbeispiel vom 11.09. und um die Belegbindung erweitert: ein
    Beleg zaehlt nur, wenn seine Bytes noch die der Quelle sind — ein Byte genuegt.

    NACHTRAG 13.09.2026, gemessen: der Bytebereich wurde NIE auf Plausibilitaet geprueft,
    und Python schneidet klaglos. `roh[500:400]` und `roh[10_000_000:10_000_001]` ergeben
    beide `b''`, dessen sha256 die feste Konstante e3b0c442… ist — beides gemessen, beides
    ging durch diesen Pruefer OHNE Fehler. Ein Eintrag konnte damit einen Beleg fuehren,
    der NULL Bytes der Quelle traegt, und dabei den Digest korrekt fuehren. Gefunden von
    der Gegenlese-Linse vom 12.09., nachgemessen bevor er angenommen wurde. Im heutigen
    Bestand kommt er NICHT vor (145 von 145 Bereiche sind gesund) — das ist die FAEHIGKEIT
    eines falschen Bestehens, nicht sein Eintreten.
    """
    import hashlib  # noqa: PLC0415
    fehler = []
    for r in doc["records"]:
        kid = r["id"]
        if not r.get("evidence"):
            fehler.append(f"{kid}, kein Beleg")
        for b in r.get("evidence", []):
            if b.get("role") not in BELEGROLLE:
                fehler.append(f"{kid}, Belegrolle unbekannt: {b.get('role')!r}")
            q = repo / b["source_path"]
            if not q.is_file():
                fehler.append(f"{kid}, Quelle fehlt: {b['source_path']}")
                continue
            roh = q.read_bytes()
            if hashlib.sha256(roh).hexdigest() != b["source_sha256"]:
                fehler.append(f"{kid}, die Quelle hat sich seit dem Schnitt geaendert")
                continue
            br = b.get("byte_range")
            if (not isinstance(br, list) or len(br) != 2
                    or not all(isinstance(x, int) for x in br)):
                fehler.append(f"{kid}, Bytebereich ist kein Paar ganzer Zahlen: {br!r}")
                continue
            von, bis = br
            if not (0 <= von < bis <= len(roh)):
                fehler.append(
                    f"{kid}, Bytebereich unmoeglich: [{von}, {bis}] in einer Quelle von "
                    f"{len(roh)} B — ein leerer oder umgedrehter Schnitt ist kein Beleg")
                continue
            if hashlib.sha256(roh[von:bis]).hexdigest() != b["sha256"]:
                fehler.append(f"{kid}, Beleg veraendert — der Bytebereich traegt andere Bytes")
        if r["kind"] is None:
            if r.get("kind_state") not in LUECKENWOERTER:
                fehler.append(f"{kid}, Art fehlt ohne Lueckenwort")
            elif not r.get("kind_reason"):
                fehler.append(f"{kid}, Lueckenwort bei der Art ohne Grund")
        elif r["kind"] not in {"security", "quality"}:
            fehler.append(f"{kid}, Art unbekannt: {r['kind']!r}")
        if r["kind"] == "quality" and r.get("vex_statements"):
            fehler.append(f"{kid}, Qualitaetsfund mit VEX-Aussage")
        sev = r.get("severity") or {}
        if sev.get("value") is None and sev.get("state") not in LUECKENWOERTER:
            fehler.append(f"{kid}, Schwere fehlt ohne Lueckenwort")
        if sev.get("state") in LUECKENWOERTER and not sev.get("reason"):
            fehler.append(f"{kid}, Lueckenwort ohne Grund bei der Schwere")
        for feld in ("class_state", "last_measured_state"):
            if r.get(feld) and r[feld] not in LUECKENWOERTER:
                fehler.append(f"{kid}, {feld} ist kein Lueckenwort: {r[feld]!r}")
    # ONE IDENTIFIER, ONE RECORD. Measured by a lens: two entries of the same identifier from two
    # sources produced two records, the sum check stayed arithmetically true, and the cross count
    # silently collapsed the duplication into a set.
    _ids = [r.get("id") for r in doc["records"]]
    _doppelt = sorted({x for x in _ids if _ids.count(x) > 1})
    if _doppelt:
        fehler.append(f"zwei oder mehr Datensaetze tragen dieselbe Kennung: {_doppelt}")
    inv = doc["inventory"]
    # DIE QUELL-DIGESTS DES INVENTARS WURDEN NIE NACHGERECHNET (Codex r3999918378, P1). Die
    # Belegeintraege tragen je einen `source_sha256`, und DER wird geprueft — aber
    # `inventory.source_documents[]` fuehrt eine ZWEITE Digestangabe ueber dieselben Dateien, und
    # sie stand in keiner Pruefung. Gemessen am Kopf d6b24ef war genau das eingetreten: der Traeger
    # nannte fuer RESTRISIKO_600_OBJEKTKLASSEN.json einen Digest, den die Datei nicht mehr trug,
    # und `pruefe_v2` meldete null Fehler. Zwei Angaben ueber dieselbe Sache, von denen nur eine
    # geprueft wird, driften — und die ungeprueftere ist die, die ein Leser zuerst sieht.
    # DIE INNERE HERKUNFTSANGABE WURDE NIE GEPRUEFT (Codex r4000054882). Der Erzeuger hasht die
    # Objektklassen-Datei als GANZES und uebernimmt ihre Aussage ueber die Bytes von
    # RESTRISIKO_600.md ungeprueft. Gemessen: 64 Nullen in `gemessen_an.sha256`, und der Lauf endet
    # mit 0 und meldet gruen — ein in sich widerspruechlicher Herkunftspfad mit gutem Urteil.
    # Eine Herkunft, die auf eine zweite Herkunft zeigt, ist erst geprueft, wenn beide es sind.
    try:
        _ok_h = json.loads((repo / OBJEKTKLASSEN_REL).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        fehler.append(f"Herkunft: {OBJEKTKLASSEN_REL} nicht lesbar ({type(e).__name__})")
        _ok_h = None
    if isinstance(_ok_h, dict):
        # KEINE AUSSAGE IST NICHT DASSELBE WIE EINE FALSCHE AUSSAGE, und die erste Fassung dieses
        # Riegels hat beides verwechselt. Sie verlangte den Block unbedingt und brach damit zwei
        # Vertraege, die einen MINIMALEN Wegwerf-Baum bauen, um eine ganz andere Eigenschaft zu
        # messen — deren Objektklassen-Datei fuehrt zu Recht nur `eintraege`. Die zwei roten Tests
        # hatten recht.
        #
        # Gefragt ist hier die WIDERSPRUCHSFREIHEIT einer vorhandenen Herkunftsangabe. Fehlt sie
        # ganz, gibt es nichts zu widerlegen. Dass der ECHTE Bestand sie fuehrt, ist eine eigene
        # Zusicherung und steht in tests/test_die_quellangaben_des_traegers_werden_nachgerechnet.py;
        # so kann sie weder hier still verschwinden noch dort unbemerkt falsch werden.
        _ga = _ok_h.get("gemessen_an")
        _d, _s = (_ga or {}).get("datei"), (_ga or {}).get("sha256")
        if _ga is None:
            pass                          # keine Herkunftsangabe, also keine widerspruechliche
        elif not _d or not _s:
            fehler.append("Herkunft: `gemessen_an` steht da, nennt aber keine Datei oder keinen "
                          "Digest — eine halbe Angabe ist nicht pruefbar")
        else:
            _p = repo / _d
            if not _p.is_file():
                fehler.append(f"Herkunft: `gemessen_an.datei` fehlt: {_d!r}")
            else:
                _ist = hashlib.sha256(_p.read_bytes()).hexdigest()
                if _ist != _s:
                    fehler.append(
                        f"Herkunft: {_d} traegt {_ist[:12]}, `gemessen_an.sha256` nennt "
                        f"{str(_s)[:12]} — die Objektklassen-Datei widerspricht sich ueber ihre "
                        f"eigene Quelle")
    # DIE ZEITMARKE WURDE NIE GEPRUEFT (Codex r3999621598). Gemessen: `--generated-at x` endet mit
    # 0 und meldet gruen, und der Traeger fuehrt danach `issued_at`, `generated_at` und
    # `assessment_cutoff` je als "x". Auch `2026-13-45T99:99:99Z` kommt durch — Monat 13, Tag 45,
    # Stunde 99. Eine strukturell ungueltige Registerform wird damit als erfolgreich geprueft
    # veroeffentlicht.
    #
    # GEPRUEFT WIRD MIT DEM VORHANDENEN PRUEFER, NICHT MIT EINEM ZWEITEN. `findings_register.py`
    # traegt `_freshness_error` seit Langem: Form, Zukunft und Alter in einer Funktion, mit dem
    # stabilen Code REGISTER_STALE. Ihn hier nachzubauen waere ein zweiter Erzeuger fuer dieselbe
    # Frage — genau die Klasse, die dieses Haus ausdruecklich verbietet, und ich bin ihr in dieser
    # Sitzung schon einmal aufgesessen. Deshalb importiert statt getippt.
    try:
        import importlib.util as _iu  # noqa: PLC0415
        _s = _iu.spec_from_file_location("_fr_frische", REPO / "scripts" / "findings_register.py")
        _fr = _iu.module_from_spec(_s)
        _s.loader.exec_module(_fr)
        _zeitfehler = _fr._freshness_error({"generated_at": doc.get("generated_at")})
    except Exception as e:  # noqa: BLE001 — ohne Pruefer kein Urteil, und das ist keine Freigabe
        _zeitfehler = (f"die Zeitmarke ist NICHT PRUEFBAR ({type(e).__name__}: {e}) — "
                       f"scripts/findings_register.py traegt den Pruefer, er ist hier nicht ladbar")
    if _zeitfehler:
        fehler.append(f"Zeitmarke: {_zeitfehler}")
    # DIE ECHTHEITSAUSKUNFT GEHT INS URTEIL EIN (Codex 3999796576). Ein Block, der nur
    # dasteht, ist eine Notiz; gefordert ist ein BEKANNTER Zustand mit Grund, und wenn eine
    # Signatur behauptet wird, muessen ihre Teile auch da sein.
    _sig = doc.get("signature")
    _zustand, _detail = _signatur_lage(doc)
    if _zustand == "FEHLT":
        fehler.append(f"Signatur: {_detail}")
    elif _zustand == "NICHT_PRUEFBAR":
        fehler.append(f"Signatur: {_detail}")
    elif _zustand == "GEBROCHEN":
        fehler.append(f"Signatur: sie ist da und sie haelt nicht — {_detail}")
    elif _zustand == "KEY_REFUSED":
        # A refused key is an error of the carrier, like a signature that does not hold.
        fehler.append(f"Signatur: the key cannot stand as a trusted key — {_detail}")
    elif _zustand == "VERIFIZIERT":
        pass
    else:
        if _sig.get("state") not in ("UNSIGNED", *LUECKENWOERTER):
            fehler.append(f"Signatur: unbekannter Zustand ({_sig.get('state')!r})")
        if not _sig.get("reason"):
            fehler.append("Signatur: ein Zustand ohne Grund ist eine leere Marke")
        if _sig.get("state") == "UNSIGNED" and not _sig.get("consequence_for_the_reader"):
            fehler.append("Signatur: UNSIGNED ohne die Folge fuer den Leser — wer die Einschraenkung "
                          "nicht nennt, veroeffentlicht sie auch nicht")
    _bg = doc.get("assessment_cutoff")
    if isinstance(_bg, dict):
        if _bg.get("state") not in LUECKENWOERTER or not _bg.get("reason"):
            fehler.append("Bewertungsgrenze: Lueckenwort ohne Grund")
    elif not isinstance(_bg, str) or not _bg:
        fehler.append(f"Bewertungsgrenze: weder Datum noch Lueckenwort ({_bg!r})")
    else:
        # NICHTLEER IST KEIN DATUM (Codex 4000140173). Bis hierher genuegte eine nichtleere
        # Zeichenkette, und damit kam "2026-99-99" durch den Pruefer wie durch den Erzeuger.
        # Der Erzeuger prueft jetzt am Kalender; dieser Riegel tut es AUCH, denn er urteilt ueber
        # einen fertigen Traeger, der nicht aus diesem Erzeuger stammen muss.
        import datetime as _dt2  # noqa: PLC0415
        try:
            _dt2.date.fromisoformat(_bg)
        except ValueError:
            fehler.append(f"Bewertungsgrenze: {_bg!r} hat die Form eines Datums, ist aber keines "
                          f"im Kalender")
    for q in inv.get("source_documents") or []:
        p = repo / q.get("path", "")
        if not p.is_file():
            fehler.append(f"Inventar: Quelle fehlt: {q.get('path')!r}")
            continue
        ist = hashlib.sha256(p.read_bytes()).hexdigest()
        if ist != q.get("sha256"):
            fehler.append(
                f"Inventar: {q.get('path')} traegt {ist[:12]}, der Traeger nennt "
                f"{str(q.get('sha256'))[:12]} — der Traeger ist nicht neu erzeugt worden")
    if inv["identifiers_in_this_register"] + len(inv["identifiers_without_evidence"]) \
            != inv["identifiers_total"]:
        fehler.append("Inventar: getragen + ohne Beleg != gesamt")
    for g in inv["coverage_gaps"]:
        if g["state"] not in LUECKENWOERTER:
            fehler.append(f"Luecke {g['range']}: Zustand ist kein Lueckenwort")
        if not g.get("reason"):
            fehler.append(f"Luecke {g['range']}: ohne Grund")
    # Die Gegenrechnung muss AUFGEHEN. Eine Kennung ist in der Fremdzaehlung oder nicht —
    # ein drittes Fach gibt es nicht, und die Summe ist der billigste Riegel dagegen, dass
    # eine gerechnete Zahl wieder zu einer zitierten wird.
    cc = inv.get("cross_count") or {}
    if cc.get("state") in LUECKENWOERTER:
        if not cc.get("reason"):
            fehler.append("[GR-LUECKENWORT] Lueckenwort ohne Grund")
    elif cc:
        g, z = cc.get("gleich"), cc.get("zu_viel")
        if not isinstance(g, int) or not isinstance(z, int):
            fehler.append(f"[GR-ARITHMETIK] gleich/zu_viel sind keine Zahlen ({g!r}/{z!r})")
        elif g + z != inv["identifiers_in_this_register"]:
            fehler.append(
                f"[GR-ARITHMETIK] geht nicht auf: gleich {g} + zu viel {z} = {g + z}, "
                f"das Register traegt {inv['identifiers_in_this_register']}")
        # ZWEI ITERATIONEN AN DIESER EINEN PRUEFUNG, und die zweite ist die lehrreichere.
        #
        # Iteration 1 (Linse 1, Z5): `if not v or v == "NOT EXPLAINED"` liess ' ', '-', 'TODO',
        # 'n/a', 'x' und 'siehe oben' durch — es pruefte Anwesenheit, nicht Inhalt.
        #
        # Iteration 2 (Re-Gate, Linse 1): mein ERSATZ — Laenge >=25 UND Wortzahl >=4 — ist in
        # BEIDEN Richtungen falsifiziert, beides ausgefuehrt gemessen:
        #   falsch NEGATIV: 'aaaa bbbb cccc dddd eeee ffff', 'G1 G1 G1 …', Lorem ipsum und ein
        #     wortwoertlich aus diesem Docstring kopierter Satz bestehen alle.
        #   falsch POSITIV: 'S121 postdates 2026-09-12T13:16Z' (3 Woerter), ein vollstaendiger
        #     chinesischer Satz (str.split() zaehlt EIN Wort) und das im Haus uebliche
        #     durchgekoppelte Format 'Nachtragsaufnahme-am-…' werden zu Unrecht geblockt.
        # Die Wortzahl faellt deshalb ERSATZLOS: sie hat gemessenen Schaden und keinen gemessenen
        # Nutzen — jeder der vier sinnfreien Faelle hat Woerter im Ueberfluss.
        #
        # DIE GRENZE, und sie wird hier nicht mehr verhandelt: ob eine Begruendung WAHR ist, ist
        # aus ihrem Text nicht entscheidbar. Lorem ipsum und ein kopierter Satz bleiben ungefangen,
        # und das ist KEIN Versehen, sondern die ehrliche Reichweite. Noch eine Formregel
        # draufzusetzen waere derselbe Fehler eine Ebene tiefer — genau die Klasse, wegen der
        # dieses Modul in derselben Nacht dreimal umgebaut wurde.
        #
        # Was die Pruefung WIRKLICH leistet, und nur das behauptet sie:
        #   1. kein Platzhalter (leer, Lueckenwort, zu kurz — Zeichen, nicht Woerter),
        #   2. nicht die Kennung selbst,
        #   3. nicht EIN Token, das sich wiederholt.
        #
        # ITERATION 3, und sie kam von den EIGENEN DATEN, nicht von einer Linse: ich hatte hier
        # zusaetzlich verlangt, dass keine zwei Kennungen dieselbe Begruendung tragen ("Kopieren
        # ist mechanisch entscheidbar"). Gegen den LIVE-Bestand gemessen fiel die Regel sofort:
        # G1 und G2 tragen byte-identische Begruendungen — und zwar zu Recht, denn sie haben
        # denselben Grund ("G-Kennungen sind keine Funde, die Fremdzaehlung kennt das Praefix G
        # nicht"). Eine geteilte Begruendung ist von einer kopierten NICHT unterscheidbar; die
        # Regel war also nie eine Messung, sondern eine Annahme ueber die Daten. Sie ist ersatzlos
        # weg. Dritte Fassung dieser einen Pruefung, und jede der ersten beiden hat etwas
        # Gesundes geblockt oder etwas Krankes durchgelassen — deshalb steht die Reichweite
        # jetzt ausdruecklich im Text statt in der Hoffnung.
        gruende = cc.get("warum_zu_viel_je_kennung") or {}
        ohne = []
        for k, v in gruende.items():
            t = (v or "").strip() if isinstance(v, str) else ""
            marken = []
            if not t or t == "NOT EXPLAINED":
                marken.append("leer/Lueckenwort")
            elif len(t) < 25:
                marken.append(f"zu kurz ({len(t)} Zeichen)")
            if t and t == k:
                marken.append("ist die Kennung selbst")
            wort = t.split()
            if wort and len(set(wort)) == 1 and len(wort) > 2:
                marken.append("EIN Token, wiederholt")
            if marken:
                ohne.append(f"{k}: {', '.join(marken)}")
        if ohne:
            fehler.append(
                f"[GR-BEGRUENDUNG] {ohne} — der Boden schliesst Platzhalter, Selbstbezug und "
                f"Wiederholungen aus; ob die Begruendung STIMMT, prueft er ausdruecklich NICHT")
        # RE-GATE, LINSE 2, FALL 6 — der schwerste Fund dieser Runde, und er ist strukturell:
        # dieser Pruefer las den Traeger und prueft seine FORM, nie seine HERLEITUNG. Gemessen,
        # ausgefuehrt: ein von Hand gefaelschter `cross_count` (gleich=100, zu_viel=45 mit 45
        # ERFUNDENEN Kennungen, `zweiter_leser: EINIG`; echt waren 140/5) bestand `pruefe_v2` mit
        # NULL Fehlern — und der zugehoerige Vertrag lief gruen mit, weil er denselben
        # gespeicherten Wert laedt, den er pruefen soll. Ein Pruefer, der das Artefakt liest,
        # das er beglaubigen soll, beglaubigt eine Faelschung genauso bereitwillig wie das Echte.
        #
        # Zweiter Fund derselben Runde (Fall 4b): verglichen wurden `gleich`, `fehlt`, `zu_viel`
        # und `zu_viel_welche` — `fehlt_welche` NIE (ein einziger Codetreffer, seine eigene
        # Erzeugung). Die Zahl konnte stimmen und die benannte Kennung falsch sein.
        #
        # BEIDE schliesst dieselbe Massnahme: NEU ABLEITEN und Feld fuer Feld vergleichen, statt
        # dem Traeger zu glauben. Was neu abgeleitet werden kann, wird nicht geglaubt.
        #
        # WAS DIESE MASSNAHME NICHT LEISTET, ausgefuehrt gemessen im Re-Gate Iteration 3, Linse 1:
        # sie leitet aus einer Datei ab, die im SELBEN Repo liegt wie der Traeger. Wer beide
        # konsistent faelscht — drei erfundene Kennungen im Traeger UND den Eingabeblock mit
        # derselben Funktion sauber nachgerechnet — kommt mit NULL Fehlern durch. Nur die HALB
        # gefaelschte Fassung wurde gefangen ([GR-ZWEITER-LESER] UNEINIG).
        #
        # Das Urteil der Linse, woertlich uebernommen, weil es stimmt: die Neuableitung ist ein
        # ANKER gegen unbeabsichtigtes Driften (Veralten, halbe Bearbeitung) und eine ZEREMONIE
        # gegen einen Angreifer, der den ganzen Baum kontrolliert. Ein echter Anker muesste aus
        # einer UNABHAENGIGEN Quelle stammen — signiert, versioniert oder von aussen gehalten.
        # Das ist hier NICHT gebaut, und der Unterschied gehoert an diese Stelle statt in einen
        # Bericht, den beim Aendern niemand liest.
        #
        # KOSTEN, gemessen statt gefuerchtet: der zweite Aufruf kostet rund 0,025 ms, etwa
        # 0,004 % der Gesamtlaufzeit von `schreibe_v2`. Ueber 95 % gehen an `schneide_beleg`.
        try:
            import json as _j  # noqa: PLC0415
            _ok = _j.loads((repo / OBJEKTKLASSEN_REL).read_text(encoding="utf-8"))
            # RE-GATE ITERATION 3, LINSE 1, ACHSE C: ein syntaktisch gueltiges JSON mit falschem
            # Toplevel (`[]`) liess `_ok.get(...)` mit AttributeError platzen — die entkam der
            # Klausel darunter, und `pruefe_v2` endete mit einem TRACEBACK statt mit einem Urteil.
            # DIESELBE KLASSE HATTE ICH IN ITERATION 2 GESCHLOSSEN — in `_gegenrechnung`, nicht
            # hier. Eine Klasse an EINEM Ort zu schliessen heisst nicht, sie geschlossen zu haben;
            # der zweite Ort war der, der die Datei selbst laedt.
            if not isinstance(_ok, dict):
                raise TypeError(f"Toplevel ist {type(_ok).__name__}, erwartet ein Objekt")
            _neu = _gegenrechnung(_ok, doc["records"], repo)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            fehler.append(f"[GR-NEUABLEITUNG] nicht neu ableitbar ({type(e).__name__}: {e}) — "
                          f"ohne Neuableitung ist der Block eine Behauptung")
            _neu = None
        if _neu is not None:
            _abw = [f for f in ("gleich", "fehlt", "zu_viel", "fehlt_welche", "zu_viel_welche",
                                "warum_zu_viel_je_kennung", "state")
                    if cc.get(f) != _neu.get(f)]
            if _abw:
                fehler.append(
                    f"[GR-NEUABLEITUNG] der Traeger weicht ab in {_abw} — "
                    f"Traeger sagt gleich={cc.get('gleich')} zu_viel={cc.get('zu_viel')}, neu "
                    f"abgeleitet gleich={_neu.get('gleich')} zu_viel={_neu.get('zu_viel')}. Ein "
                    f"gespeicherter Block, der sich nicht nachrechnen laesst, ist eine Behauptung")
            _zl_neu = (_neu.get("zweiter_leser") or {}).get("zustand")
            if (cc.get("zweiter_leser") or {}).get("zustand") != _zl_neu:
                fehler.append(
                    f"[GR-ZWEITER-LESER] der Traeger meldet den zweiten Leser als "
                    f"{(cc.get('zweiter_leser') or {}).get('zustand')!r}, neu abgeleitet ist er "
                    f"{_zl_neu!r} — ein Etikett ohne Ableitungspfad")

        zl = cc.get("zweiter_leser") or {}
        if zl.get("zustand") == "UNEINIG":
            fehler.append(
                f"[GR-ZWEITER-LESER] gerechnet und handgezaehlt sind sich uneinig in "
                f"{zl.get('abweichende_felder')} — zwei Leser derselben Quelle, und "
                f"solange sie sich widersprechen, gilt keine der beiden Zahlen")
        if zl.get("zustand") not in ("EINIG", "UNEINIG", "FEHLT"):
            fehler.append(f"[GR-ZWEITER-LESER] der zweite Leser traegt keinen Zustand ({zl!r})")
        # Linse 2, zweiter Fund: fehlte `warum_zu_viel_je_kennung` GANZ (statt leer), gab
        # pruefe_v2 null Fehler und beide Ansichten liessen die Begruendungszeilen still weg.
        # Eine fehlende Liste ist keine leere Liste, sie ist eine unbeantwortete Frage.
        if cc.get("zu_viel") and cc.get("warum_zu_viel_je_kennung") is None:
            fehler.append(
                f"Gegenrechnung: {cc['zu_viel']} ueberzaehlige Kennungen, aber das Feld "
                f"`warum_zu_viel_je_kennung` fehlt GANZ — keine leere Antwort, sondern keine")
        # EIN GESCHRIEBENER WIDERSPRUCH IST KEINE ERLEDIGTE PRUEFUNG (Codex 4000140176).
        #
        # GEMESSEN am 13.09.2026: liegen an der genannten Sollliste andere Bytes, schreibt dieser
        # Block sauber `zustand: ABWEICHEND` in den Traeger — und `schreibe_v2` endet trotzdem mit
        # 0, meldet "gruen", schreibt Traeger UND Ansichten, und `pruefe_v2` gibt null Fehler
        # zurueck. Die Herkunft war damit nachweislich gebrochen und die Veroeffentlichung trotzdem
        # erfolgreich. Ein Zustand, der nur SERIALISIERT wird, ohne in das Urteil einzugehen, ist
        # eine Notiz, kein Riegel.
        #
        # DIE DREI ZUSTAENDE BLEIBEN DREI, und nur EINER ist ein Fehler: GEPRUEFT ist gut,
        # NICHT MESSBAR ist ein deklarierter blinder Fleck MIT Grund (die Quelle liegt in einem
        # anderen Repository und ist von hier aus nicht erreichbar), ABWEICHEND dagegen heisst:
        # die Quelle IST da und sagt etwas anderes. Genau dieser eine Fall bricht.
        h = cc.get("herkunft_der_sollliste") or {}
        hz = h.get("zustand")
        if hz == "ABWEICHEND":
            fehler.append(
                f"[GR-HERKUNFT] die genannte Sollliste {h.get('quelle')!r} ist erreichbar und "
                f"traegt ANDERE Bytes als der Block behauptet (erwartet "
                f"{str(h.get('erwartet'))[:12]}…, gemessen {str(h.get('gemessen'))[:12]}…) — eine "
                f"gebrochene Herkunft faehrt nicht als Randnotiz in einer erfolgreichen "
                f"Veroeffentlichung mit")
        elif hz not in ("GEPRUEFT", "NICHT MESSBAR"):
            fehler.append(f"[GR-HERKUNFT] die Herkunft der Sollliste traegt keinen bekannten "
                          f"Zustand ({hz!r})")
        elif hz == "NICHT MESSBAR" and not h.get("grund"):
            fehler.append("[GR-HERKUNFT] NICHT MESSBAR ohne Grund ist eine leere Marke")
    return fehler


# ── DIE ANSICHTEN: erzeugt, nie von Hand geschrieben ───────────────────────────────────────

def _offen(r) -> bool:
    """Offen heisst: eine Quelle sagt es. Ein unbekannter Zustand ist NICHT offen und nicht zu.

    Die alte Fassung riet fuer jede Kennung ausserhalb von FINDINGS aus Schwere und Rolle. Gemessen
    machte sie A4, in der Quelle ausdruecklich `closed`, zu einem offenen P1 in der Ansicht.
    """
    # EINE DEKLARIERTE NICHT-ABWEICHUNG IST KEIN OFFENER PUNKT (Codex 4000176743). Der Zustand
    # sagt, ob die HANDLUNG offen ist; ob ueberhaupt ein Defekt vorliegt, sagt die deklarierte
    # Ausnahme. Beides zu vermengen fuehrt in die eine oder die andere Richtung in die Irre.
    if ((r.get("not_a_defect") or {}).get("value")):
        return False
    st = r.get("status") or {}
    if st.get("value") in ("open", "closed"):
        return st["value"] == "open"
    return False


def _grenze_als_text(bg) -> str:
    """Die Bewertungsgrenze fuer eine Ansicht — ein Lueckenwort wird ANGEZEIGT, nicht verschwiegen.

    Die erste Fassung reichte den Wert ungeprueft an die Ansichten weiter und liess sie mit einem
    AttributeError platzen, sobald er das Lueckenwort war. Gefunden von zwei bestehenden Vertraegen,
    die einen minimalen Baum ohne Herkunftsangabe bauen. Ein Lueckenwort, das eine Ansicht zum
    Absturz bringt, ist schlechter als eine falsche Zahl: es macht den ehrlichen Zustand
    unbenutzbar und draengt zurueck zur Uhr des Laufs.
    """
    if isinstance(bg, dict):
        return f"{bg.get('state', 'NOT MEASURED')} ({bg.get('reason', '')[:120]})"
    return str(bg)


def _signaturzeile(doc) -> str:
    """Eine Zeile ueber die Echtheit — in BEIDEN Ansichten, aus EINER Quelle.

    Ein Leser, der nur die Ansicht sieht, konnte bisher nicht wissen, dass der Traeger
    unsigniert ist. Eine Herkunftsangabe, die nur im Rohdokument steht, erreicht ihn nicht.
    """
    s = doc.get("signature") or {}
    lage, detail = _signatur_lage(doc)
    if lage == "VERIFIZIERT":
        return f"Signed and verified against the canonical body, {detail}."
    if lage == "GEBROCHEN":
        return ("A signature is present and it does NOT verify against the canonical body. "
                "Treat this carrier as unauthenticated.")
    if lage == "KEY_REFUSED":
        return (f"A signature is present under a key that cannot stand as a trusted key ({detail}). "
                f"Treat this carrier as unauthenticated.")
    if lage == "NICHT_PRUEFBAR":
        return (f"A signature is present but it could not be checked here ({detail}). "
                f"Not checked is not verified.")
    zustand = s.get("state") or "UNKNOWN"
    grund = s.get("reason") or "no reason given"
    folge = s.get("consequence_for_the_reader")
    return f"Signature, {zustand} — {grund}." + (f" {folge[0].upper()}{folge[1:]}." if folge else "")


#: THE TWO MARKERS `scripts/neue_zeilen_sind_englisch.py` READS, and the generated views carry
#: them around the material they QUOTE. Measured 2026-09-20 on line 610: the row for
#: `DREI-VERBRAUCHER-COERCEN-PASSED-DOKUMENTIERT-IST-EINER-01` is flagged as German, and the two
#: German words are inside the IDENTIFIER. That identifier is promised by a risk sheet that is
#: already on `main`; renaming it would break the promise the register exists to back.
#:
#: The carrier already says this about itself: `language_scope.quoted_from_source` declares the
#: titles and the class reasons as verbatim quotations with their own language. The views render
#: exactly those fields, so the same statement belongs there in the form the gate reads. Narrow on
#: purpose, the way the gate asks for it: the markers enclose the record rows and nothing else,
#: never a file and never a directory.
_ZITAT_AUF = "<!-- proofbundle:verbatim-quote:begin -->"
_ZITAT_ZU = "<!-- proofbundle:verbatim-quote:end -->"


def ansicht_uebersicht(doc) -> str:
    sub, inv = doc["release_subject"], doc["inventory"]
    z = [f"# Known remainders, {sub['name']} {sub['version']}", "",
         f"Tag {sub['tag']}, assessment cutoff {_grenze_als_text(doc['assessment_cutoff'])}, "
         f"register revision {doc['register_revision']}.",
         f"Coverage, {inv['identifiers_in_this_register']} of {inv['identifiers_total']} "
         f"identifiers carried in this register.",
         _signaturzeile(doc), ""]
    for g in inv["coverage_gaps"]:
        z.append(f"Known gap, {g['range']}, {g['count']} identifiers, {g['state']}, {g['reason']}")
    cc = inv.get("cross_count") or {}
    if cc.get("state"):
        z += ["", f"Cross-count against the independent tally: {cc['state']} — {cc.get('reason')}"]
    elif cc:
        z += ["", f"Cross-count against the independent tally, computed: {cc.get('gleich')} equal, "
                  f"{cc.get('fehlt')} missing, {cc.get('zu_viel')} extra."]
        # JE KENNUNG, nicht als Sammelsatz. Der frueher hier fest verdrahtete Zusatz
        # "named boundaries, not findings" war fuer G1/G2 richtig und haette S121-S123,
        # die zaehlt_als_fund=true tragen, als Grenzen ausgewiesen.
        for k, warum in (cc.get("warum_zu_viel_je_kennung") or {}).items():
            z.append(f"  extra `{k}`: {warum}")
        zl = cc.get("zweiter_leser") or {}
        if zl.get("zustand") == "EINIG":
            z.append("  Second reader (hand tally in the same file): agrees.")
        else:
            z.append(f"  Second reader: **{zl.get('zustand', 'UNKNOWN')}** — "
                     f"{zl.get('grund') or zl.get('abweichende_felder')}")
    for a in inv.get("assurance_checks") or []:
        _m = ("holds" if a.get("holds") else
              "INDETERMINATE" if a.get("holds") is None else "DOES NOT HOLD")
        z += ["", f"Assurance `{a['claim']}`: **{_m}**, "
                  f"computed — {a['computed']['p0_p1_total']} P0/P1 in the source, "
                  f"{a['computed']['p0_p1_open']} open."]
        if a.get("prose_rationale_state") == "REFUTED":
            z.append("  The prose rationale in the source is REFUTED by the source's own table; "
                     "the claim is carried here because it is COMPUTED, not quoted.")
    z += ["", "## All records", "", _ZITAT_AUF,
          "| Id | Role | Class | Severity | Evidence | Bytes |", "|---|---|---|---|---|---|"]
    for r in doc["records"]:
        sev = r["severity"].get("value") or r["severity"].get("state")
        b = r["evidence"][0]
        z.append(f"| {r['id']} | {r['record_role']} | {r.get('objektklasse','')} | {sev} "
                 f"| {b['path']} | {b['byte_range'][0]}..{b['byte_range'][1]} |")
    z += [_ZITAT_ZU, "", f"Generated from {V2_REL}. Do not edit by hand.", ""]
    return "\n".join(z)


def ansicht_known_issues(doc) -> str:
    z = [f"### Known issues, {doc['release_subject']['version']}", "", _ZITAT_AUF]
    for r in doc["records"]:
        if not _offen(r):
            continue
        sev = r["severity"].get("value") or r["severity"].get("state")
        z.append(f"* {r['id']} ({sev}), {r['title'][:160]}")
    z += [_ZITAT_ZU, "",
          "Generated from the findings register. The register carries the rest.", ""]
    return "\n".join(z)


def ansicht_html(doc) -> str:
    import html as _h  # noqa: PLC0415
    sub, inv = doc["release_subject"], doc["inventory"]
    zeilen = []
    for r in doc["records"]:
        sev = r["severity"].get("value") or r["severity"].get("state")
        b = r["evidence"][0]
        klasse = "gap" if sev and sev.startswith("NOT") else "val"
        zeilen.append(
            f"<tr><td class=id>{_h.escape(r['id'])}</td>"
            f"<td>{_h.escape(r['record_role'])}</td>"
            f"<td>{_h.escape(str(r.get('objektklasse') or ''))}</td>"
            f"<td class={klasse}>{_h.escape(str(sev))}</td>"
            f"<td class=t>{_h.escape(r['title'][:150])}</td>"
            f"<td class=n>{b['byte_range'][0]}..{b['byte_range'][1]}</td></tr>")
    luecken = "".join(
        f"<li><b>{_h.escape(g['range'])}</b> ({g['count']}) — <span class=gap>{_h.escape(g['state'])}</span>: "
        f"{_h.escape(g['reason'][:300])}</li>" for g in inv["coverage_gaps"])
    # DIE GEGENRECHNUNG STAND IN DIESER ANSICHT GAR NICHT — gemessen 13.09.2026. Die
    # Markdown-Ansicht fuehrte sie, die HTML-Ansicht nicht, und der Owner liest die HTML.
    # Eine Auflage, die nur in der Ansicht erfuellt ist, die niemand oeffnet, ist offen.
    cc = inv.get("cross_count") or {}
    if cc.get("state"):
        kreuz = (f"<h2>Cross-count</h2><p class=warn>{_h.escape(cc['state'])} — "
                 f"{_h.escape(str(cc.get('reason') or ''))}</p>")
    elif cc:
        je = "".join(
            f"<li><b>{_h.escape(k)}</b> — {_h.escape(str(v))}</li>"
            for k, v in (cc.get("warum_zu_viel_je_kennung") or {}).items())
        kreuz = (f"<h2>Cross-count against the independent tally</h2>"
                 f"<p>Computed from {cc.get('gerechnet_aus', {}).get('sollliste')} tallied "
                 f"identifiers against {cc.get('gerechnet_aus', {}).get('register')} carried: "
                 f"<b>{cc.get('gleich')}</b> equal, <b>{cc.get('fehlt')}</b> missing, "
                 f"<b>{cc.get('zu_viel')}</b> extra.</p>"
                 + (f"<ul>{je}</ul>" if je else ""))
        zl = cc.get("zweiter_leser") or {}
        if zl.get("zustand") == "EINIG":
            kreuz += "<p>Second reader (hand tally in the same file): <b>agrees</b>.</p>"
        else:
            kreuz += (f"<p class=warn>Second reader: <b>{_h.escape(str(zl.get('zustand','UNKNOWN')))}"
                      f"</b> — {_h.escape(str(zl.get('grund') or zl.get('abweichende_felder')))}</p>")
    else:
        kreuz = ""
    zus = ""
    for a in inv.get("assurance_checks") or []:
        marke = ("holds" if a.get("holds") else
                 "INDETERMINATE" if a.get("holds") is None else "DOES NOT HOLD")
        zus += (f"<p>Assurance <code>{_h.escape(a['claim'])}</code>: <b>{marke}</b>, computed — "
                f"{a['computed']['p0_p1_total']} P0/P1 in the source, {a['computed']['p0_p1_open']} open.</p>")
        if a.get("prose_rationale_note"):
            zus += f"<p class=warn>{_h.escape(a['prose_rationale_note'])}</p>"
    return f"""<!doctype html><meta charset=utf-8>
<title>Findings register {_h.escape(sub['name'])} {_h.escape(sub['version'])}</title>
<style>
 body{{font:14px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:72rem;padding:0 1rem;color:#111}}
 h1{{font-size:1.4rem;margin:0 0 .3rem}} .sub{{color:#666;margin:0 0 1.5rem}}
 table{{border-collapse:collapse;width:100%;font-size:13px}}
 th,td{{border-bottom:1px solid #e5e5e5;padding:.4rem .5rem;text-align:left;vertical-align:top}}
 th{{background:#fafafa;position:sticky;top:0}} .id{{font-family:ui-monospace,monospace;white-space:nowrap}}
 .n{{font-family:ui-monospace,monospace;color:#666;white-space:nowrap}} .t{{max-width:40rem}}
 .gap{{color:#8a6d00;background:#fff8e1;padding:0 .3rem;border-radius:3px;white-space:nowrap}}
 .val{{font-weight:600}} .warn{{background:#fff4f4;border-left:3px solid #c33;padding:.6rem .8rem}}
 ul{{padding-left:1.2rem}} code{{background:#f4f4f4;padding:0 .25rem;border-radius:3px}}
</style>
<h1>Known remainders — {_h.escape(sub['name'])} {_h.escape(sub['version'])}</h1>
<p class=sub>Tag {_h.escape(sub['tag'])} · cutoff {_h.escape(_grenze_als_text(doc['assessment_cutoff']))} ·
 revision {doc['register_revision']} ·
 {inv['identifiers_in_this_register']} of {inv['identifiers_total']} identifiers carried</p>
<p class=warn>{_h.escape(_signaturzeile(doc))}</p>
{zus}
<h2>Known gaps</h2><ul>{luecken}</ul>
{kreuz}
<h2>All records</h2>
<table><thead><tr><th>Id<th>Role<th>Class<th>Severity<th>Title<th>Bytes</tr></thead>
<tbody>{''.join(zeilen)}</tbody></table>
<p class=sub>Generated from {_h.escape(V2_REL)}. Do not edit by hand.</p>
"""


def schreibe_v2(repo, generated_at: str, revision: int = 0) -> dict:
    """Prueft erst, schreibt dann. Bei einem Verstoss KEINE Teilausgabe."""
    import json as _json  # noqa: PLC0415
    doc = baue_v2(repo, generated_at, revision)
    fehler = pruefe_v2(doc, repo)
    if fehler:
        for f in fehler:
            print("ROT,", f)
        raise SystemExit(f"Erzeugung abgebrochen, {len(fehler)} Verstoesse, keine Teilausgabe")

    ev = repo / EVIDENZ_REL
    ev.mkdir(parents=True, exist_ok=True)
    _roh: dict[str, bytes] = {}
    for r in doc["records"]:
        b = r["evidence"][0]
        von, bis = b["byte_range"]
        rel = b["source_path"]
        if rel not in _roh:
            _roh[rel] = (repo / rel).read_bytes()
        # GENAU die Bytes des Bereichs, nichts davor, nichts dahinter. Der fruehere
        # Herkunftskopf machte `sha256sum <path>` bei allen 145 Belegen unbrauchbar.
        (ev / f"{r['id']}.md").write_bytes(_roh[rel][von:bis])

    # ERST GEGENRECHNEN, DANN DEN TRAEGER SCHREIBEN. Faellt das hier, entsteht kein
    # Traeger, der auf Dateien zeigt, die etwas anderes tragen als er behauptet.
    auf_platte = pruefe_belege_auf_platte(doc, repo)
    if auf_platte:
        for f in auf_platte:
            print("ROT,", f)
        raise SystemExit(
            f"Erzeugung abgebrochen, {len(auf_platte)} Belege auf Platte weichen ab, "
            f"kein Traeger geschrieben")

    (repo / V2_REL).parent.mkdir(parents=True, exist_ok=True)
    (repo / V2_REL).write_text(_json.dumps(doc, indent=2, ensure_ascii=False) + "\n",
                               encoding="utf-8")
    an = repo / ANSICHTEN_REL
    an.mkdir(parents=True, exist_ok=True)
    (an / "uebersicht.md").write_text(ansicht_uebersicht(doc), encoding="utf-8")
    (an / "known_issues.md").write_text(ansicht_known_issues(doc), encoding="utf-8")
    (an / "uebersicht.html").write_text(ansicht_html(doc), encoding="utf-8")
    print(f"gruen, {len(doc['records'])} Eintraege")
    print(f"  Traeger   -> {V2_REL}")
    print(f"  Belege    -> {EVIDENZ_REL}/ ({len(doc['records'])} Dateien)")
    print(f"  Ansichten -> {ANSICHTEN_REL}/ (uebersicht.md, known_issues.md, uebersicht.html)")
    return doc


def build_register(generated_at: str) -> dict:
    return {
        "schema": "proofbundle.findings_register.v1",
        "version": VERSION,
        "generated_at": generated_at,
        "findings": FINDINGS,
    }


def canonical_bytes(body: dict) -> bytes:
    """The exact bytes signed and verified: RFC-8785 over the body WITHOUT the signature wrapper."""
    return canonical.canonicalize_statement({k: v for k, v in body.items() if k != "signature"})


def assemble(body: dict, sig_b64: str, signer_pubkey_b64: str) -> dict:
    """Wrap an externally produced signature. REFUSES on a mismatch — fail-closed, so a bad
    signature/body pair never becomes a register on disk.

    AND IT REFUSES A KEY THE TRUST-ANCHOR RULE REFUSES (SPEC section 4b), before anything is written.
    This is where the signer's key ENTERS the register. Measured on 3c9c98c3: the identity point with
    the signature R = identity, S = 0 was assembled into a register, exit 0, because the check here
    used the section 4a profile and left the refusal to `findings_register._signature_ok`. The rule
    is the shared one (`signature.ed25519_trust_anchor_weakness`), not a copy.

    Each field handed in is read once (`_wire_b64.wire_value`), and that plain value is decoded,
    judged and written (lens run 7 at 75c3aa48, F2): a `str` subclass whose `encode` answered for a
    real key passed the rule while its own text, the identity point, went into the register."""
    import binascii  # noqa: PLC0415
    from proofbundle._wire_b64 import decode_b64, wire_value  # noqa: PLC0415
    from proofbundle.signature import (  # noqa: PLC0415
        TRUST_ANCHOR_REFUSAL, ed25519_trust_anchor_weakness, verify_ed25519_pinned)
    pub_feld, sig_feld = wire_value(signer_pubkey_b64), wire_value(sig_b64)
    # THE BODY IS READ ONCE TOO, from its storage (lens run 8 at fddc00f4, finding B): the signature
    # check read it through `canonical_bytes`, which runs a dict subclass's `items()` or `__getitem__`,
    # and the copy below read its storage, so a body storing B and answering A was written as B
    # under a signature over A. The plain copy is what is verified and what is written.
    from proofbundle._plain_value import plain_json  # noqa: PLC0415
    if not issubclass(type(body), dict):
        raise SystemExit(f"assemble: the register body must be a JSON object, got "
                         f"{type(body).__name__} — refusing")
    body = plain_json(body, what="the register body",
                       error=lambda m: SystemExit(f"assemble: {m} — refusing"))
    # LAUF11-L2: strikt und kanonisch; unkanonisch wird abgewiesen, nicht geworfen.
    try:
        if pub_feld is None or sig_feld is None:
            raise binascii.Error("the signature and the public key must be base64 text")
        pub = decode_b64(pub_feld)
        roh_sig = decode_b64(sig_feld)
    except (binascii.Error, ValueError) as e:
        raise SystemExit(f"assemble: signature/pubkey field is not canonical base64 — refusing: {e}") from None
    grund = ed25519_trust_anchor_weakness(pub)
    if grund is not None:
        raise SystemExit(f"assemble: the signer public key is a {grund} Ed25519 key, refused as a "
                         f"trusted key: {TRUST_ANCHOR_REFUSAL[grund]} — refusing")
    if not verify_ed25519_pinned(pub, roh_sig, canonical_bytes(body)):
        raise SystemExit("assemble: the signature does not verify over the canonical register body "
                         "— refusing")
    out = dict(body)
    out["signature"] = {"alg": "ed25519", "public_key_b64": pub_feld, "sig_b64": sig_feld}
    return out


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--generated-at", default=None,
                   help="RFC-3339 UTC; default: measured now")
    p.add_argument("--emit-payload", type=Path, default=None,
                   help="keyless: write the canonical bytes here (needs --context-out)")
    p.add_argument("--context-out", type=Path, default=None)
    p.add_argument("--assemble", action="store_true")
    p.add_argument("--context-in", type=Path, default=None)
    p.add_argument("--sig-file", type=Path, default=None)
    p.add_argument("--signer-pubkey", default=None)
    p.add_argument("--out", type=Path, default=None)
    p.add_argument("--v2", action="store_true",
                   help="Registerform 6.1: Traeger, Belege und Ansichten erzeugen")
    p.add_argument("--revision", type=int, default=0)
    p.add_argument("--linie", choices=sorted(LINIEN), default="600",
                   help="welcher Schnitt: 600 (Vorgabe) oder 610")
    a = p.parse_args(argv)

    if a.v2:
        waehle_linie(a.linie)
        if a.generated_at is None:
            from datetime import datetime, timezone  # noqa: PLC0415
            a.generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        schreibe_v2(REPO, a.generated_at, a.revision)
        return 0

    if a.assemble:
        fehlt = [n for n in ("context_in", "sig_file", "signer_pubkey", "out")
                 if getattr(a, n, None) is None]
        if fehlt:
            raise SystemExit("assemble mode needs: "
                             + ", ".join("--" + n.replace("_", "-") for n in fehlt))
        body = json.loads(a.context_in.read_text(encoding="utf-8"))
        register = assemble(body, a.sig_file.read_text(encoding="utf-8").strip(),
                            a.signer_pubkey.strip())
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(json.dumps(register, indent=2, ensure_ascii=False) + "\n",
                         encoding="utf-8")
        print(f"assembled signed register -> {a.out} ({len(FINDINGS)} findings, version {VERSION})")
        return 0

    fehlt = [n for n in ("emit_payload", "context_out") if getattr(a, n, None) is None]
    if fehlt:
        raise SystemExit("emit mode needs: "
                         + ", ".join("--" + n.replace("_", "-") for n in fehlt))
    # DIE ZEITMARKE WIRD GEMESSEN, nicht fortgeschrieben. Die frueheren Fassungen trugen hier
    # `2026-07-18T00:00:00Z` als Vorgabewert, und dieses Datum stand danach in einem Register, das
    # ueber eine Fassung zwei Hauptversionen spaeter entschied. `findings_register` prueft die
    # Marke auf Form; sie soll auch stimmen.
    if a.generated_at is None:
        from datetime import datetime, timezone  # noqa: PLC0415
        a.generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = build_register(a.generated_at)
    a.emit_payload.parent.mkdir(parents=True, exist_ok=True)
    a.emit_payload.write_bytes(canonical_bytes(body))
    a.context_out.parent.mkdir(parents=True, exist_ok=True)
    a.context_out.write_text(json.dumps(body, indent=2, ensure_ascii=False) + "\n",
                             encoding="utf-8")
    print(f"emitted payload -> {a.emit_payload}  body -> {a.context_out} "
          f"({len(FINDINGS)} findings, version {VERSION}, generated_at {a.generated_at})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
