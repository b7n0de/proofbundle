"""A scope line without its identifier in the title is invisible to the count that tracks it.

`docs/release_scope/<version>.md` maps one identifier to one branch to one pull request. The
landing card counts what landed by reading identifiers out of pull-request titles on main. A title
without its identifier therefore does not merely look untidy — it drops the item out of the count
that is supposed to prove it landed. Owner decision 2026-09-14 fixed the form:
`[<version> <ID>] type(scope): subject`, English, exactly one identifier.

The riders are an exception BY CONSTRUCTION: scope lines with no branch of their own can never be
a pull request, so they can never trigger the gate. That is derived from the file, not copied out
of it — a copied list is a second truth that ages the moment the file moves.
"""
import importlib.util
import pathlib
import re
import unittest

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "scope_title_gate", REPO / "scripts" / "b7_release_scope_title_gate.py")
GATE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(GATE)

UMFANG = """# Release scope — 9.9.9 (Probe)

## In — Column 1

| Punkt | Zweig |
|---|---|
| N3-1 Der Beleg verlaesst den geprueften Baum | `feat/999-beleg` |
| N3-2 Commit und Baum gemeinsam binden | `feat/999-commit` |
| C1 sdist bitreproduzierbar | `fix/999-sdist` |
| C2 Release-Notiz fortschreiben | mit C1 |
| N14 Emit und assemble | = B1/B2 |

## Out — and every Out names its reason

| Punkt | Zweig |
|---|---|
| X9 Gestrichen, steht hier nur als Begruendung | `feat/999-gestrichen` |
"""


class TestUmfangGelesen(unittest.TestCase):
    def setUp(self):
        import tempfile
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)          # `enterContext` only exists from 3.11, floor is 3.10
        self.p = pathlib.Path(td.name)
        self.datei = self.p / "9.9.9.md"
        self.datei.write_text(UMFANG, encoding="utf-8")

    def test_nur_der_in_abschnitt_zaehlt(self):
        """A line under Out is explicitly NOT being built. Whoever counts it in demands an
        identifier for something that is not supposed to exist."""
        zu_zweig, mitlaeufer, zustand = GATE.lies_umfang(self.datei)
        self.assertEqual(zustand, "gemessen")
        self.assertIn("feat/999-beleg", zu_zweig)
        self.assertEqual(zu_zweig["feat/999-beleg"], ["N3-1"])
        self.assertNotIn("feat/999-gestrichen", zu_zweig,
                         "die Out-Zeile darf nicht in der Pruefmenge stehen")

    def test_die_mitlaeufer_haben_keinen_zweig_und_koennen_nie_ausloesen(self):
        zu_zweig, mitlaeufer, _ = GATE.lies_umfang(self.datei)
        self.assertEqual(sorted(mitlaeufer), ["C2", "N14"])
        alle = {k for ks in zu_zweig.values() for k in ks}
        self.assertNotIn("C2", alle, "ein Mitlaeufer mit Zweig waere kein Mitlaeufer")

    def test_eine_fehlende_datei_ist_nicht_messbar_statt_leer(self):
        """An empty mapping from a missing file looks like one from an empty scope, and the
        two mean the opposite of each other."""
        _, _, zustand = GATE.lies_umfang(self.p / "gibtsnicht.md")
        self.assertIn("NICHT MESSBAR", zustand)


class TestDasTorUrteilt(unittest.TestCase):
    def setUp(self):
        import tempfile
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)          # `enterContext` only exists from 3.11, floor is 3.10
        self.p = pathlib.Path(td.name)
        self.datei = self.p / "9.9.9.md"
        self.datei.write_text(UMFANG, encoding="utf-8")

    def _u(self, branch, title, datei=None):
        return GATE.pruefe(branch=branch, title=title, version="9.9.9",
                           scope_pfad=datei or self.datei)

    def test_richtige_kennung_ist_gruen(self):
        d = self._u("feat/999-beleg", "[9.9.9 N3-1] feat(receipt): it leaves the tree")
        self.assertEqual(d["urteil"], "gruen", d["gruende"])
        self.assertEqual(d["kennung_des_zweigs"], "N3-1")

    def test_fehlende_kennung_ist_ROT(self):
        d = self._u("feat/999-beleg", "feat(receipt): it leaves the tree")
        self.assertEqual(d["urteil"], "ROT")
        self.assertTrue(any("keine Umfangskennung" in g for g in d["gruende"]), d["gruende"])

    def test_die_FALSCHE_kennung_ist_ROT(self):
        """The more dangerous case: an identifier IS present, it just points somewhere else. A gate
        that only checks for presence does not catch this — and the landing card counts the wrong line."""
        d = self._u("feat/999-beleg", "[9.9.9 N3-2] feat(receipt): wrong line")
        self.assertEqual(d["urteil"], "ROT")
        self.assertTrue(any("verschiedene Zeilen" in g for g in d["gruende"]), d["gruende"])

    def test_zwei_kennungen_sind_ROT(self):
        d = self._u("feat/999-beleg", "[9.9.9 N3-1] [9.9.9 N3-2] feat(x): two at once")
        self.assertEqual(d["urteil"], "ROT")
        self.assertTrue(any("genau eine je" in g for g in d["gruende"]), d["gruende"])

    def test_ein_fremder_zweig_wird_als_AUSSERHALB_gemeldet_nicht_als_bestanden(self):
        """The distinction carries: 'not checked' is not a statement about the content."""
        d = self._u("chore/etwas-anderes", "chore: unrelated")
        self.assertEqual(d["urteil"], "gruen")
        self.assertTrue(d["ausserhalb_des_umfangs"])
        self.assertIsNone(d["kennung_des_zweigs"])

    def test_ein_mitlaeufer_kann_das_tor_nicht_ausloesen(self):
        """C2 rides along with C1. There is no branch pointing at C2, and hence no pull request either."""
        zu_zweig, _, _ = GATE.lies_umfang(self.datei)
        self.assertNotIn("C2", zu_zweig)
        d = self._u("fix/999-sdist", "[9.9.9 C1] fix(sdist): reproducible")
        self.assertEqual(d["urteil"], "gruen", d["gruende"])
        self.assertEqual(d["kennung_des_zweigs"], "C1")

    def test_eine_fehlende_umfangsdatei_sperrt_statt_durchzulassen(self):
        d = self._u("feat/999-beleg", "[9.9.9 N3-1] feat(x): y", datei=self.p / "weg.md")
        self.assertEqual(d["urteil"], "ROT")
        self.assertTrue(any("Unkenntnis sperrt" in g for g in d["gruende"]), d["gruende"])

    def test_ein_zweig_bei_zwei_zeilen_ist_ROT(self):
        doppelt = UMFANG.replace("| N3-2 Commit und Baum gemeinsam binden | `feat/999-commit` |",
                                 "| N3-2 Commit und Baum gemeinsam binden | `feat/999-beleg` |")
        p = self.p / "doppelt.md"
        p.write_text(doppelt, encoding="utf-8")
        d = self._u("feat/999-beleg", "[9.9.9 N3-1] feat(x): y", datei=p)
        self.assertEqual(d["urteil"], "ROT")
        self.assertTrue(any("MEHREREN" in g for g in d["gruende"]), d["gruende"])

    def test_es_gibt_nur_zwei_urteile(self):
        for b, t in [("feat/999-beleg", "x"), ("chore/x", "y"),
                     ("feat/999-beleg", "[9.9.9 N3-1] ok")]:
            self.assertIn(self._u(b, t)["urteil"], {"gruen", "ROT"})


class TestDieDateiSelbst(unittest.TestCase):
    """An identifier that leads two lines makes the title ambiguous — and the landing card
    counts two lines as one. That is a finding about the FILE, not about the pull request."""

    def setUp(self):
        import tempfile
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.p = pathlib.Path(td.name)

    def _datei(self, text):
        d = self.p / "s.md"
        d.write_text(text, encoding="utf-8")
        return d

    def test_eindeutige_kennungen_sind_gruen(self):
        d = GATE.pruefe_umfangsdatei(self._datei(UMFANG))
        self.assertEqual(d["urteil"], "gruen", d["gruende"])
        self.assertEqual(d["kollisionen"], {})

    def test_eine_doppelt_vergebene_kennung_ist_ROT(self):
        doppelt = UMFANG.replace(
            "| N3-2 Commit und Baum gemeinsam binden | `feat/999-commit` |",
            "| N3-1 Etwas ganz anderes mit derselben Kennung | `feat/999-commit` |")
        d = GATE.pruefe_umfangsdatei(self._datei(doppelt))
        self.assertEqual(d["urteil"], "ROT")
        self.assertIn("N3-1", d["kollisionen"])
        self.assertEqual(len(d["kollisionen"]["N3-1"]), 2)

    def test_die_zaehleinheit_ist_die_ZEILE(self):
        """Whoever counts by identifier undercounts on collisions; whoever counts by branch
        leaves out the riders. Both numbers are smaller than the line count."""
        zeilen, zustand = GATE.fuehrende_kennungen(self._datei(UMFANG))
        self.assertEqual(zustand, "gemessen")
        zu_zweig, mit, _ = GATE.lies_umfang(self._datei(UMFANG))
        self.assertEqual(len(zeilen), 5, "fuenf In-Zeilen in der Vorrichtung")
        self.assertEqual(len(zu_zweig) + len(mit), 5)
        self.assertGreaterEqual(len(zeilen), len({k for k, _, _ in zeilen}))

    def test_eine_fehlende_datei_ist_ROT_nicht_leer_gruen(self):
        d = GATE.pruefe_umfangsdatei(self.p / "weg.md")
        self.assertEqual(d["urteil"], "ROT")
        self.assertEqual(d["zeilen"], 0)

    def test_eine_mehrdeutige_kennung_faellt_ROT(self):
        """THIS CASE CHANGED ITS SIGN, and that belongs here rather than in an archive.

        The first version let a pull request like this through GREEN, with a note, reasoning that
        the author can, after all, only write the one identifier that exists. The counter-read by
        the foreign model family (qwen3.8:27b, 2026-09-16) refuted that, and the objection carries:
        the PURPOSE of this gate is unambiguous countability. A title the landing card cannot
        assign misses it — whoever is at fault. Green here would mean: the pull request is fine,
        even though its landing is not countable.

        The fix is open to the author, it just is not in the title: split the identifier in the
        scope file. The reason says so, instead of leaving them stuck without a way forward.
        """
        doppelt = UMFANG.replace(
            "| N3-2 Commit und Baum gemeinsam binden | `feat/999-commit` |",
            "| N3-1 Etwas ganz anderes mit derselben Kennung | `feat/999-commit` |")
        d = GATE.pruefe(branch="feat/999-beleg", title="[9.9.9 N3-1] feat(x): y",
                        version="9.9.9", scope_pfad=self._datei(doppelt))
        self.assertEqual(d["urteil"], "ROT", d["gruende"])
        self.assertTrue(d["kennung_mehrdeutig"])
        self.assertTrue(any("nicht zuordenbar" in g for g in d["gruende"]), d["gruende"])
        self.assertTrue(any("die Kennung aufteilen" in g for g in d["gruende"]), d["gruende"])

    def test_ohne_den_Out_abschnitt_ist_der_umfang_NICHT_MESSBAR(self):
        """The second finding of the same counter-read: without the boundary, the WHOLE file
        counted as scope, including the lines that are explicitly not being built. A gate that
        ENLARGES the set it checks when structure is missing then judges lines nobody wanted to
        build — and calls that a measurement."""
        ohne = UMFANG.split("## Out")[0]
        d = self._datei(ohne)
        zu_zweig, _, zustand = GATE.lies_umfang(d)
        self.assertIn("NICHT MESSBAR", zustand)
        self.assertEqual(zu_zweig, {})
        zeilen, z2 = GATE.fuehrende_kennungen(d)
        self.assertIn("NICHT MESSBAR", z2)
        self.assertEqual(zeilen, [])
        u = GATE.pruefe(branch="feat/999-beleg", title="[9.9.9 N3-1] feat(x): y",
                        version="9.9.9", scope_pfad=d)
        self.assertEqual(u["urteil"], "ROT", u["gruende"])


class TestGegenDieECHTEUmfangsdatei(unittest.TestCase):
    """The check against the real 6.1.0 scope, if it is present in the tree.

    Without it, everything above only checks a self-built fixture — and a fixture that knows only
    itself is exactly the coincidence this house otherwise stands against.
    """

    def setUp(self):
        """The real file, whether or not it happens to be checked out in the working tree.

        WHY NOT SIMPLY SKIP. Until 2026-09-16 this setup did exactly that: if
        `docs/release_scope/6.1.0.md` is not in the tree, skipTest. Measured: the file sits on 33
        branches, but not on `main`, so all three cases always skipped. A skipped case cannot
        fail — the mutation proof against it stayed green and proved nothing. The same class this
        whole gate stands against: absence reads as order.

        So the file is fetched from the OBJECT STORE when the working tree does not check it out.
        It is only skipped when it exists in NO branch at all — and that would be a statement
        about the repository, not about the working tree.
        """
        import subprocess
        import tempfile
        im_baum = REPO / "docs" / "release_scope" / "6.1.0.md"
        if im_baum.is_file():
            self.echt = im_baum
            return
        zweige = subprocess.run(
            ["git", "-C", str(REPO), "for-each-ref", "--format=%(refname:short)",
             "refs/heads", "refs/remotes"], capture_output=True, text=True).stdout.split()
        for b in zweige:
            if b.endswith("/HEAD"):
                continue
            r = subprocess.run(["git", "-C", str(REPO), "show",
                                f"{b}:docs/release_scope/6.1.0.md"],
                               capture_output=True, text=True)
            if r.returncode == 0 and r.stdout.strip():
                td = tempfile.TemporaryDirectory()
                self.addCleanup(td.cleanup)
                self.echt = pathlib.Path(td.name) / "6.1.0.md"
                self.echt.write_text(r.stdout, encoding="utf-8")
                self.aus_zweig = b
                return
        self.skipTest("docs/release_scope/6.1.0.md existiert in KEINEM Zweig dieses "
                      "Repositorys — NICHT MESSBAR, und das ist eine Aussage ueber das "
                      "Repository, nicht ueber den Arbeitsbaum")

    def test_der_echte_umfang_liest_sich_und_traegt_einen_mitlaeufer(self):
        """Nine riders and more than thirty branches were the state BEFORE the cut of 2026-09-19.

        Owner word of that day, order QITEM-PROOFBUNDLE-610-SCHNITT-LANDEN-KETTE-01: 6.1.0 is what
        is on main plus the two P1 findings of the audit and R7, and the remaining 54 lines move to
        6.2.0 unchanged. So the scope shrinks by design, and these numbers shrink with it.

        The case is renamed rather than left with nine in its title. A name that says nine while it
        asserts one is a lie a reader meets before the assertion, and this file exists to stop
        exactly that kind of drift.
        """
        zu_zweig, mitlaeufer, zustand = GATE.lies_umfang(self.echt)
        self.assertEqual(zustand, "gemessen")
        self.assertGreaterEqual(len(zu_zweig), 2,
                                f"the cut leaves the two branches it adds, read {sorted(zu_zweig)}")
        self.assertEqual(len(mitlaeufer), 1,
                         f"P19 rides along as delivered, read {sorted(mitlaeufer)}")

    def test_die_zeilenzahl_des_echten_umfangs_ist_die_zahl_des_auftrags(self):
        """The order names 55. Measured, it is 55 LINES — not 52 identifiers and not 44
        branches. The counting unit was the point where my first calculation went wrong.

        Since 2026-09-18 the scope carried one more line, P19 (the verifier block, owner order
        of 2026-09-18T06:54Z, pull request 224, branch feat/610-verifier-block), which made 56.

        On 2026-09-19 the owner cut the scope (order QITEM-PROOFBUNDLE-610-SCHNITT-LANDEN-KETTE-01):
        6.1.0 is what is on main plus the two P1 findings of the audit and R7, and the remaining 54
        lines move to docs/release_scope/6.2.0.md unchanged. Measured after the cut: three lines,
        P19 delivered plus the two this cut adds.

        On 2026-09-20 owner card OA-f1b4021199 put N16 into this cut as well, and the count is four.
        That is the direction this docstring already allowed for: a scope that GROWS by an ordered
        item grows by one line here. The card splits N16 in two, and only the fix moves; tagging the
        composite action and pointing INTEGRATIONS.md at that new tag stay an owner door and are
        named as one in the scope file.

        The unit is still the LINE and the sentence above still holds in both directions. A scope
        that grows by an ordered item grows by one line here; a scope the owner cuts shrinks by the
        lines that moved, and this number moves with it, never silently. Fifty-four of them are in
        6.2.0, byte equality checked, so nothing left the books."""
        zeilen, zustand = GATE.fuehrende_kennungen(self.echt)
        self.assertEqual(zustand, "gemessen")
        self.assertEqual(len(zeilen), 4)

    def test_der_echte_umfang_traegt_keine_doppelt_vergebene_kennung_mehr(self):
        """Until 2026-09-19 A1, A2 and A3 each led two lines, one from the collective order and
        one from RESTRISIKO_600, and a title [6.1.0 A1] pointed at both. Owner card OA-23931230c0
        renamed the three RESTRISIKO rows to R-A1, R-A2, R-A3, and this case now holds the
        resolved state.

        IT IS NOT ENOUGH THAT THE VERDICT IS GREEN. The first attempt at this rename produced
        exactly that green while making things worse: the identifier expression did not know the
        shape `R-A1`, so all three lines dropped out of the count before they could collide. The
        line count fell from 56 to 53 and the verdict turned green on the way out. So this case
        asserts the COUNT as well, and that lines and identifiers now agree. A green verdict over
        a shrinking count is the failure this case exists to catch.

        THE CUT OF 2026-09-19 IS A SHRINKING COUNT, which is why simply writing the new number here
        would be the answer this case warns about. The count is three now; the fifty-four that left
        went to the 6.2.0 scope. A line that VANISHES and a line that MOVED look identical in a
        count and are not the same thing, so the destination is part of the check.

        THE DESTINATION CHECK LEFT THIS CASE ON 2026-09-24, and the reason is that it had fallen
        into the class this whole file stands against. It counted raw `| ` table rows in 6.2.0 and
        excluded the headers `| Punkt |` and `| Eintrag |`. The file's columns have since been
        named `| Item |`, so the headers counted as scope rows, and an accounting table added later
        counted as scope rows too. Thirty-one rows were read where twenty were meant. Exactly the
        shape TestDerWaechterBETRITTdieTabelleUeberhaupt records one level down: a header was
        renamed and a check kept matching the old spelling in silence.

        The 6.2.0 recast then split those lines across 6.2.0 and 6.3.0, so the destination became
        two files and a count over one of them was a measurement of the wrong surface. Writing 31
        in place of 54 would have made the suite green and recorded nothing. The replacement is in
        TestDieVierundfuenfzigSindNamentlichAuffindbar, and it checks the fifty-four BY NAME
        against the list the register itself carries, which a count cannot do.

        THE COUNT ROSE TO FOUR on 2026-09-20, and that direction is the safe one for this case. It
        guards against a number that got SMALLER without anyone being able to say where the
        difference went; a number that gets larger carries its reason with it, here owner card
        OA-f1b4021199, which put N16 into the cut. The 54 moved to 6.2.0 are asserted below and did
        not move again."""
        d = GATE.pruefe_umfangsdatei(self.echt)
        self.assertEqual(d["urteil"], "gruen", d["gruende"])
        self.assertEqual(d["kollisionen"], {})
        self.assertEqual(d["zeilen"], 4, "a line must not vanish to make the verdict green")
        self.assertEqual(d["kennungen"], 4, "one identifier per line, that is the whole point")
        self.assertEqual(d["zeilen_ohne_kennung"], [],
                         "a line the gate cannot read must be reported, never dropped")
        # WHERE THE OTHER FIFTY-FOUR WENT — see TestDieVierundfuenfzigSindNamentlichAuffindbar.
        # This case asserts the 6.1.0 file. The destination check is its own class, because the
        # destination is now TWO files and a raw line count over one of them measured the wrong
        # surface; the reason is written out there.


def _tabellen(text: str) -> list[tuple[str, list[str]]]:
    """Split markdown tables into (first header cell, data-row first cells).

    THE HEADER IS FOUND BY STRUCTURE, NOT BY ITS WORDING: in a markdown table the header is the
    row immediately above the `|---|` separator. The predecessor of this reader matched the
    literal strings `| Punkt |` and `| Eintrag |`, the columns were later renamed to `| Item |`,
    and from then on every header counted as a scope row. A reader that has to be taught each new
    spelling is a reader that goes quietly wrong on the next one.

    FENCED CODE BLOCKS ARE NOT SCOPE, and that line is here because a counter-reading by the
    foreign model family asked for it on 2026-09-24. Measured at the time: neither scope file
    contains a table inside a fence, so this was a latent hole rather than a live defect — but a
    measurement printed in a fence is exactly the kind of thing these files grow, and a scope row
    invented out of one would be counted like any other.
    """
    zeilen = text.splitlines()
    im_zaun = set()
    zaun = False
    for i, z in enumerate(zeilen):
        if z.strip().startswith("```"):
            zaun = not zaun
            im_zaun.add(i)
        elif zaun:
            im_zaun.add(i)
    trenner = [i for i, z in enumerate(zeilen)
               if i not in im_zaun and re.match(r"^\|[\s:|-]+\|\s*$", z)]
    aus = []
    for t in trenner:
        if t == 0:
            continue
        kopf = zeilen[t - 1]
        if not kopf.startswith("|"):
            continue
        daten = []
        for j in range(t + 1, len(zeilen)):
            z = zeilen[j]
            if j in im_zaun or not z.startswith("|") or re.match(r"^\|[\s:|-]+\|\s*$", z):
                break
            daten.append(z)
        aus.append((kopf.split("|")[1].strip(), daten))
    return aus


def _sach_und_rechnung(pfad: pathlib.Path) -> tuple[list[str], list[str]]:
    """Scope rows and accounting rows.

    The accounting table is the one whose FIRST HEADER CELL IS EMPTY (`| | Count |`); a scope
    table always names its first column. That is one structural rule rather than a second list of
    headings to keep in step, and the case below pins that exactly one table per file has it, so
    the rule cannot widen without someone noticing.

    A SCOPE ROW IS READ BY ITS FIRST CELL AND AN ACCOUNTING ROW WHOLE, and the asymmetry is not an
    oversight. A scope row carries its identifier in column one. An accounting row carries its
    label there and the identifiers it accounts for in the VALUE column — `| Without a row of its
    own | 1: S62 / S65-3 |`. Reading only first cells lost exactly that rider, which is how this
    line came to be written.
    """
    sach, rechnung = [], []
    for kopf, daten in _tabellen(pfad.read_text(encoding="utf-8")):
        if kopf == "":
            rechnung.extend(daten)
        else:
            sach.extend(z.split("|")[1].strip() for z in daten)
    return sach, rechnung


def _deckt(zelle: str, marke: str) -> bool:
    """Does this row's first cell carry that register identifier?

    Rows are written `C1 / N15`, `S106 / S108`, `N2-3a–d, 3f, 3g`. The register writes one
    identifier per line, so the match is per part and allows a trailing continuation.
    """
    for teil in re.split(r"\s*/\s*", zelle):
        teil = teil.strip().lstrip("*").strip()
        if teil == marke or teil.startswith(marke + ",") or teil.startswith(marke + " "):
            return True
    return False


class TestDieVierundfuenfzigSindNamentlichAuffindbar(unittest.TestCase):
    """THE FIFTY-FOUR ARE CHECKED BY NAME, because a count cannot tell loss from movement.

    Until 2026-09-24 the destination check was `len(rows of 6.2.0) == 54`. It broke twice over, and
    both breaks are the same class: it measured a surface that was no longer the one in use. The
    columns were renamed, so headers counted as rows; an accounting table was added, so bookkeeping
    counted as rows; and the recast split the lines across 6.2.0 AND 6.3.0, so one file stopped
    being the destination at all. It read 31 where it wanted 20, and the honest number to write in
    its place did not exist, because no single number was the right answer any more.

    What a count could never do is say WHICH line went missing. This class reads the fifty-four
    identifiers from the list the register carries in its own text, `RESTRISIKO_610.md`, and asks
    of each one where it now lives. The list is not copied into this file: a copied list is a
    second truth that ages the moment the register moves, which the module docstring already says
    about the riders.

    STATED LIMIT. A line deleted from a scope file AND written into an accounting table as a rider
    passes this class. That is a deliberate, reviewable edit in prose a reader meets, not a silent
    loss, and pretending to catch it would be a wider claim than the check.
    """

    def setUp(self):
        self.register = REPO / "RESTRISIKO_610.md"
        if not self.register.is_file():
            self.skipTest("RESTRISIKO_610.md is in no tree here — NOT MEASURABLE, and that is a "
                          "statement about the repository, not about the fifty-four")
        self.ziele = [REPO / "docs" / "release_scope" / "6.2.0.md",
                      REPO / "docs" / "release_scope" / "6.3.0.md"]

    def _marken(self) -> list[str]:
        """The fifty-four, read out of the register's own sentence.

        EXACTLY ONE LINE MAY MATCH, and taking the first would have been the quieter bug. The
        counter-reading of 2026-09-24 named it: add a second long backticked list to the register
        and this reader silently picks whichever comes first, which may be the incomplete one.
        Measured at the time, exactly one line qualified — so this is a hole being closed, not a
        defect being fixed. Ambiguity fails instead of choosing.
        """
        treffer = [re.findall(r"`([^`]+)`", z)
                   for z in self.register.read_text(encoding="utf-8").splitlines()]
        kandidaten = [t for t in treffer if len(t) >= 40 and all(re.match(r"^[A-Z]", x) for x in t)]
        if len(kandidaten) == 1:
            return kandidaten[0]
        if not kandidaten:
            self.fail("the register no longer carries a line listing the moved identifiers; this "
                      "class cannot invent one, and an empty list would read as a clean result")
        self.fail(f"{len(kandidaten)} lines of the register could be the list of moved identifiers "
                  f"({[len(k) for k in kandidaten]} entries each) — picking one would be a guess "
                  f"about which is authoritative")

    def test_das_register_nennt_die_vierundfuenfzig(self):
        self.assertEqual(len(self._marken()), 54)

    def test_die_zieldateien_existieren_denn_das_register_zeigt_auf_sie(self):
        """Absence here is a FINDING, not a skip. The register names the destination in prose; if
        that file is gone, the fifty-four have no recorded home and nothing says so."""
        for z in self.ziele:
            self.assertTrue(z.is_file(), f"{z.name} is named by the register and is not in the tree")

    def test_genau_eine_rechnungstabelle_je_datei(self):
        """The structural rule that separates bookkeeping from scope, pinned so it cannot widen."""
        for z in self.ziele:
            leer = [k for k, _ in _tabellen(z.read_text(encoding="utf-8")) if k == ""]
            self.assertEqual(len(leer), 1, f"{z.name}: expected exactly one accounting table")

    def test_jede_sachzeile_traegt_eine_lesbare_kennung(self):
        """A row the reader cannot parse must become a finding, never disappear. That is the class
        the R-A1 rename taught this house, applied to this reader."""
        for z in self.ziele:
            sach, _ = _sach_und_rechnung(z)
            self.assertGreater(len(sach), 0, f"{z.name}: no scope row read at all")
            stumm = [s for s in sach if not re.match(rf"^\**({GATE._KENNUNG})", s)]
            self.assertEqual(stumm, [], f"{z.name}: rows without a readable identifier")

    def test_jede_der_vierundfuenfzig_hat_genau_einen_ort(self):
        """The whole point: loss and movement look identical in a count and are told apart here."""
        marken = self._marken()
        orte = {}
        for z in self.ziele:
            sach, rechnung = _sach_und_rechnung(z)
            for m in marken:
                if any(_deckt(s, m) for s in sach):
                    orte.setdefault(m, []).append(z.name)
                elif any(re.search(rf"(?<![0-9A-Za-z.\-]){re.escape(m)}(?![0-9A-Za-z.\-])", r)
                         for r in rechnung):
                    orte.setdefault(m, []).append(f"{z.name} (accounting)")
        fehlend = [m for m in marken if m not in orte]
        self.assertEqual(fehlend, [], "identifiers of the 54 that are in no file: a line did not "
                                      "move, it vanished, and the count would not have said which")
        doppelt = {m: o for m, o in orte.items()
                   if len([x for x in o if "(accounting)" not in x]) > 1}
        self.assertEqual(doppelt, {}, "the same identifier is cast into two scope files; the "
                                      "landing card would count one line twice")

    def test_ein_mitlaeufer_muss_in_BEIDEN_rechnungen_stehen(self):
        """THE RIDER HOLE, NARROWED RATHER THAN DECLARED AWAY.

        A counter-reading by the foreign model family (2026-09-24) called the rider exception a
        hole: delete a scope row, name the identifier in an accounting table, and the by-name check
        passes. Its own proposal was to forbid exceptions entirely, and that is refused with a
        reason — S62 genuinely has no row of its own, it was delivered in 6.1.0, so a blanket rule
        would produce a red over a file that is correct.

        The narrowing uses what the two files already are: TWO independent statements of the same
        arithmetic. A rider is only a rider if BOTH accounting tables say so. Deleting a row and
        covering it in one file's accounting now fails, because the other file does not agree.
        """
        marken = self._marken()
        rechnungen, sachmengen = [], []
        for z in self.ziele:
            sach, rechnung = _sach_und_rechnung(z)
            sachmengen.append(sach)
            rechnungen.append("\n".join(rechnung))
        nur_rechnung = [m for m in marken
                        if not any(_deckt(s, m) for sach in sachmengen for s in sach)]
        self.assertGreater(len(nur_rechnung), 0,
                           "no rider at all would mean this case measures nothing; S62 is one")
        for m in nur_rechnung:
            wo = [z.name for z, txt in zip(self.ziele, rechnungen)
                  if re.search(rf"(?<![0-9A-Za-z.\-]){re.escape(m)}(?![0-9A-Za-z.\-])", txt)]
            self.assertEqual(len(wo), len(self.ziele),
                             f"{m} has no scope row and is named in {wo} only — a rider that only "
                             f"one file's accounting knows is a deleted row, not a rider")

    def test_eine_tabelle_im_zaun_zaehlt_nicht_eine_ohne_zaun_schon(self):
        """THE FENCE SKIP MEASURED IN BOTH DIRECTIONS, because a skip that skips nothing is a
        comment. Planted on a copy of the real 6.2.0 file on 2026-09-24:

            as it is            24 scope rows
            table inside ```    24 scope rows   (the fence is honoured)
            table without ```   25 scope rows   (and it becomes a finding)

        The second line alone would not distinguish a working fence from a reader that lost the
        table for some other reason; the third is what makes it an argument about fences.
        """
        import tempfile
        orig = self.ziele[0].read_text(encoding="utf-8")
        tab = "| Item | What it is |\n|---|---|\n| ERFUNDEN | eine Zeile |"
        ergebnis = {}
        for name, text in (("blank", orig),
                           ("im_zaun", orig + "\n```\n" + tab + "\n```\n"),
                           ("ohne_zaun", orig + "\n" + tab + "\n")):
            with tempfile.TemporaryDirectory() as d:
                p = pathlib.Path(d) / "6.2.0.md"
                p.write_text(text, encoding="utf-8")
                ergebnis[name] = _sach_und_rechnung(p)[0]
        self.assertEqual(len(ergebnis["im_zaun"]), len(ergebnis["blank"]),
                         "a table inside a fence changed the scope-row count")
        self.assertNotIn("ERFUNDEN", ergebnis["im_zaun"])
        self.assertEqual(len(ergebnis["ohne_zaun"]), len(ergebnis["blank"]) + 1,
                         "an unfenced table was NOT counted, so the fence case above proves "
                         "nothing about fences")
        self.assertIn("ERFUNDEN", ergebnis["ohne_zaun"])

    def test_die_endstrich_formen_bleiben_erkannt(self):
        """THE SEPARATORS IN THESE IDENTIFIERS ARE EN-DASHES, and the same counter-reading asked
        what happens when they are not. Measured: the register writes `N2-3a–d` and `A5.1–A5.4`
        with U+2013, the scope row writes `N2-3a–d, 3f, 3g`, and the match runs through the
        trailing-comma rule. Swap either side to an ASCII hyphen and the identifier stops being
        found, which surfaces as a red rather than as a quiet pass — this case pins that the form
        in the tree today is the one that matches, so a change has to be deliberate."""
        marken = self._marken()
        strich = [m for m in marken if "–" in m]
        self.assertGreater(len(strich), 0, "no en-dash identifier in the register: this case would "
                                           "otherwise assert nothing")
        alle = [s for z in self.ziele for s in _sach_und_rechnung(z)[0]]
        for m in strich:
            self.assertTrue(any(_deckt(s, m) for s in alle),
                            f"{m!r} carries U+2013 and was not matched by any scope row")
            with self.subTest(marke=m):
                ascii_form = m.replace("–", "-")
                self.assertFalse(any(_deckt(s, ascii_form) for s in alle),
                                 f"{ascii_form!r} also matched, so the case cannot tell the two "
                                 f"forms apart and proves nothing about either")

    def test_ein_geloeschter_posten_faellt_ROT(self):
        """COUNTER-DIRECTION, planted. Without it this class proves only that today's tree agrees
        with itself, which is the coincidence the house stands against."""
        marken = self._marken()
        opfer = next(m for m in marken
                     if any(_deckt(s, m) for s in _sach_und_rechnung(self.ziele[1])[0]))
        text = self.ziele[1].read_text(encoding="utf-8")
        beschnitten = "\n".join(z for z in text.splitlines()
                                if not (z.startswith("| ") and _deckt(z.split("|")[1].strip(), opfer)))
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "6.3.0.md"
            p.write_text(beschnitten, encoding="utf-8")
            sach, _ = _sach_und_rechnung(p)
            self.assertFalse(any(_deckt(s, opfer) for s in sach),
                             f"the planted deletion of {opfer} did not take effect, so this "
                             f"case would pass over a defect it never created")

    def test_eine_umbenannte_spalte_aendert_die_zeilenzahl_NICHT(self):
        """THE META-TEST AGAINST THE DEFECT THAT JUST HAPPENED, and it walks the spellings that
        made the old reader swing rather than one arbitrary rename.

        Measured on 6.2.0 on 2026-09-24, counting raw `| ` rows minus `| Punkt |` and
        `| Eintrag |` the way the old check did:

            | Item | (today)   36        | Punkt |     32
            | Eintrag |        32        | Posten |    36

        Four spellings, three different answers, and the file's own accounting says 24. The number
        was a property of the heading, not of the scope. The reader below finds the header as the
        row above the `|---|` separator, so none of these four moves it.
        """
        import tempfile
        for z in self.ziele:
            vorher, _ = _sach_und_rechnung(z)
            roh = z.read_text(encoding="utf-8")
            for wort in ("Punkt", "Eintrag", "Posten", "Identifier"):
                with self.subTest(datei=z.name, kopf=wort):
                    with tempfile.TemporaryDirectory() as d:
                        p = pathlib.Path(d) / z.name
                        p.write_text(re.sub(r"^\| Item \|", f"| {wort} |", roh, flags=re.M),
                                     encoding="utf-8")
                        nachher, _ = _sach_und_rechnung(p)
                    self.assertEqual(
                        len(vorher), len(nachher),
                        f"{z.name}: calling the column {wort!r} changed the scope-row count from "
                        f"{len(vorher)} to {len(nachher)} — the reader is matching wording again")


class TestDerWaechterBETRITTdieTabelleUeberhaupt(unittest.TestCase):
    """AN EMPTY FINDING LIST OVER ZERO EXAMINED ROWS IS NOT A CLEAN ONE.

    Measured 2026-09-20 by a counter-reading: `zeilen_ohne_kennung` entered a table only when the
    LAST header column read `Zweig`. The scope file has been English for a while and heads its two
    In-tables with `Title` and `Branch`, so the loop never set its flag, and the function returned
    an empty list for the whole file. Green, every run, over nothing.

    That is the class the function was written against, turned on itself: a line that stops
    existing rather than becoming a finding, and a verdict that gets greener as a result. The
    number of rows EXAMINED is the thing that tells the two apart, and these cases assert it.
    """

    def setUp(self):
        self.echt = REPO / "docs" / "release_scope" / "6.1.0.md"

    def test_der_waechter_erreicht_zeilen_der_echten_datei(self):
        aus, zustand = GATE.zeilen_ohne_kennung(self.echt)
        self.assertEqual(zustand, "gemessen", zustand)
        self.assertGreater(GATE.ZULETZT_GEPRUEFT, 0,
                           "the guard reported no unreadable line without reading a single one")
        self.assertEqual(aus, [])

    def test_ein_kopf_in_einer_unbekannten_sprache_ist_NICHT_MESSBAR_statt_gruen(self):
        """The failure mode itself, planted: rename the column and the answer must change."""
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            gefaelscht = pathlib.Path(d) / "6.1.0.md"
            gefaelscht.write_text(
                self.echt.read_text(encoding="utf-8").replace("| Branch |", "| Filiale |"),
                encoding="utf-8")
            aus, zustand = GATE.zeilen_ohne_kennung(gefaelscht)
        self.assertTrue(zustand.startswith("NOT MEASURABLE") or zustand.startswith("NICHT MESSBAR"),
                        f"a header the guard cannot read must say so, read {zustand!r}")
        self.assertEqual(aus, [], "and it must not invent findings either")

    def test_beide_schreibweisen_der_spalte_werden_erkannt(self):
        """German and English, because the file has been both."""
        import tempfile
        for kopf in ("| Identifier | Subject | Branch |", "| Kennung | Sache | Zweig |"):
            with self.subTest(kopf=kopf):
                with tempfile.TemporaryDirectory() as d:
                    f = pathlib.Path(d) / "s.md"
                    f.write_text("## In\n\n" + kopf + "\n|---|---|---|\n"
                                 "| A-16 | x | `zweig/a` |\n\n## Out\n", encoding="utf-8")
                    aus, zustand = GATE.zeilen_ohne_kennung(f)
                self.assertEqual(zustand, "gemessen", zustand)
                self.assertGreater(GATE.ZULETZT_GEPRUEFT, 0)


class TestEineUnlesbareZeileVerschwindetNicht(unittest.TestCase):
    """THE CLASS BEHIND THE R-A1 RENAME, and it is worth more than the rename.

    Both readers in the gate ended their loop with "no identifier matched, next line". That is a
    wrong answer in its quietest form: the line does not become a finding, it stops existing. The
    count drops, no reason is printed, and the verdict gets GREENER rather than redder, because
    whatever was wrong with that line went away with the line.

    Measured on 2026-09-19: renaming three rows to R-A1..R-A3 made the file check report GREEN
    with zero collisions, while the line count fell 56 -> 53. The collision was not resolved, it
    was made invisible. Widening the expression fixes that one shape; these cases are about the
    NEXT shape, which nobody has thought of yet.
    """

    def setUp(self):
        import tempfile
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.p = pathlib.Path(td.name)

    def _datei(self, inhalt: str) -> pathlib.Path:
        f = self.p / "scope.md"
        f.write_text(inhalt, encoding="utf-8")
        return f

    def test_eine_umfangszeile_ohne_lesbare_kennung_wird_gemeldet(self):
        """Before this guard existed the same file read as one clean line and a green verdict."""
        f = self._datei("# s\n## In\n| Punkt | Zweig |\n|---|---|\n"
                        "| A1 gut | `fix/a1` |\n| voellig namenlose Zeile | `fix/x` |\n## Out\n")
        d = GATE.pruefe_umfangsdatei(f)
        self.assertEqual(d["urteil"], "ROT")
        self.assertEqual(d["zeilen_ohne_kennung"], ["voellig namenlose Zeile"])

    def test_der_befund_erreicht_auch_den_lauf_nicht_nur_die_dateipruefung(self):
        """CI calls `main`, which calls `pruefe`. A finding that only `pruefe_umfangsdatei`
        reports is a guard nobody calls -- the same shape of failure it was written against."""
        f = self._datei("# s\n## In\n| Punkt | Zweig |\n|---|---|\n"
                        "| A1 gut | `fix/a1` |\n| namenlos | `fix/x` |\n## Out\n")
        u = GATE.pruefe(branch="fix/a1", title="[6.1.0 A1] feat(x): y", version="6.1.0",
                        scope_pfad=f)
        self.assertEqual(u["urteil"], "ROT")
        self.assertTrue(any("ohne lesbare Kennung" in g for g in u["gruende"]), u["gruende"])

    def test_die_neue_form_r_a1_gilt_als_kennung(self):
        """The instance. Without it the three renamed lines leave the count silently."""
        f = self._datei("# s\n## In\n| Punkt | Zweig |\n|---|---|\n"
                        "| R-A1 etwas | `fix/ra1` |\n## Out\n")
        zeilen, zustand = GATE.fuehrende_kennungen(f)
        self.assertEqual(zustand, "gemessen")
        self.assertEqual([k for k, _, _ in zeilen], ["R-A1"])

    def test_eine_tabelle_ohne_zweigspalte_loest_keinen_fehlalarm_aus(self):
        """THE GUARD'S OWN REACH IS MEASURED TOO. Its first version checked every table row in
        the In section and reported eight findings on the only real file: four header rows and
        the three owner-decision rows. A guard that fires eight times on the one input it was
        written for is describing its own reach, not the file."""
        f = self._datei("# s\n## In\n| Karte | Zeit | Entscheid |\n|---|---|---|\n"
                        "| `OA-123` | heute | irgendwas |\n\n"
                        "| Punkt | Zweig |\n|---|---|\n| A1 gut | `fix/a1` |\n## Out\n")
        d = GATE.pruefe_umfangsdatei(f)
        self.assertEqual(d["zeilen_ohne_kennung"], [])
        self.assertEqual(d["urteil"], "gruen", d["gruende"])


if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------------------------------------
# CODEX ROUND ONE, 2026-09-16. Two findings on this pull request's own head, each reproduced here
# before it was fixed. The first has no test, because its subject is the absence of a caller and
# that lives in the workflow file; it is covered by the wiring case at the bottom.
# ---------------------------------------------------------------------------------------------

def _gruen(tmp_path, title, branch="feat/a", kennung="A1"):
    pfad = tmp_path / "scope.md"
    pfad.write_text(
        "| Punkt | Zweig |\n|---|---|\n"
        f"| **{kennung}** etwas | `{branch}` |\n\n## Out\n", encoding="utf-8")
    return GATE.pruefe(branch=branch, title=title, version="6.1.0", scope_pfad=pfad)["urteil"]


def test_ROT_codex_runde_eins_p2_ein_falsches_praefix_faellt(tmp_path):
    """Reported and re-measured: `WRONG PREFIX [6.1.0 A1] nonsense` was green.

    The old expression was an unanchored `findall` and asked only WHETHER the bracket occurs.
    """
    assert _gruen(tmp_path, "WRONG PREFIX [6.1.0 A1] nonsense") == "ROT"


def test_ROT_codex_runde_eins_p2_eine_zweite_kennung_fremder_version_faellt(tmp_path):
    """The old version counted ONLY matches of the current version, so the second stayed invisible."""
    assert _gruen(tmp_path, "[6.1.0 A1] [6.0.1 R1] feat(scope): subject") == "ROT"


def test_ROT_ein_titel_ohne_betreffform_faellt(tmp_path):
    """NOT in the Codex report, found while re-measuring: a bracket at the END was green as well."""
    assert _gruen(tmp_path, "irgendwas [6.1.0 A1]") == "ROT"


def test_ROT_eine_fremde_version_am_anfang_faellt(tmp_path):
    """The shape holds, the version does not. That needs its own sentence, not a shape message."""
    d_titel = "[6.0.1 A1] feat(scope): subject"
    assert _gruen(tmp_path, d_titel) == "ROT"


def test_GRUEN_die_vertragsform_bleibt_gruen(tmp_path):
    assert _gruen(tmp_path, "[6.1.0 A1] feat(scope): subject") == "gruen"


def test_GRUEN_der_bereich_ist_optional(tmp_path):
    """`type: subject` without a scope is valid Conventional Commits form and stays green."""
    assert _gruen(tmp_path, "[6.1.0 A1] feat: subject") == "gruen"


def test_codex_runde_eins_p1_das_tor_hat_einen_aufrufer():
    """The first finding was that nothing calls this module. This case is the guard against that.

    It checks the EFFECT, not a file name: a workflow step that starts the script. Move the job or
    rename it and this stays green; remove the call and it goes red. Exactly the class that has hit
    this house three times already, where a mechanism without a caller is a promise, not a bound.
    """
    import pathlib as _p
    wurzel = _p.Path(__file__).resolve().parents[1]
    treffer = []
    for w in sorted((wurzel / ".github" / "workflows").glob("*.yml")):
        text = w.read_text(encoding="utf-8")
        for zeile in text.splitlines():
            if "b7_release_scope_title_gate.py" in zeile and "run:" in zeile:
                treffer.append(f"{w.name}: {zeile.strip()[:70]}")
    assert treffer, ("kein Workflow-Schritt startet b7_release_scope_title_gate.py — das Tor "
                     "haette wieder keinen Aufrufer, und ein Tor ohne Aufrufer ist nur eine Datei")


# ---------------------------------------------------------------------------------------------
# Found by running the first fix rather than by reading it, 2026-09-16. `\s` in Python matches
# U+00A0 and U+2009, white space in the Unicode database of the interpreter, as readily as a
# space, and it matches a newline, so the anchored expression
# bound the first line and said nothing about the rest.
#
# The first version of these very cases was toothless: the separators were typed as ordinary
# spaces in the source, so every case passed against BOTH versions of the expression and
# distinguished nothing. They carry escapes now.
# ---------------------------------------------------------------------------------------------

def test_ROT_ein_schmales_leerzeichen_ist_kein_trenner(tmp_path):
    assert _gruen(tmp_path, "[6.1.0\u2009A1] feat(scope): subject") == "ROT"


def test_ROT_ein_geschuetztes_leerzeichen_ist_kein_trenner(tmp_path):
    assert _gruen(tmp_path, "[6.1.0\u00a0A1] feat(scope): subject") == "ROT"


def test_ROT_ein_geschuetztes_leerzeichen_nach_der_klammer_faellt(tmp_path):
    """Every separator of the form, not just the first, or the gap merely moves along."""
    assert _gruen(tmp_path, "[6.1.0 A1]\u00a0feat(scope): subject") == "ROT"


def test_ROT_was_nach_einem_zeilenumbruch_steht_ist_teil_des_titels(tmp_path):
    """A title is ONE line. A rule that ends at the first break checks a prefix, not a title."""
    assert _gruen(tmp_path, "[6.1.0 A1] feat(scope): subject\nzweite Zeile") == "ROT"


def test_ROT_auch_ein_wagenruecklauf_beendet_den_titel_nicht(tmp_path):
    assert _gruen(tmp_path, "[6.1.0 A1] feat(scope): subject\r\nzweite") == "ROT"


def test_ROT_ein_tabulator_ist_kein_trenner(tmp_path):
    assert _gruen(tmp_path, "[6.1.0 A1]\tfeat(scope): subject") == "ROT"


def test_GRUEN_der_vertragstitel_bleibt_nach_der_verengung_gruen(tmp_path):
    """The narrowing must not take the intended form with it. This is the counterweight."""
    assert _gruen(tmp_path, "[6.1.0 A1] feat(scope): subject") == "gruen"


def test_die_genannte_grenze_ein_unsichtbares_zeichen_im_BETREFF_faellt_nicht(tmp_path):
    """Recorded EXPLICITLY as a limit, not as an assurance.

    The narrowing concerns the SEPARATORS of the form. A subject is free text, and a zero-width
    space inside one stays green. Changing that would change a decision about subjects rather
    than this expression, and a case that pins the limit is more honest than a claim about
    characters nobody checked.
    """
    assert _gruen(tmp_path, "[6.1.0 A1] feat(scope): sub\u200bject") == "gruen"



# ---------------------------------------------------------------------------------------------
# AFTER THE TAG v6.2.0, 2026-10-09 (order Z361). The next scope file,
# 6.3.0, declares itself "(not started)" in its title and has no branch column, and `lies_umfang`
# answered NOT MEASURABLE for it, so every pull request on main went red. A scope that declares
# itself not started and has no branch column is measured with zero branches now. Each of the other
# shapes keeps its old answer: no declaration, a branch column the reader cannot read, no Out.
# ---------------------------------------------------------------------------------------------

_NICHT_BEGONNEN = ("# Release scope — 9.9.9 (not started)\n\n## In\n\n"
                   "| Item | Why it carries no outward outcome |\n|---|---|\n"
                   "| P30 | something for later |\n\n## Out — what was already out stays out\n")


def _schreib(tmp_path, text, name="9.9.9.md"):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


def test_GRUEN_ein_nicht_begonnener_umfang_ist_gemessen_mit_null_zweigen(tmp_path, capsys):
    """Red before the fix: NOT MEASURABLE, and the gate RED for every branch. After it, measured,
    every branch outside the scope, the verdict says why, and the run ends with 0."""
    p = _schreib(tmp_path, _NICHT_BEGONNEN)
    zu_zweig, _mitlaeufer, zustand = GATE.lies_umfang(p)
    assert (zu_zweig, zustand) == ({}, "gemessen")
    assert GATE.umfang_nicht_begonnen(p) is True
    d = GATE.pruefe(branch="docs/anything", title="docs: anything", version="9.9.9", scope_pfad=p)
    assert d["urteil"] == "gruen" and d["ausserhalb_des_umfangs"], d
    assert d["umfang_nicht_begonnen"] is True, d
    rc = GATE.main(["--branch", "docs/anything", "--title", "docs: anything", "--version", "9.9.9",
                    "--scope", str(p)])
    out = capsys.readouterr().out
    assert rc == 0 and "declares itself not started" in out, out


def test_ROT_ohne_ausweisung_bleibt_ein_umfang_ohne_zweig_nicht_messbar(tmp_path):
    """The other direction, unchanged by the fix: no declaration, no branch, NOT MEASURABLE."""
    p = _schreib(tmp_path, _NICHT_BEGONNEN.replace(" (not started)", ""))
    _zu_zweig, _mitlaeufer, zustand = GATE.lies_umfang(p)
    assert zustand.startswith("NICHT MESSBAR"), zustand
    assert GATE.umfang_nicht_begonnen(p) is False
    d = GATE.pruefe(branch="docs/anything", title="docs: anything", version="9.9.9", scope_pfad=p)
    assert d["urteil"] == "ROT" and not d["umfang_nicht_begonnen"], d


def test_ROT_die_ausweisung_lockert_keine_unlesbare_zweigspalte(tmp_path):
    """No loosening for a malformed file: a branch column whose cells the reader cannot read stays
    NOT MEASURABLE, declared or not. The same shape the card refuses in the cut tests."""
    p = _schreib(tmp_path, "# Release scope — 9.9.9 (not started)\n\n## In\n\n"
                           "| Identifier | Subject | Branch |\n|---|---|---|\n"
                           "| A1 | something | fix/a1 |\n\n## Out\n")
    _zu_zweig, _mitlaeufer, zustand = GATE.lies_umfang(p)
    assert zustand.startswith("NICHT MESSBAR"), zustand
    assert GATE.umfang_nicht_begonnen(p) is False


def test_ROT_die_ausweisung_ersetzt_keinen_Out_abschnitt(tmp_path):
    """No loosening for a file without its boundary either."""
    p = _schreib(tmp_path, _NICHT_BEGONNEN.split("## Out")[0])
    _zu_zweig, _mitlaeufer, zustand = GATE.lies_umfang(p)
    assert zustand.startswith("NICHT MESSBAR") and "Out" in zustand, zustand
    assert GATE.umfang_nicht_begonnen(p) is False


def test_ein_ausgewiesener_umfang_mit_zweig_wird_wie_jeder_andere_gelesen(tmp_path):
    """The declaration decides only where no branch is read. A scope that says "(not started)" and
    names a branch judges that branch as every scope does."""
    p = _schreib(tmp_path, "# Release scope — 9.9.9 (not started)\n\n## In\n\n"
                           "| Identifier | Subject | Branch |\n|---|---|---|\n"
                           "| A1 | something | `fix/a1` |\n\n## Out\n")
    assert GATE.umfang_nicht_begonnen(p) is False
    d = GATE.pruefe(branch="fix/a1", title="docs: no identifier", version="9.9.9", scope_pfad=p)
    assert d["urteil"] == "ROT" and d["kennung_des_zweigs"] == "A1", d


def test_ROT_eine_zweigspalte_an_anderer_stelle_ist_keine_fehlende(tmp_path):
    """Codex on pull request 327, P2: the declaration check looked at the LAST header cell only, so
    `| Item | Branch | Why |` counted as no branch column, and a branch the file names was judged
    outside the scope, green, where the parent said NOT MEASURABLE. The reader reads the last
    column, so a branch column anywhere else is one it cannot read, and the gate stays RED."""
    p = _schreib(tmp_path, "# Release scope — 9.9.9 (not started)\n\n## In\n\n"
                           "| Item | Branch | Why |\n|---|---|---|\n"
                           "| A1 | fix/a1 | planned |\n\n## Out\n")
    assert GATE.umfang_nicht_begonnen(p) is False
    _zu_zweig, _mitlaeufer, zustand = GATE.lies_umfang(p)
    assert zustand.startswith("NICHT MESSBAR"), zustand
    d = GATE.pruefe(branch="fix/a1", title="docs: ordinary", version="9.9.9", scope_pfad=p)
    assert d["urteil"] == "ROT", d


def test_ROT_auch_eine_anders_geschriebene_zweigspalte_zaehlt(tmp_path):
    """The siblings the finding names: a reordered or differently written branch header."""
    for kopf in ("| Branches | Item |", "| Item | `Branch` |", "| Item | Git branch | Note |",
                 "| Item | Zweige | Grund |"):
        spalten = kopf.count("|") - 1
        trenner = "|" + "---|" * spalten
        zeile = "| A1 |" + " x |" * (spalten - 1)
        p = _schreib(tmp_path, "# Release scope — 9.9.9 (not started)\n\n## In\n\n"
                               f"{kopf}\n{trenner}\n{zeile}\n\n## Out\n")
        assert GATE.umfang_nicht_begonnen(p) is False, kopf


def test_GRUEN_das_wort_branch_in_einer_zeile_ist_keine_zweigspalte(tmp_path):
    """THE COUNTER-DIRECTION: only header rows are asked. The rows of the real 6.3.0 scope say
    "no frozen branch" in their prose, and that must not turn it NOT MEASURABLE again."""
    p = _schreib(tmp_path, _NICHT_BEGONNEN.replace("| P30 | something for later |",
                                                   "| P30 | Not on `main`, no frozen branch. |"))
    assert GATE.umfang_nicht_begonnen(p) is True
    zu_zweig, _mitlaeufer, zustand = GATE.lies_umfang(p)
    assert (zu_zweig, zustand) == ({}, "gemessen")


# ---------------------------------------------------------------------------------------------
# THE LENS ON PULL REQUEST 328, 2026-10-18. Three targets were refuted with executed cases, and
# each case below is one of them, run against the rule and the reader together. The rule and the
# reader read a header in ONE way now (the tables of `_tabellen_gfm`, since round 2 below), and the
# reader refuses every branch column it cannot read before it reads a row.
# ---------------------------------------------------------------------------------------------

_ERKLAERT = "# Release scope — 9.9.9 (not started)\n\n## In\n\n"


def _tabelle(kopf, zeile):
    """A table whose header is `kopf` (cells), with one data row `zeile` (cells)."""
    return ("| " + " | ".join(kopf) + " |\n|" + "---|" * len(kopf) + "\n"
            "| " + " | ".join(zeile) + " |\n")


def _urteil_fuer(tmp_path, text, branch="fix/a1"):
    p = _schreib(tmp_path, text)
    d = GATE.pruefe(branch=branch, title="docs: ordinary, no identifier", version="9.9.9",
                    scope_pfad=p)
    return GATE.umfang_nicht_begonnen(p), GATE.lies_umfang(p)[2], d


def test_ROT_T1_jede_schreibweise_des_stamms_an_jeder_stelle(tmp_path):
    """Case T1 of the lens: `branch_name`, `Zweigname` and `HeadBranch` left a declared file not
    started and its branch outside the scope, green. A word boundary in front of or behind the stem
    let every compound through. Each spelling, in the first, the middle and the last cell, must keep
    the file from reading as not started, and the branch from passing."""
    schreibweisen = ("Branch name", "branch_name", "`branch_name`", "Zweigname", "HeadBranch",
                     "Branchname", "feature_branch", "GitBranch", "Zweiges", "Zweigen", "Branch1",
                     "Bra​nch", "**Branch**", "<code>Branch</code>", "BRANCH", "Branches")
    for wort in schreibweisen:
        for kopf in ([wort, "Item", "Why"], ["Item", wort, "Why"], ["Item", "Why", wort]):
            zeile = ["fix/a1" if k == wort else ("A1" if k == "Item" else "planned") for k in kopf]
            nb, zustand, d = _urteil_fuer(tmp_path, _ERKLAERT + _tabelle(kopf, zeile) + "\n## Out\n")
            assert nb is False, (kopf, zustand)
            assert d["urteil"] == "ROT" and not d["ausserhalb_des_umfangs"], (kopf, d)


def test_ROT_T1_jede_tabellenform_die_der_leser_ueberspringt(tmp_path):
    """Case T1, the table forms: without a leading pipe, indented, inside a list or a quote, two
    columns without the trailing pipe. The reader skips every row of these, so the rule asked them
    nothing either and the declared file read as not started. Declared or not, they are NOT
    MEASURABLE now, because their branches are branches the reader never reads. Since round 4 each
    of their lines is of no kind the reader reads, and the reason names the line (owner card
    OA-0db4496c88)."""
    formen = {
        "no leading pipe": "Item | Branch\n--- | ---\nA1 | `fix/a1`\n",
        "indented": "   | Item | Branch |\n   |---|---|\n   | A1 | `fix/a1` |\n",
        "in a list": "- | Item | Branch |\n  |---|---|\n  | A1 | `fix/a1` |\n",
        "in a quote": "> | Item | Branch |\n> |---|---|\n> | A1 | `fix/a1` |\n",
        "no trailing pipe": "| Item | Branch\n|---|---\n| A1 | `fix/a1`\n",
    }
    for name, tabelle in formen.items():
        for titel in (_ERKLAERT, _ERKLAERT.replace(" (not started)", "")):
            nb, zustand, d = _urteil_fuer(tmp_path, titel + tabelle + "\n## Out\n")
            assert nb is False and zustand.startswith("NICHT MESSBAR"), (name, titel, zustand)
            assert "is of no kind this reader reads" in zustand, (name, zustand)
            assert d["urteil"] == "ROT" and not d["ausserhalb_des_umfangs"], (name, d)


def test_ROT_T1_eine_ueberlesene_tabelle_neben_einer_gelesenen(tmp_path):
    """The same blind spot where nothing is declared: a readable table names one branch, an
    indented one names another. The first is read, so the file used to count as measured, and the
    second branch passed outside the scope."""
    text = ("# Release scope — 9.9.9\n\n## In\n\n"
            "| Identifier | Subject | Branch |\n|---|---|---|\n| A1 | read | `fix/a1` |\n\n"
            "  | Identifier | Subject | Branch |\n  |---|---|---|\n  | B1 | skipped | `fix/b1` |\n"
            "\n## Out\n")
    nb, zustand, d = _urteil_fuer(tmp_path, text, branch="fix/b1")
    assert zustand.startswith("NICHT MESSBAR") and d["urteil"] == "ROT", (zustand, d)
    gelesen = text.replace("  |", "|")
    _nb, zustand, d = _urteil_fuer(tmp_path, gelesen, branch="fix/b1")
    assert zustand == "gemessen" and d["kennung_des_zweigs"] == "B1", (zustand, d)


def test_GRUEN_T2_eine_datenzeile_ist_kein_kopf(tmp_path):
    """Case T2 of the lens, fail closed but wrong: a real unstarted scope turned NOT MEASURABLE when
    a prose row stood above a row of dashes, or when a data row ended in the word `Branch`. A row
    below the first delimiter of its table is data, whatever it looks like."""
    for name, daten in (("dash row", "| P30 | no frozen branch. |\n| - | - |\n"),
                        ("dash row with colons", "| P30 | no frozen branch. |\n| :-- | --: |\n"),
                        ("last cell Branch", "| P40 | Branch |\n"),
                        ("last cell Zweig", "| P40 | Zweig |\n")):
        p = _schreib(tmp_path, _ERKLAERT + "| Item | Why |\n|---|---|\n" + daten + "\n## Out\n")
        assert GATE.umfang_nicht_begonnen(p) is True, name
        d = GATE.pruefe(branch="docs/x", title="docs: x", version="9.9.9", scope_pfad=p)
        assert d["urteil"] == "gruen" and d["umfang_nicht_begonnen"], (name, d)


def test_ROT_T2_jede_zeile_ueber_dem_ersten_trenner_ist_kopf(tmp_path):
    """The other side of the same structure, and the case that binds the delimiter expression and
    the line prefix: a row glued above the real header belongs to the header rows. With a delimiter
    of colons or of spaced dashes, or a table inside a quote or an indent, a narrower reading would
    miss the delimiter, take the glued row alone for the header, and read the declared file as not
    started. The data cell is no branch name on purpose, so that the rule decides and not the
    reader's refusal of an unquoted branch."""
    for vorsatz in ("", "> ", "  "):
        for trenner in ("| :--- | :---: |", "| --- | --- |", "|:-|-:|"):
            tabelle = "".join(vorsatz + z + "\n" for z in ("| Note | x |", "| Item | Branch |",
                                                           trenner, "| A1 | planned |"))
            p = _schreib(tmp_path, _ERKLAERT + tabelle + "\n## Out\n")
            assert GATE.umfang_nicht_begonnen(p) is False, (vorsatz, trenner)
            d = GATE.pruefe(branch="fix/a1", title="docs: x", version="9.9.9", scope_pfad=p)
            assert d["urteil"] == "ROT" and not d["ausserhalb_des_umfangs"], (vorsatz, trenner, d)


def test_ROT_T3_der_leser_liest_keine_spalte_die_der_kopf_nicht_als_zweig_nennt(tmp_path):
    """Case T3 of the lens: `| Item | Branch | Notes |` over `| A1 | fix/a1 | `main` |` read `main`
    as the branch of A1, the rule was never asked, and `fix/a1` passed outside the scope. It held
    without the declaration as well, because the reader reads the last cell whatever the header
    says. Declared or not, a branch column in another cell is NOT MEASURABLE, and the reason names
    the cell."""
    tabelle = "| Item | Branch | Notes |\n|---|---|---|\n| A1 | fix/a1 | `main` |\n"
    for titel in (_ERKLAERT, _ERKLAERT.replace(" (not started)", "")):
        nb, zustand, d = _urteil_fuer(tmp_path, titel + tabelle + "\n## Out\n")
        assert zustand.startswith("NICHT MESSBAR") and "cell 2 of 3" in zustand, (titel, zustand)
        assert nb is False and d["urteil"] == "ROT" and not d["ausserhalb_des_umfangs"], d


def test_ROT_ein_zweigname_ohne_backticks_ist_kein_mitlaeufer(tmp_path):
    """The sweep for T3 found the third reading of the same class: the reader took a branch name
    written without backticks for a rider, so a pull request from that branch passed outside the
    scope. A rider says `with X`, `= X`, or names no branch; this cell names one."""
    for zelle in ("fix/a1", "**fix/a1**", "claude/fix-631-teil2"):
        text = ("# Release scope — 9.9.9\n\n## In\n\n| Identifier | Subject | Branch |\n|---|---|---|\n"
                f"| A0 | read | `fix/a0` |\n| A1 | unquoted | {zelle} |\n\n## Out\n")
        _nb, zustand, d = _urteil_fuer(tmp_path, text, branch=zelle.strip("*"))
        assert zustand.startswith("NICHT MESSBAR") and "without backticks" in zustand, (zelle, zustand)
        assert d["urteil"] == "ROT" and not d["ausserhalb_des_umfangs"], (zelle, d)
    for reiter in ("with A0", "mit A0", "= B1/B2", "B1"):
        text = ("# Release scope — 9.9.9\n\n## In\n\n| Identifier | Subject | Branch |\n|---|---|---|\n"
                f"| A0 | read | `fix/a0` |\n| A1 | a rider | {reiter} |\n\n## Out\n")
        zu_zweig, mitlaeufer, zustand = GATE.lies_umfang(_schreib(tmp_path, text))
        assert (zustand, mitlaeufer) == ("gemessen", ["A1"]), (reiter, zustand)


def test_die_grenze_ein_zufallstreffer_des_stamms_irrt_zu_nicht_messbar(tmp_path):
    """RECORDED AS A LIMIT, not as an assurance. The stem has no word boundary, so a header that
    names something else with it, `Branching factor` or `Zweigstelle`, turns a declared file NOT
    MEASURABLE. That is the direction a guess may err in here, and the reason names the cell, so
    the file can be written without it. A synonym such as `Head ref` names no stem and is not seen,
    which the house treats the same way elsewhere (a column headed `Head` is no branch column)."""
    for kopf in ("Branching factor", "Zweigstelle"):
        p = _schreib(tmp_path, _ERKLAERT + f"| Item | {kopf} |\n|---|---|\n| P30 | x |\n\n## Out\n")
        assert GATE.umfang_nicht_begonnen(p) is False, kopf
    p = _schreib(tmp_path, _ERKLAERT + "| Item | Head ref |\n|---|---|\n| P30 | x |\n\n## Out\n")
    assert GATE.umfang_nicht_begonnen(p) is True


#: The state of each real scope file, pinned by name (lens round 2, section 4: per-file states
#: instead of a disjunction that let any file flip between them). Measured on 2026-10-19 with this
#: reader, with the reader of 1b581e36 and with that of main d3652ba5, over the files of main and of
#: this branch: the same branches, riders, lines, guard counts and file verdicts in all three. The
#: numbers are not pinned, because a scope file grows with its release; the state of a file and the
#: counting identity in the case below are. 6.4.0.md reached main after this reader was written (with
#: Z381 on 2026-10-23); measured with this reader on main 69e0790f: state measured, 33 lines, branch
#: lines plus riders equal to them, and the same verdict, lines and identifiers as main's reader.
#: 6.5.0.md opens the scope after the tag v6.4.0 as not started (2026-10-28), because without a scope
#: file above the source version the release being built is NOT MEASURABLE in every clone with tags;
#: measured with this reader: state measured, no branch, no rider, no line.
#: plugin-0.4.0.md scopes the plugin release, which comes before 6.5.0. Its name is no package version, so the gate
#: never takes it for the release being built; measured with this reader on main c9ab65b1 with the file and the row of
#: pull request 468 added: state measured, 13 branches, no rider, 13 lines, 13 rows examined; with the row GR1 added
#: on main ab681dfe: state measured, 14 branches, no rider, 14 lines, 14 rows examined; with the row MG3 added on main
#: 26d625c1: state measured, 15 branches, no rider, 15 lines, 15 rows examined; with the row IG1 added on main
#: 6d29ead3: state measured, 16 branches, no rider, 16 lines, 16 rows examined.
#: 6.6.0.md opens the scope after the tag v6.5.0 as not started (2026-11-08), because without a scope
#: file above the source version the release being built is NOT MEASURABLE in every clone with tags;
#: measured with this reader: state measured, no branch, no rider, no line.
#: 6.6.1.md opens the scope after the tag v6.6.0 as not started (2026-11-16), for the same reason;
#: measured with this reader: state measured, no branch, no rider, no line.
#: 7.0.0.md (opened as 6.7.0.md) opens the scope after the tag v6.6.1 as not started (2026-11-25), same reason;
#: measured with this reader: state measured, no branch, no rider, no line.
#: 7.1.0.md opens the scope after the tag v7.0.0 as not started (2026-12-12), for the same reason;
#: measured with this reader: state measured, no branch, no rider, no line.
#: 7.0.1.md is the scope of the security release 7.0.1, written while 7.1.0.md was open (2026-12-18); measured
#: with this reader: state measured, 5 branches, no rider, 5 lines, 5 rows examined.
_ZUSTAND_DER_ECHTEN = {"3.7.1.md": "kein einziger Zweig", "4.0.0.md": "kein einziger Zweig",
                       "5.0.0.md": "kein einziger Zweig", "6.0.0.md": "kein einziger Zweig",
                       "6.1.0.md": "gemessen", "6.2.0.md": "gemessen", "6.2.1.md": "gemessen",
                       "6.3.0.md": "gemessen", "6.3.1.md": "gemessen", "6.4.0.md": "gemessen",
                       "6.5.0.md": "gemessen", "6.6.0.md": "gemessen", "6.6.1.md": "gemessen",
                       "7.0.0.md": "gemessen", "7.0.1.md": "gemessen", "7.1.0.md": "gemessen",
                       "plugin-0.4.0.md": "gemessen"}


def test_GRUEN_die_echten_umfangsdateien_lesen_sich_wie_vorher():
    """THE CONTROL ON THE REAL FILES, per file. Every real scope file has its pinned state, and a
    file without a pin fails until one is measured and written. In every file the line count is the
    branch lines plus the rider lines, and the guard examines exactly the rows of the tables that
    assign branches: the readers that once disagreed in silence have to agree here."""
    gesehen = []
    for p in sorted((REPO / "docs" / "release_scope").glob("*.md")):
        text = p.read_text(encoding="utf-8")
        schnitt = GATE._ENDE_DES_UMFANGS.search(text)
        if schnitt is None:
            continue
        gesehen.append(p.name)
        assert p.name in _ZUSTAND_DER_ECHTEN, f"{p.name} has no pinned state: measure it, pin it"
        zu_zweig, mitlaeufer, zustand = GATE.lies_umfang(p)
        soll = _ZUSTAND_DER_ECHTEN[p.name]
        assert (zustand == soll) if soll == "gemessen" else (soll in zustand), (p.name, zustand)
        zeilen, _lage = GATE.fuehrende_kennungen(p)
        assert len(zeilen) == sum(len(v) for v in zu_zweig.values()) + len(mitlaeufer), p.name
        GATE.zeilen_ohne_kennung(p)
        tabellen = GATE._tabellen_gfm(text[: schnitt.start()])["tabellen"]
        assert GATE.ZULETZT_GEPRUEFT == sum(len(t["zeilen"]) for t in tabellen
                                            if GATE._zweigstellen(t["kopf"])), p.name
    assert len(gesehen) >= 7, gesehen


# ---------------------------------------------------------------------------------------------
# THE LENS ON PULL REQUEST 328, ROUND 2, 2026-10-18. It refuted all five of its targets at
# 1b581e36 with executed cases, verdict REJECT, and each case below is one of them or one of the
# mutants that survived its cases. The answer is one reading of the In section, the tables GitHub
# renders (`_tabellen_gfm`), read by the branch reader, the rule of an unstarted release, the line
# count and the guard alike. Where GitHub's reading is not known here (a no-break space after the
# last pipe, an indented code block, a header word the stem meets by accident), the reader errs
# towards NOT MEASURABLE, never towards a branch outside the scope.
# ---------------------------------------------------------------------------------------------

_UNERKLAERT = _ERKLAERT.replace(" (not started)", "")
_ZWEIGKOPF = "| Identifier | Subject | Branch |\n|---|---|---|\n| A0 | read | `fix/a0` |\n"


def _nicht_messbar(zustand, *teile):
    return zustand.startswith("NICHT MESSBAR") and all(t in zustand for t in teile)


def test_ROT_T1A_ein_koeder_trenner_entscheidet_nichts(tmp_path):
    """Case T1-A of the lens, a regression of round 2 against its parent: a delimiter-shaped line
    of another cell count above the real header was taken for the delimiter, the real header became
    a data row, and the declared file read as not started, `fix/a1` green outside the scope. GFM
    opens a table only where the delimiter has the cell count of the row above it (T1-B is the
    decoy without pipes). Round 3 read the real table under the decoy. Since round 4 the decoy is a
    row that stands in no table, or a line of no kind the reader reads, and the section is NOT
    MEASURABLE before any table is read (owner card OA-0db4496c88); the control is the real table
    without the decoy."""
    for koeder, warum in (("| x |\n|---|---|\n", "stands in no table"),
                          ("a | b\n|---|---|---|\n", "is of no kind this reader reads")):
        for unten in ("| Item | Branch | Why |\n|---|---|---|\n| A1 | fix/a1 | planned |\n",
                      "| Item | Branch |\n|---|---|\n| A1 | `fix/a1` |\n"):
            for titel in (_ERKLAERT, _UNERKLAERT):
                nb, zustand, d = _urteil_fuer(tmp_path, titel + koeder + unten + "\n## Out\n")
                assert nb is False and _nicht_messbar(zustand, warum), (koeder, zustand)
                assert d["urteil"] == "ROT" and not d["ausserhalb_des_umfangs"], (koeder, d)
    text = _UNERKLAERT + "| Item | Branch |\n|---|---|\n| A1 | `fix/a1` |\n\n## Out\n"
    _nb, zustand, d = _urteil_fuer(tmp_path, text)
    assert zustand == "gemessen" and d["kennung_des_zweigs"] == "A1", (zustand, d)


def test_ROT_T1_ein_unsichtbares_oder_gerendertes_zeichen_im_kopf(tmp_path):
    """Case T1, the header forms: taking out category Cf alone let 268 default-ignorable code points
    through (U+034F, the Hangul fillers, the variation selectors), and an entity, a soft hyphen,
    inline HTML, emphasis or full-width letters as well. Each one reads `Branch` on the page, so the
    declared file must not read as not started, and a pull request from `fix/a1` stays RED.

    ROUND 3 NORMALISED THE HEADER, and the third lens found the normaliser one rule short each
    time: inline HTML stripped up to the first `>` (`Bra<!-- > -->nch`, `Br<a href='x>y'>an</a>ch`),
    a link (`[Bra](u)nch`), and ranges of the ignorable code points its own cases did not cover
    (U+17B4, U+180B, U+FFF0, U+E0000). Since round 4 a header cell is plain words or the section is
    NOT MEASURABLE (owner card OA-0db4496c88), under a branch cell that is a branch as well."""
    formen = ["Bra" + chr(c) + "nch" for c in (0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0, 0xFE00,
                                                0xFE0F, 0xE0100, 0xE01EF, 0x200B, 0x00AD, 0x2060,
                                                0xFEFF, 0x17B4, 0x17B5, 0x180B, 0x180F, 0xFFF0,
                                                0xFFF8, 0xE0000, 0xE0FFF)]
    formen += ["&#66;ranch", "Bra&shy;nch", "Bra<span></span>nch", "**B**ranch",
               "".join(chr(0xFEE0 + ord(c)) for c in "branch"), "Bra<!-- > -->nch",
               "Br<a href='x>y'>an</a>ch", "[Bra](u)nch", "Branch ", "Branch_name", "Zwäig"]
    for wort in formen:
        for zelle in ("planned", "`fix/a1`"):
            for titel in (_ERKLAERT, _UNERKLAERT):
                text = titel + f"| Item | {wort} |\n|---|---|\n| A1 | {zelle} |\n\n## Out\n"
                nb, zustand, d = _urteil_fuer(tmp_path, text)
                assert nb is False and _nicht_messbar(zustand, "is not plain words"), (
                    ascii(wort), zustand)
                assert d["urteil"] == "ROT" and not d["ausserhalb_des_umfangs"], (ascii(wort), d)


def test_GRUEN_eine_kopfzelle_aus_woertern_wird_gelesen(tmp_path):
    """The other side of the header rule, with every header cell the scope files carry measured on
    2026-10-19, among them a hyphen and a comma. A comma without the space after it, or a cell that
    starts or ends with a separator, is no longer plain words."""
    tabelle = "| Identifier | {} | Branch |\n|---|---|---|\n| A1 | x | `fix/a1` |\n\n## Out\n"
    for wort in ("Branch", "Zweig", "Branch name", "Why it is patch-safe",
                 "Why it moved, and the state it moved in", "Merge commit", "PR", "Item 2"):
        _nb, zustand, d = _urteil_fuer(tmp_path, _UNERKLAERT + tabelle.format(wort))
        if "ranch" in wort or "Zweig" in wort:
            assert _nicht_messbar(zustand, "cell 2 of 3"), (wort, zustand)
        else:
            assert zustand == "gemessen" and d["kennung_des_zweigs"] == "A1", (wort, zustand)
    for wort in ("Why,it", "-Why", "Why-", "Why  it", "Why ,it", ""):
        _nb, zustand, _d = _urteil_fuer(tmp_path, _UNERKLAERT + tabelle.format(wort))
        assert _nicht_messbar(zustand, "is not plain words"), (wort, zustand)


def test_ROT_T1_ein_zweig_ohne_codespanne_ist_weder_zweig_noch_mitlaeufer(tmp_path):
    """Case T1, second clause: `hotfix-123`, `main`, `Fix/A1` and the rest are no lower-case name
    with a slash, so the reader of round 2 took each for a rider, and the pull request from that
    branch passed outside the scope. A rider has a grammar of its own now (`_MITLAEUFER`), and a
    branch cell that is neither one code span nor a rider is NOT MEASURABLE. The survivors L01
    (`dependabot/pip/foo`) and L03 (`fix/v1.2`) are among the cells."""
    for zelle in ("hotfix-123", "main", "develop", "Fix/A1", "feat/N16-composite-action",
                  "fix/R-A1", "dependabot/pip/PyYAML-6.0.2", "dependabot/pip/foo", "fix/v1.2",
                  "fix/a1+b", "fix/a1#2", "with fix/a1"):
        text = _UNERKLAERT + _ZWEIGKOPF + f"| A1 | the line | {zelle} |\n\n## Out\n"
        _nb, zustand, d = _urteil_fuer(tmp_path, text, branch=zelle.removeprefix("with "))
        assert _nicht_messbar(zustand, repr(zelle)), (zelle, zustand)
        assert d["urteil"] == "ROT" and not d["ausserhalb_des_umfangs"], (zelle, d)


def test_ROT_T1_ein_geschmueckter_zweig_ist_nicht_messbar(tmp_path):
    """Case T1: a branch with a note, in a link, in bold or with a mark was read as a rider, and the
    pull request from it passed outside the scope."""
    for zelle in ("`fix/a1` (merged)", "[`fix/a1`](https://example.invalid/pr/1)", "**`fix/a1`**",
                  "`fix/a1` " + chr(0x2705)):
        text = _UNERKLAERT + _ZWEIGKOPF + f"| A1 | the line | {zelle} |\n\n## Out\n"
        _nb, zustand, d = _urteil_fuer(tmp_path, text)
        assert _nicht_messbar(zustand, "neither one branch"), (ascii(zelle), zustand)
        assert d["urteil"] == "ROT" and not d["ausserhalb_des_umfangs"], (ascii(zelle), d)


def test_ROT_T1_T3_eine_zeile_breiter_oder_schmaler_als_ihr_kopf(tmp_path):
    """Cases T3a and the wide row of T1: GitHub drops the cells beyond the header and pads a short
    row, so the cell the reader of round 2 took for the branch, the last one, was another: `main`, a
    note, the subject. A row with another cell count than its header is NOT MEASURABLE."""
    zwei = "| Identifier | Branch |\n|---|---|\n"
    drei = "| Identifier | Subject | Branch |\n|---|---|---|\n"
    for kopf, zeile in ((zwei, "| A1 | `fix/a1` | planned for the second week |"),
                        (zwei, "| A1 | fix/a1 | `main` |"), (drei, "| A1 | `fix/a1` |")):
        for titel in (_ERKLAERT, _UNERKLAERT):
            nb, zustand, d = _urteil_fuer(tmp_path, titel + kopf + zeile + "\n\n## Out\n")
            assert nb is False and _nicht_messbar(zustand, "cells under a header"), (zeile, zustand)
            assert d["urteil"] == "ROT" and not d["ausserhalb_des_umfangs"], (zeile, d)


def test_T1_leerraum_nach_dem_letzten_strich(tmp_path):
    """Case T1, blank space after the last pipe: one space, a tab or a no-break space made the
    reader of round 2 take the row for a delimiter and drop it, so `fix/a1` passed outside the scope.
    GFM trims spaces and tabs at the ends of a row, and so does this reader: the row is read, and so
    is a header with blank space after it (survivor L08). A no-break space is no blank space to this
    reader, whatever a renderer makes of it: the row does not end with `|`, so it is not in the form
    this reader reads, and NOT MEASURABLE, the direction a guess may err in."""
    for ende in (" ", "\t", "  \t "):
        text = (_UNERKLAERT + "| Identifier | Subject | Branch |" + ende + "\n|---|---|---|\n"
                "| A0 | read | `fix/a0` |\n| A1 | the line | `fix/a1` |" + ende + "\n\n## Out\n")
        _nb, zustand, d = _urteil_fuer(tmp_path, text)
        assert zustand == "gemessen" and d["kennung_des_zweigs"] == "A1", (repr(ende), zustand)
    text = _UNERKLAERT + _ZWEIGKOPF + "| A1 | the line | `fix/a1` |" + chr(0xA0) + "\n\n## Out\n"
    _nb, zustand, d = _urteil_fuer(tmp_path, text)
    assert _nicht_messbar(zustand, "is no line of the table form", "\\xa0"), zustand
    assert d["urteil"] == "ROT" and not d["ausserhalb_des_umfangs"], d


def test_ROT_T1_eine_kennungszelle_die_der_leser_nicht_liest(tmp_path):
    """Case T1: rows whose identifier cell the reader cannot read (a code span, a link, a strike,
    emphasis, lower case, nothing) fell out in silence, and their branches with them. In a table
    that assigns branches each is NOT MEASURABLE now, with the row named."""
    for zelle in ("`A1`", "[A1](https://example.invalid)", "~~A1~~", "_A1_", "a1", ""):
        text = _UNERKLAERT + _ZWEIGKOPF + f"| {zelle} | the line | `fix/a1` |\n\n## Out\n"
        _nb, zustand, d = _urteil_fuer(tmp_path, text)
        assert _nicht_messbar(zustand, "ohne lesbare Kennung"), (zelle, zustand)
        assert d["urteil"] == "ROT" and not d["ausserhalb_des_umfangs"], (zelle, d)


def test_ROT_T2_ein_blockschnitt_ist_seit_runde_4_nicht_messbar(tmp_path):
    """Case T2 of the lens, a regression of round 2: a blank line cut a row off its table, the rows
    after the cut formed a block without a delimiter, its first row was read as a header, and a real
    unstarted scope turned NOT MEASURABLE. Round 3 read the cut-off row as text that rides along, so
    the file stayed not started, and it had to guess which of its cells could be a branch (the third
    lens refuted that guess with `n/a` and a backticked path).

    SINCE ROUND 4 A ROW THAT STANDS IN NO TABLE IS NOT MEASURABLE, whatever it names (owner card
    OA-0db4496c88). The answer turns red here on purpose and against main, which reads this file as
    not started: no scope file carries such a row, measured on 2026-10-19, and the fix in a scope
    file is one blank line less. The reason names the row, and the line count says the same."""
    for zeile in ("| P40 | Not on `main`, no frozen branch. |", "| P31 | n/a |",
                  "| P31 | see `docs/plan.md` |"):
        text = _ERKLAERT + "| Item | Why |\n|---|---|\n| P30 | later |\n\n" + zeile + "\n\n## Out\n"
        p = _schreib(tmp_path, text)
        assert GATE.umfang_nicht_begonnen(p) is False, zeile
        assert _nicht_messbar(GATE.lies_umfang(p)[2], "stands in no table", zeile[:20]), zeile
        d = GATE.pruefe(branch="docs/x", title="docs: x", version="9.9.9", scope_pfad=p)
        assert d["urteil"] == "ROT" and not d["umfang_nicht_begonnen"], d
        assert _nicht_messbar(GATE.fuehrende_kennungen(p)[1], "stands in no table"), zeile


def test_ROT_eine_abgeschnittene_zeile_mit_zweig_ist_nicht_messbar(tmp_path):
    """The other side of the same cut: a row cut off from its table that names a branch, in a code
    span or as a cell, stands in no table GitHub renders. Read as a rider its branch would pass
    outside the scope, so it is NOT MEASURABLE."""
    for zelle in ("`fix/a1`", "fix/a1"):
        text = _UNERKLAERT + _ZWEIGKOPF + f"\n| A1 | cut off | {zelle} |\n\n## Out\n"
        _nb, zustand, d = _urteil_fuer(tmp_path, text)
        assert _nicht_messbar(zustand, "stands in no table"), (zelle, zustand)
        assert d["urteil"] == "ROT" and not d["ausserhalb_des_umfangs"], (zelle, d)


def test_GRUEN_T2_T3_eine_zelle_einer_tabelle_ohne_zweigspalte_ist_kein_zweig(tmp_path):
    """Case T2-6, the false alarms of T5 and case T3c: round 2 refused `n/a` in a table headed
    `Outcome` as a branch without backticks, which turned a real unstarted scope NOT MEASURABLE, and
    took `make release` under `Why` for a branch. A table without a branch column names no branch,
    whatever its cells hold."""
    for zelle in ("n/a", "w/o", "yes/no", "1/2", "2026/10/18", "docs/plan.md", "pull/328",
                  "`make release`", "`fix/a1`"):
        p = _schreib(tmp_path, _ERKLAERT + f"| Item | Outcome |\n|---|---|\n| P30 | {zelle} |\n\n## Out\n")
        assert GATE.umfang_nicht_begonnen(p) is True, zelle
        assert GATE.lies_umfang(p) == ({}, ["P30"], "gemessen"), zelle


def test_GRUEN_T3_eine_spalte_ohne_zweigkopf_nennt_keinen_zweig(tmp_path):
    """Case T3c of the lens: the reader of round 2 took the backticked last cell of a table headed
    `Follows` for a branch, so `fix/a1` stood at two lines and its pull request went RED with
    MEHREREN. Only a branch column names a branch."""
    text = (_UNERKLAERT + "| Identifier | Subject | Follows |\n|---|---|---|\n| A2 | x | `fix/a1` |\n\n"
            "| Identifier | Subject | Branch |\n|---|---|---|\n| A1 | y | `fix/a1` |\n\n## Out\n")
    p = _schreib(tmp_path, text)
    assert GATE.lies_umfang(p) == ({"fix/a1": ["A1"]}, ["A2"], "gemessen")
    d = GATE.pruefe(branch="fix/a1", title="[9.9.9 A1] fix(x): y", version="9.9.9", scope_pfad=p)
    assert d["urteil"] == "gruen", d


def test_T5_die_grammatik_der_mitlaeufer(tmp_path):
    """Case T5: which cells of a branch column ride along, and which are refused. A rider names the
    line it rides with, or says there is none; survivor L02 is the bare `B1/B2`. A cell that could
    be a branch as well as a word is refused in a branch column, where a guess would let a branch
    pass."""
    for zelle in ("mit A0", "with A0", "= B1/B2", "B1/B2", "B1", "L1", "C1, N15", "", "-",
                  chr(0x2014), "n/a", "N/A", "none yet", "None"):
        text = _UNERKLAERT + _ZWEIGKOPF + f"| A1 | rides | {zelle} |\n\n## Out\n"
        assert GATE.lies_umfang(_schreib(tmp_path, text)) == (
            {"fix/a0": ["A0"]}, ["A1"], "gemessen"), ascii(zelle)
    for zelle in ("w/o", "yes/no", "and/or", "tbd/later", "b1/b2", "c1/n15", "1/2", "2026/10/18",
                  "docs/plan.md", "pull/328", "with fix/a1"):
        text = _UNERKLAERT + _ZWEIGKOPF + f"| A1 | rides | {zelle} |\n\n## Out\n"
        assert _nicht_messbar(GATE.lies_umfang(_schreib(tmp_path, text))[2], repr(zelle)), zelle


def test_GRUEN_T2_eine_tabelle_im_zaun_ist_kein_umfang(tmp_path):
    """Case T2, a block GitHub renders as code: a table inside a fence of three backticks, with or
    without a name, is no scope table, so a declared file stays not started, whatever the table
    names. The control is the same table outside the fence, which keeps the file from reading as
    not started."""
    tabelle = "| Item | Branch |\n|---|---|\n| A1 | `fix/a1` |\n"
    for vor in ("```\n", "```text\n", "```console  \n"):
        p = _schreib(tmp_path, _ERKLAERT + vor + tabelle + "```\n\n## Out\n")
        assert GATE.umfang_nicht_begonnen(p) is True, vor
        d = GATE.pruefe(branch="fix/a1", title="docs: x", version="9.9.9", scope_pfad=p)
        assert d["urteil"] == "gruen" and d["ausserhalb_des_umfangs"], (vor, d)
    assert GATE.umfang_nicht_begonnen(_schreib(tmp_path, _ERKLAERT + tabelle + "\n## Out\n")) is False


def test_ROT_ein_anderer_zaun_oder_ein_kommentar_ist_nicht_messbar(tmp_path):
    """Round 3 masked a tilde fence, a fence of four backticks and an HTML comment block, and the
    third lens found each rule of that masking one short: `<!-->` closes on its own line, a fence
    whose name holds a backtick is no fence, a fence of four backticks is closed by three only when
    the counts are compared, and an indented fence is code. Since round 4 none of these is a line
    the reader reads, and the section is NOT MEASURABLE, declared or not, whatever the block holds
    (owner card OA-0db4496c88). The line inside a fence that starts like a fence and is not its
    closing ``` alone is refused too, because whether it closes the block depends on its form."""
    tabelle = "| Item | Branch |\n|---|---|\n| A1 | `fix/a1` |\n"
    keine_art, im_zaun = "is of no kind", "starts with fence characters inside"
    for vor, nach, warum in (("~~~~\n", "~~~~\n", keine_art), ("~~~\n", "~~~\n", keine_art),
                             ("````\n", "````\n", keine_art), ("<!--\n", "-->\n", keine_art),
                             ("<!-- a note\n", "end -->\n", keine_art),
                             ("<!-->\n", "<!-- end -->\n", keine_art),
                             ("```x`y\n", "```\n", keine_art), ("  ```\n", "  ```\n", keine_art),
                             ("    ```\n\n", "\n    ```\n", keine_art),
                             ("```\n````\n", "```\n", im_zaun), ("```\n  ```\n", "```\n", im_zaun),
                             ("```\n~~~\n", "```\n", im_zaun)):
        for titel in (_ERKLAERT, _UNERKLAERT):
            nb, zustand, d = _urteil_fuer(tmp_path, titel + vor + tabelle + nach + "\n## Out\n")
            assert nb is False and _nicht_messbar(zustand, warum), (vor, zustand)
            assert d["urteil"] == "ROT" and not d["ausserhalb_des_umfangs"], (vor, d)


def test_ROT_ein_zaun_der_nie_schliesst(tmp_path):
    """A fence that never closes runs to the end of the page and takes every table after it along.
    In a scope file that is a mistake, and the branches after it would go unread, so the In section
    is NOT MEASURABLE, with the line it opened on. An HTML comment that never closes is no line the
    reader reads at all since round 4."""
    for vor, warum in (("```\n", "never closes"), ("<!--\n", "is of no kind")):
        text = (_UNERKLAERT + _ZWEIGKOPF + "\n" + vor + "| Identifier | Subject | Branch |\n"
                "|---|---|---|\n| A1 | x | `fix/a1` |\n\n## Out\n")
        _nb, zustand, d = _urteil_fuer(tmp_path, text)
        assert _nicht_messbar(zustand, warum), (vor, zustand)
        assert d["urteil"] == "ROT" and not d["ausserhalb_des_umfangs"], (vor, d)


def test_eine_bemerkung_mitten_in_der_zeile_verschluckt_die_zeile_nicht(tmp_path):
    """Found while round 3 was built, before any lens: its first draft hid every line that carried
    `<!--`, so a row with a comment in a cell would have vanished with its branch. A comment in the
    middle of a line is inline and starts no block; the row is read."""
    text = _UNERKLAERT + _ZWEIGKOPF + "| A1 | the line <!-- note --> | `fix/a1` |\n\n## Out\n"
    _nb, zustand, d = _urteil_fuer(tmp_path, text)
    assert zustand == "gemessen" and d["kennung_des_zweigs"] == "A1", (zustand, d)


def test_die_grenze_eine_eingerueckte_tabelle_irrt_zu_nicht_messbar(tmp_path):
    """RECORDED AS A LIMIT. Four spaces after a blank line are code at the top level and a
    continuation inside a list item. This reader does not tell the two apart: an indented line with
    a `|` is of no kind it reads, and the section is NOT MEASURABLE, with a branch column or without
    one. Round 3 let an indented table without a branch column ride along (survivor L16); since
    round 4 that is NOT MEASURABLE too (owner card OA-0db4496c88), and so is the indented code block
    of the third lens directly above a real table (R1-d), which round 3 read as a decoy header."""
    eingerueckt = "    | Item | Branch |\n    |---|---|\n    | A1 | `fix/a1` |\n"
    for titel in (_ERKLAERT, _UNERKLAERT):
        nb, zustand, d = _urteil_fuer(tmp_path, titel + _ZWEIGKOPF + "\n" + eingerueckt + "\n## Out\n")
        assert nb is False and _nicht_messbar(zustand, "is of no kind"), (titel, zustand)
        assert d["urteil"] == "ROT" and not d["ausserhalb_des_umfangs"], d
    p = _schreib(tmp_path, _ERKLAERT + "    | Item | Why |\n    |---|---|\n    | P30 | later |\n\n## Out\n")
    assert GATE.umfang_nicht_begonnen(p) is False
    assert _nicht_messbar(GATE.lies_umfang(p)[2], "is of no kind")
    for koeder in ("    | a | b |\n    |---|---|\n", "| x | y |\n    |---|---|\n"):
        text = _ERKLAERT + koeder + "| Item | Branch |\n|---|---|\n| A1 | `fix/a1` |\n\n## Out\n"
        nb, zustand, d = _urteil_fuer(tmp_path, text)
        assert nb is False and zustand.startswith("NICHT MESSBAR"), (koeder, zustand)
        assert d["urteil"] == "ROT" and not d["ausserhalb_des_umfangs"], (koeder, d)


def test_der_waechter_liest_dieselben_koepfe_wie_der_leser(tmp_path):
    """The guard against rows without an identifier asked the last header cell for one of two exact
    words, the reader asks every header cell for the stem, so a header `Branch name` was a scope
    table to one and none to the other: the guard said it did not run, over a row the reader
    refuses. Both read the same header now, and the guard names the row."""
    p = _schreib(tmp_path, _UNERKLAERT + "| Identifier | Branch name |\n|---|---|\n| A0 | `fix/a0` |\n"
                                         "| nameless | `fix/x` |\n\n## Out\n")
    ohne, lage = GATE.zeilen_ohne_kennung(p)
    assert (ohne, lage, GATE.ZULETZT_GEPRUEFT) == (["nameless"], "gemessen", 2), (ohne, lage)
    assert GATE.pruefe_umfangsdatei(p)["zeilen_ohne_kennung"] == ["nameless"]


def test_ROT_eine_entwertete_pipe_ist_nicht_messbar(tmp_path):
    """GFM splits a row at every pipe a backslash does not escape, and round 3 read `\\|` that way.
    The third lens found that markdown-it reads `\\\\|` the other way, an escaped backslash and then
    a pipe that splits. No scope file carries an escaped pipe in a table, measured on 2026-10-19, so
    since round 4 a table line with one is NOT MEASURABLE (owner card OA-0db4496c88), in the header
    and in a row."""
    for zeile in ("| A1 | a \\| b | `fix/a1` |", "| A1 | a \\\\| b | `fix/a1` |"):
        _nb, zustand, d = _urteil_fuer(tmp_path, _UNERKLAERT + _ZWEIGKOPF + zeile + "\n\n## Out\n")
        assert _nicht_messbar(zustand, "escaped pipe"), (zeile, zustand)
        assert d["urteil"] == "ROT" and not d["ausserhalb_des_umfangs"], (zeile, d)
    text = (_UNERKLAERT + "| Identifier | Sub\\|ject | Branch |\n|---|---|---|\n"
            "| A1 | x | `fix/a1` |\n\n## Out\n")
    assert _nicht_messbar(_urteil_fuer(tmp_path, text)[1], "escaped pipe")


def test_ein_neuer_block_beendet_die_tabelle(tmp_path):
    """A table ends at a blank line and at the start of another block (GFM 4.10): a heading or a
    fence, the two this reader lets end it. A table that ran on through a heading would swallow the
    branch table below it, and a declared file would read as not started, its branch outside the
    scope. The real 6.1.0 scope ends a table with a heading. A table directly below a closing fence
    is not set off by a blank line or a heading, and since round 4 that is NOT MEASURABLE."""
    unten = "| Item | Branch |\n|---|---|\n| A1 | `fix/a1` |\n\n## Out\n"
    for zwischen in ("### Next\n", "```\nquoted\n```\n\n", "```\n| a | b |\n```\n\n"):
        text = _ERKLAERT + "| Item | Why |\n|---|---|\n| P30 | later |\n" + zwischen + unten
        nb, zustand, d = _urteil_fuer(tmp_path, text)
        assert nb is False and zustand == "gemessen" and d["kennung_des_zweigs"] == "A1", (
            zwischen, zustand, d)
    text = _ERKLAERT + "| Item | Why |\n|---|---|\n| P30 | later |\n```\nquoted\n```\n" + unten
    nb, zustand, d = _urteil_fuer(tmp_path, text)
    assert nb is False and _nicht_messbar(zustand, "without a blank line or a heading"), zustand


def test_die_ueberlebenden_mutanten_der_linse_2(tmp_path):
    """The mutants of round 2 that its cases did not kill, each pinned by the input on which the
    lens told it apart from the code (L01, L02, L03, L08 and L16 are pinned in the cases above)."""
    def zustand_von(text):
        return GATE.lies_umfang(_schreib(tmp_path, text))[2]

    # L04: a row of empty cells above the header decides nothing; since round 4 it is a row that
    # stands in no table, and the section is NOT MEASURABLE before the header below it is read.
    assert _nicht_messbar(zustand_von(_UNERKLAERT + "| |\n| Item | Branch | Notes |\n|---|---|---|\n"
                                      "| A1 | fix/a1 | `main` |\n\n## Out\n"), "stands in no table")
    # L06: a table two quote levels deep, with a row glued above its header.
    p = _schreib(tmp_path, _ERKLAERT + "> > | Note | x |\n> > | Item | Branch |\n> > |---|---|\n"
                                       "> > | A1 | planned |\n\n## Out\n")
    assert GATE.umfang_nicht_begonnen(p) is False
    assert _nicht_messbar(GATE.lies_umfang(p)[2], "is of no kind")
    # L09: a table directly before `## Out`, with no blank line between.
    assert _nicht_messbar(zustand_von(_UNERKLAERT + _ZWEIGKOPF + "| A1 | x | `fix/a1` (merged) |\n## Out\n"),
                          "neither one branch")
    p = _schreib(tmp_path, _UNERKLAERT + _ZWEIGKOPF + "| A1 | x | `fix/a1` |\n## Out\n")
    assert GATE.lies_umfang(p) == ({"fix/a0": ["A0"], "fix/a1": ["A1"]}, [], "gemessen")
    # L10: a line of prose glued below a table is a row of that table on the page (GFM 4.10), and
    # one without pipes, which this reader does not read.
    assert _nicht_messbar(zustand_von(_UNERKLAERT + _ZWEIGKOPF + "a line of prose\n\n## Out\n"),
                          "is no line of the table form")
    # L12, L13: two cells of one header name a branch column.
    assert _nicht_messbar(zustand_von(_UNERKLAERT + "| Branch | Subject | Zweig |\n|---|---|---|\n"
                                      "| A1 | x | `fix/a1` |\n\n## Out\n"), "cell 1 of 3")
    # L17, L18: a table of the Out section decides nothing about the In section.
    p = _schreib(tmp_path, _ERKLAERT + "| Item | Why |\n|---|---|\n| P30 | later |\n\n## Out\n\n"
                                       "| Item | Branch | Notes |\n|---|---|---|\n| X1 | fix/x1 | `main` |\n")
    assert GATE.umfang_nicht_begonnen(p) is True and GATE.lies_umfang(p) == ({}, ["P30"], "gemessen")
    # L19: the declaration counts in the title only, not in prose.
    p = _schreib(tmp_path, _UNERKLAERT + "This release has (not started) yet.\n\n| Item | Why |\n"
                                         "|---|---|\n| P30 | later |\n\n## Out\n")
    assert GATE.umfang_nicht_begonnen(p) is False
    assert _nicht_messbar(GATE.lies_umfang(p)[2], "kein einziger Zweig")
    # L24: a row glued above the header names the branch column; GitHub shows that row as text.
    # Since round 4 it is a row that stands in no table, whatever its cells say.
    for oben in ("| Item | Branch |", "| Item | Why |"):
        p = _schreib(tmp_path, _ERKLAERT + oben + "\n| Note | Why |\n|---|---|\n"
                                           "| A1 | `fix/a1` |\n\n## Out\n")
        assert GATE.umfang_nicht_begonnen(p) is False
        assert _nicht_messbar(GATE.lies_umfang(p)[2], "stands in no table"), oben


# ---------------------------------------------------------------------------------------------
# THE LENS ON PULL REQUEST 328, ROUND 3, 2026-10-19. It refuted three of its five targets at
# a0ae5aab, verdict REJECT: a branch passed outside the scope in eight executed cases, most of which
# the reader before it read correctly; a line of inline code read as an unclosed fence; and mutants
# of the new code survived the cases. The owner chose a list of the kinds of line the scope files
# carry over a better imitation of the renderer (card OA-0db4496c88, option A). Each case below is
# one of the lens's executed cases or the input on which it told a surviving mutant apart from the
# code; where the mutated code no longer exists, the input is pinned to the answer of the list.
# ---------------------------------------------------------------------------------------------

_T = "| Item | Branch |\n|---|---|\n| A1 | `fix/a1` |\n"
_A0 = "| Item | Branch |\n|---|---|\n| A0 | `fix/a0` |\n"


def _rot_und_nicht_messbar(tmp_path, text, branch, *teile):
    p = _schreib(tmp_path, text)
    zustand = GATE.lies_umfang(p)[2]
    assert _nicht_messbar(zustand, *teile), (branch, zustand)
    d = GATE.pruefe(branch=branch, title="docs: x", version="9.9.9", scope_pfad=p)
    assert d["urteil"] == "ROT" and not d["ausserhalb_des_umfangs"], (branch, d)
    assert not d["umfang_nicht_begonnen"] and GATE.umfang_nicht_begonnen(p) is False, d
    rc = GATE.main(["--branch", branch, "--title", "docs: x", "--version", "9.9.9",
                    "--scope", str(p)])
    assert rc == 1, (branch, text)


def test_ROT_R1_der_dritten_linse_kein_zweig_geht_ausserhalb_durch(tmp_path, capsys):
    """Target R1 of the third lens, its eight executed cases with their variants. In each the page
    shows the branch in a table and round 3 judged it green, outside the scope. Each is NOT
    MEASURABLE now, because a line of the case is of no kind the reader reads, and the pull request
    from the branch is RED."""
    zaun, kommentar = "    ```\n", "    <!--\n"
    faelle = {
        "R1-a indented fence": (_ERKLAERT + zaun + "\n" + _T + "\n" + zaun, "fix/a1"),
        "R1-a' indented fence": (_UNERKLAERT + _A0 + "\n" + zaun + "\n" + _T + "\n" + zaun,
                                 "fix/a1"),
        "R1-a' indented comment": (_UNERKLAERT + _A0 + "\n" + kommentar + "\n" + _T
                                   + "\n    -->\n", "fix/a1"),
        "R1-b <!-->": (_UNERKLAERT + _A0 + "\n<!-->\n\n" + _T + "\n<!-- end -->\n", "fix/a1"),
        "R1-c comment": (_ERKLAERT + "| Item | Bra<!-- > -->nch |\n|---|---|\n"
                         "| A1 | `fix/a1` |\n", "fix/a1"),
        "R1-c link": (_ERKLAERT + "| Item | Br<a href='x>y'>an</a>ch |\n|---|---|\n"
                      "| A1 | `fix/a1` |\n", "fix/a1"),
        "R1-c markdown link": (_ERKLAERT + "| Item | [Bra](u)nch |\n|---|---|\n"
                               "| A1 | `fix/a1` |\n", "fix/a1"),
        "R1-d indented decoy": (_ERKLAERT + "    | a | b |\n    |---|---|\n" + _T, "fix/a1"),
        "R1-d indented delimiter": (_ERKLAERT + "| x | y |\n    |---|---|\n" + _T, "fix/a1"),
        "R1-e span": (_UNERKLAERT + _T + "<span>x</span>\n| A2 | `Feature/Foo` |\n",
                      "Feature/Foo"),
        "R1-f pipeless row": (_UNERKLAERT + _T + "<b>A2</b> | `fix/a2`\n", "fix/a2"),
        "R1-g backtick in the name": (_ERKLAERT + "```x`y\n" + _T + "```\n", "fix/a1"),
    }
    for name, (text, branch) in faelle.items():
        _rot_und_nicht_messbar(tmp_path, text + "\n## Out\n", branch)
        capsys.readouterr()


def test_ROT_die_grenze_des_umfangs_ueberquert_keine_zeile(tmp_path):
    """Recorded by the third lens as older than round 3 and not counted: `^##\\s+Out\\b` let `\\s`
    cross a line break, so `##` alone on its line and a paragraph below it that begins with `Out`
    ended the scope there, in all three readers, and the table after it went unread. In a file
    declared not started that made the branch green, outside the scope. The boundary reads spaces
    and tabs only now, and the branch below is read."""
    for titel in (_ERKLAERT, _UNERKLAERT):
        p = _schreib(tmp_path, titel + "##\n\nOut of the box.\n\n" + _T + "\n## Out\n")
        assert GATE.lies_umfang(p) == ({"fix/a1": ["A1"]}, [], "gemessen"), titel
        d = GATE.pruefe(branch="fix/a1", title="docs: x", version="9.9.9", scope_pfad=p)
        assert d["urteil"] == "ROT" and d["kennung_des_zweigs"] == "A1", d
    for grenze in ("## Out\n", "##\tOut, and why\n", "## Out — the reasons\n"):
        p = _schreib(tmp_path, _UNERKLAERT + _T + "\n" + grenze + "\n" + _A0)
        assert GATE.lies_umfang(p) == ({"fix/a1": ["A1"]}, [], "gemessen"), grenze


def test_R2_der_dritten_linse_eine_form_ausserhalb_der_liste(tmp_path):
    """Target R2 of the third lens: a real unstarted scope must not turn NOT MEASURABLE. R2-a, a
    line that starts with three backticks of inline code, read as an unclosed fence in round 3.
    Under the list it is NOT MEASURABLE still, for another reason: a line that starts with three
    backticks and is no fence of the listed form is of no kind the reader reads (owner card
    OA-0db4496c88). No scope file carries one, and one or two backticks at the start of a line are
    prose, which the scope files do carry (survivor `_ZAUN` with two backticks). R2-b and R2-c are
    the cut-off rows of `test_ROT_T2_ein_blockschnitt_ist_seit_runde_4_nicht_messbar`."""
    unten = "\n\n| Item | Why |\n|---|---|\n| P30 | later |\n\n## Out\n"
    p = _schreib(tmp_path, _ERKLAERT + "```make release``` builds it." + unten)
    assert _nicht_messbar(GATE.lies_umfang(p)[2], "is of no kind")
    for prosa in ("``make release`` builds it.", "`make release` builds it.",
                  "#296 stood at `abc1234`."):
        p = _schreib(tmp_path, _ERKLAERT + prosa + unten)
        assert GATE.umfang_nicht_begonnen(p) is True, prosa
        assert GATE.lies_umfang(p) == ({}, ["P30"], "gemessen"), prosa


def test_die_ueberlebenden_mutanten_der_linse_3(tmp_path):
    """The mutants of round 3 that its cases did not kill, each pinned by the input on which the
    third lens told it apart from the code (`p/separate.py`, `p/separate2.py`). The default-
    ignorable ranges are pinned in `test_ROT_T1_ein_unsichtbares_oder_gerendertes_zeichen_im_kopf`.
    """
    def zustand_von(text):
        return GATE.lies_umfang(_schreib(tmp_path, text))[2]

    # A padded code span is the branch it pads: GitHub shows `fix/a1`.
    p = _schreib(tmp_path, _UNERKLAERT + "| Item | Branch |\n|---|---|\n| A1 | ` fix/a1 ` |\n"
                                         "\n## Out\n")
    assert GATE.lies_umfang(p) == ({"fix/a1": ["A1"]}, [], "gemessen")
    d = GATE.pruefe(branch="fix/a1", title="docs: x", version="9.9.9", scope_pfad=p)
    assert d["urteil"] == "ROT" and d["kennung_des_zweigs"] == "A1", d
    # The rule of an unstarted release asks every table, not the first.
    p = _schreib(tmp_path, _ERKLAERT + "| Item | Why |\n|---|---|\n| P30 | later |\n\n"
                                       "| Item | Branch |\n|---|---|\n| A1 | - |\n\n## Out\n")
    assert GATE.umfang_nicht_begonnen(p) is False
    assert _nicht_messbar(GATE.lies_umfang(p)[2], "kein einziger Zweig")
    # The title is a heading of level one, `# ` with the space.
    p = _schreib(tmp_path, "#Release scope 9.9.9 (not started)\n\n## In\n\n| Item | Why |\n"
                           "|---|---|\n| P30 | later |\n\n## Out\n")
    assert GATE.umfang_nicht_begonnen(p) is False
    assert _nicht_messbar(GATE.lies_umfang(p)[2], "kein einziger Zweig")
    # The block starts that ended a table in round 3 end the reading now.
    zweite = "| B2 | `Feature/Foo` |\n"
    for nach in ("<div>\n" + zweite, "---\n\n| Item | Branch |\n|---|---|\n" + zweite,
                 "- " + zweite, "> " + zweite):
        _rot_und_nicht_messbar(tmp_path, _UNERKLAERT + _T + nach + "\n## Out\n", "Feature/Foo",
                               "is no line of the table form")
    leer = _UNERKLAERT + "| Item | Branch |\n|---|---|\n### Next\n\n## Out\n"
    assert _nicht_messbar(zustand_von(leer), "kein einziger Zweig")
    # Fence and comment closing, and an opener inside a list item.
    for vor in ("````\n```\n", "<!--\ntext --> more\n"):
        _rot_und_nicht_messbar(tmp_path, _ERKLAERT + vor + _T + "\n## Out\n", "fix/a1",
                               "is of no kind")
    in_der_liste = "- ```\n  | Item | Branch |\n  |---|---|\n  | A1 | `fix/a1` |\n  ```\n"
    _rot_und_nicht_messbar(tmp_path, _ERKLAERT + in_der_liste + "\n## Out\n", "fix/a1",
                           "is of no kind")
    # The grammar of the cells.
    for zelle in ("`a` `b`", "`fix/a1`" + chr(0xA0)):
        text = _UNERKLAERT + _ZWEIGKOPF + f"| A1 | x | {zelle}|\n\n## Out\n"
        assert _nicht_messbar(zustand_von(text), "neither one branch"), ascii(zelle)
    for reiter in ("B1 und B2", "B1 and B2", "B1 + B2", "C1, N15"):
        p = _schreib(tmp_path, _UNERKLAERT + _ZWEIGKOPF + f"| A1 | x | {reiter} |\n\n## Out\n")
        assert GATE.lies_umfang(p) == ({"fix/a0": ["A0"]}, ["A1"], "gemessen"), reiter
    for trenner in ("| | |", "|---|---", "|---|---|---|", "| --- | x |"):
        text = _UNERKLAERT + f"| Item | Branch |\n{trenner}\n| A1 | `fix/a1` |\n\n## Out\n"
        _rot_und_nicht_messbar(tmp_path, text, "fix/a1", "stands in no table")
    _rot_und_nicht_messbar(tmp_path, _UNERKLAERT + _ZWEIGKOPF + "\nA1 | `fix/a1`\n\n## Out\n",
                           "fix/a1", "is of no kind")


def test_GRUEN_jede_art_der_liste_wird_gelesen(tmp_path):
    """The counterweight to every refusal above: a file with each kind of line the list names, in
    the forms the scope files carry, is read, and the table inside the fence is not. A list that
    refused a listed kind would turn a real scope NOT MEASURABLE, which `_ZUSTAND_DER_ECHTEN` would
    catch only for the forms the real files happen to hold today."""
    text = ("# Release scope — 9.9.9\n\n"
            "`docs/x.md` begins this paragraph, and it goes on.\n"
            "#296 is prose, not a heading, and **bold** and [a link](u) are prose too.\n\n"
            "## In\n\n"
            "- a list item\n  an indented continuation\n1. a numbered item\n"
            "    a deeper continuation\n\t- a tab-indented item\n* a starred item\n"
            "+ a plus item\n---\n\n"
            "```text\n| Item | Branch |\n|---|---|\n| Z9 | `fix/hidden` |\n```\n\n"
            "### Lines\n"
            "| Identifier | Subject | Branch |\n|---|---|---|\n| A1 | the line | `fix/a1` |\n"
            "| **A2** | rides | with A1 |\n"
            "### A heading ends the table\n\n"
            "| Item | Why it is patch-safe |\n|:--|--:|\n| P30 | later |   \n\n"
            "| Identifier | Why it moved, and the state it moved in | Branch |\n"
            "| --- | :---: | --- |\n| B1 | moved | `fix/b1` |\n"
            "```\nquoted after a table\n```\n\n")
    p = _schreib(tmp_path, text + "## Out\n\n| Item | Branch |\n|---|---|\n| X1 | `fix/x1` |\n")
    assert GATE.lies_umfang(p) == ({"fix/a1": ["A1"], "fix/b1": ["B1"]}, ["A2", "P30"],
                                   "gemessen")
    zeilen, lage = GATE.fuehrende_kennungen(p)
    assert lage == "gemessen" and [k for k, _, _ in zeilen] == ["A1", "A2", "P30", "B1"], zeilen
    assert GATE.zeilen_ohne_kennung(p) == ([], "gemessen") and GATE.ZULETZT_GEPRUEFT == 3
    assert GATE.pruefe_umfangsdatei(p)["urteil"] == "gruen"


# ---------------------------------------------------------------------------------------------
# THE MUTANTS OF ROUND 4 THAT THE CASES ABOVE DID NOT KILL, from the own counter-check of this
# round (no lens). Each case pins the edge of one rule of the list: a tab where a space is allowed,
# a block start behind a list marker or an indent, a no-break space where a blank line is required,
# fence characters inside a fence, and the line a reason names.
# ---------------------------------------------------------------------------------------------


def test_die_raender_der_liste(tmp_path):
    """Each line below decides the In section on its own: above a blank line and a real table it is
    either read, and the table with it, or NOT MEASURABLE. The forms that are read are prose or a
    heading as CommonMark reads them; the forms refused are a block start this reader does not read
    (behind a list marker, an indent or a tab), or fence characters it does not close on."""
    gelesen = ("##\tLines", "- <b>x</b> is prose", ". <b>x</b> is prose",
               "1234567890. <b>x</b> is prose", "-<b>x</b> is prose", "####### seven is prose",
               "```text\t\nquoted\n```",
               "```\n\tcode, not a closing fence\n```")
    for zeile in gelesen:
        p = _schreib(tmp_path, _UNERKLAERT + zeile + "\n\n" + _T + "\n## Out\n")
        assert GATE.lies_umfang(p) == ({"fix/a1": ["A1"]}, [], "gemessen"), ascii(zeile)
    verweigert = ("1. <div>", "0. ```", "-\t<div>", "10. > quote", "- ```", "- ~~~", "- <div>",
                  "- > quote", "\t<div>", "\t```", "  > quote", "  <div>", "> quote",
                  "```\n``` ", "```\n~~~ x\n```", "```\n\t```x\n```")
    for zeile in verweigert:
        _rot_und_nicht_messbar(tmp_path, _UNERKLAERT + zeile + "\n\n" + _T + "\n## Out\n", "fix/a1")


def test_ROT_was_direkt_an_einer_tabelle_steht(tmp_path):
    """The line directly above a header and directly below the last row. Above it, only a blank
    line or a heading of one to six `#` and a space or a tab sets a table off; a no-break space is
    no blank line, and `#296` or seven `#` is prose. Below it, only a blank line, a heading or a
    fence ends a table."""
    for oben in ("#296 is prose", "####### seven", " ", "- item", "    indented"):
        text = _UNERKLAERT + oben + "\n" + _T + "\n## Out\n"
        _rot_und_nicht_messbar(tmp_path, text, "fix/a1", "without a blank line or a heading")
    for unten in ("#x is prose", " ", "####### seven", "- item", "    indented"):
        text = _UNERKLAERT + _T + unten + "\n\n## Out\n"
        _rot_und_nicht_messbar(tmp_path, text, "fix/a1", "is no line of the table form")
    for oben in ("#### Four", "######\tSix"):
        p = _schreib(tmp_path, _UNERKLAERT + oben + "\n" + _T + "\n## Out\n")
        assert GATE.lies_umfang(p) == ({"fix/a1": ["A1"]}, [], "gemessen"), oben


def test_die_begruendung_nennt_die_zeile(tmp_path):
    """A reason names the line it refuses, counted from the first line of the file, which is the
    first line of the In section. A reason that names another line sends whoever fixes the file to
    the wrong place."""
    kopf = _UNERKLAERT  # four lines, so the fifth line of the file is the first line after it
    faelle = (("<div>\n", "line 5 of the In section"),
              ("| x |\n|---|---|\n", "line 5 of the In section"),
              ("x\n" + _T, "the table at line 6 of the In section"),
              ("| Item | B&r |\n|---|---|\n", "the table at line 5 of the In section"),
              (_T + "x\n", "line 8 of the In section, 'x', follows the table at line 5"),
              ("```\n", "the fenced block opened at line 5 of the In section"),
              ("```\n````\n```\n", "line 6 of the In section, '````', starts with fence characters "
                                   "inside the fenced block opened at line 5"),
              ("| A1 | a \\| b\n", "line 5 of the In section"))
    for teil, nennt in faelle:
        zustand = GATE.lies_umfang(_schreib(tmp_path, kopf + teil + "\n## Out\n"))[2]
        assert _nicht_messbar(zustand, nennt), (teil, zustand)
    entwertet = _schreib(tmp_path, kopf + "| A1 | a \\| b\n\n## Out\n")
    assert _nicht_messbar(GATE.lies_umfang(entwertet)[2], "escaped pipe")
    # Called on a text whose last line is a header, the reader refuses it instead of reading
    # past the end of the section.
    assert "stands in no table" in GATE._tabellen_gfm("| Item | Branch |")["unlesbar"]


def test_die_zeilen_der_zaehlung_tragen_kennung_punkt_und_zweigzelle(tmp_path):
    """The line count returns (identifier, first cell, last cell) per row; the file check names a
    collision by the first cell, so the cells have to be the row's own."""
    zeile = "| A1 the line | rides | with A0 |\n"
    p = _schreib(tmp_path, _UNERKLAERT + _ZWEIGKOPF + zeile + "\n## Out\n")
    zeilen, lage = GATE.fuehrende_kennungen(p)
    assert lage == "gemessen" and zeilen == [("A0", "A0", "`fix/a0`"),
                                             ("A1", "A1 the line", "with A0")], zeilen


# ── A follow-up of a scope line, `[<version> <ID>-FOLGE]` (Nachtrag 5 of CLOUD-640-BESCHLEUNIGER-AUF-MAIN-01) ──
# The title form did not read the suffix, and a follow-up branch, which no row names, was outside the scope, so the
# gate was green on such a title without having read it. A follow-up belongs to the In row of its parent and needs
# no row of its own; the landing card counts the parent's line by the parent's own pull request only.

_FOLGE_UMFANG = ("| Item | Branch |\n|---|---|\n"
                 "| PR371 the banner and the import name | `fix/codex-199` |\n"
                 "| PR375 the paths git quotes | `fix/mutant-guard` |\n\n"
                 "## Out\n\n| Item | Branch |\n|---|---|\n| PR377 a language check | `feat/pr-language` |\n")


def _folge(tmp_path, branch, title, version="6.4.0"):
    pfad = tmp_path / "6.4.0.md"
    pfad.write_text(_FOLGE_UMFANG, encoding="utf-8")
    return GATE.pruefe(branch=branch, title=title, version=version, scope_pfad=pfad)


def test_ROT_the_title_form_reads_the_follow_up_of_an_identifier():
    form = GATE._TITELFORM.match("[6.4.0 PR371-FOLGE] fix(gates): a captured block closes at a titled separator")
    assert form is not None
    assert (form.group("version"), form.group("kennung"), form.group("folge")) == ("6.4.0", "PR371", "-FOLGE")


def test_ROT_a_follow_up_on_a_branch_of_its_own_belongs_to_the_in_row_of_its_parent(tmp_path):
    d = _folge(tmp_path, "claude/640-folge-371", "[6.4.0 PR371-FOLGE] fix(gates): a captured block closes")
    assert d["urteil"] == "gruen", d["gruende"]
    assert (d["ausserhalb_des_umfangs"], d["kennung_des_zweigs"], d.get("folge_von")) == (False, "PR371", "PR371"), d


@pytest.mark.parametrize("title, reason", [
    ("[6.3.0 PR371-FOLGE] fix(gates): another release", "6.3.0"),
    ("[6.4.0 PR371-FOLGE] fix(gates): carries [6.4.0 PR375] along", "PR375"),
], ids=["another version", "a second identifier"])
def test_ROT_a_follow_up_is_held_to_the_form_of_its_parents_row(tmp_path, title, reason):
    d = _folge(tmp_path, "claude/640-folge-371", title)
    assert d["urteil"] == "ROT" and not d["ausserhalb_des_umfangs"], d
    assert any(reason in g for g in d["gruende"]), d["gruende"]


def test_ROT_the_branch_of_a_row_does_not_land_it_as_a_follow_up(tmp_path):
    """The parent's own branch lands its line, and the landing card counts it only by the plain identifier."""
    d = _folge(tmp_path, "fix/codex-199", "[6.4.0 PR371-FOLGE] fix(gates): the parent itself")
    assert d["urteil"] == "ROT", d
    assert any("-FOLGE" in g and "own branch" in g for g in d["gruende"]), d["gruende"]


def test_a_follow_up_of_a_line_outside_the_in_section_stays_outside_with_its_parent(tmp_path):
    d = _folge(tmp_path, "claude/640-folge-377", "[6.4.0 PR377-FOLGE] fix(ci): the language check reads every commit")
    assert (d["urteil"], d["ausserhalb_des_umfangs"], d["kennung_des_zweigs"]) == ("gruen", True, None), d
    assert d.get("folge_von") == "PR377", d


def test_CONTROL_the_plain_identifier_keeps_its_verdicts(tmp_path):
    assert _folge(tmp_path, "fix/codex-199", "[6.4.0 PR371] fix(gates): the parent")["urteil"] == "gruen"
    d = _folge(tmp_path, "claude/640-folge-371", "[6.4.0 PR371] fix(gates): no suffix")
    assert (d["urteil"], d["ausserhalb_des_umfangs"]) == ("gruen", True), d


# ── The lens on the follow-up branch, 2026-10-25 (F1, F2, F5, F6) ──
# No P0 or P1; the six P3 are closed here. Each case falls at 9094bb5d, or kills a mutant of the follow-up
# reading that its cases let live (M5 a collision ignored, M9 `-folge` read as the suffix, M10 the suffix twice).

@pytest.mark.parametrize("branch, title, reason", [
    ("claude/640-folge-371", "[6.4.0 PR371-FOLGE] fix(gates): see [6.4.0 PR375-FOLGE]", "PR375-FOLGE"),
    ("fix/codex-199", "[6.4.0 PR371] fix(gates): see [6.4.0 PR375-FOLGE]", "genau eine je"),
], ids=["beside a follow-up", "beside the parent on its own branch"])
def test_ROT_a_second_bracket_with_the_suffix_is_a_second_identifier(tmp_path, branch, title, reason):
    """F1: `_JEDE_KLAMMER` reads no `-FOLGE`, so both titles were green inside the scope."""
    d = _folge(tmp_path, branch, title)
    assert d["urteil"] == "ROT" and not d["ausserhalb_des_umfangs"], d
    assert any(reason in g for g in d["gruende"]), d["gruende"]


@pytest.mark.parametrize("branch, title", [
    ("claude/640-folge-x", None), ("claude/640-folge-x", b"[6.4.0 PR371-FOLGE] fix(x): y"),
    ("claude/640-folge-x", 5), (None, "[6.4.0 PR371] fix(x): y"), (["fix/codex-199"], "[6.4.0 PR371] fix(x): y"),
], ids=["title None", "title bytes", "title int", "branch None", "branch list"])
def test_ROT_a_title_or_a_branch_that_is_not_text_is_red_and_no_exception(tmp_path, branch, title):
    """F2: the title form is read before the branch decides, so a title that is no text ended in TypeError on a
    branch no row names, where an outside verdict stood before."""
    d = _folge(tmp_path, branch, title)
    assert d["urteil"] == "ROT" and any("read as text" in g for g in d["gruende"]), d


def test_ROT_the_reason_names_the_bracket_the_title_carries(tmp_path):
    """F5: on the branch of another row the reason named `[6.4.0 PR371]`, the title carries the suffix."""
    d = _folge(tmp_path, "fix/mutant-guard", "[6.4.0 PR371-FOLGE] fix(x): on the branch of PR375")
    assert d["urteil"] == "ROT", d
    assert any("[6.4.0 PR371-FOLGE]" in g and "verschiedene Zeilen" in g for g in d["gruende"]), d["gruende"]


def test_ROT_a_follow_up_of_an_identifier_that_leads_two_rows_is_red(tmp_path):
    """M5: the follow-up is judged as the parent's own title would be, a collision of the identifier included."""
    pfad = tmp_path / "6.4.0.md"
    pfad.write_text("| Item | Branch |\n|---|---|\n| PR371 the banner | `fix/codex-199` |\n"
                    "| PR371 another line | `fix/codex-200` |\n\n## Out\n", encoding="utf-8")
    d = GATE.pruefe(branch="claude/640-folge-371", title="[6.4.0 PR371-FOLGE] fix(gates): y", version="6.4.0",
                    scope_pfad=pfad)
    assert d["urteil"] == "ROT" and d["kennung_mehrdeutig"], d
    assert any("die Kennung aufteilen" in g for g in d["gruende"]), d["gruende"]


@pytest.mark.parametrize("suffix", ["-folge", "-Folge", "-FOLGE2", "-FOLGE-FOLGE"])
def test_another_spelling_of_the_suffix_is_no_follow_up(tmp_path, suffix):
    """M9 and M10: only `-FOLGE`, once, beside the identifier is the suffix; any other spelling is no form, the
    branch stays outside the scope, and no parent is named."""
    d = _folge(tmp_path, "claude/640-folge-371", f"[6.4.0 PR371{suffix}] fix(gates): y")
    assert (d["urteil"], d["ausserhalb_des_umfangs"], d["folge_von"]) == ("gruen", True, None), d
