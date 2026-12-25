"""Contract for the release-body renderer.

THE STRONGEST CASE IN THIS FILE is the last one: rendering the real 6.1.0 source reproduces the
owner-reviewed body BYTE FOR BYTE. A renderer tested only against fixtures it also shaped proves
that it is self-consistent; measured against a body a human wrote independently, it proves that the
source and the renderer together say what the human said.

WHY GROUPING COMES FROM A SOURCE AND NOT FROM A TITLE PREFIX, pinned by a case below and measured
over all 48 entries rather than asserted: five prefixes span more than one group in this release,
and ``fix`` alone spans three. So the grouping is a reviewed decision in ``release-source.json``
and the renderer never infers it.
"""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SKRIPT = REPO / "scripts" / "render_release.py"
QUELLE = REPO / "release_notes" / "release-source.json"

# THE PATH FORM, NOT A BLANK IMPORT, and the house had already decided this before I arrived.
# `render_release.py` is deliberately NOT in the sdist: `MANIFEST.in` names every shipped `scripts/`
# file one by one, by owner requirement of 2026-09-06, and a release-notes renderer is a maintainer
# tool no consumer of the package needs. Measured on 2026-09-24, the hermetic cleanroom job installed
# the extracted sdist, ran `pytest --collect-only`, hit this module's blank `import render_release`
# and exited 2. A check that cannot START is not a check that fails on its subject.
#
# MY FIRST FIX WAS A MODULE-LEVEL `pytest.skip`, AND IT WAS THE WRONG ONE. The full suite then failed
# `tests/test_kein_blanker_import_eines_nicht_ausgelieferten.py`, which is the class guard for exactly
# this and prescribes the path form: with `spec_from_file_location` the module name carries its
# directory, so `conftest` can recognise the file as not-shipped and report an honest SKIP instead of
# every module inventing its own. I built a neighbour rule without first looking for the rule that
# was already there.
_spec = importlib.util.spec_from_file_location("_render_release", SKRIPT)
_rr = importlib.util.module_from_spec(_spec)
sys.modules["_render_release"] = _rr
_spec.loader.exec_module(_rr)
lade, pruefe, rendere = _rr.lade, _rr.pruefe, _rr.rendere


def _fahre(*args: str) -> subprocess.CompletedProcess:
    """The CLI, with the tree binding satisfied unless a case sets it itself.

    WHY THE HELPER STATES THE HEAD. Since 2026-09-23 the render refuses when the tree it runs in is
    not the tree the source describes, which is the point of that check and correct here: these cases
    run on a branch that sits beyond the release tag. A case about anything ELSE should not be
    measuring that, so the helper passes the declared commit; the cases that ARE about the binding
    pass their own `--kopf` and are named accordingly.
    """
    vorgabe = () if any(x == "--kopf" for x in args) else ("--kopf", _erklaerter_kopf())
    return subprocess.run([sys.executable, str(SKRIPT), *args, *vorgabe],
                          capture_output=True, text=True, timeout=60)


def _quelle() -> dict:
    return json.loads(QUELLE.read_text(encoding="utf-8"))


def _erklaerter_kopf() -> str:
    return _quelle()["release_commit"]


def _version() -> str:
    """The version the source in this tree declares.

    THE CASES READ IT RATHER THAN TYPING 6.1.0. Every source is bound to one version on purpose, so
    the next release replaces this file and its reviewed body under `release_notes/`. Cases that
    typed the version would then have to change in the same commit, and the commit that carries the
    notes may change nothing outside `release_notes/` (`render_release.liefert_dasselbe_paket`).
    What the cases assert stays the same: the declared version renders, another one is refused."""
    return _quelle()["version"]


def _marke() -> str:
    """The heading only a body of the source's own form carries, so a case reads the form instead of
    assuming it. The grouped form of 6.1.0 and 6.2.0 lists its pull requests under `## All changes`;
    the two-level form of 6.2.1 opens with `## Highlights` and has no such list."""
    return "## Highlights" if _quelle().get("form") == "zwei_ebenen" else "## All changes"


def _gruppiert() -> dict:
    """A source of the grouped form that shares nothing with a released one.

    THE GROUP CASES MEASURED THE REAL SOURCE, and from 6.2.1 the real source has no groups. The rules
    for groups stay in the renderer for every grouped source, so their cases measure one here, the
    same synthetic source the cases without the golden body already use."""
    return DerRendererWirdAuchOHNEDieGoldeneVorlageGEMESSEN._synthetisch(None)


class DieVersionsbindungIstKeineHoeflichkeit(unittest.TestCase):
    """A source carries statements measured for ONE tree. Reusing them is a false claim."""

    def test_fang_falsche_version_wird_abgewiesen(self):
        r = _fahre("--version", _version() + ".9")
        self.assertEqual(r.returncode, 2)
        self.assertIn("refusing", r.stderr)
        self.assertNotIn(_marke(), r.stdout, "nothing may be rendered on a refusal")

    def test_fang_fehlende_quelle_wird_abgewiesen(self):
        r = _fahre("--version", _version(), "--quelle", "/nonexistent/source.json")
        self.assertEqual(r.returncode, 2)

    def test_gegenrichtung_die_erklaerte_version_rendert(self):
        """WITHOUT THIS CASE a renderer that refuses everything would pass both catches above."""
        r = _fahre("--version", _version())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(_marke(), r.stdout)


class DieQuelleNANNTEDenBaumUndNichtsVerglichIhn(unittest.TestCase):
    """THE RECORDED COMMIT WAS NOT A BINDING until something compared it.

    Codex, review of 2026-09-23 on this pull request. `release_commit` had always carried the commit
    the 48 entries describe, and the render bound the VERSION and never the TREE. Measured on this
    branch at the time: HEAD sat 12 commits beyond `dcac5aee`, including the first-parent merges
    #245, #247 and #253, the source names none of the three, and the render exited 0 regardless. The
    workflow triggers on a tag push, so a tag pushed from such a tree would ship those descendants
    while publishing detail links for the older one.

    It is the same class as the digest this pull request already closed one layer up, where a sha256
    was written and nothing ran `sha256sum -c` over it. A value nobody compares is not a binding.
    """

    def test_fang_ein_fremder_baum_wird_abgewiesen(self):
        r = _fahre("--version", _version(), "--kopf", "0" * 40)
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("different tree than the artefacts", r.stderr)
        self.assertIn(_erklaerter_kopf()[:12], r.stderr, "the refusal must name the declared tree")
        self.assertNotIn(_marke(), r.stdout, "nothing may be rendered on a refusal")

    def test_gegenrichtung_der_erklaerte_baum_rendert(self):
        """WITHOUT THIS a check that refuses every tree would pass the catch above."""
        r = _fahre("--version", _version(), "--kopf", _erklaerter_kopf())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(_marke(), r.stdout)

    def test_fang_eine_quelle_ohne_release_commit_kann_den_baum_nicht_nennen(self):
        d = _quelle()
        d.pop("release_commit", None)
        befunde = pruefe(d, kopf="a" * 40)
        self.assertTrue(any("release_commit" in b for b in befunde), befunde)

    def test_ohne_gemessenen_kopf_wird_die_bindung_NICHT_still_uebersprungen(self):
        """The honest half of the design, stated as a case rather than as a comment.

        `pruefe` without a head does not check the binding, because a caller that cannot measure the
        tree has nothing to compare. That is only safe because the CLI always supplies one, and
        `kopf_des_baums` returning None is itself treated as a finding by the check. This case pins
        that second half: an unmeasurable tree is a refusal, not a pass.
        """
        self.assertEqual(pruefe(_quelle()), [], "no head given means the binding is not measured")
        befunde = pruefe({**_quelle(), "release_commit": "kurz"}, kopf="b" * 40)
        self.assertTrue(befunde, "a malformed release_commit with a measured head must be refused")


class JederPullRequestGenauEinmal(unittest.TestCase):
    """A number in two groups makes the total larger than the set, and the total is what a reader
    takes for the size of the release."""

    def test_fang_ein_pr_in_zwei_gruppen(self):
        d = _gruppiert()
        doppelt = dict(d["gruppen"][0]["eintraege"][0])
        d["gruppen"][1]["eintraege"].append(doppelt)
        befunde = pruefe(d)
        self.assertTrue(any(f"#{doppelt['nr']}" in b for b in befunde), befunde)

    def test_fang_ein_eintrag_ohne_originaltitel(self):
        """The short form must not be the only thing that survives."""
        d = _gruppiert()
        d["gruppen"][0]["eintraege"][0]["originaltitel"] = ""
        self.assertTrue(any("originaltitel" in b for b in pruefe(d)))

    def test_fang_eine_fehlende_gruppe(self):
        d = _gruppiert()
        weg = d["gruppen"].pop()
        self.assertTrue(any(weg["name"] in b for b in pruefe(d)))

    def test_fang_eine_unbekannte_gruppe(self):
        """An unknown group would be rendered and silently widen the release's shape."""
        d = _gruppiert()
        d["gruppen"].append({"name": "Other", "eintraege": []})
        self.assertTrue(any("does not know" in b for b in pruefe(d)))

    def test_gegenrichtung_die_echte_quelle_hat_keine_befunde(self):
        """WITHOUT THIS CASE a check that reports findings for everything would pass above. The
        grouped source is the one the catches above plant their defects in; the real one is measured
        as well, whatever its form."""
        self.assertEqual(pruefe(_gruppiert()), [])
        self.assertEqual(pruefe(_quelle()), [])

    def test_jeder_pull_request_genau_einmal_und_so_viele_wie_die_gepruefte_vorlage_nennt(self):
        """The count comes from the reviewed body, not from a number typed here. The case said 48, the
        count of 6.1.0; a typed count would have to change with the next source, in a commit that may
        change nothing outside `release_notes/`. The reviewed body states its own count ("N pull
        requests, grouped by area"), written by a human independently of this renderer."""
        import re
        d = _quelle()
        vorlage = REPO / "release_notes" / f"RELEASE_NOTES_v{_version()}.md"
        if d.get("form") == "zwei_ebenen":
            # THE SAME RULE IN THE OTHER FORM: the reviewed body states how many fixes it lists, and
            # the source must carry exactly that many.
            if not vorlage.is_file():
                self.skipTest("NOT MEASURED: the reviewed body is not in the tree")
            m = re.search(r"<summary>All (\d+) (?:fix(?:es)?|entr(?:y|ies)), one line each",
                          vorlage.read_text(encoding="utf-8"))
            self.assertIsNotNone(m, "the reviewed body names no count of fixes or entries")
            self.assertEqual(len(_rr._zeilen_der_quelle(d)), int(m.group(1)))
            return
        nummern = [e["nr"] for g in d["gruppen"] for e in g["eintraege"]]
        self.assertEqual(len(nummern), len(set(nummern)), "a pull request appears twice")
        if not vorlage.is_file():
            self.skipTest("NOT MEASURED: the reviewed body is not in the tree")
        m = re.search(r"^(\d+) pull requests, grouped by area", vorlage.read_text(encoding="utf-8"), re.M)
        self.assertIsNotNone(m, "the reviewed body names no count of pull requests")
        self.assertEqual(len(nummern), int(m.group(1)))


class DasTitelpraefixGruppiertNicht(unittest.TestCase):
    """Measured on this release, not asserted in prose."""

    def test_praefixe_verteilen_sich_ueber_mehrere_gruppen(self):
        """THE PROPERTY over the whole set, not over two hand-picked numbers.

        An earlier version of this case named #214 and #231 and asserted both start with `fix`.
        That was guessed rather than measured, and it was wrong — the case failed on its first run.
        Measured over all 48 entries: five prefixes span more than one group, and `fix` alone spans
        three. That is the real statement, and it is stronger than the guess.
        """
        import re
        from collections import defaultdict
        d = _quelle()
        if d.get("form") == "zwei_ebenen":
            self.skipTest("NOT APPLICABLE: the source in this tree is of the two-level form, which "
                          "lists fixes and groups nothing; the spread was measured on 6.1.0 and 6.2.0")
        nach_praefix = defaultdict(set)
        for g in d["gruppen"]:
            for e in g["eintraege"]:
                m = re.match(r"^([a-z]+)", e["originaltitel"])
                if m:
                    nach_praefix[m.group(1)].add(g["name"])
        geteilt = {p: gs for p, gs in nach_praefix.items() if len(gs) > 1}
        self.assertTrue(
            geteilt,
            "if no prefix ever spanned two groups, the prefix COULD be the grouping rule and this "
            "renderer would be solving a problem that does not exist")
        self.assertIn("fix", geteilt, "measured 2026-09-23: `fix` spans three groups")

    def test_gegenrichtung_die_gruppen_sind_nicht_alle_gleich(self):
        """WITHOUT THIS CASE the assertion above would also hold for a source with ONE group."""
        d = _quelle()
        if d.get("form") == "zwei_ebenen":
            self.skipTest("NOT APPLICABLE: the source in this tree is of the two-level form")
        self.assertGreater(len({g["name"] for g in d["gruppen"]}), 1)


class DerLaufIstDeterministisch(unittest.TestCase):

    def test_zwei_laeufe_sind_bitgleich(self):
        a = rendere(lade(QUELLE, _version()))
        b = rendere(lade(QUELLE, _version()))
        self.assertEqual(a, b)


class DasGerenderteIstDerVomOwnerGEPRUEFTEBody(unittest.TestCase):
    """THE CASE THIS FILE EXISTS FOR.

    The body in ``release_notes/RELEASE_NOTES_v6.1.0.md`` was written and reviewed by a human,
    independently of this renderer. If the render ever stops matching it byte for byte, either the
    source drifted from the reviewed text or the renderer changed its shape — and both are things a
    reader of the published note would never see.
    """

    def test_bytegleich_mit_der_gepruefte_vorlage(self):
        vorlage = REPO / "release_notes" / f"RELEASE_NOTES_v{_version()}.md"
        if not vorlage.is_file():
            self.skipTest("the reviewed body is not in the tree")
        self.assertEqual(rendere(lade(QUELLE, _version())),
                         vorlage.read_text(encoding="utf-8"),
                         "the render no longer reproduces the reviewed body")


if __name__ == "__main__":
    unittest.main()


class DerRendererWirdAuchOHNEDieGoldeneVorlageGEMESSEN(unittest.TestCase):
    """An adversarial counter-reading called the byte-identity case a partial circle, and it was
    half right.

    The source was extracted FROM the reviewed body, so a renderer bug could in principle have been
    compensated by the extraction. What the extraction pulled is semantic — group names, short
    forms, pull request numbers — while the layout came from reading the body, so byte identity
    still says the layout was read correctly. But that argument is an argument, and these cases are
    a measurement: the renderer is exercised here against a SYNTHETIC source that shares nothing
    with 6.1.0, so its structural behaviour is checked without the golden output.
    """

    def _synthetisch(self) -> dict:
        eintraege = lambda n, s: [  # noqa: E731 — a fixture builder, not production code
            {"nr": i, "kurz": f"Do thing {i}", "originaltitel": f"feat: thing {i}",
             "autor": "someone", "url": f"https://example.test/pull/{i}"}
            for i in range(s, s + n)]
        return {
            "schema": "b7n0de.release_source.v1", "version": "9.9.9",
            "vorheriger_tag": "v9.9.8", "tag": "v9.9.9",
            "release_commit": "0" * 40, "readme_commit": "1" * 40,
            "kopfsatz": "A synthetic release. **Beta. Closing audit not run.**",
            "was_sich_aenderte": [{"bereich": "Area", "aenderung": "Change", "beleg": "Evidence"}],
            "vor_dem_upgrade": [{"titel": "Thing.", "text": "Some consequence."}],
            "auditstatus": "Nothing was audited here.",
            "gruppen": [
                {"name": "Verifier and receipt formats", "eintraege": eintraege(1, 1)},
                {"name": "Build, CI and test infrastructure", "eintraege": eintraege(2, 10)},
                {"name": "Audit and evidence", "eintraege": eintraege(1, 20)},
                {"name": "Documentation and interoperability", "eintraege": eintraege(1, 30)},
                {"name": "Dependencies", "eintraege": eintraege(1, 40)},
            ],
            "danke": ["someone"],
        }

    def test_die_struktur_stimmt_ohne_jede_6_1_0_beruehrung(self):
        d = self._synthetisch()
        self.assertEqual(pruefe(d), [])
        text = rendere(d)
        self.assertIn("6 pull requests, grouped by area", text)
        self.assertEqual(text.count("<details>"), 6, "five groups plus the audit block")
        self.assertEqual(text.count("</details>"), 6)
        self.assertIn("Verifier and receipt formats · 1 pull request</summary>", text)
        self.assertIn("Build, CI and test infrastructure · 2 pull requests</summary>", text)
        self.assertNotIn("6.1.0", text, "a synthetic render must not carry 6.1.0 anywhere")

    def test_der_zaehler_folgt_der_quelle_und_nicht_einer_konstanten(self):
        """Change the source, the count changes. A hard-coded 48 would survive this."""
        d = self._synthetisch()
        d["gruppen"][1]["eintraege"].pop()
        self.assertIn("5 pull requests, grouped by area", rendere(d))

    def test_einzahl_und_mehrzahl_folgen_der_zahl(self):
        d = self._synthetisch()
        text = rendere(d)
        self.assertIn("· 1 pull request<", text)
        self.assertIn("· 2 pull requests<", text)


class DieVerweigerungIstDASVerhaltenUndKeinUnfall(unittest.TestCase):
    """The same counter-reading asked what breaks on a tag like v6.1.0-rc1. Measured: nothing
    breaks — it REFUSES, which is the designed outcome. A release candidate that has no source
    written for it must not be published under the statements of another tree."""

    def test_ein_rc_tag_ohne_eigene_quelle_wird_abgewiesen(self):
        r = _fahre("--version", _version() + "-rc1")
        self.assertEqual(r.returncode, 2)
        self.assertIn(_version() + "-rc1", r.stderr)

    def test_ein_versehentlich_mitgeschlepptes_v_wird_abgewiesen(self):
        """`${GITHUB_REF_NAME#v}` strips ONE leading v; a source that kept it would not match."""
        r = _fahre("--version", "v" + _version())
        self.assertEqual(r.returncode, 2)


class DieDoppelungDerGruppennamenIstDieRATSCHE(unittest.TestCase):
    """Named rather than removed, and pinned so the reason survives the next reader.

    If `pruefe` read the group set from the source instead of from `ERWARTETE_GRUPPEN`, a source
    that had lost four of five groups would pass every check — it would be measured against itself.
    """

    def test_fang_eine_quelle_mit_nur_einer_gruppe_faellt(self):
        d = _gruppiert()
        d["gruppen"] = d["gruppen"][:1]
        befunde = pruefe(d)
        self.assertTrue(befunde, "a source reduced to one group must not pass")
        self.assertTrue(any("missing" in b for b in befunde), befunde)

    def test_die_reihenfolge_kommt_aus_der_quelle_nicht_aus_der_konstanten(self):
        """Membership is decided by the constant, ORDER by the source."""
        d = _gruppiert()
        d["gruppen"] = list(reversed(d["gruppen"]))
        self.assertEqual(pruefe(d), [], "reordering is not a structural finding")
        text = rendere(d)
        zuerst = text.split("## All changes", 1)[1].split("<summary>", 1)[1].split(" ·", 1)[0]
        self.assertEqual(zuerst, "Dependencies", "the render followed the source order")

    def test_ein_zweites_mal_derselbe_gruppenname_faellt(self):
        """A MEMBERSHIP CHECK DOES NOT COUNT, and the two checks above are membership checks.

        Codex, review of 2026-09-23 on this pull request. Appending a second empty group whose name
        is ALREADY KNOWN passes both of them: nothing is missing, nothing is unknown. Reproduced
        before the fix, `pruefe` returned no findings, the CLI exited 0, and the rendered note carried
        that section twice — measured as two occurrences of the group heading in the output.

        The five groups ARE the declared boundary of the release, so a sixth section widens what the
        note claims to cover. The shape was already correct one level down, where pull-request numbers
        are COUNTED rather than tested for membership; this is that rule at the group level.
        """
        d = _gruppiert()
        zweite = dict(d["gruppen"][0])
        zweite["eintraege"] = []
        d["gruppen"] = list(d["gruppen"]) + [zweite]
        befunde = pruefe(d)
        self.assertTrue(any("more than once" in b for b in befunde), befunde)
        self.assertTrue(any(d["gruppen"][0]["name"] in b for b in befunde),
                        f"the finding must name the duplicated group: {befunde}")

    def test_fang_die_unveraenderte_quelle_bleibt_ohne_befund(self):
        """THE COUNTER-DIRECTION for the line above. A duplicate check that fires on the real
        source would refuse every release, and a case that only ever sees the planted defect cannot
        tell a working check from one that reports everything."""
        self.assertEqual(pruefe(_gruppiert()), [],
                         "an unchanged grouped source must still pass, or the duplicate rule is too wide")
        self.assertEqual(pruefe(_quelle()), [],
                         "the real source must still pass, or the duplicate rule is too wide")


def _baum_mit_quelle(wurzel: Path, schreib_fremdes: bool = False, eltern_zurueck: int = 1) -> Path:
    """A throwaway repository: the renderer as it is, a base commit X, then the commit S that carries a
    source naming X (or an older commit, `eltern_zurueck` steps back). With `schreib_fremdes` S also
    changes a file outside `release_notes/`. Returns the root; HEAD is S."""
    import os
    import shutil
    (wurzel / "scripts").mkdir(parents=True)
    (wurzel / "release_notes").mkdir()
    shutil.copy2(SKRIPT, wurzel / "scripts" / "render_release.py")
    (wurzel / "code.txt").write_text("the tree the notes describe\n", encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)

    def git(*a: str) -> str:
        return subprocess.run(["git", "-C", str(wurzel), "-c", "user.name=t", "-c", "user.email=t@t",
                               "-c", "commit.gpgsign=false", *a], check=True, capture_output=True,
                              text=True, env=env, timeout=60).stdout.strip()

    git("init", "-q")
    git("add", "-A")
    git("commit", "-qm", "base")
    for i in range(eltern_zurueck - 1):
        (wurzel / "code.txt").write_text(f"a later change {i}\n", encoding="utf-8")
        git("commit", "-qam", f"later {i}")
    beschrieben = git("rev-parse", f"HEAD~{eltern_zurueck - 1}")
    quelle = DerRendererWirdAuchOHNEDieGoldeneVorlageGEMESSEN._synthetisch(None)
    quelle["release_commit"] = beschrieben
    (wurzel / "release_notes" / "release-source.json").write_text(json.dumps(quelle, indent=2),
                                                                  encoding="utf-8")
    if schreib_fremdes:
        (wurzel / "code.txt").write_text("changed in the carrier commit\n", encoding="utf-8")
    git("add", "-A")
    git("commit", "-qm", "the source for 9.9.9")
    return wurzel


def _render_im(wurzel: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(wurzel / "scripts" / "render_release.py"),
                           "--version", "9.9.9", "--aus", str(wurzel / "notes.md")],
                          capture_output=True, text=True, timeout=60, cwd=str(wurzel))


class DerGetaggteCommitKannSichNichtSelbstNennen(unittest.TestCase):
    """THE SOURCE CANNOT NAME THE COMMIT THAT CARRIES IT, and the release workflow asked it to.

    `release.yml` renders the body in the checkout of the tag, and the render refused unless the
    source's `release_commit` was that checkout's HEAD. The source is a file of the tagged commit, and
    a commit cannot hold its own id: measured on 2026-09-28 in a throwaway repository, three times
    writing HEAD into the source and committing gave three new heads and three refusals, exit 2. So
    no release after 6.1.0 could pass that step. The binding stays, and it now reads what it can
    mean: the tagged commit is the one that carries the notes, directly on top of the tree they
    describe, and changes nothing else. The house draws the same line for the tree digest, where
    `MUTABLE_EVIDENCE_RELS` keeps the evidence out of the tree it binds.
    """

    def test_RED_der_traeger_direkt_ueber_dem_beschriebenen_baum_rendert(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            r = _render_im(_baum_mit_quelle(Path(d)))
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_fang_ein_traeger_der_auch_code_aendert_wird_abgewiesen(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            r = _render_im(_baum_mit_quelle(Path(d), schreib_fremdes=True))
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("outside release_notes/", r.stderr)

    def test_fang_eine_quelle_die_einen_aelteren_baum_nennt_wird_abgewiesen(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            r = _render_im(_baum_mit_quelle(Path(d), eltern_zurueck=2))
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("different tree than the artefacts", r.stderr)


class EinUngemessenerKopfIstKeinPassenderKopf(unittest.TestCase):
    """THE DOCSTRING SAID IT AND THE CLI DID NOT DO IT. `kopf_des_baums` returns None when the tree
    cannot be measured, "and the caller treats it as a finding". The CLI passed that None to `pruefe`,
    which checks the binding only when a head is given, so a render outside a git checkout skipped
    the binding and exited 0: measured on 2026-09-28 with the source of 6.1.0, 48 pull requests
    rendered. A head that cannot be read is not a head that matches."""

    def test_RED_ohne_git_verweigert_der_render(self):
        import shutil
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            w = Path(d)
            (w / "scripts").mkdir()
            (w / "release_notes").mkdir()
            shutil.copy2(SKRIPT, w / "scripts" / "render_release.py")
            shutil.copy2(QUELLE, w / "release_notes" / "release-source.json")
            r = subprocess.run([sys.executable, str(w / "scripts" / "render_release.py"),
                                "--version", _version(), "--aus", str(w / "n.md")],
                               capture_output=True, text=True, timeout=60, cwd=str(w))
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("cannot be measured", r.stderr)


class DieNotizFolgtDerVersionUndNichtDer610(unittest.TestCase):
    """THE KNOWN-LIMITATIONS LINK WAS 6.1.0's. `rendere` wrote `RESTRISIKO_610.md` into every body, so
    a 6.2.0 source would have published a link to the residual-risk record of the release before it.
    The record is named after its version, `RESTRISIKO_<digits of the version>.md`, and the link is
    now derived from the source's version. The golden 6.1.0 body stays byte for byte (the case above)."""

    def test_RED_eine_andere_version_verlinkt_ihr_eigenes_restrisiko(self):
        d = DerRendererWirdAuchOHNEDieGoldeneVorlageGEMESSEN._synthetisch(None)
        text = rendere(d)
        self.assertIn("/RESTRISIKO_999.md)", text)
        self.assertNotIn("RESTRISIKO_610", text)


class DerSicherheitsabschnittIstOptionalUndVollstaendig(unittest.TestCase):
    """OWNER DECISION OF 2026-09-28 (Z296, option A): the 6.2.0 notes name, for each finding in the
    released versions, the affected versions, the effect and what fixes it. The source carries that as
    `sicherheit`; a source without it renders as before, so 6.1.0 does not move. A section with an
    incomplete row is refused, because a finding without its affected versions tells a user nothing
    they can act on."""

    def _mit_sicherheit(self) -> dict:
        d = DerRendererWirdAuchOHNEDieGoldeneVorlageGEMESSEN._synthetisch(None)
        d["sicherheit"] = {
            "titel": "Security fixes for 9.9.8",
            "einleitung": "Measured on the released tree. **Upgrade to 9.9.9.**",
            "zeilen": [{"befund": "A thing that verified", "betroffen": "9.9.8",
                        "wirkung": "It answered ok.", "behoben": "[#1](https://example.test/pull/1)"}],
            "schluss": "The measurements are in the record."}
        return d

    def test_RED_der_abschnitt_steht_vor_what_changed(self):
        text = rendere(self._mit_sicherheit())
        self.assertIn("## Security fixes for 9.9.8", text)
        self.assertIn("| Finding | Affected | Effect | Fixed by |", text)
        self.assertIn("| **A thing that verified** | 9.9.8 | It answered ok. | "
                      "[#1](https://example.test/pull/1) |", text)
        self.assertLess(text.index("## Security fixes"), text.index("## What changed"))
        self.assertEqual(pruefe(self._mit_sicherheit()), [])

    def test_fang_eine_zeile_ohne_betroffene_versionen_wird_abgewiesen(self):
        d = self._mit_sicherheit()
        d["sicherheit"]["zeilen"][0]["betroffen"] = ""
        self.assertTrue(any("betroffen" in b for b in pruefe(d)), pruefe(d))

    def test_ohne_abschnitt_rendert_nichts_davon(self):
        text = rendere(DerRendererWirdAuchOHNEDieGoldeneVorlageGEMESSEN._synthetisch(None))
        self.assertNotIn("## Security fixes", text)


class DieKetteDes610ReleaseMussRendern(unittest.TestCase):
    """THE ONE-CARRIER RULE WAS TOO NARROW, measured against the release it would have to serve.

    `v6.1.0` points at `dcac5aee`, a MERGE commit (pull request 244, the receipt ceremony) whose first
    parent is the frozen head `618f4b4b`; between them lie only files under `audit_artifacts/`. A
    rule that accepts one single-parent carrier changing only `release_notes/` refuses that shape.
    What the binding means is that the tagged tree ships the package the notes describe: the
    described commit is an ancestor of HEAD, and everything between them lies under paths the package
    does not ship (`release_notes/`, which MANIFEST.in never lists, and `audit_artifacts/`, which it
    prunes)."""

    def test_RED_ein_merge_mit_belegen_ueber_dem_beschriebenen_baum_rendert(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            w = _baum_mit_quelle(Path(d))
            env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
            env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)

            def git(*a: str) -> str:
                return subprocess.run(["git", "-C", str(w), "-c", "user.name=t", "-c",
                                       "user.email=t@t", "-c", "commit.gpgsign=false", *a],
                                      check=True, capture_output=True, text=True, env=env,
                                      timeout=60).stdout.strip()

            git("checkout", "-q", "-b", "beleg", "HEAD")
            (w / "audit_artifacts").mkdir()
            (w / "audit_artifacts" / "pre_tag_receipt.json").write_text("{}\n", encoding="utf-8")
            git("add", "-A")
            git("commit", "-qm", "receipt")
            git("checkout", "-q", "-")
            git("merge", "-q", "--no-ff", "-m", "merge the receipt", "beleg")
            r = _render_im(w)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_RED_zwei_traeger_nacheinander_rendern(self):
        """The notes, then the evidence: two single-parent commits over the described tree."""
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            w = _baum_mit_quelle(Path(d))
            env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
            env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
            (w / "audit_artifacts").mkdir()
            (w / "audit_artifacts" / "soak.json").write_text("{}\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(w), "-c", "user.name=t", "-c", "user.email=t@t",
                            "-c", "commit.gpgsign=false", "commit", "-qam", "x", "--allow-empty"],
                           check=True, capture_output=True, env=env, timeout=60)
            subprocess.run(["git", "-C", str(w), "-c", "user.name=t", "-c", "user.email=t@t",
                            "-c", "commit.gpgsign=false", "add", "-A"], check=True, env=env)
            subprocess.run(["git", "-C", str(w), "-c", "user.name=t", "-c", "user.email=t@t",
                            "-c", "commit.gpgsign=false", "commit", "-qm", "evidence"],
                           check=True, capture_output=True, env=env, timeout=60)
            r = _render_im(w)
        self.assertEqual(r.returncode, 0, r.stderr)


def _zwei_ebenen() -> dict:
    """A two-level source that shares nothing with a released one."""
    return {
        "schema": "b7n0de.release_source.v1", "form": "zwei_ebenen", "version": "9.9.9",
        "vorheriger_tag": "v9.9.8", "tag": "v9.9.9", "release_commit": "0" * 40,
        "kopfsatz": "**A synthetic update for everyone on 9.9.8.** Two checks refuse more.",
        "highlights": [{"kern": "One.", "text": "The first thing is safer."},
                       {"kern": "Two.", "text": "The second thing is safer."},
                       {"kern": "Three.", "text": "The third thing is safer."}],
        "selbst_pruefen": ("How to check it is in "
                           "[Verifying](RELEASE.md#verifying-a-published-release-anyone)."),
        "nicht_bewiesen": "A valid signature does not make a reported result true.",
        "fixes": ["**A first input is refused.** `first` refuses it.",
                  "**A second input is refused.** `second` refuses it."],
        "restrisiko": "RESTRISIKO_998.md",
        "weitere_links": [{"text": "example.test", "url": "https://example.test"}],
        "schlusssatz": "Created for a test.",
    }


class DieZweiEbenenForm(unittest.TestCase):
    """OWNER DECISION OF 2026-10-09: from 6.2.1 the release page reads in two levels. On top one
    sentence on what the release brings, the install line, three or four highlights, how to verify it
    and what a receipt does not prove; further down every fix as its CHANGELOG line; the links and
    a closing sentence at the end. The page names no internal process."""

    def test_RED_die_seite_steht_in_dieser_reihenfolge(self):
        d = _zwei_ebenen()
        self.assertEqual(pruefe(d), [])
        text = rendere(d)
        self.assertTrue(text.startswith("**A synthetic update for everyone on 9.9.8.**"), text[:80])
        orte = [text.index(s) for s in (
            "python -m pip install --upgrade proofbundle==9.9.9", "## Highlights",
            "- **One.** The first thing is safer.", "## Verify this release yourself",
            "## What a receipt still does not prove", "## Details",
            "<summary>All 2 fixes, one line each, as in the CHANGELOG</summary>",
            "- **A first input is refused.** `first` refuses it.", "[Full changelog]",
            "[example.test](https://example.test)", "Created for a test.")]
        self.assertEqual(orte, sorted(orte), "the sections are out of order")
        self.assertTrue(text.endswith("\n\nCreated for a test.\n"), text[-60:])
        self.assertNotIn("## All changes", text, "the two-level page has no list of pull requests")
        self.assertEqual(text.count("<details>"), 1)
        self.assertEqual(text.count("</details>"), 1)

    def test_RED_die_installzeile_folgt_der_version_der_quelle(self):
        """The line is built from the version, so the source carries no pin of its own: a pin in the
        source would be one more file the version gate's sweep has to hold in step."""
        d = _zwei_ebenen()
        d["version"] = "9.9.10"
        self.assertIn("proofbundle==9.9.10\n", rendere(d))

    def test_RED_ein_relativer_link_wird_an_den_beschriebenen_commit_gebunden(self):
        """A relative link on a release page resolves against the page, not the repository."""
        text = rendere(_zwei_ebenen())
        basis = "](https://github.com/b7n0de/proofbundle/blob/" + "0" * 40
        self.assertIn(basis + "/RELEASE.md#verifying-a-published-release-anyone)", text)
        self.assertIn(basis + "/RESTRISIKO_998.md)", text)
        self.assertNotIn("](RELEASE.md", text)

    def test_einzahl_und_mehrzahl_folgen_der_zahl_der_fixes(self):
        d = _zwei_ebenen()
        d["fixes"] = d["fixes"][:1]
        self.assertIn("<summary>All 1 fix, one line each", rendere(d))

    def test_fang_zwei_oder_fuenf_highlights(self):
        for n in (2, 5):
            with self.subTest(highlights=n):
                d = _zwei_ebenen()
                d["highlights"] = [{"kern": f"K{i}.", "text": "T."} for i in range(n)]
                self.assertTrue(any("three or four highlights" in b for b in pruefe(d)), pruefe(d))

    def test_gegenrichtung_vier_highlights_bestehen(self):
        d = _zwei_ebenen()
        d["highlights"].append({"kern": "Four.", "text": "The fourth thing is safer."})
        self.assertEqual(pruefe(d), [])

    def test_fang_ein_fix_ohne_fetten_satz(self):
        d = _zwei_ebenen()
        d["fixes"][0] = "`first` refuses it."
        self.assertIn("fix 1 is not one CHANGELOG line that opens with its bold sentence", pruefe(d))

    def test_fang_ohne_schlusssatz_oder_restrisiko(self):
        for feld in ("schlusssatz", "restrisiko"):
            with self.subTest(feld=feld):
                d = _zwei_ebenen()
                d.pop(feld)
                self.assertIn(f"the two-level source needs a non-empty {feld}", pruefe(d))

    def test_fang_ein_feld_der_gruppierten_form_fiele_still_weg(self):
        """A reviewed text the form does not render would be dropped with nothing refusing it."""
        d = _zwei_ebenen()
        d["vor_dem_upgrade"] = [{"titel": "Thing.", "text": "Some consequence."}]
        befunde = pruefe(d)
        self.assertTrue(any("vor_dem_upgrade" in b for b in befunde), befunde)

    def test_fang_eine_unbekannte_form(self):
        d = _zwei_ebenen()
        d["form"] = "drei_ebenen"
        befunde = pruefe(d)
        self.assertEqual(len(befunde), 1, befunde)
        self.assertIn("drei_ebenen", befunde[0])

    def test_fang_ein_interner_ablauf_auf_der_seite(self):
        for marke in ("order Z309", "card OA-0123456789", "a Codex finding", "finding R6b-1",
                      "the fifth review round", "a class search"):
            with self.subTest(marke=marke):
                d = _zwei_ebenen()
                d["highlights"][1]["text"] = f"Found by {marke}."
                self.assertTrue(any("the page names" in b for b in pruefe(d)), (marke, pruefe(d)))

    def test_gegenrichtung_fachwoerter_sind_kein_interner_ablauf(self):
        """WITHOUT THIS CASE a rule that refused every page would pass the catch above."""
        d = _zwei_ebenen()
        d["highlights"][1]["text"] = ("Ed25519 and ML-DSA keys, RFC 7515 section 4.1.11, SHA256SUMS, "
                                      "a review of the receipt, and SLSA level 3 stay as they are.")
        self.assertEqual(pruefe(d), [])


_CHANGELOG_999 = ("# Changelog\n\n## [9.9.9] - 2026-10-09\n\n### Fixed\n\n"
                  "- **A first input is refused.** `first` refuses it.\n"
                  "- **A second input is refused.** `second` refuses it.\n\n## [9.9.8] - 2026-10-01\n")
_RELEASE_MD = "# Release\n\n## Verifying a published release (anyone)\n\nSteps.\n"


def _baum_zwei_ebenen(wurzel: Path, ohne: str | None = None, ersetze: dict | None = None,
                      quelle: dict | None = None) -> Path:
    """A throwaway repository whose described commit carries the files a two-level page links,
    except `ohne`, with the content `ersetze` gives for a path; HEAD carries the source on top."""
    import os
    import shutil
    (wurzel / "scripts").mkdir(parents=True)
    (wurzel / "release_notes").mkdir()
    (wurzel / "docs" / "release_scope").mkdir(parents=True)
    shutil.copy2(SKRIPT, wurzel / "scripts" / "render_release.py")
    dateien = {"CHANGELOG.md": _CHANGELOG_999, "RESTRISIKO_998.md": "known limitations\n",
               "docs/release_scope/9.9.9.md": "scope\n", "RELEASE.md": _RELEASE_MD, **(ersetze or {})}
    for rel, inhalt in dateien.items():
        if rel != ohne:
            (wurzel / rel).parent.mkdir(parents=True, exist_ok=True)
            (wurzel / rel).write_text(inhalt, encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)

    def git(*a: str) -> str:
        return subprocess.run(["git", "-C", str(wurzel), "-c", "user.name=t", "-c", "user.email=t@t",
                               "-c", "commit.gpgsign=false", *a], check=True, capture_output=True,
                              text=True, env=env, timeout=60).stdout.strip()

    git("init", "-q")
    git("add", "-A")
    git("commit", "-qm", "base")
    quelle = dict(quelle or _zwei_ebenen())
    quelle["release_commit"] = git("rev-parse", "HEAD")
    (wurzel / "release_notes" / "release-source.json").write_text(json.dumps(quelle, indent=2),
                                                                  encoding="utf-8")
    git("add", "-A")
    git("commit", "-qm", "the source for 9.9.9")
    return wurzel


class JedeVerlinkteDateiStehtImBeschriebenenBaum(unittest.TestCase):
    """A LINK TO A FILE THE TREE LACKS IS A PROMISE NOBODY CHECKED. The grouped form linked
    `RESTRISIKO_610.md` from every later body until a reader noticed; the two-level page checks every
    path and anchor it links in the commit it describes, and that its fixes are the CHANGELOG lines."""

    def test_RED_eine_fehlende_verlinkte_datei_verweigert_den_render(self):
        import tempfile
        for ohne in ("RESTRISIKO_998.md", "docs/release_scope/9.9.9.md", "RELEASE.md"):
            with self.subTest(ohne=ohne), tempfile.TemporaryDirectory() as d:
                r = _render_im(_baum_zwei_ebenen(Path(d), ohne=ohne))
                self.assertEqual(r.returncode, 2, r.stdout)
                self.assertIn(f"the page links {ohne}", r.stderr)

    def test_RED_ein_anker_ohne_ueberschrift_verweigert_den_render(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            w = _baum_zwei_ebenen(Path(d), ersetze={
                "RELEASE.md": "# Release\n\n## Verifying a published release\n\nSteps.\n"})
            r = _render_im(w)
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("no heading with that anchor", r.stderr)

    def test_RED_fixes_die_nicht_die_changelog_zeilen_sind_verweigern_den_render(self):
        import tempfile
        for name, inhalt in (
                ("andere Reihenfolge", _CHANGELOG_999.replace(
                    "- **A first input is refused.** `first` refuses it.\n"
                    "- **A second input is refused.** `second` refuses it.\n",
                    "- **A second input is refused.** `second` refuses it.\n"
                    "- **A first input is refused.** `first` refuses it.\n")),
                ("ein Wort anders", _CHANGELOG_999.replace("`first` refuses it", "`first` rejects it")),
                ("kein Abschnitt", "# Changelog\n\n## [9.9.8] - 2026-10-01\n")):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as d:
                r = _render_im(_baum_zwei_ebenen(Path(d), ersetze={"CHANGELOG.md": inhalt}))
                self.assertEqual(r.returncode, 2, r.stdout)
                self.assertIn("CHANGELOG.md at", r.stderr)

    def test_gegenrichtung_mit_allen_dateien_rendert(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            w = _baum_zwei_ebenen(Path(d))
            r = _render_im(w)
            text = (w / "notes.md").read_text(encoding="utf-8") if r.returncode == 0 else ""
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("2 fixes", r.stdout)
        self.assertIn("## Highlights", text)


def _zwei_ebenen_abschnitte() -> dict:
    """A two-level source of a release that adds, changes and fixes; its lines carry no bold lead."""
    d = _zwei_ebenen()
    d.pop("fixes")
    d["abschnitte"] = [
        {"titel": "Added", "zeilen": ["Add a first thing.", "Add a second thing with `code`."]},
        {"titel": "Changed", "zeilen": ["A default now names its key."]},
        {"titel": "Fixed", "zeilen": ["A plugin skips what it did not compute."]},
    ]
    return d


_CHANGELOG_999_ABSCHNITTE = ("# Changelog\n\n## [9.9.9] - 2026-10-14\n\nOne opening paragraph.\n\n"
                             "### Added\n\n- Add a first thing.\n- Add a second thing with `code`.\n\n"
                             "### Changed\n\n- A default now names its key.\n\n"
                             "### Fixed\n\n- A plugin skips what it did not compute.\n\n"
                             "## [9.9.8] - 2026-10-01\n")


class DieZweiEbenenFormMitAbschnitten(unittest.TestCase):
    """OWNER DECISION OF 2026-10-12 for 6.3.0: a release that adds and changes as well as fixes lists
    every entry as its CHANGELOG line under the CHANGELOG's own sections. The fixes form of 6.2.1 showed
    only `### Fixed` and asked each line for a bold lead; the reviewed entries of 6.3.0 have none, and
    nine of its ten entries are not fixes."""

    def test_RED_die_abschnitte_stehen_in_ihrer_reihenfolge_unter_den_details(self):
        d = _zwei_ebenen_abschnitte()
        self.assertEqual(pruefe(d), [])
        text = rendere(d)
        orte = [text.index(s) for s in (
            "## Highlights", "## Details", "<summary>All 4 entries, one line each, as in the CHANGELOG</summary>",
            "### Added", "- Add a first thing.", "- Add a second thing with `code`.", "### Changed",
            "- A default now names its key.", "### Fixed", "- A plugin skips what it did not compute.",
            "</details>", "[Full changelog]")]
        self.assertEqual(orte, sorted(orte), "the sections are out of order")
        self.assertEqual(text.count("<details>"), 1)
        self.assertNotIn("fixes, one line each", text)

    def test_einzahl_und_mehrzahl_folgen_der_zahl_der_eintraege(self):
        d = _zwei_ebenen_abschnitte()
        d["abschnitte"] = d["abschnitte"][2:]
        self.assertIn("<summary>All 1 entry, one line each", rendere(d))

    def test_fang_fixes_und_abschnitte_zugleich(self):
        d = _zwei_ebenen_abschnitte()
        d["fixes"] = ["**A fix.** It is fixed."]
        self.assertIn("the two-level source lists fixes and abschnitte; it lists exactly one of them", pruefe(d))

    def test_fang_ein_unbekannter_abschnitt(self):
        d = _zwei_ebenen_abschnitte()
        d["abschnitte"][1]["titel"] = "CI"
        self.assertTrue(any("abschnitt 2 is titled 'CI'" in b for b in pruefe(d)), pruefe(d))

    def test_fang_ein_abschnitt_zweimal(self):
        d = _zwei_ebenen_abschnitte()
        d["abschnitte"].append({"titel": "Added", "zeilen": ["Add a third thing."]})
        self.assertIn("abschnitt(e) declared more than once: Added", pruefe(d))

    def test_fang_ein_leerer_abschnitt_und_eine_zeile_ueber_zwei_zeilen(self):
        for zeilen in ([], ["one line\nand another"]):
            with self.subTest(zeilen=zeilen):
                d = _zwei_ebenen_abschnitte()
                d["abschnitte"][0]["zeilen"] = zeilen
                self.assertIn("abschnitt Added is not a list of one or more CHANGELOG lines", pruefe(d))

    def test_gegenrichtung_die_fixes_form_bleibt_wie_sie_war(self):
        """WITHOUT THIS a change that broke the form of 6.2.1 would pass the cases above."""
        d = _zwei_ebenen()
        self.assertEqual(pruefe(d), [])
        self.assertIn("<summary>All 2 fixes, one line each, as in the CHANGELOG</summary>", rendere(d))
        self.assertNotIn("### ", rendere(d))


class JederAbschnittIstDerDesChangelog(unittest.TestCase):
    """The page must not say one thing and the CHANGELOG another, now per section: every heading of the
    version's CHANGELOG section, in its order, with its lines byte for byte."""

    def test_RED_die_abschnitte_des_changelog_rendern(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            w = _baum_zwei_ebenen(Path(d), ersetze={"CHANGELOG.md": _CHANGELOG_999_ABSCHNITTE},
                                  quelle=_zwei_ebenen_abschnitte())
            r = _render_im(w)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("4 entries", r.stdout)

    def test_fang_ein_weggelassener_abschnitt_ein_anderes_wort_eine_andere_reihenfolge(self):
        import tempfile
        weg = _zwei_ebenen_abschnitte()
        weg["abschnitte"] = [a for a in weg["abschnitte"] if a["titel"] != "Changed"]
        wort = _zwei_ebenen_abschnitte()
        wort["abschnitte"][0]["zeilen"][0] = "Add a first item."
        folge = _zwei_ebenen_abschnitte()
        folge["abschnitte"] = list(reversed(folge["abschnitte"]))
        for name, quelle in (("Abschnitt weg", weg), ("ein Wort anders", wort), ("Reihenfolge", folge)):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as d:
                w = _baum_zwei_ebenen(Path(d), ersetze={"CHANGELOG.md": _CHANGELOG_999_ABSCHNITTE},
                                      quelle=quelle)
                r = _render_im(w)
                self.assertEqual(r.returncode, 2, r.stdout)
                self.assertIn("are not the sections of 9.9.9 in CHANGELOG.md at", r.stderr)

    def test_fang_ohne_versionsabschnitt_im_changelog(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            w = _baum_zwei_ebenen(Path(d), ersetze={"CHANGELOG.md": "# Changelog\n\n## [9.9.8] - 2026-10-01\n"},
                                  quelle=_zwei_ebenen_abschnitte())
            r = _render_im(w)
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("has no section `## [9.9.9]`", r.stderr)


class ZweiRisikoberichteUndDieReferenzmessung(unittest.TestCase):
    """OWNER DECISION OF 2026-10-13 on the text review of 6.3.0. The page links the residual-risk record of
    this release and, as a link of its own, the earlier one, so the findings of this release are not left
    out behind the older record. And it states the two values of the budget measurement on the reference
    machine that RELEASE.md asks the release notes to carry, with the record they come from."""

    def _quelle(self) -> dict:
        d = _zwei_ebenen()
        d["frueherer_risikobericht"] = "RESTRISIKO_997.md"
        d["referenzmessung"] = ("Measured on the reference machine. The [record](budget_record.json) "
                                "holds every axis.")
        return d

    def test_RED_beide_berichte_stehen_mit_ihrem_umfang_in_der_linkzeile(self):
        basis = "https://github.com/b7n0de/proofbundle/blob/" + "0" * 40
        self.assertEqual(pruefe(self._quelle()), [])
        self.assertIn(f"[Known limitations for 9.9.9]({basis}/RESTRISIKO_998.md) · "
                      f"[Earlier risk record]({basis}/RESTRISIKO_997.md) · [Release scope]",
                      rendere(self._quelle()))

    def test_RED_die_referenzmessung_steht_vor_den_details_und_ihr_link_ist_gebunden(self):
        text = rendere(self._quelle())
        orte = [text.index(s) for s in (
            "## What a receipt still does not prove", "## Measured on the reference machine",
            "[record](https://github.com/b7n0de/proofbundle/blob/" + "0" * 40 + "/budget_record.json)",
            "## Details")]
        self.assertEqual(orte, sorted(orte), "the sections are out of order")
        self.assertNotIn("](budget_record.json)", text)

    def test_gegenrichtung_ohne_die_felder_bleibt_die_seite_wie_sie_war(self):
        """WITHOUT THIS a change that altered every page would pass the cases above."""
        text = rendere(_zwei_ebenen())
        self.assertIn("[Known limitations](https://github.com/b7n0de/proofbundle/blob/", text)
        self.assertNotIn("Earlier risk record", text)
        self.assertNotIn("## Measured on the reference machine", text)

    def test_fang_ein_leeres_optionales_feld(self):
        for feld in ("frueherer_risikobericht", "referenzmessung"):
            with self.subTest(feld=feld):
                d = self._quelle()
                d[feld] = " "
                self.assertIn(f"the two-level source carries {feld}, and it is empty", pruefe(d))

    def test_RED_ein_fehlender_frueherer_bericht_oder_messbeleg_verweigert_den_render(self):
        import tempfile
        dateien = {"RESTRISIKO_997.md": "earlier\n", "budget_record.json": "{}\n"}
        for ohne in dateien:
            with self.subTest(ohne=ohne), tempfile.TemporaryDirectory() as d:
                r = _render_im(_baum_zwei_ebenen(Path(d), ohne=ohne, ersetze=dateien, quelle=self._quelle()))
                self.assertEqual(r.returncode, 2, r.stdout)
                self.assertIn(f"the page links {ohne}", r.stderr)

    def test_gegenrichtung_mit_beiden_dateien_rendert(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            r = _render_im(_baum_zwei_ebenen(Path(d), quelle=self._quelle(), ersetze={
                "RESTRISIKO_997.md": "earlier\n", "budget_record.json": "{}\n"}))
        self.assertEqual(r.returncode, 0, r.stderr)


class DieNeuenFelderFallenNirgendsStillWeg(unittest.TestCase):
    """Adversarial reading of 2026-10-13 on the two optional fields: a grouped source dropped them without a
    finding, the earlier record took any value as a link target, and a value that was no string ended in a
    traceback instead of a refusal."""

    def test_fang_eine_gruppierte_quelle_mit_einem_feld_der_zweiten_form(self):
        for feld in ("referenzmessung", "frueherer_risikobericht"):
            with self.subTest(feld=feld):
                d = _gruppiert()
                d[feld] = "RESTRISIKO_997.md"
                self.assertTrue(any("only the two-level form renders" in b and feld in b for b in pruefe(d)),
                                pruefe(d))

    def test_fang_ein_frueherer_bericht_der_kein_anderer_risikobericht_ist(self):
        for wert in ("docs", "CHANGELOG.md", "RESTRISIKO_998.md", "../RESTRISIKO_997.md", 5, True, ["x"]):
            with self.subTest(wert=wert):
                d = _zwei_ebenen()
                d["frueherer_risikobericht"] = wert
                self.assertTrue(any("frueherer_risikobericht" in b for b in pruefe(d)), pruefe(d))

    def test_RED_ein_nicht_text_wird_verweigert_und_endet_nicht_im_traceback(self):
        import tempfile
        d = _zwei_ebenen()
        d["frueherer_risikobericht"] = 5
        with tempfile.TemporaryDirectory() as w:
            r = _render_im(_baum_zwei_ebenen(Path(w), quelle=d))
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        self.assertIn("frueherer_risikobericht", r.stderr)

    def test_gegenrichtung_ein_anderer_risikobericht_besteht(self):
        d = _zwei_ebenen()
        d["frueherer_risikobericht"] = "RESTRISIKO_997.md"
        self.assertEqual(pruefe(d), [])


class DieRisikoberichteLiegenUnterDocsResidualRisk(unittest.TestCase):
    """The residual-risk records moved from the root to docs/residual_risk/. A source of a release cut
    after the move names its records there; a source of an earlier release keeps the bare name, because
    every link is bound to the release commit, where the record stood at the root."""

    def test_RED_the_folder_form_of_the_earlier_record_passes_and_another_folder_is_refused(self):
        d = _zwei_ebenen()
        d["frueherer_risikobericht"] = "docs/residual_risk/RESTRISIKO_997.md"
        self.assertEqual(pruefe(d), [])
        for wert in ("docs/other/RESTRISIKO_997.md", "docs/residual_risk/../RESTRISIKO_997.md",
                     "docs/residual_risk/RESTRISIKO_998.md", "/docs/residual_risk/RESTRISIKO_997.md"):
            with self.subTest(wert=wert):
                d["frueherer_risikobericht"] = wert
                self.assertTrue(any("frueherer_risikobericht" in b for b in pruefe(d)), pruefe(d))

    def test_RED_a_source_without_its_record_name_links_the_record_in_the_folder(self):
        d = _zwei_ebenen()
        del d["restrisiko"]
        self.assertIn("/blob/" + "0" * 40 + "/docs/residual_risk/RESTRISIKO_999.md)", rendere(d))
        self.assertNotIn("/blob/" + "0" * 40 + "/RESTRISIKO_999.md)", rendere(d))

    def test_RED_the_grouped_form_keeps_the_record_at_the_root(self):
        """The grouped form carries 6.1.0 and 6.2.0, both cut before the move, and its link is bound to the
        release commit, where the record stood at the root. `pruefe` reads no linked file of a grouped source,
        so a folder path here would publish a dead link with nothing refusing it."""
        d = DerRendererWirdAuchOHNEDieGoldeneVorlageGEMESSEN._synthetisch(None)
        basis = "https://github.com/b7n0de/proofbundle/blob/" + d["release_commit"]
        text = rendere(d)
        self.assertIn(f"[Known limitations]({basis}/RESTRISIKO_999.md)", text)
        self.assertNotIn("docs/residual_risk", text)

    def test_RED_the_records_in_the_folder_must_stand_in_the_described_commit(self):
        import tempfile
        d = _zwei_ebenen()
        d["restrisiko"] = "docs/residual_risk/RESTRISIKO_998.md"
        d["frueherer_risikobericht"] = "docs/residual_risk/RESTRISIKO_997.md"
        dateien = {"docs/residual_risk/RESTRISIKO_998.md": "known limitations\n",
                   "docs/residual_risk/RESTRISIKO_997.md": "earlier\n"}
        with tempfile.TemporaryDirectory() as w:
            r = _render_im(_baum_zwei_ebenen(Path(w), quelle=d, ersetze=dateien))
        self.assertEqual(r.returncode, 0, r.stderr)
        for ohne in dateien:
            with self.subTest(ohne=ohne), tempfile.TemporaryDirectory() as w:
                r = _render_im(_baum_zwei_ebenen(Path(w), ohne=ohne, quelle=d, ersetze=dateien))
                self.assertEqual(r.returncode, 2, r.stdout)
                self.assertIn(f"the page links {ohne}", r.stderr)


def _marken_in_abschnitt(changelog: str, kopf: str) -> list:
    """Every internal marker of the page rule (`render_release.interne_marken`: INTERNE_MARKEN and every word in the
    shape of an id that FACHWOERTER does not name) in the CHANGELOG section whose heading starts with `kopf`, as (what,
    text) in rule order; an absent section gives none."""
    import re
    m = re.search(rf"^{re.escape(kopf)}[^\n]*\n(.*?)(?=^## \[|\Z)", changelog, re.M | re.S)
    if m is None:
        return []
    return list(_rr.interne_marken(m.group(1)))


#: For each term of the generator below, written by hand: the words in it that have the shape of an id as the docstring
#: of render_release.KENNUNGSFORM describes it. Not computed by the rule, so the rule cannot set its own expectation.
FORMWOERTER = {
    "SHA-256": ["SHA-256"], "SHA3-256": ["SHA3-256"], "SHA-512": ["SHA-512"], "SHAKE256": [], "BLAKE2b-256": ["BLAKE2b-256"],
    "BLAKE3": [], "Ed25519": [], "Ed448": [], "X25519": ["X25519"], "X448": ["X448"], "ES256": ["ES256"], "ES384": ["ES384"],
    "PS256": ["PS256"], "RS256": ["RS256"], "EdDSA": [], "ML-DSA-65": ["ML-DSA-65"], "ML-KEM-768": ["ML-KEM-768"],
    "SLH-DSA-SHA2-128s": ["SLH-DSA-SHA2-128s"], "P-256": ["P-256"], "P-384": ["P-384"], "secp256k1": [],
    "ChaCha20-Poly1305": ["ChaCha20-Poly1305"], "AES-256-GCM": ["AES-256-GCM"], "A256GCM": [], "HMAC-SHA256": ["HMAC-SHA256"],
    "CVE-2020-10735": ["CVE-2020-10735"], "RUSTSEC-2026-0620": ["RUSTSEC-2026-0620"], "RFC 9052 section 3.1": [],
    "RFC 8032 section 5.1.7": [], "draft -04": [], "COSE_Sign1": [], "SI-7": ["SI-7"], "SI-7(1)": ["SI-7"], "AC-2": ["AC-2"],
    "CM-8": ["CM-8"], "SA-11": ["SA-11"], "SR-3": ["SR-3"], "IA-5": ["IA-5"], "SLSA Build L1-L3": ["L1-L3"],
    "Build L2-L3": ["L2-L3"], "SLSA L3": ["L3"], "draft-ietf-scitt-architecture-22": [], "ICSA-24-030-01": ["ICSA-24-030-01"],
    "ICSMA-24-200-01": ["ICSMA-24-200-01"], "SEVD-2023-131-01": ["SEVD-2023-131-01"], "P256-SHA256": ["P256-SHA256"],
    "P384-SHA384": ["P384-SHA384"], "L0-L2": ["L0-L2"], "SHA-1": ["SHA-1"], "I-JSON": ["I-JSON"], "AVX2": ["AVX2"],
    "UTF-8": ["UTF-8"], "SHA256SUMS": [],
}
#: The terms the list names, written here once more by hand; a case holds them equal to the list.
GENANNT = {"AVX-512", "AVX2", "ES256", "ES384", "F95", "G5", "I-JSON", "ML-DSA", "ML-DSA-65",
           "RUSTSEC-2023-0071", "RUSTSEC-2026-0620", "SHA-1"}


class DieZeilenDerNaechstenSeiteNennenKeinenInternenAblauf(unittest.TestCase):
    """THE PAGE RULE RAN ONLY WHEN THE SOURCE WAS CUT (deep gate E for 7.0.0, found while fixing finding L6-03).

    A two-level page carries every CHANGELOG line of its version byte for byte, and `pruefe` refuses a page that
    names an internal process (`INTERNE_MARKEN`). The rule reads the lines of the SOURCE, and the source is cut
    once, at the release commit: at 310936a3 a line of the 7.0.0 section named a review tool, the source still
    carried the lines of 541847678 without it, and every case of this file stayed green. The render of the release
    would have been refused on the day of the tag. These cases read the CHANGELOG in the tree instead: the section
    of the version the source declares, and `[Unreleased]`, which holds the lines of the next page.
    """

    def test_RED_the_section_of_the_source_version_and_unreleased_name_no_internal_process(self):
        changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
        for kopf in (f"## [{_version()}]", "## [Unreleased]"):
            with self.subTest(abschnitt=kopf):
                self.assertEqual(_marken_in_abschnitt(changelog, kopf), [])

    def test_fang_a_planted_marker_in_either_section_is_found_and_an_older_one_is_not(self):
        """WITHOUT THIS a reader that finds nothing anywhere would pass the case above."""
        sauber = ("# Changelog\n\n## [Unreleased]\n\n- **Next.** One line.\n\n"
                  "## [9.9.9] - 2026-10-09\n\n### Fixed\n\n- **A first input is refused.** `first` refuses it.\n\n"
                  "## [9.9.8] - 2026-10-01\n\n- **Old.** A Codex finding on a page that is rendered already.\n")
        self.assertEqual(_marken_in_abschnitt(sauber, "## [9.9.9]"), [])
        self.assertEqual(_marken_in_abschnitt(sauber, "## [Unreleased]"), [],
                         "a marker in an older section belongs to no page that is still to be rendered")
        for kopf, alt, neu in (("## [9.9.9]", "refuses it.", "refuses it (Codex review of pull request 570)."),
                               ("## [Unreleased]", "One line.", "One line, card OA-0123456789.")):
            with self.subTest(abschnitt=kopf):
                self.assertEqual(sauber.count(alt), 1)
                funde = _marken_in_abschnitt(sauber.replace(alt, neu), kopf)
                self.assertEqual(len(funde), 1, funde)

    def test_fang_every_form_of_a_finding_id_of_7_0_0_and_a_juror_is_found(self):
        """Delta reading of deep gate E for 7.0.0, finding L6D-03: the 7.0.0 section carried 24 ids such as C700E-L1-01 and
        sentences such as "P1 for one of three jurors", and the rule found none of them; its only control was a tool name
        and a card. Each form that stood in the section is planted here once; a word that only looks like one is not.
        C700E-FX-01, a lens of two letters, and the same id after the word finding were caught by no branch then. Since the
        third delta reading every word in the shape of an id is caught unless it is a named technical term, so each id here
        is caught by its shape; a word that only looks like one, or a named term, is not."""
        sauber = ("# Changelog\n\n## [Unreleased]\n\n## [9.9.9] - 2026-10-09\n\n### Fixed\n\n"
                  "- **A first input is refused.** `first` refuses it.\n")
        self.assertEqual(_marken_in_abschnitt(sauber, "## [9.9.9]"), [])
        for gepflanzt in ("(deep gate E for 7.0.0, finding C700E-L3-06)", "(C700R3-L6-05, P1 for all three jurors)",
                          "(C700-L2-04)", "(C700R2-L1-07, P2)", "(finding L6-01)", "(finding L2-B1, P2)",
                          "(CLOUD-Z01-B1, P3)", "as Decision 6 does since finding B53-6", "a jury of three",
                          "the deep gate of this release", "(C700E-J2-01)", "(C700E-FX-01)", "as named in finding C700E-FX-01"):
            with self.subTest(gepflanzt=gepflanzt):
                funde = _marken_in_abschnitt(sauber.replace("refuses it.", "refuses it " + gepflanzt + "."), "## [9.9.9]")
                self.assertTrue(funde, gepflanzt)
        for frei in ("ML-DSA-65", "RUSTSEC-2026-0620", "a witness-quorum threshold", "draft -04", "RFC 9052 section 3.1",
                     "SHA-1", "Ed25519"):
            with self.subTest(frei=frei):
                self.assertEqual(_marken_in_abschnitt(sauber.replace("refuses it.", "refuses it, " + frei + "."), "## [9.9.9]"),
                                 [], frei)

    #: A word that marks the id beside it as a finding of the maintainer's process, and where the id stands.
    ID = r"(?:[A-Z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+|[A-Z]{1,4}\d+[A-Za-z]?\b)"
    KONTEXT = (
        r"\b(?:findings?|lens(?:'s)?|lenses|register row|juror|probe|item|row|card|order)\s+`?(" + ID + ")",
        r"\b(" + ID + r")`?,?\s*\((?:P[0-3]|[^)]{0,40}\bP[0-3])\b",
        r"\((?:deep gate|review|lens|delta reading|run)[^()]{0,80}?\b(" + ID + r")\b",
        r"\b(QITEM-[A-Z0-9-]+)",
    )

    def test_fang_every_id_that_stands_as_a_finding_in_a_release_text_of_this_repository(self):
        """Second delta reading of deep gate E for 7.0.0, findings L6E2-08 and C700ED2-L3-02, held by three of three jurors:
        the rule caught the id forms of 7.0.0 and none of the earlier ones (PB-2026-0718-11, L3-620v6-..., QITEM-..., a
        register row DAS-...-01, D8-3, V10-F1 and more). The case reads every id that stands beside a word marking it as a
        finding, in the CHANGELOG and in every page under release_notes/, and asks the rule to catch each one; a later
        release text with a new form turns it red. The forms the jurors named are planted as well, since not all of them
        stand beside such a word."""
        import re
        texte = [(REPO / "CHANGELOG.md").read_text(encoding="utf-8")]
        texte += [s.read_text(encoding="utf-8") for s in sorted((REPO / "release_notes").glob("*.md"))]
        fundstellen = sorted({(m.group(1), m.group(0)) for text in texte for k in self.KONTEXT for m in re.finditer(k, text)})
        kennungen = sorted({k for k, _stelle in fundstellen})
        self.assertGreaterEqual(len(kennungen), 50, "the reading found fewer ids than stand in the texts; it would hold vacuously")
        jury = ("L4-620v6-T15-LIVE-RELATED-01", "L3-620v6-T16-RELATIONS-RULE-NOT-APPLIED-01", "V10-F1", "V8-F2",
                "PB-2026-0718-11", "L3-620v6-INSTANTIATE-UNBOUNDED-READ-01", "QITEM-PROOFBUNDLE-610-SCHNITT-LANDEN-KETTE-01",
                "DAS-LIVE-LEDGER-IST-SEIT-DEM-09-09-NICHT-MONOTON-01", "D8-3", "RT-BDOS-01", "A-P0-1", "G-CC-13",
                # third delta reading, L6E3-01 and C700ED3-L3-01: ids beside words the fixed list of KONTEXT did not know
                "RT-04", "R-B4", "F-6", "RT-10", "S120", "L4", "F1", "F-9", "F-7", "WP-D1", "R7", "L-2", "TG-6")
        sauber = ("# Changelog\n\n## [Unreleased]\n\n## [9.9.9] - 2026-10-09\n\n### Fixed\n\n"
                  "- **A first input is refused.** `first` refuses it.\n")
        # each id is planted in the words it stood in, and must be named in full; a listed term is no exception there
        # (counter-reading of the rule, PB584-SEITENREGEL-R1 findings 2 to 4, R2 finding 4); an id of the jurors beside
        # the word finding
        gepflanzt = fundstellen + [(k, "finding " + k) for k in jury]
        frei = [(k, stelle) for k, stelle in gepflanzt
                if k not in [w for _was, w in _marken_in_abschnitt(sauber.replace("refuses it.", "refuses it (" + stelle + ")."),
                                                                    "## [9.9.9]")]]
        self.assertEqual(frei, [])

    def test_fang_a_term_passes_only_where_it_is_named_and_each_id_of_the_shape_is_caught(self):
        """Second delta reading of deep gate E for 7.0.0, finding L6E2-09 and C700ED2-L3-03: a branch took an algorithm, a
        NIST control or an SLSA range after the word finding for a review finding id. The third delta reading found that
        no fix of a branch ends this (C700ED3-L3-02 and -03: an advisory, a ciphersuite, the SLSA range after "No finding"),
        and the rule is read the other way round now: a word in the shape of an id refuses the page unless FACHWOERTER
        names it. The case plants every combination below, each algorithm, advisory, RFC section, draft number, NIST
        control and SLSA level, bare and with a suffix, after each form of the word and in a sentence without it. The
        expectation is written by hand (FORMWOERTER, GENANNT), not computed by the rule: a word in the shape of an id is
        refused when FACHWOERTER does not name it, and the first one right after a word that marks a finding is refused
        whether named or not (counter-reading PB584-SEITENREGEL-R1, findings 2 and 5). The ids that stood in the release
        texts of this tree are planted as well and still caught."""
        sauber = ("# Changelog\n\n## [Unreleased]\n\n## [9.9.9] - 2026-10-09\n\n### Fixed\n\n"
                  "- **A first input is refused.** `first` refuses it.\n")
        begriffe = ("SHA-256", "SHA3-256", "SHA-512", "SHAKE256", "BLAKE2b-256", "BLAKE3", "Ed25519", "Ed448", "X25519", "X448",
                    "ES256", "ES384", "PS256", "RS256", "EdDSA", "ML-DSA-65", "ML-KEM-768", "SLH-DSA-SHA2-128s", "P-256",
                    "P-384", "secp256k1", "ChaCha20-Poly1305", "AES-256-GCM", "A256GCM", "HMAC-SHA256", "CVE-2020-10735",
                    "RUSTSEC-2026-0620", "RFC 9052 section 3.1", "RFC 8032 section 5.1.7", "draft -04", "COSE_Sign1",
                    "SI-7", "SI-7(1)", "AC-2", "CM-8", "SA-11", "SR-3", "IA-5", "SLSA Build L1-L3", "Build L2-L3",
                    "SLSA L3", "draft-ietf-scitt-architecture-22", "ICSA-24-030-01", "ICSMA-24-200-01", "SEVD-2023-131-01",
                    "P256-SHA256", "P384-SHA384", "L0-L2", "SHA-1", "I-JSON", "AVX2", "UTF-8", "SHA256SUMS")
        falsch, gefallen = [], set()
        for vor in ("finding ", "findings ", "no finding ", "the finding ", "the check maps to "):
            fund = vor != "the check maps to "
            for begriff in begriffe:
                woerter = FORMWOERTER[begriff]
                for nach in ("", "-only", "-signed", "-based"):
                    satz = vor + begriff + nach
                    # by hand: the first word of the term stands right after the word finding and is refused whether named
                    # or not; every other word in the shape of an id is refused when FACHWOERTER does not name it
                    erwartet = sorted(w for i, w in enumerate(woerter)
                                      if (fund and i == 0 and begriff.startswith(w)) or w not in GENANNT)
                    funde = _marken_in_abschnitt(sauber.replace("refuses it.", "refuses it; " + satz + " is known."), "## [9.9.9]")
                    if sorted(wort for _was, wort in funde) != erwartet:
                        falsch.append((satz, funde, erwartet))
                    gefallen.update(erwartet)
        self.assertEqual(falsch, [])
        self.assertEqual(GENANNT, set(_rr.FACHWOERTER), "the named terms written here are those of the list")
        for named in ("SHA-1", "I-JSON", "AVX2", "ML-DSA-65", "RUSTSEC-2026-0620"):
            self.assertFalse(_marken_in_abschnitt(sauber.replace("refuses it.", "refuses it; the check maps to " + named + "."),
                                                  "## [9.9.9]"), "a named term passes outside a finding context")
        for unnamed in ("SHA-256", "ICSA-24-030-01", "P256-SHA256", "SI-7", "L1-L3", "UTF-8", "BLAKE2b-256"):
            self.assertIn(unnamed, gefallen, "a term that is not named refuses the page, by design")
        for kennung in ("finding B53-6", "findings L3-600-05", "finding L2-Z195-OTS-WORK-AMPLIFICATION-01",
                        "findings C700R3-L6-01", "finding C700E-FX-01", "finding L2-B1", "finding L6-Z195-01",
                        "L5-G6", "R620-R6", "T7-RELEASE", "L6-01", "SI-REV1"):
            with self.subTest(kennung=kennung):
                self.assertTrue(_marken_in_abschnitt(sauber.replace("refuses it.", "refuses it (" + kennung + ")."),
                                                     "## [9.9.9]"), kennung)


#: What a source of FACHWOERTER may be: a standard (RFC, FIPS), an advisory database, a processor manual, an internet draft
#: with its revision, or a file of this repository with the rule in it.
AUTORITAET = (r"^(?:RFC \d{4},|FIPS \d{3}|RustSec Advisory Database: RUSTSEC-\d{4}-\d{4}"
              r"|Intel 64 and IA-32 Architectures Software Developer's Manual:|draft-[a-z0-9-]+-\d{2},"
              r"|tools/[\w./-]+\.md of this repository: rule )")


def _quelle_traegt_den_vektor(quelle):
    """None if the source names no vector of a test package; else whether the package of that draft in interop/ holds a
    case with that id whose field `draft` names that draft, its author included. A draft without its package here cannot
    be read and counts as False (fifth delta reading of deep gate E for 7.0.0, finding C700ED5-L3-04: the author part of
    the name was dropped and the field `draft` never read, so a source naming another author's draft passed)."""
    import re
    m = re.fullmatch(r"(draft-[a-z0-9]+-([a-z0-9-]+-\d{2})), its test package: vector (\S+)", quelle)
    if m is None:
        return None
    ordner = REPO / "interop" / m.group(2) / "cases"
    if not ordner.is_dir():
        return False
    faelle = [json.loads(p.read_text(encoding="utf-8")) for p in ordner.glob("*.json")]
    return any(f.get("id") == m.group(3) and f.get("draft") == m.group(1) for f in faelle)


class DieListeDerFachwoerterIstBenanntUndBelegt(unittest.TestCase):
    """THE LIST OF NAMED TECHNICAL TERMS (third delta reading of deep gate E for 7.0.0). Every entry of
    `render_release.FACHWOERTER` has the shape of an id (else it would not be needed), carries a source, and stands on
    a release page of this tree: the page rendered from the source, or the page of an earlier release that this tree
    keeps as a fixture (tests/fixtures/release_page_v*/). No entry stands there only so that a case passes. And a term
    that is not named refuses the page of the source, so a new term on a later page is named before the page renders.

    WHY A KEPT PAGE COUNTS (7.0.1, full suite at C2r, item S5 of the fix list): the page of 7.0.1 names one of the twelve
    terms, and the case asked every term to stand on that page alone. Cutting the list to that term would have made the
    rule's own examples in render_release.py false ("finding 'G5'" passes only while G5 is named) and the cases that read
    named terms red. The terms of 7.0.0 stand on its page, which 7.0.1 keeps under tests/fixtures/ because cases read it,
    so they are still terms of a page of this tree."""

    def _seite(self):
        d = _rr.lade(QUELLE, _version())
        return _rr._rendere_zwei_ebenen({**d, "release_commit": d.get("release_commit") or ""})

    def test_each_entry_has_the_shape_a_source_and_stands_on_the_page(self):
        seite = self._seite()
        behalten = sorted((REPO / "tests" / "fixtures").glob("release_page_v*/*.md"))
        self.assertTrue(behalten, "the kept page of an earlier release is gone; read the rule above again")
        seiten = [seite] + [p.read_text(encoding="utf-8") for p in behalten]
        self.assertGreaterEqual(len(_rr.FACHWOERTER), 1)
        for wort, quelle in _rr.FACHWOERTER.items():
            with self.subTest(wort=wort):
                self.assertTrue(_rr.KENNUNGSFORM.fullmatch(wort) and _rr.ist_kennungsform(wort),
                                "an entry without the shape of an id is not needed")
                self.assertTrue(isinstance(quelle, str) and len(quelle.strip()) >= 10, "an entry names its source")
                self.assertRegex(quelle, AUTORITAET, "the source is a standard, an advisory, a manual, a draft or a file here")
                if quelle.startswith("RustSec"):
                    self.assertIn(wort, quelle, "an advisory names itself")
                if " of this repository" in quelle:
                    datei, _, regel = quelle.partition(" of this repository: rule ")
                    zeilen = (REPO / datei).read_text(encoding="utf-8").splitlines()
                    self.assertTrue(any(z.startswith(regel + ".") for z in zeilen), "the rule stands in its file")
                self.assertTrue(any(m.group(0) == wort for s in seiten for m in _rr.KENNUNGSFORM.finditer(s)),
                                "an entry stands on the page of the source or on a kept page of an earlier release")

    def test_RED_a_source_naming_a_vector_of_a_test_package_names_one_of_its_cases(self):
        """Fourth delta reading of deep gate E for 7.0.0, finding L6E4-01: the list gave the test package of
        draft-gruszka-audit-decision-receipts-07 as the source of OP17 and OP20, the package holds neither, and the case
        above checked the form of a source alone. A source that names a vector of a test package is now read against the
        cases of that package in interop/, by their ids; the vector is the term itself."""
        gelesen = 0
        for wort, quelle in _rr.FACHWOERTER.items():
            urteil = _quelle_traegt_den_vektor(quelle)
            if urteil is None:
                continue
            gelesen += 1
            with self.subTest(wort=wort):
                self.assertTrue(urteil, "the package in interop/ holds a case with this id")
                self.assertTrue(quelle.endswith("vector " + wort), "the vector named is the term itself")
        self.assertGreaterEqual(gelesen, 1, "no source of the list names a vector; the case would hold vacuously")
        # control: the two entries as they stood are refused, and a vector the package holds is read
        for falsch in ("OP17", "OP20"):
            self.assertIs(_quelle_traegt_den_vektor("draft-gruszka-audit-decision-receipts-07, its test package: vector "
                                                    + falsch), False)
        self.assertIs(_quelle_traegt_den_vektor("draft-gruszka-audit-decision-receipts-07, its test package: vector F95"), True)
        # C700ED5-L3-04: the same vector under the draft of another author is no source of the term
        self.assertIs(_quelle_traegt_den_vektor("draft-someoneelse-audit-decision-receipts-07, its test package: vector F95"),
                      False)

    def test_the_page_of_the_source_names_no_internal_marker(self):
        self.assertEqual(_rr.interne_marken(self._seite()), [])

    def test_fang_an_unnamed_term_on_the_page_refuses_it_and_naming_it_lets_it_pass(self):
        """WITHOUT THIS a list that named every word would pass the case above."""
        d = _zwei_ebenen()
        d["highlights"][1]["text"] = "The digest is SHA-256, as before."
        befunde = pruefe(d)
        self.assertTrue(any("not a named technical term: 'SHA-256'" in b for b in befunde), befunde)
        alt = dict(_rr.FACHWOERTER)
        try:
            _rr.FACHWOERTER["SHA-256"] = "FIPS 180-4, Secure Hash Standard"
            self.assertEqual(pruefe(d), [])
        finally:
            _rr.FACHWOERTER.clear()
            _rr.FACHWOERTER.update(alt)

    def test_fang_a_longer_id_that_holds_an_owner_card_or_an_order_line_is_named_in_full(self):
        """Counter-reading PB584-SEITENREGEL-R1, finding 3: a word in the shape of an id that a match of INTERNE_MARKEN only
        partly covers is named as well; one that spans exactly the same text is named once."""
        for text, erwartet in (("order Z123-ABC", ["Z123", "Z123-ABC"]), ("card OA-0123456789-ABC", ["OA-0123456789", "OA-0123456789-ABC"]),
                               ("card OA-0123456789", ["OA-0123456789"]), ("order Z309", ["Z309"])):
            with self.subTest(text=text):
                self.assertEqual(sorted(w for _was, w in _rr.interne_marken(text)), sorted(erwartet))

    def test_fang_a_named_term_right_after_a_finding_word_is_refused(self):
        """Counter-reading PB584-SEITENREGEL-R1, finding 2: the letters of a named term can name a finding, and the word
        before them says which. As the 7.0.0 page names them, the terms pass."""
        for text in ("finding G5", "the finding F95", "lens OP17", "register row SHA-1", "juror AVX2", "re-gate ES256",
                     "finding" + " " * 50 + "G5", "finding\nG5", "finding: G5", "G5 (P1)", "F95, (as P2)",
                     "(review of the release, G5)"):
            with self.subTest(text=text):
                self.assertTrue(any("in the context of a finding" in was for was, _w in _rr.interne_marken(text)), text)
        for text in ("(proofbundle's own rule, SECTION4_WGLC.md G5)", "vector F95 of the test package", "(F95, ES256 and",
                     "the AVX2 symbols", "No SHA-1 collision is known."):
            with self.subTest(text=text):
                self.assertEqual(_rr.interne_marken(text), [], text)

    def test_fang_small_letters_in_the_first_part_count_where_the_word_carries_a_digit(self):
        """Counter-reading PB584-SEITENREGEL-R2, findings 1, 2 and 5: an id with small letters in its first part is named in
        full where the word carries a digit, a single one included; a compound word without one is no id, also where a
        digit follows later in the sentence. Fixed expectations, not computed by the rule."""
        for wort in ("Abc-01", "Abc-1", "Abc-Def-1", "R6b-1"):
            with self.subTest(wort=wort):
                self.assertEqual([w for _was, w in _rr.interne_marken("finding " + wort)], [wort])
        for text in ("Public-Key-based", "Public-Key-based-20", "Arabic-Indic digits", "a Public-Model key", "URL-safe",
                     "Ed25519-only"):
            with self.subTest(text=text):
                self.assertEqual(_rr.interne_marken(text), [])


class DieSeitenregelVersprichtNurWasSieHaelt(unittest.TestCase):
    """THE PROMISE OF THE PAGE RULE, CUT TO WHAT IT DOES (counter-readings PB584-SEITENREGEL-R3 to R5, and the order to
    narrow the promise rather than add one more pattern). The tests check the listed limit examples against fixed results
    and verify that those strings appear in the promise comment. They also exercise selected context cases; they do not
    check both sides of every stated bound or prove that the comments describe every edge correctly. The regular
    expressions decide. The expectations are written by hand, not computed by the rule."""

    #: (text, the words the rule names in it), each a limit the comment names, in its words.
    GRENZEN = (
        ("finding abc-1", []),
        ("finding ABCDE1", []),
        ("finding 'G5'", []),
        ("finding #G5", []),
        ("findings G5 and F95", ["G5"]),
        ("Ed25519-Key-based authentication", ["Ed25519-Key"]),
        ("(reviewer prefers SHA-1)", ["SHA-1"]),
        ("finding G5_extra", []),
        ("finding éG5", []),
        # fourth delta reading of deep gate E for 7.0.0, findings L6E4-02 and L6E4-03
        ("finding C700E-L1-01_x", ["C700E-L1"]),
        # fourth delta reading of deep gate E for 7.0.0, finding C700ED4-L3-01
        ("finding L6E3", []),
        ("finding RT‐04", []),
        # fifth delta reading of deep gate E for 7.0.0: the parts of an id written with another dash are words of their own
        # (L6E5-02, C700ED5-L3-01), and an apostrophe the pattern does not name is not read (C700ED5-L3-02)
        ("finding C700E‐L1‐01", ["C700E", "L1"]),
        ("the lens’s G5", []),
    )

    def _woerter(self, text):
        return [w for _was, w in _rr.interne_marken(text)]

    def test_RED_each_limit_is_named_in_the_comment_as_the_rule_has_it(self):
        quelle = Path(_rr.__file__).read_text(encoding="utf-8")
        versprechen = quelle[quelle.index("#: WHAT THE RULE PROMISES, AND NO MORE."):quelle.index("KENNUNGSFORM = re.compile(")]
        kommentar = " ".join(z.lstrip("#: ").strip() for z in versprechen.splitlines())
        for text, erwartet in self.GRENZEN:
            with self.subTest(text=text):
                self.assertIn('"' + text + '"', kommentar, "the comment names this limit in these words")
                self.assertEqual(self._woerter(text), erwartet)

    def test_RED_no_spelling_is_read_that_the_patterns_do_not_name(self):
        """Fifth delta reading of deep gate E for 7.0.0, findings C700ED5-L3-02 and -03: the comment named no limit for an
        apostrophe or for white space the patterns do not hold. The promise is narrowed to the characters the patterns
        hold, and each example is measured here against a fixed result, beside the spelling the pattern does name."""
        quelle = Path(_rr.__file__).read_text(encoding="utf-8")
        kommentar = " ".join(z.strip().lstrip("#: ").strip() for z in quelle.splitlines())
        for words in ("NO SPELLING IS READ THAT THE PATTERNS DO NOT NAME.", "with U+00A0, two spaces or a line break between its words",
                      "lens's (with the apostrophe U+0027)", "the two words of deep gate and of delta reading joined by one space U+0020",
                      "The examples here are named, not the bound."):
            with self.subTest(words=words):
                self.assertIn(words, kommentar)
        self.assertNotIn("is not in the shape and passes", kommentar)
        for zwischen in (" ", "  ", "\n"):
            with self.subTest(zwischen=repr(zwischen)):
                self.assertEqual(self._woerter("(deep" + zwischen + "gate E, G5)"), [])
        self.assertEqual(self._woerter("(deep gate E, G5)"), ["deep gate", "G5"])
        self.assertEqual(self._woerter("the lens's G5"), ["G5"])

    def test_RED_the_comment_says_the_case_over_the_release_texts_reads_with_patterns_of_its_own(self):
        """Fourth delta reading of deep gate E for 7.0.0, finding L6E4-04: the comment said the three forms of a finding
        context are the ones the case over the release texts reads ids from, and that case reads with KONTEXT, four
        patterns of its own."""
        quelle = " ".join(z.strip().lstrip("#: ").strip() for z in Path(_rr.__file__).read_text(encoding="utf-8").splitlines())
        self.assertNotIn("These are the three forms the case over the release texts reads ids from", quelle)
        self.assertIn("reads ids with patterns of its own (KONTEXT)", quelle)
        self.assertEqual(len(DieZeilenDerNaechstenSeiteNennenKeinenInternenAblauf.KONTEXT), 4)

    def test_selected_context_cases_on_both_sides_of_a_stated_bound(self):
        # the bounds as the comment gives them: a finding word, then white space of any length, at most one colon or
        # opening parenthesis, white space and at most one backtick right before the id; right after the id at most one
        # backtick, at most one comma, white space and a parenthesis with at most 40 characters before a severity; a
        # review word, then at most 80 (counter-reading PB584-SEITENREGEL-R4, finding 1: the order of these characters;
        # R5, finding 2: two commas or two backticks after the id)
        innen = ("finding" + " " * 200 + "G5", "finding:\n`G5", "finding (G5", "finding `G5", "G5 (" + "x" * 39 + " P1)",
                 "G5`, (P3)", "G5, (P1)", "(review " + "x" * 78 + " G5)", "(Deep gate: G5)", "(RUN 3, G5)",
                 # L6E4-02: `$` also matches before a final line break
                 "finding `\nG5", "(review " + "x" * 79 + "\nG5)")
        aussen = ("finding:: G5", "finding:(G5", "finding `` G5", "finding ` G5", "G5 (" + "x" * 40 + " P1)", "G5 (p1)",
                  "G5 (see (a) P1)", "G5 , (P1)", "G5,, (P1)", "G5``, (P1)", "(review " + "x" * 79 + " G5)", "(review of the release, (details) G5)",
                  "(the review of G5)")
        for text in innen:
            with self.subTest(innen=text):
                self.assertIn("G5", self._woerter(text))
        for text in aussen:
            with self.subTest(aussen=text):
                self.assertNotIn("G5", self._woerter(text))
