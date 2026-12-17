"""Kein Skript im sdist liest einen privaten Schluessel (Owner-Auflage 2026-09-06, Karte OA-8b1a31cc4f).

DIE ANORDNUNG, woertlich: "MANIFEST.in ersetzt graft scripts durch eine ausdrueckliche Liste, kein
Signierskript und kein Schluessel-lesender Weg im sdist, ein Test misst die sdist-Dateiliste und wird
rot, wenn ein Skript mit Ed25519PrivateKey oder privkey-file hineingeraet."

WARUM DIE DATEILISTE UND NICHT MANIFEST.in. Wer die Regeln nachbaut, prueft seine Nachbildung. Was
ausgeliefert wird, entscheidet setuptools aus MANIFEST.in, den Paketdaten und seinen eigenen
Vorgaben — die einzige ehrliche Frage ist deshalb: was liegt am Ende IM Archiv.

WARUM PER AST UND NICHT PER TEXTSUCHE. ``scripts/sign_readiness_artifact.py`` erklaert in seinem
Docstring ausfuehrlich, dass es ``--privkey-file`` NICHT mehr gibt — eine Textsuche findet dort also
genau das Wort, dessen Abwesenheit der Docstring beschreibt, und wuerde die Datei verbannen, die den
Fix TRAEGT. Dieselbe Lehre wie bei C8 (``or True``): ein Riegel, der Text zaehlt statt Struktur zu
lesen, misst die Erzaehlung statt des Codes.

GEPRUEFT WIRD ein LESENDER Zugriff: ``Ed25519PrivateKey`` als Aufruf oder Attributzugriff
(``from_private_bytes``, ``generate`` zaehlt NICHT — ein ephemerer Testschluessel, der nie die Datei
verlaesst, ist kein Signierweg und wird von der Gate-Mechanik gebraucht), und eine
``--privkey``-Flagge als STRING-LITERAL im Code, nicht im Docstring.
"""
from __future__ import annotations

import ast
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]

#: Ein Aufruf, der einen VORHANDENEN privaten Schluessel laedt. ``generate()`` steht bewusst NICHT
#: hier: es erzeugt einen wegwerfbaren Testschluessel, verlaesst den Prozess nie und ist die Form,
#: in der ``type_confusion_gate`` und ``gate_qualification_harness`` ihre Vektoren bauen.
_LADENDE_ATTRIBUTE = {"from_private_bytes"}
_PRIVATKLASSE = "Ed25519PrivateKey"


#: Namen, aus denen ein KONSTANTER Wegwerf-Seed gebaut wird. Alles andere im Argument von
#: ``from_private_bytes`` kommt von aussen — aus einer Datei, einer Umgebungsvariablen, einem
#: Funktionsergebnis — und ist damit ein Signierweg.
_KONSTANTE_ERZEUGER = {"bytes", "bytearray", "range", "len"}


def _konstante_modulnamen(baum: ast.AST) -> set[str]:
    """Modul-Namen, die auf einen im Quelltext ausgeschriebenen Wert gesetzt sind.

    GEMESSEN: ``tests/test_intoto_examples.py`` schreibt ``_SEED = bytes(range(32))`` und uebergibt
    ``_SEED``. Ohne diese Aufloesung waere der Name kein konstanter Erzeuger und ein voellig
    harmloser Wegwerf-Seed stuende rot — der Riegel waere zu scharf und wuerde dadurch abgeschaltet
    statt geschaerft. Eine Zuweisung aus einer Datei (``_SEED = open(...).read()``) faellt hier
    durch, weil ``open`` kein konstanter Erzeuger ist; die Umgehung ueber eine Zwischenvariable
    bleibt also zu.
    """
    namen: set[str] = set()
    for k in getattr(baum, "body", []):
        ziele = (k.targets if isinstance(k, ast.Assign)
                 else [k.target] if isinstance(k, ast.AnnAssign) and k.value else [])
        wert = getattr(k, "value", None)
        if wert is None:
            continue
        for z in ziele:
            if isinstance(z, ast.Name) and _ist_wegwerf_seed(wert, set()):
                namen.add(z.id)
    return namen


def _ist_wegwerf_seed(knoten: ast.AST, zusaetzlich: set[str] | None = None) -> bool:
    """Ist dieses Argument ein im Quelltext AUSGESCHRIEBENER Seed?

    DIE EIGENSCHAFT, nicht der Ort (deep gate Lauf 9, L6-600-9-GRAFTSCOPE-01). ``from_private_bytes``
    allein trennt nicht: die 17 ausgelieferten Test- und Konformanzmodule bauen damit einen
    wegwerfbaren Schluessel aus einem Literal (``bytes(range(32))``, ``b"\x01" * 32``), der den
    Prozess nie verlaesst — genau die Form, die die Gate-Mechanik braucht. Ein Signierweg dagegen
    holt sein Material von aussen.

    Freigestellt wird deshalb ueber diese Eigenschaft und NIE ueber einen Verzeichnisnamen. Eine
    Freistellung nach Ordner waere derselbe Fehler wie die alte Korbgrenze: sie beschreibt, wo der
    Code heute liegt, nicht was er tut.

    BENANNTE GRENZE (Gegenlesung 09.09.2026 durch qwen3.8:27b, Frage F4 — der Befund ist richtig).
    Aus Sicht des AST sind "wegwerfbarer Testschluessel" und "harter Schluessel im Quelltext"
    IDENTISCH: ein Werkzeug, das `_SIGN = bytes([0x4b, 0x67, ...])` schreibt und damit signiert,
    wird hier freigestellt. Diese Pruefung faengt es NICHT.

    Warum sie trotzdem so bleibt: die Owner-Auflage, aus der der Riegel stammt, zielt auf einen
    schluessel-LESENDEN Weg im sdist — auf `--privkey-file` und `from_private_bytes(<von aussen>)`.
    Ein im Quelltext ausgeschriebener Schluessel liest nichts und ist zugleich kein Geheimnis: wer
    das sdist hat, hat ihn. Der Riegel schuetzt gegen die Auslieferung eines Signierwegs, nicht
    gegen einen veroeffentlichten Schluessel — das waere eine andere Pruefung mit einem anderen
    Orakel (etwa: ein konstanter Seed, der in einen `.sign(`-Aufruf fliesst, kombiniert mit einer
    Verwendung ausserhalb einer Testfunktion).

    Die Grenze steht hier, statt still zu bleiben, weil eine ungeschriebene Grenze beim naechsten
    Leser zur angenommenen Abdeckung wird.
    """
    erlaubt = _KONSTANTE_ERZEUGER | (zusaetzlich or set())
    for k in ast.walk(knoten):
        if isinstance(k, ast.Constant):
            continue
        if isinstance(k, (ast.BinOp, ast.Add, ast.Mult, ast.Load, ast.Tuple, ast.List)):
            continue
        if isinstance(k, ast.Call):
            if not (isinstance(k.func, ast.Name) and k.func.id in erlaubt):
                return False
            continue
        if isinstance(k, ast.Name):
            if k.id not in erlaubt:
                return False
            continue
        return False
    return True


def _ist_cli_flagge(baum: ast.AST, knoten: ast.Constant) -> bool:
    """Steht dieses ``--privkey``-Literal in einem ``add_argument``-Aufruf?

    Sonst ist es Testdaten oder ein Meldungstext — der Riegel selbst nennt die Flagge in seinen
    eigenen Pflanzvektoren, und ein Riegel, der daran anschlaegt, verbannt sich selbst.
    """
    for k in ast.walk(baum):
        if (isinstance(k, ast.Call) and isinstance(k.func, ast.Attribute)
                and k.func.attr == "add_argument"):
            for arg in k.args:
                if arg is knoten:
                    return True
    return False


def schluessel_lesende_stellen(quelltext: str) -> list[str]:
    """Die Codestellen, die einen privaten Schluessel LADEN — per AST, nie aus Prosa."""
    try:
        baum = ast.parse(quelltext)
    except SyntaxError:                                       # pragma: no cover
        return ["<nicht parsebar>"]
    fund: list[str] = []
    # Die Aufrufe von `from_private_bytes` mit ihrem Argument, damit der Attributzweig darunter
    # einen ausgeschriebenen Seed von einem hereingereichten Wert unterscheiden kann.
    konstanten = _konstante_modulnamen(baum)
    wegwerf_zeilen = {
        k.lineno for k in ast.walk(baum)
        if isinstance(k, ast.Call) and isinstance(k.func, ast.Attribute)
        and k.func.attr in _LADENDE_ATTRIBUTE and len(k.args) == 1
        and _ist_wegwerf_seed(k.args[0], konstanten)
    }
    for k in ast.walk(baum):
        if isinstance(k, ast.Attribute) and k.attr in _LADENDE_ATTRIBUTE:
            if k.lineno in wegwerf_zeilen:
                continue
            fund.append(f"{k.attr} (Zeile {k.lineno})")
        # eine --privkey-Flagge als echtes String-Literal im Code (argparse), nicht im Docstring
        if (isinstance(k, ast.Constant) and isinstance(k.value, str)
                and k.value.startswith("--privkey") and _ist_cli_flagge(baum, k)):
            fund.append(f"{k.value!r} (Zeile {k.lineno})")
        # Direktkonstruktion mit Schluesselmaterial: Ed25519PrivateKey(<argument>)
        if (isinstance(k, ast.Call) and isinstance(k.func, ast.Name)
                and k.func.id == _PRIVATKLASSE and k.args):
            fund.append(f"{_PRIVATKLASSE}(...) (Zeile {k.lineno})")
    return sorted(set(fund))


@pytest.fixture(scope="module")
def sdist_dateien():
    """Die ECHTE Dateiliste eines frisch gebauten sdist, plus der Inhalt seiner Skripte.

    ZWEI FALLEN, beide gemessen am 2026-09-06, beide hier vermieden.

    ERSTENS DER CACHE. setuptools schreibt beim Bauen ein ``*.egg-info/SOURCES.txt`` und LIEST es
    beim naechsten Bau wieder — eine Datei, die MANIFEST.in inzwischen ausschliesst, kommt dadurch
    trotzdem mit. Genau so gemessen: im Lane-Baum enthielt der sdist 30 Skripte einschliesslich der
    beiden ausgeschlossenen, im frischen Baum 28 ohne sie. Wer im Arbeitsbaum baut, misst also den
    Cache und nicht die Regel. Deshalb wird hier in eine KOPIE des getrackten Standes gebaut, in der
    kein ``egg-info`` liegt — dieselbe Isolation, die ``mutation_check.py`` fuer seine Mutanten
    schon zieht. Fuer den Release ist das kein Testdetail: ein Release-Bau in einem Baum mit altem
    ``egg-info`` liefert ausgeschlossene Dateien aus, ohne dass jemand etwas falsch gemacht haette.

    ZWEITENS DAS FRONTEND. ``python -m build`` ist hier nicht ueberall vorhanden, und mit
    ``--no-isolation`` scheitert es an Bauabhaengigkeiten, die in einem Pruef-venv fehlen duerfen.
    Der Bau laeuft deshalb ueber die PEP-517-Schnittstelle des Backends selbst
    (``setuptools.build_meta.build_sdist``) — dieselbe Funktion, die jedes Frontend ruft, nur ohne
    das Frontend.
    """
    if not (REPO / ".git").exists():
        pytest.skip("kein git-Checkout — der sdist-Bau braucht die getrackte Dateimenge")
    arbeit = Path(tempfile.mkdtemp(prefix="sdist_riegel_"))
    try:
        baum = arbeit / "baum"
        r = subprocess.run(["git", "-C", str(REPO), "ls-files", "-z"],
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            pytest.skip(f"git ls-files scheitert hier: {r.stderr.strip()}")
        for rel in [x for x in r.stdout.split("\0") if x]:
            quelle = REPO / rel
            if not quelle.is_file():
                continue
            ziel = baum / rel
            ziel.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(quelle, ziel)
        assert not list(baum.rglob("*.egg-info")), (
            "der Probebaum traegt ein egg-info — dann misst dieser Test den setuptools-Cache "
            "statt MANIFEST.in")
        raus = arbeit / "dist"
        raus.mkdir()
        code = ("import sys, setuptools.build_meta as bm; "
                "sys.stdout.write(bm.build_sdist(sys.argv[1]))")
        b = subprocess.run([sys.executable, "-c", code, str(raus)], cwd=str(baum),
                           capture_output=True, text=True, timeout=900)
        archive = sorted(raus.glob("*.tar.gz"))
        if b.returncode != 0 or not archive:
            pytest.skip(f"sdist-Bau hier nicht moeglich (exit {b.returncode}): "
                        f"{(b.stderr or b.stdout)[-300:]}")
        with tarfile.open(archive[-1]) as tf:
            namen = tf.getnames()
            skripte = {}
            andere = {}
            for n in namen:
                teile = n.split("/", 1)
                # DER KORB FOLGT DEN VOLLMACHTEN, NICHT EINEM ORDNER (deep gate Lauf 9,
                # L6-600-9-GRAFTSCOPE-01, P2). Vorher stand hier `startswith("scripts/")` — die
                # Owner-Auflage war fuer scripts/ geschrieben, und der Riegel uebernahm den Ordner
                # statt die Eigenschaft. MANIFEST.in bevollmaechtigt aber SECHS Verzeichnisse per
                # graft (tests, schemas, examples, conformance, formal, docs/readiness_pack); ein
                # gepflanztes Signierwerkzeug unter conformance/ wurde ausgeliefert, und der Riegel
                # blieb gruen. Gemessen liegt aus genau diesem Unterbaum bereits
                # conformance/agent_review/_generator/build_vectors.py im echten sdist.
                #
                # Geprueft wird jetzt jede ausgelieferte .py AUSSERHALB von src/ — die Bibliothek
                # selbst ist nicht gemeint, sie ist der Gegenstand und nicht das Werkzeug. Die 17
                # Test- und Konformanzmodule mit einem wegwerfbaren Seed bleiben gruen, aber ueber
                # die EIGENSCHAFT (`_ist_wegwerf_seed`), nie ueber ihren Ordner.
                if len(teile) != 2:
                    continue
                rel = teile[1]
                if rel.startswith("src/") or not (rel.endswith(".py") or rel.startswith("scripts/")):
                    continue
                f = tf.extractfile(n)
                if f is None:
                    continue
                inhalt = f.read().decode("utf-8", errors="replace")
                # ZWEI KOERBE, und der zweite ist seit dem 06.09.2026 nicht mehr leer: bis dahin
                # trug das sdist unter scripts/ ausschliesslich Python, und der Filter `.py` war
                # deckungsgleich mit "alles". Seit die ausdrueckliche Liste `demo.sh` und
                # `demo_tamper.sh` mitnimmt, ist er es nicht mehr — und ein Filter, der frueher
                # alles traf, faellt beim Aufhoeren nicht auf.
                (skripte if n.endswith(".py") else andere)[rel] = inhalt
        yield {"namen": namen, "skripte": skripte, "andere": andere}
    finally:
        shutil.rmtree(arbeit, ignore_errors=True)


class TestKeinSignierwerkzeugImSdist:
    def test_der_sdist_enthaelt_ueberhaupt_skripte(self, sdist_dateien):
        """Anti-Tautologie: waeren gar keine Skripte drin, bestuende der Riegel unten leer — und der
        sdist waere zugleich kaputt, weil die ausgelieferten Tests ihre Werkzeuge brauchen."""
        assert sdist_dateien["skripte"], "der sdist enthaelt kein einziges Skript — dann pruefen die " \
                                         "ausgelieferten Tests ihre Werkzeuge gegen nichts"

    def test_kein_ausgeliefertes_skript_liest_einen_privaten_schluessel(self, sdist_dateien):
        """DER RIEGEL. Jede Fundstelle ist eine Datei, die im Archiv liegt — nicht eine, die
        MANIFEST.in zu listen scheint."""
        treffer = {name: st for name, quelle in sdist_dateien["skripte"].items()
                   if (st := schluessel_lesende_stellen(quelle))}
        assert not treffer, (
            "im sdist liegen Skripte mit einem schluessel-lesenden Codepfad: "
            + "; ".join(f"{n} -> {', '.join(s)}" for n, s in sorted(treffer.items()))
            + ". Entweder die Datei aus der Liste in MANIFEST.in nehmen, oder den Codepfad "
              "entfernen — ein ausgeliefertes Werkzeug, das einen privaten Schluessel laden kann, "
              "liefert die Faehigkeit zur Selbstbeglaubigung mit aus, ob sie jemand ruft oder nicht")

    def test_die_beiden_benannten_skripte_sind_nicht_im_archiv(self, sdist_dateien):
        """Namentlich, damit ein kuenftiges `graft scripts` nicht unbemerkt zurueckkommt."""
        for n in ("scripts/pre_tag_receipt.py", "scripts/gen_findings_register.py"):
            assert n not in sdist_dateien["skripte"], (
                f"{n} liegt wieder im sdist — es traegt den Inline-Signierweg (Owner-Entscheid "
                "2026-09-06: der Modus bleibt im Repo als Owner-Signierweg am Mac, aber er wird "
                "nicht ausgeliefert)")


class TestDerRiegelMisstWirklich:
    """Zweiseitig: faengt der Prueferkern den Defekt, und laesst er die Prosa in Ruhe?"""

    def test_ein_gepflanzter_ladender_zugriff_wird_gefunden(self):
        gepflanzt = ("from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
                     "def sign(p):\n"
                     "    k = Ed25519PrivateKey.from_private_bytes(open(p, 'rb').read())\n"
                     "    return k.sign(b'x')\n")
        assert schluessel_lesende_stellen(gepflanzt), "ein ladender Zugriff blieb unentdeckt"

    def test_eine_gepflanzte_privkey_flagge_wird_gefunden(self):
        gepflanzt = "import argparse\np = argparse.ArgumentParser()\np.add_argument('--privkey-file')\n"
        assert schluessel_lesende_stellen(gepflanzt), "eine --privkey-Flagge blieb unentdeckt"

    def test_ein_ephemerer_testschluessel_ist_kein_fund(self):
        """``generate()`` erzeugt einen wegwerfbaren Schluessel; genau so bauen
        ``type_confusion_gate`` und ``gate_qualification_harness`` ihre Vektoren. Waere das ein Fund,
        muesste die Gate-Mechanik aus dem sdist — und mit ihr die Tests, die sie pruefen."""
        harmlos = ("from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
                   "def vektor():\n"
                   "    return Ed25519PrivateKey.generate().public_key().public_bytes_raw()\n")
        assert schluessel_lesende_stellen(harmlos) == [], "ein ephemerer Testschluessel zaehlte als Fund"

    def test_prosa_ueber_einen_entfernten_weg_ist_kein_fund(self):
        """Der Grund fuer den AST. ``sign_readiness_artifact.py`` beschreibt in seinem Docstring,
        dass es ``--privkey-file`` nicht mehr gibt. Eine Textsuche verbannte ausgerechnet die Datei,
        die den Fix traegt."""
        prosa = ('"""Ein frueherer Stand akzeptierte --privkey-file und signierte selbst. Es gibt\n'
                 'keinen Codepfad mehr, der einen privaten Schluessel liest."""\n'
                 "def emit():\n    return b''\n")
        assert schluessel_lesende_stellen(prosa) == [], "eine Docstring-Erwaehnung zaehlte als Fund"

    def test_das_echte_signierwerkzeug_ist_sauber(self):
        """Der Beleg fuer die Entscheidung, ``sign_readiness_artifact.py`` im sdist zu LASSEN: es
        traegt gemessen keinen ladenden Zugriff. Kommt je einer dazu, faellt dieser Test zuerst."""
        q = (REPO / "scripts" / "sign_readiness_artifact.py")
        if not q.is_file():
            pytest.skip("das Skript liegt hier nicht (sdist ohne Repo-Kontext)")
        assert schluessel_lesende_stellen(q.read_text(encoding="utf-8")) == []


#: Was ABSICHTLICH nicht ausgeliefert wird, je mit dem Grund. Eine Ausschlussmenge ohne Grund ist
#: eine Liste, auf die man alles schiebt, was gerade rot ist.
AUSGESCHLOSSEN = {
    # Auflage C9 / Owner-Entscheid 2026-09-06: beide tragen einen schluessel-LESENDEN Codepfad.
    "pre_tag_receipt.py": "liest Ed25519PrivateKey ueber --privkey-file (Owner-Signierweg am Mac)",
    "gen_findings_register.py": "liest denselben Weg aus Umgebung oder Datei",
    # Kein sdist-Verbraucher: der git-Hook des Checkouts und der CI-Kanal, beides gibt es dort nicht.
    "install_git_hooks.sh": "Verbraucher sind der Checkout-Hook und CI, nicht das Paket",
    # 16.09.2026: liest `.github/workflows/*.yml` und `.github/required_status_checks.json`. Beides
    # liegt hinter `prune .github` (MANIFEST.in:139) und ist im Paket NICHT vorhanden. Das Skript
    # koennte dort also nur eines tun: nichts finden und das fuer ein Ergebnis halten — genau die
    # Klasse, gegen die es gebaut ist. Draussen, damit es nicht in einer Umgebung laeuft, in der
    # seine Eingabe fehlt.
    "required_check_reachability_gate.py": "liest .github/, das die sdist prunt — im Paket ohne Eingabe",
    # 2026-09-19: asks the GitHub API for this repository's rulesets and for the check-runs of one
    # head. Neither exists where the package is installed — there is no repository, no ruleset and
    # no head. Inside the sdist the script could only fail to reach both and would have to form a
    # verdict from two absent inputs, which is precisely the failure mode it was written against.
    # Same reasoning as its sibling one line up, and the sibling is why this entry is short.
    "required_context_presence_gate.py": "fragt Rulesets und check-runs der GitHub-API — im Paket ohne Eingabe",
    # 2026-09-16: reads `docs/release_scope/<version>.md`, and MANIFEST.in ships neither `graft docs`
    # nor these files one by one. Inside the package the script would find no scope file and would
    # have to form a verdict from its absence. Its subject is moreover the BRANCH of a pull
    # request, which does not exist in an installed package at all.
    "b7_release_scope_title_gate.py": "liest docs/release_scope/, das die sdist nicht ausliefert; Gegenstand ist ein PR-Zweig",
    # 2026-09-24: renders a pull request body or a house issue from a data source under `pr_bodies/`,
    # which MANIFEST.in ships no line of, and the surfaces it writes for exist only in this project's
    # own GitHub repository. An installed package has neither the source nor a use for the output, so
    # the script could only fail to find its input. Same reasoning as `render_release.py`, which is
    # already outside for the same shape; the two are siblings and this entry is short because of it.
    "render_pr_body.py": "rendert PR- und Issue-Rumpfe aus pr_bodies/, das die sdist nicht ausliefert",
    # 2026-09-25: measures THIS repository to render docs/site/site-data.json — the version from
    # pyproject, the release date and commit from a git tag, the check count from a real verify run
    # over a conformance bundle, the test count from tests/*.py, and the release receipts under
    # audit_artifacts/. An installed package has no git tree, no conformance corpus and no audit
    # artefacts, so every field would come back not_measurable and the run would write a file that
    # says nothing. Same reasoning as its two siblings above.
    "render_site_data.py": "measures a git tree, a conformance bundle and audit_artifacts/ — none of them exist in the package",
    # Same class as the title gate, measured 2026-09-17 on pull request 215: both were undecided
    # and the contract above went red on every required context. The landing card reads
    # docs/release_scope/ and the pull-request titles on main through gh; the language guard
    # reads the added lines of a change range. Neither has an input inside an installed package.
    "b7_release_scope_landing_card.py": "reads docs/release_scope/ and pull-request titles via gh; a landing card of this repo, not a package capability",
    "neue_zeilen_sind_englisch.py": "reads the added lines of a git change range; its subject is a pull-request diff, which an installed package does not have",
    # Rekursion, gefunden 2026-09-06 von einer Review-Linse gegen den Fix, der die Ebene darueber
    # schloss: `graft` ist REKURSIV, `iterdir()` ist es nicht. Diese Datei lag unter dem Radar
    # BEIDER Fassungen der Liste.
    "git-hooks/pre-commit": "ist der Hook selbst, wird im Checkout installiert, nicht im Paket",
    # Owner-Karte OA-dc37e26295 (08.09.2026): Freigabe-Beweismittel DIESES Projekts, keine
    # Faehigkeit, die das Paket seinen Nutzern anbietet. Es misst die Budget-Achse gegen eine
    # Kalibrierung, die auf EINER Maschine aufgezeichnet wurde (Farmer, 24 Kerne, CPython 3.10.12);
    # auf einer fremden Maschine liefe es durch und meldete `ist_referenzmessung: true`, weil dort
    # keine Bauhost-Marke steht — eine Referenzmessung, die keine ist. Der Maschinenfaktor im
    # Beleg saegte das zwar an, aber ein Werkzeug, dessen Ergebnis nur mit Zusatzwissen lesbar
    # ist, gehoert nicht ins Paket. (Der erste Ausschlussgrund, den ich hier schreiben wollte —
    # "tests/ liegt nicht im sdist" — war schlicht falsch: MANIFEST.in Zeile 1-10 liefert die
    # Tests mitsamt ihren Assets aus.)
    "budget_axis_measurement.py": "Freigabe-Beweismittel dieses Repos, nicht Paket-Faehigkeit",
    # Gemessen 13.09.2026 beim Vorbereiten des Landezugs, und der Ausschlag kam von der EINGABE,
    # nicht vom Namen: der Adapter liest die eingefrorene Fixture `interop/mizan-ig/fixtures/
    # leaked-refusal`, die in einem FREMDEN Begleit-Repository liegt und in diesem Baum nirgends
    # existiert (`--fixture-dir` zeigt darauf). Ein Werkzeug, dessen einzige Eingabe es im Paket
    # nicht gibt, ist dort kein Angebot, sondern eine Sackgasse. Ausgefuehrt wird es von nichts:
    # kein Test laedt es, kein Workflow ruft es, die drei Fundstellen sind Doku-Verweise, die das
    # ERGEBNIS der Messung vom 05.09. belegen — und Herkunft darf auf einen Repo-Pfad zeigen.
    "interop/cedulon_leaked_refusal_adapter.py": "Einmal-Messwerkzeug; seine Fixture liegt in einem fremden Repo",
    # 2026-09-24: renders the release body from `release_notes/release-source.json`, and the sdist
    # ships neither that directory nor `graft docs`. Its subject is the act of publishing a release
    # OF THIS REPOSITORY — it reads the source, measures the head of a git tree and refuses when the
    # two disagree. An installed package has no release to publish and no tree to measure, so the
    # script could only fail to find its input, which is the failure mode it is built against. Same
    # reasoning as `b7_release_scope_title_gate.py` four entries up.
    #
    # THE DECISION HAD TO BE MADE HERE FIRST, and I made it the other way around: the contract
    # `tests/test_render_release.py` imported the script at module level before this entry existed,
    # so `hermetic-cleanroom` went red on a collection error. The undecided file was the cause; the
    # broken collection was only where it became visible.
    "render_release.py": "renders a release note of this repository from release_notes/, which the sdist does not ship; no input inside a package",
    # 2026-09-28: judges the milestone and the description of one pull request from the event
    # payload the runner writes; its own workflow runs it on every pull request. An installed
    # package has no pull request and no payload. Same reasoning as `b7_release_scope_title_gate.py`.
    "b7_pr_form_gate.py": "judges one pull request of this repository from the runner's event payload; no pull request inside a package",
    # 2026-09-26: asks the GitHub API for the Codex threads, the issue comments and the head of one
    # pull request, and a workflow runs it on every pull request. An installed package has no pull
    # request and no repository to ask. Same reasoning as `required_context_presence_gate.py`.
    "codex_threads_check.py": "asks the GitHub API for the Codex threads of one pull request; no pull request inside a package",
    # 2026-09-28: asks the GitHub API for the ci.yml runs and jobs of one pull request head, and
    # landung.yml runs it before the mutation layer. Same reasoning as the sibling one line up.
    "landung_waits_for_ci.py": "asks the GitHub API for the ci.yml jobs of one pull request head; no pull request inside a package",
    # 2026-10-17: checks the language of the title, the body and the commit messages of one pull
    # request, and pr-form.yml runs it on every pull request. An installed package has no pull request.
    # Same reasoning as `b7_pr_form_gate.py` above.
    "pr_language_check.py": "checks the language of one pull request's texts; no pull request inside a package",
    # 2026-10-30: the part plugin of the CI job `test` and the weights it balances the parts with,
    # measured on this repository's suite. An installed package has no CI matrix to split, and the
    # weights name files of this checkout. The contract that reads both,
    # tests/test_ci_test_parts_cover_the_suite.py, names .github/ and skips outside a checkout.
    "ci_test_part.py": "splits the suite of the CI job `test` into parts; no CI matrix inside a package",
    "ci_test_part_weights.json": "the measured weights of ci_test_part.py; they name files of this checkout",
    # 2026-11-02: the closing step of the CI job `coverage`, which checks and combines the data of the parts of
    # `coverage-part`. An installed package has no CI matrix and no coverage artifacts. Its contract,
    # tests/test_coverage_parts_cover_the_suite.py, names .github/ and skips outside a checkout.
    "ci_coverage_combine.py": "combines the coverage data of the CI parts; no CI matrix inside a package",
    # 2026-11-03: build and check the plugin release artifacts from the git objects of one commit, the plugin
    # folders among them, which `prune plugins` keeps out of the sdist. An installed package has neither a git
    # tree nor the plugins. Their contract, tests/test_plugin_release_artifacts.py, skips where they are absent.
    "plugin_release_artifacts.py": "builds the plugin release from a git tree and plugins/; neither is in the package",
    "plugin_release_run_probe.sh": "drives plugin_release_artifacts.py over a git tree; neither is in the package",
    # 2026-12-07, owner answer B on card OA-969bbef1b7: checks the files one tag run attaches to its draft
    # release against the output of that run's attestation step. None of them exists in an installed package.
    "release_page_files_match_attested.py": "checks dist/, release-assets/ and the attestation output of one tag run; none exists in an installed package",
    # 2026-12-16, the release page of the tag: both read what one tag run made on GitHub (the release, the
    # listings of a run that did not end green). An installed package has no tag run and no release.
    "release_page_matches_notes.py": "reads the release one tag run made against the house-form file of the tag; no tag run in an installed package",
    "release_orphan_notice.py": "reads the release listings of a tag run that did not end green; no tag run in an installed package",
}

#: Vom MANIFEST global ausgeschlossen (`global-exclude *.py[cod]`), also nie eine Entscheidung
#: dieser Liste — sonst muesste jeder Entwickler seinen Bytecode hier eintragen.
_NIE_EINE_ENTSCHEIDUNG = ("__pycache__/", ".pyc", ".pyo", ".pyd")


def test_jede_datei_unter_scripts_ist_in_manifest_entschieden():
    """Die Liste darf nicht altern. Jede Datei unter ``scripts/`` steht entweder in MANIFEST.in oder
    in der begruendeten Ausschlussmenge — eine neue Datei muss ENTSCHIEDEN werden, statt durch ein
    ``graft`` mitzurutschen. Genau das war der Grund, das ``graft`` zu ersetzen.

    NICHT NUR ``*.py``, und das ist die Nachbesserung vom 06.09.2026. Die erste Fassung dieses
    Riegels globte ``*.py`` — und maass damit genau die Haelfte, die ohnehin niemand vergisst. Der
    Probe-Merge der vier Lanes fuhr die Vollsuite und wurde rot; beim Nachmessen fielen FUENF
    Nicht-Python-Dateien auf, die das ersetzte ``graft scripts`` ausgeliefert hatte und die neue
    Liste nicht: ``rust_parity_registry.json`` (gelesen von ``scripts/rust_parity_gate.py:58``),
    ``mutation_shard_weights.json`` (``scripts/mutation_check.py:626``), ``demo.sh`` und
    ``demo_tamper.sh`` (gerufen vom AUSGELIEFERTEN Makefile, Ziele ``demo`` und ``demo-tamper``)
    und ``install_git_hooks.sh``. Vier davon sind jetzt drin, die fuenfte steht mit Grund draussen.

    DIE KLASSE, damit sie nicht nur hier geschlossen ist: wer ein Verzeichnis-``graft`` durch eine
    Liste ersetzt, uebernimmt die Entscheidung fuer JEDE Datei darin — nicht fuer jede Datei der
    Sprache, an die er gerade denkt. Ein Skript ohne seine Datendatei ist kein Skript, und die
    Abwesenheit faellt nicht auf, weil nichts sie meldet: der Ordner ist ja da.
    """
    manifest = REPO / "MANIFEST.in"
    if not manifest.is_file() or not (REPO / "scripts").is_dir():
        pytest.skip("kein Repo-Kontext")
    gelistet = {z.split("include scripts/", 1)[1].strip()
                for z in manifest.read_text(encoding="utf-8").splitlines()
                if z.startswith("include scripts/")}
    ausgeschlossen = set(AUSGESCHLOSSEN)
    # REKURSIV, und das ist die zweite Nachbesserung desselben Tages. Die erste ersetzte
    # `glob("*.py")` durch `iterdir()` und schloss damit die Sprach-Luecke — nicht die
    # Verzeichnis-Luecke: `graft scripts` liefert REKURSIV aus, `iterdir()` sieht nur die oberste
    # Ebene, und `scripts/git-hooks/pre-commit` lag unter dem Radar beider Fassungen. Eine Linse
    # gegen den Fix hat es gefunden. Die Klasse ist damit dieselbe wie beim ersten Mal, eine
    # Dimension versetzt: wer ein `graft` durch eine Liste ersetzt, uebernimmt die Entscheidung
    # fuer jede Datei DARUNTER, nicht fuer jede Datei DANEBEN.
    vorhanden = {str(p.relative_to(REPO / "scripts")) for p in (REPO / "scripts").rglob("*")
                 if p.is_file() and not any(t in str(p) for t in _NIE_EINE_ENTSCHEIDUNG)}
    unentschieden = sorted(vorhanden - gelistet - ausgeschlossen)
    assert not unentschieden, (
        f"neue Datei(en) unter scripts/, die MANIFEST.in nicht entscheidet: {unentschieden} — "
        "aufnehmen (include scripts/<datei>) oder mit Begruendung ausschliessen")
    verschwunden = sorted(gelistet - vorhanden)
    assert not verschwunden, (
        f"MANIFEST.in listet Skripte, die es nicht mehr gibt: {verschwunden} — eine Liste, die auf "
        "Verschwundenes zeigt, deckt nichts mehr")


class TestInlineSperre:
    """Die zweite Auflage: der Inline-Signierweg bleibt, aber nicht auf dem Bau- und Pruefhost.

    Er BLEIBT, weil er der Weg ist, auf dem der Owner an seiner eigenen Maschine unterschreibt; ihn
    zu entfernen hiesse, den Signierweg abzuschaffen statt ihn einzugrenzen. Er ist GESPERRT, wo der
    messende Agent laeuft — ein Werkzeug, das dort einen privaten Schluessel laden KANN, liefert die
    Faehigkeit zur Selbstbeglaubigung mit, unabhaengig davon, ob sie je gerufen wird.
    """

    @staticmethod
    def _modul():
        import importlib.util
        q = REPO / "scripts" / "pre_tag_receipt.py"
        if not q.is_file():
            pytest.skip("scripts/pre_tag_receipt.py liegt hier nicht (sdist ohne Repo-Kontext) — "
                        "genau das ist der Sinn des Packaging-Ausschlusses")
        spec = importlib.util.spec_from_file_location("_ptr_sperre", str(q))
        m = importlib.util.module_from_spec(spec)
        sys.modules["_ptr_sperre"] = m
        spec.loader.exec_module(m)
        return m

    def test_ohne_freigabe_verweigert_der_inline_weg(self, monkeypatch):
        m = self._modul()
        for n in m._BAUHOST_MERKMALE:
            monkeypatch.delenv(n, raising=False)
        monkeypatch.delenv(m.INLINE_FREIGABE_ENV, raising=False)
        with pytest.raises(SystemExit) as exc:
            m._inline_erlaubt_oder_stop()
        assert m.INLINE_FREIGABE_ENV in str(exc.value)
        assert "--emit-payload" in str(exc.value), "die Absage muss den Weg nennen, der funktioniert"

    def test_mit_freigabe_laeuft_er(self, monkeypatch):
        """Gegenrichtung: eine Sperre, die immer sperrt, hat den Weg abgeschafft statt eingegrenzt."""
        m = self._modul()
        for n in m._BAUHOST_MERKMALE:
            monkeypatch.delenv(n, raising=False)
        monkeypatch.setenv(m.INLINE_FREIGABE_ENV, "1")
        m._inline_erlaubt_oder_stop()          # darf NICHT werfen

    @pytest.mark.parametrize("marke", ["CI", "GITHUB_ACTIONS"])
    def test_auf_einem_bauhost_verweigert_er_auch_mit_freigabe(self, monkeypatch, marke):
        """Die Freigabe ist die Erlaubnis eines Menschen an seiner eigenen Maschine, kein Schalter
        fuer eine Pipeline — deshalb schlaegt das Bauhost-Merkmal sie."""
        m = self._modul()
        for n in m._BAUHOST_MERKMALE:
            monkeypatch.delenv(n, raising=False)
        monkeypatch.setenv(m.INLINE_FREIGABE_ENV, "1")
        monkeypatch.setenv(marke, "true")
        with pytest.raises(SystemExit) as exc:
            m._inline_erlaubt_oder_stop()
        assert "build host" in str(exc.value)

    def test_die_sperre_steht_vor_dem_schluessel_nicht_dahinter(self):
        """Eine Sperre hinter dem Lesen des Schluessels waere Zierde: der Schluessel waere dann
        schon im Speicher. Gemessen am Quelltext: der Aufruf steht VOR ``_need(... privkey-file)``
        und damit vor jedem Lesen."""
        q = (REPO / "scripts" / "pre_tag_receipt.py")
        if not q.is_file():
            pytest.skip("kein Repo-Kontext")
        quelle = q.read_text(encoding="utf-8")
        i_sperre = quelle.index("_inline_erlaubt_oder_stop()\n    _need")
        i_lesen = quelle.index("args.privkey_file.read_text")
        assert i_sperre < i_lesen, "die Sperre steht hinter dem Lesen des Schluessels"


# ---------------------------------------------------------------------------------------------
# DIE KLASSE HINTER DEM FUND VOM 06.09.2026, als Riegel statt als vier Einzelzeilen im MANIFEST.


def _geschwisterdateien_die_ein_skript_zusammensetzt(quelle: str, namen: set[str]) -> set[str]:
    """Welche Dateien unter ``scripts/`` setzt dieses Modul als PFAD zusammen?

    GEMESSEN WIRD DIE KOMPOSITION, NICHT DIE ERWAEHNUNG, und der Unterschied ist hier belegbar:
    ``scripts/audit_candidate_matrix.py:1570`` nennt ``scripts/rust_parity_registry.json`` in einem
    Meldungstext — das ist Prosa ueber eine Datei, kein Zugriff auf sie. ``rust_parity_gate.py:58``
    schreibt dagegen ``REPO / "scripts" / "rust_parity_registry.json"``, und das IST einer. Ein
    Detektor, der beides gleich behandelt, meldet Bedarf, wo keiner ist — und wer ihm zweimal
    umsonst geglaubt hat, glaubt ihm beim dritten Mal nicht mehr.

    Erkannt wird deshalb nur ein ``/``-Ausdruck (``ast.BinOp`` mit ``ast.Div``), in dessen Aesten
    eine Zeichenkette steht, die eine wirklich existierende Datei unter ``scripts/`` benennt.

    A NAME BOUND TO SUCH A STRING AT MODULE LEVEL COUNTS AS THE STRING (Z230 round 2, 2026-09-26).
    ``scripts/mutation_check.py`` reads its allowlist as ``work / ERLAUBNIS_DATEI`` with
    ``ERLAUBNIS_DATEI = "scripts/mutation_baseline_allowlist.json"``; the detector saw only literals
    and missed it, and the file went undecided in MANIFEST.in while a shipped script read it.
    """
    treffer: set[str] = set()
    try:
        baum = ast.parse(quelle)
    except SyntaxError:
        return treffer
    konstanten: dict[str, str] = {}
    for k in getattr(baum, "body", []):
        wert = getattr(k, "value", None)
        if not (isinstance(k, (ast.Assign, ast.AnnAssign)) and isinstance(wert, ast.Constant)
                and isinstance(wert.value, str)):
            continue
        for z in (k.targets if isinstance(k, ast.Assign) else [k.target]):
            if isinstance(z, ast.Name):
                konstanten[z.id] = wert.value
    for k in ast.walk(baum):
        if not isinstance(k, ast.BinOp) or not isinstance(k.op, ast.Div):
            continue
        for teil in ast.walk(k):
            if isinstance(teil, ast.Constant) and isinstance(teil.value, str):
                wert = teil.value
            elif isinstance(teil, ast.Name) and teil.id in konstanten:
                wert = konstanten[teil.id]
            else:
                continue
            name = wert.rsplit("/", 1)[-1]
            if name in namen:
                treffer.add(name)
    return treffer


def _fehlende_datendateien(gelistet: set[str], namen: set[str]) -> dict[str, set[str]]:
    """DIE PRIMAERLOGIK, herausgezogen — und der Grund dafuer ist ein Fund gegen mich selbst.

    Die erste Fassung hatte den Meta-Test danebengerechnet: er baute ``ohne = gelistet - {name}``
    und prueste ``name in gebraucht - ohne``. Da ``ohne`` den Namen per KONSTRUKTION nie enthaelt,
    ist dieser Ausdruck algebraisch identisch zu ``name in gebraucht`` — er haengt vom entfernten
    Eintrag ueberhaupt nicht ab. Eine Review-Linse hat es bewiesen, indem sie ``- ohne`` ersatzlos
    strich: der Test blieb gruen. Er pruefte den DETEKTOR am echten Baum und nie das Fangen einer
    Manifest-Entfernung; ein Fehler in der Primaerzeile (etwa ``namen`` statt ``gelistet``) waere
    ihm entgangen. Eine Tautologie im Riegel GEGEN Tautologien, und sie stand keine zwei Stunden.

    Seitdem gibt es genau EINE Stelle, die die Frage beantwortet, und beide Tests rufen sie.
    """
    fehlend: dict[str, set[str]] = {}
    for skript in sorted(gelistet):
        p = REPO / "scripts" / skript
        if p.suffix != ".py" or not p.is_file():
            continue
        gebraucht = _geschwisterdateien_die_ein_skript_zusammensetzt(
            p.read_text(encoding="utf-8", errors="replace"), namen)
        fehlt = {g for g in gebraucht if g not in gelistet and g != skript}
        if fehlt:
            fehlend[skript] = fehlt
    return fehlend


def test_ein_ausgeliefertes_skript_bekommt_seine_datendateien_mit():
    """Ein Skript ohne seine Datendatei ist kein Skript.

    DER GEMESSENE FALL: ``graft scripts`` lieferte den ganzen Ordner aus. Als die Owner-Auflage ihn
    durch eine Liste ersetzte, blieben ``rust_parity_gate.py`` und ``mutation_check.py`` drin,
    ihre Registry und ihre Gewichtsdatei aber draussen. Nichts wurde rot: der Ordner war ja da, die
    Skripte waren da, und ihre Dateien fehlen erst zur Laufzeit beim Anwender.
    """
    manifest = REPO / "MANIFEST.in"
    if not manifest.is_file() or not (REPO / "scripts").is_dir():
        pytest.skip("kein Repo-Kontext")
    gelistet = {z.split("include scripts/", 1)[1].strip()
                for z in manifest.read_text(encoding="utf-8").splitlines()
                if z.startswith("include scripts/")}
    namen = {p.name for p in (REPO / "scripts").iterdir() if p.is_file()}
    fehlend = _fehlende_datendateien(gelistet, namen)
    assert not fehlend, (
        f"ausgelieferte Skripte setzen Pfade auf Dateien zusammen, die das sdist nicht traegt: "
        f"{ {k: sorted(v) for k, v in fehlend.items()} } — aufnehmen oder den Zugriff entfernen")


def test_meta_der_detektor_unterscheidet_zusammensetzung_von_erwaehnung():
    """Beide Richtungen. Ohne die zweite Haelfte waere ein Detektor, der ALLES meldet, ebenso
    gruen — und die Aussage oben waere wertlos, weil sie dann immer Bedarf faende."""
    namen = {"registry.json"}
    zusammengesetzt = 'from pathlib import Path\nP = Path(__file__).parent / "registry.json"\n'
    erwaehnt = 'MSG = "siehe scripts/registry.json fuer den Grund"\n'
    assert _geschwisterdateien_die_ein_skript_zusammensetzt(zusammengesetzt, namen) == {"registry.json"}, \
        "eine echte Pfad-Zusammensetzung wird nicht gesehen — der Riegel ist blind"
    assert _geschwisterdateien_die_ein_skript_zusammensetzt(erwaehnt, namen) == set(), \
        "eine blosse Erwaehnung gilt als Zugriff — der Riegel meldet Bedarf, wo keiner ist"


def test_meta_a_path_through_a_module_constant_is_seen():
    """The form `scripts/mutation_check.py` reads its allowlist with (Z230 round 2): the file name
    stands in a module-level constant, and the `/` expression names the constant. Both directions:
    the composition is seen, a constant that only appears in a message is not."""
    namen = {"registry.json"}
    zusammengesetzt = ('from pathlib import Path\nDATEI = "scripts/registry.json"\n'
                       'def lies(wurzel):\n    return (wurzel / DATEI).read_text()\n')
    erwaehnt = 'DATEI = "scripts/registry.json"\nMSG = f"see {DATEI} for the reason"\n'
    assert _geschwisterdateien_die_ein_skript_zusammensetzt(zusammengesetzt, namen) == {"registry.json"}, \
        "a path composed from a module constant is not seen — the detector is blind to it"
    assert _geschwisterdateien_die_ein_skript_zusammensetzt(erwaehnt, namen) == set(), \
        "a constant named only in a message counts as an access"


def test_meta_eine_entfernte_datendatei_wird_wirklich_gefunden():
    """Pflanzen und fangen — durch die PRIMAERLOGIK hindurch, nicht daneben.

    Gepflanzt wird in der EINGABE (die Registry faellt aus der Liste), gefangen wird von
    ``_fehlende_datendateien`` selbst. Beide Richtungen stehen hier: mit der Registry meldet sie
    ihren Leser NICHT, ohne sie meldet sie ihn. Ohne die erste Haelfte waere auch eine Funktion
    gruen, die immer alles meldet; ohne die zweite eine, die nie etwas meldet.
    """
    manifest = REPO / "MANIFEST.in"
    if not manifest.is_file() or not (REPO / "scripts").is_dir():
        pytest.skip("kein Repo-Kontext")
    gelistet = {z.split("include scripts/", 1)[1].strip()
                for z in manifest.read_text(encoding="utf-8").splitlines()
                if z.startswith("include scripts/")}
    namen = {p.name for p in (REPO / "scripts").iterdir() if p.is_file()}
    assert "rust_parity_registry.json" in gelistet, (
        "die Vorbedingung dieses Meta-Tests ist weg: die Registry steht nicht mehr in der Liste")

    mit = _fehlende_datendateien(gelistet, namen)
    assert "rust_parity_gate.py" not in mit, (
        f"mit vollstaendiger Liste meldet die Primaerlogik trotzdem einen Mangel: {mit} — "
        "dann meldet sie immer etwas und der Riegel unterscheidet nichts")

    ohne = _fehlende_datendateien(gelistet - {"rust_parity_registry.json"}, namen)
    assert ohne.get("rust_parity_gate.py") == {"rust_parity_registry.json"}, (
        f"der gepflanzte Verlust wird von der Primaerlogik nicht gemeldet: {ohne} — der Riegel "
        "oben ist eine Zusicherung ohne Wirkung")


def test_kein_ausgeliefertes_nicht_python_skript_liest_einen_privaten_schluessel(sdist_dateien):
    """DIE ZWEITE SPRACHE, und sie kam mit diesem Commit ins Paket.

    Der AST-Detektor oben kann nur Python. Bis zum 06.09.2026 war das deckungsgleich mit "alles
    unter scripts/ im sdist"; seit die ausdrueckliche Liste ``demo.sh`` und ``demo_tamper.sh``
    mitnimmt, ist es das nicht mehr. Der Owner-Wortlaut sagt "kein Signierskript und kein
    schluessel-lesender Weg im sdist" und nennt keine Sprache — ein Shell-Skript, das
    ``python3 -c "...from_private_bytes..."`` ausfuehrt, waere genau der ausgeschlossene Weg,
    einmal um den Detektor herum. Eine Review-Linse hat die Luecke gefunden, bevor sie jemand
    benutzt hat.

    Fuer Shell gibt es keinen Syntaxbaum, also wird der Text gemessen — aber OHNE Kommentarzeilen,
    damit eine Notiz ueber den entfernten Weg nicht als Weg zaehlt. Dieselbe Unterscheidung wie
    oben, mit dem groebsten verfuegbaren Werkzeug.
    """
    verdacht = {}
    for name, inhalt in sorted(sdist_dateien["andere"].items()):
        zeilen = [z for z in inhalt.splitlines() if not z.strip().startswith("#")]
        text = "\n".join(zeilen)
        treffer = [m for m in (_PRIVATKLASSE, "from_private_bytes", "--privkey") if m in text]
        if treffer:
            verdacht[name] = treffer
    assert not verdacht, (
        f"ausgeliefertes Nicht-Python-Skript nennt ausserhalb von Kommentaren einen "
        f"schluessel-lesenden Weg: {verdacht}")


def test_meta_ein_gepflanztes_shell_skript_mit_schluesselweg_wird_gefunden():
    """Beide Richtungen fuer den Shell-Riegel: der Kommentar darf NICHT treffen, die Anweisung schon."""
    def verdaechtig(inhalt: str) -> list[str]:
        zeilen = [z for z in inhalt.splitlines() if not z.strip().startswith("#")]
        text = "\n".join(zeilen)
        return [m for m in (_PRIVATKLASSE, "from_private_bytes", "--privkey") if m in text]

    kommentar = "#!/bin/bash\n# frueher stand hier --privkey-file, der Weg ist weg\necho ok\n"
    anweisung = "#!/bin/bash\npython3 -c \"...Ed25519PrivateKey.from_private_bytes(b)...\"\n"
    assert verdaechtig(kommentar) == [], "eine Notiz ueber den Weg gilt als Weg — Fehlalarm"
    assert verdaechtig(anweisung), "ein echter Aufruf wird nicht gesehen — der Riegel ist blind"


def test_keine_datei_steht_in_beiden_mengen():
    """Die Ausschlussmenge wird mit der Auslieferungsliste VERGLICHEN, nicht von ihr subtrahiert.

    DIE KLASSE, gegen die dieser Riegel steht (gefunden 2026-09-08 von einer Fremdfamilien-Linse,
    Register MANIFEST-LIEFERT-AUS-WAS-DIE-AUSSCHLUSSMENGE-BEGRUENDET-DRAUSSEN-HAELT-01): zwei
    Wahrheiten ueber dieselbe Datei stehen in zwei Dateien, und die einzige Stelle, die beide
    anfasst, SUBTRAHIERT sie voneinander --
    ``unentschieden = vorhanden - gelistet - ausgeschlossen``. Eine Datei, die in BEIDEN Mengen
    steht, faellt aus der Differenz heraus und ist damit unsichtbar. Genau das passierte:
    ``scripts/budget_axis_measurement.py`` stand ab dem sechsten Einfrier-Kopf von 6.0.0
    gleichzeitig in ``MANIFEST.in`` und hier in ``AUSGESCHLOSSEN`` (Grund: Owner-Karte
    OA-dc37e26295 -- das Werkzeug meldet auf fremder Maschine ``ist_referenzmessung: true``, eine
    Referenzmessung, die keine ist). Alle fuenf CI-Testjobs blieben gruen, waehrend das sdist ein
    Werkzeug trug, das nicht hinein sollte.

    Eine Subtraktion beantwortet "ist jede Datei ENTSCHIEDEN?" und kann "ist sie WIDERSPRUCHSFREI
    entschieden?" gar nicht stellen. Beide Fragen brauchen ihren eigenen Riegel.

    EHRLICHE GRENZE: dieser Test liest ``MANIFEST.in``, er baut kein sdist. Er faengt den
    Widerspruch zwischen den zwei erklaerten Mengen -- nicht eine Datei, die ueber ein ``graft``
    oder eine andere Regel doch mitgeht, obwohl sie in ``AUSGESCHLOSSEN`` steht. Diese zweite
    Haelfte gehoert an einen Test, der das gebaute Artefakt inspiziert; sie ist hier bewusst NICHT
    behauptet.
    """
    manifest = REPO / "MANIFEST.in"
    if not manifest.is_file():
        pytest.skip("kein Repo-Kontext")
    gelistet = {z.split("include scripts/", 1)[1].strip()
                for z in manifest.read_text(encoding="utf-8").splitlines()
                if z.startswith("include scripts/")}
    beides = sorted(gelistet & set(AUSGESCHLOSSEN))
    assert not beides, (
        "diese Datei(en) stehen GLEICHZEITIG in MANIFEST.in und in der begruendeten "
        f"Ausschlussmenge: {beides} -- je Datei entweder die include-Zeile entfernen oder den "
        "Eintrag aus AUSGESCHLOSSEN nehmen, aber nicht beides behaupten. Gruende der "
        "Ausschlussmenge: "
        + "; ".join(f"{d}: {AUSGESCHLOSSEN[d]}" for d in beides))
