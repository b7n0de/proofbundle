"""Check 6 recognises a release claim by its SHAPE, not by one word.

THE FINDING, measured 2026-09-23 against `README.md` on `origin/main`: the file names the current
release in SEVEN lines and FOUR shapes, and `_CURRENT_CLAIM` matched **none** of them, because none
carries the word `current` or `latest`:

    **[vX.Y.Z](…/releases/tag/vX.Y.Z) · Beta · …**
    python -m pip install proofbundle==X.Y.Z
    https://raw.githubusercontent.com/b7n0de/proofbundle/vX.Y.Z/examples/example_bundle.json

Check 6 exists precisely so that "the place nobody declared" does not go stale unobserved. It was
watching one sentence shape while the most consequential statements on the front page used three
others.

CATCH PROOF, run end to end rather than asserted: the source version AND the tracked prose
(`RELEASE.md`, `PROGRESS.md`) raised to the next release, a CHANGELOG section added, and the
**README left untouched**.

    OLD gate (origin/main)   rc=0  GREEN  — "OK — source version <new>"
    NEW gate                 rc=1  RED    — names README.md:27

The old gate reported green while the README offered the previous release for installation eight
times.

THE COUNTER-DIRECTION WEIGHS MORE HERE THAN THE FINDING. The module docstring says explicitly that
historical statements must NOT be touched: "since X.Y.Z" and "as of X.Y.Z" record WHEN something
became true, and a gate that demands they be raised turns a fact into a lie. A pattern that catches
too much is more expensive here than one that catches too little.

Run: python3 -m pytest tests/test_versionstor_sieht_nicht_nur_eine_satzform.py -q
"""
from __future__ import annotations

import importlib.util
import pathlib
import re
import subprocess
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
TOR = REPO / "scripts" / "check_version_and_changelog.py"


def _gate():
    s = importlib.util.spec_from_file_location("_u5_gate", TOR)
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


AKTUELL = "6.1.0"      # the source version on origin/main, which the cases below judge against


def _trifft(text: str, version: str = AKTUELL, datei: str = "DOKU.md") -> str | None:
    """The NAME of the shape the CHECKER reports, or None.

    IT GOES THROUGH THE REAL FUNCTION, and that is a CORRECTION this file's own catch proof forced.
    The first version of this helper walked `_CLAIM_SHAPES` and applied the rule "only the current
    number counts" ITSELF, a second implementation of the same logic. Measured: two of four planted
    defects stayed NOT CAUGHT, because they changed the production path while this helper kept using
    its own copy. A test that reimplements the rule tests itself.

    Now a throwaway repository with ONE file is built and `check_undeclared_places` is called on it,
    the same way the gate goes.
    """
    import tempfile
    with tempfile.TemporaryDirectory(prefix="u5_trifft_") as tmp:
        repo = pathlib.Path(tmp)
        (repo / "pyproject.toml").write_text(f'[project]\nversion = "{version}"\n', encoding="utf-8")
        (repo / datei).parent.mkdir(parents=True, exist_ok=True)
        (repo / datei).write_text(text + "\n", encoding="utf-8")
        g = _gate()
        g._tracked_files = lambda _repo: [datei]
        funde = g.check_undeclared_places(repo)
    if not funde:
        return None
    for form, _, _, _ in _gate()._CLAIM_SHAPES:
        if f"as a {form} " in funde[0]:
            return form
    return "UNBEKANNTE_FORM"


# ── THE FOUR SHAPES that claim a current release ─────────────────────────────────────────────

@pytest.mark.parametrize("text,erwartete_form", [
    ("python -m pip install proofbundle==6.1.0", "project pin"),
    ("python -m pip install 'proofbundle[eval]==6.1.0'", "project pin"),
    ("[v6.1.0](https://github.com/b7n0de/proofbundle/releases/tag/v6.1.0)", "release tag link"),
    ("https://raw.githubusercontent.com/b7n0de/proofbundle/v6.1.0/examples/x.json",
     "version-pinned URL"),
    ("current release: 6.1.0", "current/latest phrase"),
    ("latest version 6.1.0", "current/latest phrase"),
])
def test_jede_form_einer_release_behauptung_wird_erkannt(text, erwartete_form):
    assert _trifft(text) == erwartete_form


# ── THE COUNTER-DIRECTION: history stays history ─────────────────────────────────────────────

@pytest.mark.parametrize("text", [
    "since v6.1.0 the anchor has been stable",
    "as of 6.1.0 this holds",
    "Behaviour changed in 6.1.0 and has not moved since.",
    "see docs/release_scope/6.1.0.md for what belongs to that release",
    "## [6.1.0] - 2026-09-20",
    "audit_artifacts/610/pre_tag_receipt_v6.1.0.json",
    # Found by cross-reading lens 1, by execution: the first version reported all three.
    "pip uninstall proofbundle==6.0.0",
    # AND the case the word boundary turns on: an instruction to REMOVE the CURRENT release.
    # Without `\\binstall` the pattern matches the tail of "uninstall", and the number comparison
    # does not save it here, because the number IS the current one. This file's own catch proof
    # forced it: with the older number the planted defect "word boundary removed" stayed
    # NOT CAUGHT.
    "pip uninstall proofbundle==6.1.0",
    "[v5.0.0 release notes](https://github.com/b7n0de/proofbundle/releases/tag/v5.0.0)",
    "https://raw.githubusercontent.com/b7n0de/proofbundle/v5.0.0/examples/x.json",
])
def test_historische_und_benennende_formen_werden_NICHT_gefangen(text):
    """A gate that demands a historical statement be raised turns a fact into a lie. That rule is
    in the module docstring, word for word."""
    assert _trifft(text) is None, f"wrongly caught as {_trifft(text)!r}: {text!r}"


def test_eine_release_scope_datei_ist_keine_behauptung_aber_ein_tag_link_schon():
    """These two sit close together and have to be judged differently."""
    assert _trifft("docs/release_scope/6.1.0.md") is None
    assert _trifft("https://github.com/b7n0de/proofbundle/releases/tag/v6.1.0") == "release tag link"


# ── THE PRICE, because a flooding sweep gets switched off ─────────────────────────────────────

def test_der_sweep_flutet_nicht():
    """MEASURED BEFORE BUILDING: across every tracked file outside the excluded prefixes the three
    new shapes match FOUR times, all of them in README.md. A reporter that throws dozens of places
    on its first run gets switched off before it shows the first real case.

    THE PRECONDITION COMES FIRST, and it is a CORRECTION (cross-reading lens 2, 2026-09-23):
    without it this case derived its comparison set live from `_CLAIM_SHAPES` and was VACUOUSLY
    TRUE the moment the repair is removed entirely, because an empty set satisfies the statement
    trivially. It then guarded "the repair is there and does not flood" no longer, only "whatever
    is left does not flood". Measured by the counter-probe: with the repair removed it stayed
    green.
    """
    rc = subprocess.run(["git", "-C", str(REPO), "ls-files"], capture_output=True, text=True)
    if rc.returncode != 0:
        pytest.skip("no readable git index")
    g = _gate()
    neue = [(f, m) for f, m, _n, _ in g._CLAIM_SHAPES if f != "current/latest phrase"]
    assert len(neue) >= 3, (
        f"the repair is not here: only {len(neue)} additional shapes. Without this line the rest "
        f"of this case would be vacuously true")
    dateien = set()
    # THE DECLARED PLACES OF THE SOURCE VERSION ARE NO FLOOD (2026-12-12): its notes and its page in the house form carry
    # their own version by construction and are kept current by Check 4. Only the DECLARED matches leave the count; any
    # other match in the same file still counts (Codex riegel_r3, P2: the first form skipped the whole file).
    erklaert: dict = {}
    for rel_e, muster_e, _b in g._versionsgebundene_stellen(REPO, g._source_version(REPO)[0]):
        erklaert.setdefault(rel_e, []).append(muster_e)
    for rel in rc.stdout.splitlines():
        if rel.startswith(g._SWEEP_EXCLUDE_PREFIXES) or rel == str(TOR.relative_to(REPO)):
            continue
        try:
            t = (REPO / rel).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for muster_e in erklaert.get(rel, []):
            t = muster_e.sub("", t)
        if any(m.search(t) for _, m in neue):
            dateien.add(rel)
    assert len(dateien) <= 3, f"the sweep matches {len(dateien)} files: {sorted(dateien)}"


def test_das_tor_zitiert_sich_nicht_selbst_in_die_falle():
    """On its first run the new rule reported TWO findings: README.md and the checker file itself,
    whose comment quoted the README including a real version number. A sweep cannot tell a claim
    from a quotation of one; the module docstring therefore says an illustration must not spell out
    the file's own release. No exception path for this file: it keeps the rule instead of being
    exempted from it."""
    g = _gate()
    assert len([f for f, _, _n, _ in g._CLAIM_SHAPES]) >= 4, (
        "without the complete list of shapes this case would be vacuously true")
    quelle = TOR.read_text(encoding="utf-8")
    version, _ = g._source_version(REPO)
    assert version, "without a source version this case says nothing"
    # The checker file must not carry its OWN current release in a claim shape.
    for form, muster, _n, _ in g._CLAIM_SHAPES:
        for treffer in muster.findall(quelle):
            assert treffer != version, (
                f"{TOR.name} carries its own release {version} as a {form} — exactly the place "
                f"the sweep is right to report")


def test_ein_ausnahmepfad_fuer_die_prueferdatei_existiert_nicht(tmp_path, monkeypatch):
    """A checker that exempts itself stops checking the file most likely to quote claims.

    BOUND TO THE EFFECT, NOT TO THE SPELLING — and that is a CORRECTION (cross-reading lens 2,
    2026-09-23, with an executed counter-proof). The first version searched the source text for
    `rel ==` plus the file name. The lens built a REAL, working self-exemption, through a
    `Path(__file__).resolve()` comparison instead of a literal, and this case stayed **green**
    while a planted claim in the checker file demonstrably disappeared. Binding to the textual form
    tests how somebody writes, not what the code does.

    Now it is MEASURED: a claim at exactly the path of the checker file must be reported. How an
    exemption would be written is thereby irrelevant.

    THE COPY IS CHECKED, NOT THE ORIGINAL — and that too is a correction, found by this file's own
    catch proof. The second version of this case put the claim into a throwaway file and let the
    ORIGINAL MODULE run over it. An exemption through `Path(__file__)` then compares against the
    original's path and never fires: the planted defect "checker file exempts itself" stayed
    **NOT CAUGHT**. Only when the planted module runs ITSELF does its exemption show.
    """
    rel = "scripts/check_version_and_changelog.py"
    ziel = tmp_path / rel
    ziel.parent.mkdir(parents=True, exist_ok=True)
    quelle = TOR.read_text(encoding="utf-8")
    # The claim sits IN the checker, and the checker that has to find it is this copy.
    ziel.write_text(quelle + "\n# planted claim:\n"
                             "# python -m pip install proofbundle==9.9.9\n", encoding="utf-8")
    s = importlib.util.spec_from_file_location("_u5_gate_kopie", ziel)
    g = importlib.util.module_from_spec(s)
    s.loader.exec_module(g)
    monkeypatch.setattr(g, "_tracked_files", lambda _repo: [rel])
    funde = g.check_undeclared_places(tmp_path)
    assert funde, ("the checker file was NOT swept — it exempts itself, whichever spelling is "
                   "used")
    # What is checked is THAT the file gets swept, not WHICH of its lines reports first: the sweep
    # stops after the first finding per file, and which line that is depends on the content.
    # A self-exemption would have left `funde` EMPTY, and that is the property.
    assert rel in funde[0], funde


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))


# ── A DECLARATION COVERS ONE PATTERN, NOT ONE FILE ───────────────────────────────────────────

def test_eine_anmeldung_legt_die_geschwisterbelege_nicht_stumm(tmp_path, monkeypatch):
    """THE HEAVIEST FINDING of the cross-reading, and it hit the remedy rather than the repair.

    `check_undeclared_places` compared `rel in declared`, file-wide. Declaring a file for ONE
    pattern (exactly the option A my own owner card offers) took it out of the sweep ENTIRELY.
    Measured against README.md: after declaring the tag link the sweep reported NOTHING any more,
    although three further places of the same class stand in it unchanged.

    That is worse than the starting state: undetected before, permanently silenced by a declaration
    afterwards, and the sweep reported quiet.
    """
    g = _gate()
    rel = "DOKU.md"
    (tmp_path / rel).write_text(
        "[v6.1.0](https://github.com/b7n0de/proofbundle/releases/tag/v6.1.0)\n"
        "python -m pip install proofbundle==6.1.0\n", encoding="utf-8")
    monkeypatch.setattr(g, "_tracked_files", lambda _repo: [rel])

    ohne = g.check_undeclared_places(tmp_path)
    assert ohne and "DOKU.md:1" in ohne[0], ohne

    # Declare the first line — the second MUST stay visible.
    monkeypatch.setattr(g, "_TRACKED_PLACES",
                        [(rel, re.compile(r"\[v" + g._SEMVER + r"\]\([^)]*/releases/tag/v" + g._SEMVER + r"\)"),
                          "the tag link")])
    mit = g.check_undeclared_places(tmp_path)
    assert mit, ("the declaration silenced the whole file — the second claim is unobserved")
    assert "DOKU.md:2" in mit[0] and "project pin" in mit[0], mit


def test_eine_veraltete_WORTbehauptung_bleibt_ein_fund():
    """The distinction lens 1 forced: a WORD claims currency on its own, whatever number stands
    beside it, so a stale word claim very much IS a finding. Only the SHAPE needs the current
    number in order to be a claim."""
    assert _trifft("current release: 5.0.0") == "current/latest phrase"
    assert _trifft("latest version 5.0.0") == "current/latest phrase"


# ── README.md IS A DECLARED PLACE (owner decision, 2026-09-23) ───────────────────────────────
#
# Check 6 found the four release claims in README.md and asked for a decision: declare, reword, or
# name an exception. The owner chose to declare them. From here on Check 4 holds them at the source
# version, and the cases below bind what that has to mean: a README left behind at a bump is red,
# a headline raised halfway is red, a reworded headline is a vanished anchor, and a number that
# belongs to another package or to an older release is not demanded to move.

NEU = "6.2.0"      # a next release, for trees that are raised on purpose


def _readme(kopf_text: str, kopf_url: str, pin: str, url: str) -> str:
    return (f"## Current release\n\n"
            f"**[v{kopf_text}](https://github.com/b7n0de/proofbundle/releases/tag/v{kopf_url})"
            f" · Beta**\n\n"
            f"python -m pip install proofbundle=={pin}\n"
            f"python -m pip install 'proofbundle[eval]=={pin}'\n"
            f"https://raw.githubusercontent.com/b7n0de/proofbundle/v{url}/examples/x.json\n")


def _readme_funde(tmp_path, readme: str, version: str = NEU) -> list[str]:
    """Check 4 over a tree whose other declared places already name `version`."""
    (tmp_path / "docs" / "readiness_pack").mkdir(parents=True, exist_ok=True)
    (tmp_path / "RELEASE.md").write_text(f"(current: {version})\n", encoding="utf-8")
    (tmp_path / "docs" / "readiness_pack" / "PROGRESS.md").write_text(
        f"(current release: {version})\n", encoding="utf-8")
    (tmp_path / "README.md").write_text(readme, encoding="utf-8")
    return [f for f in _gate().check_tracked_places(tmp_path, version) if f.startswith("README.md")]


def _readme_orte():
    return [(i, rel, beschreibung) for i, (rel, _m, beschreibung)
            in enumerate(_gate()._TRACKED_PLACES) if rel == "README.md"]


def test_the_readme_is_declared_in_its_four_forms():
    """Without this line every case below could pass against a list that no longer names README."""
    assert len(_readme_orte()) == 4, _readme_orte()


@pytest.mark.parametrize("nr", range(len(_gate()._TRACKED_PLACES)),
                         ids=[f"{rel}::{b[:40]}" for rel, _m, b in _gate()._TRACKED_PLACES])
def test_every_declared_place_names_the_source_in_the_real_tree(nr):
    """ONE CASE PER PLACE, with its file in the id. `test_das_echte_repo_besteht_das_echte_tor`
    says THAT something is off; this says WHERE, and it covers every declared place, not a list
    typed next to the declaration."""
    g = _gate()
    rel, muster, beschreibung = g._TRACKED_PLACES[nr]
    version, _ = g._source_version(REPO)
    werte = [v for hit in muster.findall((REPO / rel).read_text(encoding="utf-8"))
             for v in (hit if isinstance(hit, tuple) else (hit,))]
    assert werte, f"{rel}: {beschreibung} is not in the real file any more"
    assert set(werte) == {version}, f"{rel}: {beschreibung} states {sorted(set(werte))}, source {version}"


def test_a_readme_left_behind_at_a_bump_is_red_in_check_4(tmp_path):
    """THE CATCH PROOF of the decision: the source and the other places are raised, README is not.
    Every one of the three forms is named, not just the first."""
    funde = _readme_funde(tmp_path, _readme(AKTUELL, AKTUELL, AKTUELL, AKTUELL))
    assert len(funde) == len(_readme_orte()), funde
    for _i, _rel, beschreibung in _readme_orte():
        assert any(beschreibung in f and AKTUELL in f for f in funde), (beschreibung, funde)


def test_CONTROL_a_raised_readme_is_green(tmp_path):
    assert _readme_funde(tmp_path, _readme(NEU, NEU, NEU, NEU)) == []


def test_a_headline_raised_halfway_is_red(tmp_path):
    """New tag URL, old link text: the front page names one release and links to another. An
    anchor bound to the URL alone reads that headline as current."""
    funde = _readme_funde(tmp_path, _readme(AKTUELL, NEU, NEU, NEU))
    assert len(funde) == 1 and "release headline" in funde[0] and AKTUELL in funde[0], funde


def test_a_reworded_headline_is_a_vanished_anchor_not_a_pass(tmp_path):
    readme = _readme(NEU, NEU, NEU, NEU).replace(f"**[v{NEU}]", f"**[Release {NEU}]")
    funde = _readme_funde(tmp_path, readme)
    assert len(funde) == 1 and "was not found" in funde[0] and "release headline" in funde[0], funde


def test_a_reworded_headline_is_not_rescued_by_another_link_to_the_same_release(tmp_path):
    """The headline anchor is bound to the start of its line, and this is the case that needs it.
    Reword the headline and keep a current tag link elsewhere, as a list item: unbound, the anchor
    would find that link, call the headline present, and the vanished headline would pass."""
    readme = _readme(NEU, NEU, NEU, NEU).replace(f"**[v{NEU}]", f"**[Release {NEU}]")
    readme += f"- [v{NEU}](https://github.com/b7n0de/proofbundle/releases/tag/v{NEU})\n"
    funde = _readme_funde(tmp_path, readme)
    assert len(funde) == 1 and "was not found" in funde[0] and "release headline" in funde[0], funde


def test_the_readme_anchors_name_this_project_not_a_shape(tmp_path):
    """Check 4 demands the source version of EVERY match in the file, so a reference that is not
    this project's never matches: another package's pin, another repository's URL, a document named
    after a release, and a sentence that names a release without pinning it."""
    koeder = ("python -m pip install cbor2==5.9.0\n"
              "pip install notproofbundle==5.0.0\n"
              "https://raw.githubusercontent.com/other/project/v5.0.0/x.json\n"
              "See docs/release_scope/6.0.0.md for what belonged to that release.\n"
              "Since v6.0.0 the anchor has been stable.\n")
    g = _gate()
    # PRECONDITION: the first three carry a version in a pin or URL form, so an anchor blind to the
    # project would match them and this case can fail. Measured with a project-free pattern here,
    # because since 2026-09-25 the Check 6 shapes name this project too.
    blind = re.compile(r"(?:==\s*v?|/v)" + g._SEMVER)
    for zeile in koeder.splitlines()[:3]:
        treffer = blind.search(zeile)
        assert treffer and treffer.group(1) != NEU, f"not a decoy: {zeile!r}"
    assert _readme_funde(tmp_path, _readme(NEU, NEU, NEU, NEU) + koeder) == []


# ── THE WORKFLOW THAT RUNS THE GATE DOES NOT SKIP WHAT THE GATE READS (owner decision B) ──────
#
# `release-integrity.yml` is the only runner of this gate. It ignored '**/*.md' and 'docs/**', so a
# change that touched nothing but prose never ran the check that guards prose. The class is a path
# filter that excludes the files its own check reads; the case binds that property, not the list.

#: Characters GitHub gives a meaning this converter does not model: there `?` and `+` quantify the
#: character before them, `[...]` is a class, and a leading `!` negates. A converter that read `?`
#: shell-style would agree with GitHub on today's list and disagree on the next, silently, so a
#: pattern using one of them is refused and the property counts as NOT measured.
_NICHT_MODELLIERT = frozenset("?+[]!")


def _glob_regex(glob: str) -> "re.Pattern[str]":
    """GitHub path-filter globs: `**/` spans zero or more directories, `*` stays inside one."""
    fremd = sorted(set(glob) & _NICHT_MODELLIERT)
    if fremd:
        raise ValueError(f"{glob!r} uses {fremd}, which this converter does not model; the path "
                         f"filter is NOT measured")
    teile, i = [], 0
    while i < len(glob):
        if glob.startswith("**/", i):
            teile.append("(?:.*/)?")
            i += 3
        elif glob.startswith("**", i):
            teile.append(".*")
            i += 2
        elif glob[i] == "*":
            teile.append("[^/]*")
            i += 1
        else:
            teile.append(re.escape(glob[i]))
            i += 1
    return re.compile("".join(teile) + r"\Z")


def _gelesene_dateien() -> list[str]:
    """EVERY file the gate opens, not the ones it names. A review lens refuted the first version
    on 2026-09-25 by execution: it listed seven files, while Check 6 opens every tracked file
    outside its excluded prefixes, so a filter skipping `CONTRIBUTING.md` passed this case."""
    g = _gate()
    verfolgt = g._tracked_files(REPO)
    if not verfolgt:
        pytest.skip("no readable git index: the files Check 6 sweeps are NOT measured")
    benannt = {"pyproject.toml", "src/proofbundle/__init__.py", "CITATION.cff", "CHANGELOG.md",
               *(rel for rel, _m, _b in g._TRACKED_PLACES)}
    return sorted(benannt | {rel for rel in verfolgt if not rel.startswith(g._SWEEP_EXCLUDE_PREFIXES)})


def _uebersprungen(ignore: list[str]) -> list[str]:
    muster = [(glob, _glob_regex(glob)) for glob in ignore]
    return [f"{rel} by {glob!r}" for rel in _gelesene_dateien() for glob, m in muster if m.match(rel)]


def _workflow_befunde(d: dict) -> list[str]:
    """What keeps the workflow from running the gate on a change to a file the gate reads."""
    on = (d.get(True) or d.get("on") or {}) if isinstance(d, dict) else {}
    # `on: push` and `on: [push, pull_request]` are valid forms without filters (a third lens,
    # 2026-09-25: reading only the mapping form reported both triggers missing).
    if isinstance(on, str):
        on = {on: None}
    elif isinstance(on, list):
        on = {trig: None for trig in on}
    befunde: list[str] = []
    listen = {}
    for trig in ("push", "pull_request"):
        if not isinstance(on, dict) or trig not in on:
            befunde.append(f"{trig}: the trigger is missing, so the gate does not run there at all")
            continue
        block = on.get(trig) or {}
        if "paths" in block:
            befunde.append(f"{trig}: the inclusion filter `paths` {block['paths']} runs the workflow "
                           f"only for the files it lists, and the gate reads every tracked file")
        listen[trig] = block.get("paths-ignore", [])
        zweige = block.get("branches")
        if zweige is not None and "main" not in ([zweige] if isinstance(zweige, str) else zweige):
            befunde.append(f"{trig}: `branches` {zweige} leaves out main")
        if "main" in (block.get("branches-ignore") or []):
            befunde.append(f"{trig}: `branches-ignore` names main")
        if trig == "pull_request" and "types" in block and "synchronize" not in (block["types"] or []):
            befunde.append(f"{trig}: `types` {block['types']} does not run on a new push to a pull request")
        # A string is not a list of patterns. Iterated, it yields one pattern per character and
        # skips nothing, so the case passed while GitHub rejects the workflow (third lens).
        if not (isinstance(listen[trig], list) and all(isinstance(g, str) for g in listen[trig])):
            befunde.append(f"{trig}: `paths-ignore` is {listen[trig]!r}, not a list of patterns; "
                           f"GitHub's schema requires one, and the filter is NOT measured")
            continue
        befunde += [f"{trig}: skips {x}" for x in _uebersprungen(listen[trig])]
    if len(listen) == 2 and listen["push"] != listen["pull_request"]:
        befunde.append(f"the two triggers filter differently, so a pull request and the push to main "
                       f"answer different questions: {listen}")
    return befunde


def test_the_workflow_does_not_skip_a_file_the_gate_reads():
    yaml = pytest.importorskip("yaml", reason="PyYAML missing: the path filter is NOT measured")
    d = yaml.safe_load((REPO / ".github" / "workflows" / "release-integrity.yml")
                       .read_text(encoding="utf-8"))
    befunde = _workflow_befunde(d)
    assert not befunde, "\n".join(befunde)


_ALT = ["**/*.md", "docs/**", "audit_artifacts/**", "receipts/**", ".mailmap"]


@pytest.mark.parametrize("on,erwartet", [
    # the filter this workflow carried before 2026-09-23
    ({"push": {"paths-ignore": _ALT}, "pull_request": {"paths-ignore": _ALT}},
     "skips README.md by '**/*.md'"),
    ({"push": {"paths-ignore": _ALT}, "pull_request": {"paths-ignore": _ALT}},
     "skips docs/readiness_pack/PROGRESS.md by 'docs/**'"),
    # the two refutations of the review lens, 2026-09-25
    ({"push": {"paths-ignore": ["CONTRIBUTING.md"]}, "pull_request": {"paths-ignore": ["CONTRIBUTING.md"]}},
     "skips CONTRIBUTING.md by 'CONTRIBUTING.md'"),
    ({"push": {"paths": ["src/**"]}, "pull_request": {"paths": ["src/**"]}}, "inclusion filter"),
    ({"push": {"branches": ["main"]}}, "pull_request: the trigger is missing"),
    ({"push": {"paths-ignore": []}, "pull_request": {"paths-ignore": ["receipts/**"]}},
     "filter differently"),
    # the third lens, 2026-09-25
    ({"push": {"paths-ignore": "README.md"}, "pull_request": {"paths-ignore": "README.md"}},
     "not a list of patterns"),
    ("push", "pull_request: the trigger is missing"),
    # the fourth lens, 2026-09-25
    ({"push": {"branches-ignore": ["main"]}, "pull_request": {}}, "branches-ignore"),
    ({"push": {"branches": ["release/**"]}, "pull_request": {}}, "leaves out main"),
    ({"push": {}, "pull_request": {"types": ["closed"]}}, "does not run on a new push"),
])
def test_CONTROL_each_way_of_skipping_the_gate_is_caught(on, erwartet):
    """THE COUNTER-DIRECTION. Without it the case above would also pass with a checker that finds
    nothing. Each row is a workflow that skips the gate on a change it should have seen."""
    befunde = _workflow_befunde({True: on})
    assert any(erwartet in b for b in befunde), befunde


def test_CONTROL_the_glob_converter_matches_github_and_refuses_the_rest():
    assert _glob_regex("**/*.md").match("README.md"), "`**/` must also span zero directories"
    assert _glob_regex("**/*.md").match("docs/a/b.md")
    assert not _glob_regex("docs/**").match("src/docs.py")
    assert not _glob_regex("*.md").match("docs/x.md"), "a single star crossed a directory"
    for fremd in ("docs/?.md", "**/*.m+d", "docs/[ab].md", "!docs/**"):
        with pytest.raises(ValueError, match="NOT measured"):
            _glob_regex(fremd)


def test_CONTROL_the_short_trigger_forms_carry_no_filter_and_no_finding():
    """`on: [push, pull_request]` runs on every change; it must not read as two missing triggers."""
    assert _workflow_befunde({True: ["push", "pull_request"]}) == []
    assert _workflow_befunde({"on": ["push", "pull_request"]}) == []


@pytest.mark.parametrize("zeile", [
    # instruction forms three review lenses used on 2026-09-25 to pass a stale pin through
    "- pip install proofbundle=={v}",
    "* pip install proofbundle=={v}",
    "> pip install proofbundle=={v}",
    "1. pip install proofbundle=={v}",
    "$ pip install proofbundle=={v}",
    "- `pip install proofbundle=={v}`",
    "pip3 install proofbundle=={v}",
    "python3 -m pip install proofbundle=={v}",
    "uv pip install proofbundle=={v}",
    "sudo pip install proofbundle=={v}",
    "pip install -U proofbundle=={v}",
    "python -m pip install --upgrade proofbundle=={v}",
    "pipx install proofbundle=={v}",
    "poetry add proofbundle=={v}",
    "py -m pip install proofbundle=={v}",
    "| pip install proofbundle=={v} |",
    "curl -fsSLo x.json https://raw.githubusercontent.com/b7n0de/proofbundle/v{v}/examples/x.json",
    # history written as a pin: red by design, the remedy is to reword, never to raise
    "If you are upgrading, note that `python -m pip install proofbundle=={v}` was the old command.",
    "The old example lived at https://raw.githubusercontent.com/b7n0de/proofbundle/v{v}/examples/x.json",
    "[v{v} release notes](https://github.com/b7n0de/proofbundle/releases/tag/v{v})",
    "Previous release: [v{v}](https://github.com/b7n0de/proofbundle/releases/tag/v{v})",
])
def test_an_older_pin_of_this_project_is_red_wherever_it_stands(tmp_path, zeile):
    """README pins no release of this project but the current one. Next to a raised canonical
    README, each line below carries the previous release as a pin and must be named by Check 4."""
    funde = _readme_funde(tmp_path, _readme(NEU, NEU, NEU, NEU) + zeile.format(v=AKTUELL) + "\n")
    assert funde and all(AKTUELL in f for f in funde), (zeile, funde)


# ── CODEX ON PR 266, ROUND ONE (2026-09-25): three shapes of Check 6, each measured ──────────────

@pytest.mark.parametrize("text", [
    "pip install otherpackage==6.1.0",
    "[v6.1.0](https://github.com/other/project/releases/tag/v6.1.0)",
    "https://raw.githubusercontent.com/other/project/v6.1.0/examples/x.json",
])
def test_a_claim_about_another_project_is_not_a_claim_about_this_one(text):
    """The number equals this release by coincidence; the shape names another package or repo."""
    assert _trifft(text) is None, _trifft(text)


@pytest.mark.parametrize("text", [
    "pip install --upgrade proofbundle==6.1.0",
    "pip install -U proofbundle==6.1.0",
    "pip install cbor2 proofbundle==6.1.0",
    "sudo -H pip install --no-cache-dir 'proofbundle[eval]==6.1.0'",
])
def test_options_or_packages_before_the_pin_do_not_hide_it(text):
    assert _trifft(text) == "project pin", _trifft(text)


def test_an_older_pin_before_a_current_one_on_the_same_line_does_not_hide_it():
    """Every match of a line counts; the first one being history says nothing about the second."""
    zeile = "upgrade from pip install proofbundle==6.0.0 with pip install proofbundle==6.1.0"
    assert _trifft(zeile) == "project pin"


def test_a_declaration_covers_its_text_not_the_rest_of_its_line(tmp_path, monkeypatch):
    """Codex measured: a README line with a stale word claim beside a valid declared pin reported
    nothing, because the declaration skipped the whole line."""
    g = _gate()
    (tmp_path / "README.md").write_text(
        "current release: 5.0.0 — python -m pip install proofbundle==6.1.0\n", encoding="utf-8")
    monkeypatch.setattr(g, "_tracked_files", lambda _repo: ["README.md"])
    funde = g.check_undeclared_places(tmp_path, "6.1.0")
    assert funde and "README.md:1" in funde[0] and "current/latest phrase" in funde[0], funde


def test_CONTROL_a_declared_line_alone_stays_quiet(tmp_path, monkeypatch):
    g = _gate()
    (tmp_path / "README.md").write_text("python -m pip install proofbundle==6.1.0\n", encoding="utf-8")
    monkeypatch.setattr(g, "_tracked_files", lambda _repo: ["README.md"])
    assert g.check_undeclared_places(tmp_path, "6.1.0") == []



# ── CODEX ON PR 266, ROUND TWO (2026-09-25): case and the trailing slash ─────────────────────────

@pytest.mark.parametrize("zeile", [
    "python -m pip install ProofBundle=={v}",
    "pip install PROOFBUNDLE[eval]=={v}",
    "https://GitHub.com/B7N0DE/proofbundle/releases/tag/v{v}",
    "https://github.com/b7n0de/proofbundle/tree/v{v}",
    "see https://github.com/b7n0de/proofbundle/tree/v{v}.",
])
def test_case_and_a_missing_trailing_slash_do_not_hide_an_older_pin(tmp_path, zeile):
    funde = _readme_funde(tmp_path, _readme(NEU, NEU, NEU, NEU) + zeile.format(v=AKTUELL) + "\n")
    assert funde and all(AKTUELL in f for f in funde), (zeile, funde)


def test_a_tag_root_url_is_a_version_pinned_url_in_check_6():
    assert _trifft("https://github.com/b7n0de/proofbundle/tree/v6.1.0") == "version-pinned URL"


# ── CODEX ON PR 266, ROUND THREE (2026-09-25): the host and the path are read, not listed ────────

@pytest.mark.parametrize("zeile", [
    # the three measured findings
    "pip install 'proofbundle[eval, docs]=={v}'",
    "https://github.com/b7n0de/proofbundle/releases/download/v{v}/proofbundle-{v}-py3-none-any.whl",
    "https://github.com/b7n0de/proofbundle/archive/refs/tags/v{v}.tar.gz",
    # their neighbours: the same property, other spellings of it
    "pip install \"proofbundle [eval]=={v}\"",
    "pip install proofbundle==={v}",
    "pip install 'proofbundle~={v}'",
    "https://github.com/b7n0de/proofbundle/archive/v{v}.zip",
    "https://codeload.github.com/b7n0de/proofbundle/tar.gz/refs/tags/v{v}",
    "pip install git+https://github.com/b7n0de/proofbundle.git@v{v}",
    "https://www.github.com/b7n0de/proofbundle/tree/v{v}",
    "https://github.com/b7n0de/proofbundle/compare/v{v}...main",
])
def test_an_older_pin_in_any_path_or_requirement_form_is_red(tmp_path, zeile):
    funde = _readme_funde(tmp_path, _readme(NEU, NEU, NEU, NEU) + zeile.format(v=AKTUELL) + "\n")
    assert funde and all(AKTUELL in f for f in funde), (zeile, funde)


_NICHT_UNSER = [
    "https://notgithub.com/b7n0de/proofbundle/tree/v{v}",
    "https://notgithub.com/b7n0de/proofbundle/releases/tag/v{v}",
    # round four: a host name inside another site's path, and a version-named file on a branch
    "https://example.com/github.com/b7n0de/proofbundle/tree/v{v}",
    "https://github.com/b7n0de/proofbundle/blob/main/docs/v{v}-notes.md",
    "https://raw.githubusercontent.com/b7n0de/proofbundle/main/docs/v{v}/x.md",
    "https://github.com/b7n0de/proofbundle/tree/v{v}-notes",
    # round five: a ref directly after the repository selects nothing on github.com or codeload
    "https://github.com/b7n0de/proofbundle/v{v}/docs/x",
    "https://codeload.github.com/b7n0de/proofbundle/v{v}",
    "https://sub.github.com/b7n0de/proofbundle/tree/v{v}",
    "https://github.com.example/b7n0de/proofbundle/tree/v{v}",
    "https://github.com/b7n0de/proofbundle/blob/main/docs/release_scope/{v}.md",
    "https://github.com/b7n0de/proofbundle/blob/main/audit_artifacts/610/pre_tag_receipt_v{v}.json",
    "pip install 'proofbundle>={v}'",
    "pip install proofbundle-extra=={v}",
    # round six: a `//` or an `@` inside another site's path or query is a delimiter, not an authority
    "https://example.com/path//github.com/b7n0de/proofbundle/tree/v{v}",
    "https://example.com/@github.com/b7n0de/proofbundle/tree/v{v}",
    "https://example.com/x@github.com/b7n0de/proofbundle/tree/v{v}",
    "https://example.com/?next=//github.com/b7n0de/proofbundle/tree/v{v}",
    "https://example.com/?next=https://github.com/b7n0de/proofbundle/tree/v{v}",
    # round eight: a userinfo cannot run across `?` or `#`, and a release page exists on github.com only
    "https://example.com?next=user@github.com/b7n0de/proofbundle/tree/v{v}",
    "https://example.com#frag@github.com/b7n0de/proofbundle/tree/v{v}",
    "https://raw.githubusercontent.com/b7n0de/proofbundle/releases/tag/v{v}",
    "https://codeload.github.com/b7n0de/proofbundle/releases/tag/v{v}",
    # round nine: a release tag that only starts with the version is another tag
    "https://github.com/b7n0de/proofbundle/releases/tag/v{v}-notes",
    "[notes](https://github.com/b7n0de/proofbundle/releases/tag/v{v}_draft)",
    # round ten: `,` `;` `!` are legal in a ref name, and followed by more of the name they continue it
    "[notes](https://github.com/b7n0de/proofbundle/releases/tag/v{v},notes)",
    "https://github.com/b7n0de/proofbundle/releases/tag/v{v};notes",
    "https://github.com/b7n0de/proofbundle/tree/v{v}!x",
    # round fourteen: GitHub's route is `/releases/tag/`; a singular `/release/tag/` selects nothing
    "https://github.com/b7n0de/proofbundle/release/tag/v{v}",
]


def test_a_foreign_host_or_a_segment_that_is_not_a_tag_is_not_a_pin(tmp_path):
    """The counter-direction of the case above. Each line carries this repository's path or name and
    an older number, so an anchor that did not read the host, the segment or the operator would
    turn a raised README red over it."""
    g = _gate()
    # PRECONDITION: a pattern blind to host and segment finds each of them, so the case can fail.
    blind = re.compile(r"(?:b7n0de/proofbundle/.*?|proofbundle\S*?[=~>]=+\s*v?)v?" + g._SEMVER)
    for zeile in _NICHT_UNSER:
        treffer = blind.search(zeile.format(v=AKTUELL))
        assert treffer and treffer.group(1) == AKTUELL, f"not a decoy: {zeile!r}"
    koeder = "".join(z.format(v=AKTUELL) + "\n" for z in _NICHT_UNSER)
    assert _readme_funde(tmp_path, _readme(NEU, NEU, NEU, NEU) + koeder) == []


@pytest.mark.parametrize("zeile", _NICHT_UNSER)
def test_check_6_reads_the_same_host_and_segment(zeile):
    """With the CURRENT number, where Check 6 reports a shape: a foreign host is not this project."""
    assert _trifft(zeile.format(v=AKTUELL)) is None, (zeile, _trifft(zeile.format(v=AKTUELL)))


@pytest.mark.parametrize("text,form", [
    ("pip install 'proofbundle[eval, docs]==6.1.0'", "project pin"),
    ("https://github.com/b7n0de/proofbundle/releases/download/v6.1.0/x.whl", "version-pinned URL"),
    ("https://github.com/b7n0de/proofbundle/archive/refs/tags/v6.1.0.tar.gz", "version-pinned URL"),
    ("pip install git+https://github.com/b7n0de/proofbundle.git@v6.1.0", "version-pinned URL"),
])
def test_check_6_sees_the_forms_check_4_sees(text, form):
    assert _trifft(text) == form, (text, _trifft(text))


# ── CODEX ON PR 266, ROUND FOUR (2026-09-25): authority, ref position, logical lines ─────────────

@pytest.mark.parametrize("zeile", [
    "https://raw.githubusercontent.com/b7n0de/proofbundle/refs/tags/v{v}/examples/x.json",
    "https://codeload.github.com/b7n0de/proofbundle/zip/refs/tags/v{v}",
    "git+s" "sh://git@github.com/b7n0de/proofbundle.git@v{v}",
    "(https://github.com/b7n0de/proofbundle/commits/v{v})",
    "https://github.com/b7n0de/proofbundle/tree/v{v}.",
])
def test_a_ref_at_its_route_position_is_still_a_pin(tmp_path, zeile):
    funde = _readme_funde(tmp_path, _readme(NEU, NEU, NEU, NEU) + zeile.format(v=AKTUELL) + "\n")
    assert funde and all(AKTUELL in f for f in funde), (zeile, funde)


@pytest.mark.parametrize("text", [
    "python -m pip install \\\n    proofbundle==6.1.0",
    "pip install ^\n  proofbundle==6.1.0",
    "python -m pip install --upgrade \\\n  'proofbundle[eval, docs]==6.1.0'",
])
def test_an_install_continued_across_lines_is_one_instruction(text):
    assert _trifft(text) == "project pin", (text, _trifft(text))


@pytest.mark.parametrize("text", [
    "pip install cbor2\npip uninstall proofbundle==6.1.0",
    "Run `pip install cbor2`\nthen read proofbundle==6.1.0 in the changelog.",
])
def test_CONTROL_lines_without_a_continuation_are_not_joined(text):
    """Two instructions on two lines stay two. The second line alone names the pin without
    `install`, so joining would invent an install instruction out of two unrelated lines."""
    assert _trifft(text) is None, (text, _trifft(text))


# ── CODEX ON PR 266, ROUND FIVE (2026-09-25): scheme-relative authority, per-host ref, real shell ──

@pytest.mark.parametrize("zeile", [
    "[example](//github.com/b7n0de/proofbundle/tree/v{v})",
    "//raw.githubusercontent.com/b7n0de/proofbundle/v{v}/examples/x.json",
])
def test_a_scheme_relative_url_has_the_same_authority(tmp_path, zeile):
    funde = _readme_funde(tmp_path, _readme(NEU, NEU, NEU, NEU) + zeile.format(v=AKTUELL) + "\n")
    assert funde and all(AKTUELL in f for f in funde), (zeile, funde)


@pytest.mark.parametrize("text", [
    "pip install cbor2 \\\\\nproofbundle==6.1.0",
    "pip install cbor2 \\ \nproofbundle==6.1.0",
    "# pip install cbor2 \\\nproofbundle==6.1.0",
    "pip install cbor2 ^^\nproofbundle==6.1.0",
])
def test_a_marker_the_shell_does_not_read_as_continuation_joins_nothing(text):
    assert _trifft(text) is None, (text, _trifft(text))


# ── CODEX ON PR 266, ROUND SIX (2026-09-25): an authority by grammar, a comment by lexing ─────────

@pytest.mark.parametrize("zeile", [
    "https://user@github.com/b7n0de/proofbundle/tree/v{v}",
    "<https://github.com/b7n0de/proofbundle/tree/v{v}>",
    "\"https://github.com/b7n0de/proofbundle/tree/v{v}\"",
    "github.com/b7n0de/proofbundle/tree/v{v}",
])
def test_an_authority_the_url_grammar_starts_is_still_read(tmp_path, zeile):
    """The counter-direction of the round-six decoys: a userinfo inside a real authority, and a URL
    that starts at a bracket, a quote or the line itself, still pin this repository."""
    funde = _readme_funde(tmp_path, _readme(NEU, NEU, NEU, NEU) + zeile.format(v=AKTUELL) + "\n")
    assert funde and all(AKTUELL in f for f in funde), (zeile, funde)


@pytest.mark.parametrize("text", [
    'echo " # "; python -m pip install \\\nproofbundle==6.1.0',
    "echo '#'; pip install \\\nproofbundle==6.1.0",
    "pip install a\\ #b \\\nproofbundle==6.1.0",
])
def test_a_hash_the_shell_does_not_read_as_a_comment_does_not_stop_the_continuation(text):
    """A `#` in quotes, or after an escaped space, is part of a word; the shell joins the next line."""
    assert _trifft(text) == "project pin", (text, _trifft(text))


@pytest.mark.parametrize("text", [
    "pip install cbor2;# note \\\nproofbundle==6.1.0",
    "pip install cbor2&&# note \\\nproofbundle==6.1.0",
    "pip install cbor2|# note \\\nproofbundle==6.1.0",
])
def test_a_comment_after_an_operator_joins_nothing(text):
    """The opposite direction: after an operator a new word starts, so the `#` opens a comment and
    the backslash in it continues nothing."""
    assert _trifft(text) is None, (text, _trifft(text))


# ── CODEX ON PR 266, ROUND SEVEN (2026-09-25): a port is part of the authority; substitutions ─────

@pytest.mark.parametrize("zeile", [
    "https://github.com:443/b7n0de/proofbundle/tree/v{v}",
    "https://user@github.com:443/b7n0de/proofbundle/releases/tag/v{v}",
    "https://raw.githubusercontent.com:443/b7n0de/proofbundle/v{v}/examples/x.json",
    "https://codeload.github.com:443/b7n0de/proofbundle/tar.gz/refs/tags/v{v}",
])
def test_an_explicit_port_does_not_hide_an_older_pin(tmp_path, zeile):
    funde = _readme_funde(tmp_path, _readme(NEU, NEU, NEU, NEU) + zeile.format(v=AKTUELL) + "\n")
    assert funde and all(AKTUELL in f for f in funde), (zeile, funde)


def test_CONTROL_a_port_on_a_foreign_host_is_still_foreign():
    assert _trifft("https://example.com:443/github.com/b7n0de/proofbundle/tree/v6.1.0") is None


def test_a_command_substitution_is_not_lexed_and_the_error_is_loud():
    """NAMED, NOT CLOSED. The shell lexes `$(...)` recursively; this reader keeps the outer quote
    state. So the `#` below is read as text and the next line is joined: a finding the shell would
    not make. The case pins the DIRECTION of the error, loud rather than silent. If it starts failing
    because the substitution is lexed, the limit was closed on purpose and the docstring says so."""
    assert _trifft('echo "$(pip install cbor2 # comment \\\nproofbundle==6.1.0)"') == "project pin"


# ── CODEX ON PR 266, ROUND TEN (2026-09-25): what ends a ref is what cannot continue it ──────────

_REF_ENDET = [
    # prose punctuation as a trailing run: the comma, the semicolon and the full stop of a sentence
    "see https://github.com/b7n0de/proofbundle/releases/tag/v{v}, the last release",
    "https://github.com/b7n0de/proofbundle/tree/v{v};",
    # neighbours the earlier end did not see, each a silent pass before this round
    "(see https://github.com/b7n0de/proofbundle/tree/v{v}.)",
    "see https://github.com/b7n0de/proofbundle/releases/tag/v{v}!",
    "https://github.com/b7n0de/proofbundle/tree/v{v}: the notes",
    "| https://github.com/b7n0de/proofbundle/tree/v{v}| x |",
    "https://github.com/b7n0de/proofbundle/tree/v{v}<br>",
    # the closers that were ends before and stay ends
    '<a href="https://github.com/b7n0de/proofbundle/releases/tag/v{v}">Release</a>',
    "`https://github.com/b7n0de/proofbundle/tree/v{v}`",
]


@pytest.mark.parametrize("zeile", _REF_ENDET)
def test_a_ref_end_that_cannot_continue_the_ref_still_ends_it(tmp_path, zeile):
    funde = _readme_funde(tmp_path, _readme(NEU, NEU, NEU, NEU) + zeile.format(v=AKTUELL) + "\n")
    assert funde and all(AKTUELL in f for f in funde), (zeile, funde)
    assert _trifft(zeile.format(v=AKTUELL)) is not None, zeile


def test_a_closer_directly_followed_by_more_of_a_tag_name_is_read_as_the_version():
    """NAMED, NOT CLOSED. Git allows `)` in a tag name, so `v6.1.0)x` can name another tag. The same
    character closes a Markdown link, and reading it as part of the ref would pass `[x](…/vX)`
    unseen. The case pins the DIRECTION of the error, loud rather than silent: the gate reports the
    version. If it starts failing, the limit was closed on purpose and the comment on `_REF_ENDE`
    says so."""
    assert _trifft("https://github.com/b7n0de/proofbundle/releases/tag/v6.1.0)x") == "release tag link"


# ── CODEX ON PR 266, ROUND ELEVEN (2026-09-25): an ambiguous text reads loud ─────────────────────

_MEHRDEUTIG = [
    "[notes](https://github.com/b7n0de/proofbundle/releases/tag/v{v},)",
    "[notes](https://github.com/b7n0de/proofbundle/releases/tag/v{v};)",
    "[notes](https://github.com/b7n0de/proofbundle/releases/tag/v{v}!)",
    "(released as https://github.com/b7n0de/proofbundle/releases/tag/v{v}!)",
]


@pytest.mark.parametrize("zeile", _MEHRDEUTIG)
def test_a_terminal_run_before_a_closer_is_read_as_the_version(tmp_path, zeile):
    """NAMED, NOT CLOSED. The run is part of a link destination in `[notes](…/vX,)` and prose in
    `(released as …/vX!)`; the two differ only before the URL. Both read as the version, so the
    error is a red finding over an unusual tag name, never a silent pass over a sentence. If this
    starts failing, the context was read on purpose and the comment on `_REF_ENDE` says so."""
    # PRECONDITION: the tag the run would name is a legal ref, so the case really is ambiguous.
    endung = zeile.format(v=AKTUELL).split("/tag/")[1].rstrip(")")
    assert subprocess.run(["git", "check-ref-format", f"refs/tags/{endung}"],
                          capture_output=True, timeout=30).returncode == 0, endung
    funde = _readme_funde(tmp_path, _readme(NEU, NEU, NEU, NEU) + zeile.format(v=AKTUELL) + "\n")
    assert funde and all(AKTUELL in f for f in funde), (zeile, funde)
    assert _trifft(zeile.format(v=AKTUELL)) == "release tag link", zeile


def test_CONTROL_a_ref_name_cannot_end_with_a_full_stop():
    """Why the full stop is not part of the question above: git refuses the name it would make."""
    assert subprocess.run(["git", "check-ref-format", f"refs/tags/v{AKTUELL}."],
                          capture_output=True, timeout=30).returncode != 0


# ── CODEX ON PR 266, ROUND TWELVE (2026-09-25): a pin without `install`, a pin the gate cannot read ─

@pytest.mark.parametrize("text", [
    "poetry add proofbundle==6.1.0",
    'uv add "proofbundle[eval]==6.1.0"',
    "pdm add proofbundle~=6.1.0",
])
def test_an_add_command_pins_like_an_install_command(text):
    assert _trifft(text) == "project pin", (text, _trifft(text))


@pytest.mark.parametrize("datei,text", [
    ("requirements.txt", "proofbundle==6.1.0"),
    ("requirements-dev.txt", "cbor2>=5\nproofbundle[eval]==6.1.0  # pinned for the demo"),
    ("docs/constraints.txt", "proofbundle===6.1.0"),
    ("requirements/base.in", "  proofbundle~=6.1.0"),
])
def test_a_requirement_line_is_a_pin_where_the_file_is_a_requirement_file(datei, text):
    assert _trifft(text, datei=datei) == "project pin", (datei, text, _trifft(text, datei=datei))


@pytest.mark.parametrize("datei,text", [
    # the same line in prose is a mention, not an instruction
    ("DOKU.md", "proofbundle==6.1.0"),
    # an older pin in a requirement file is history, as everywhere else
    ("requirements.txt", "proofbundle==6.0.0"),
    # another project's pin in a requirement file is not this project's
    ("requirements.txt", "proofbundle-extra==6.1.0"),
])
def test_CONTROL_a_requirement_shape_stays_in_its_file_and_its_project(datei, text):
    assert _trifft(text, datei=datei) is None, (datei, text, _trifft(text, datei=datei))


@pytest.mark.parametrize("datei,text", [
    ("DOKU.md", "pip install proofbundle==06.01.00"),
    ("DOKU.md", "pip install proofbundle==6.1"),
    ("DOKU.md", "pip install proofbundle==6.1.0.0"),
    ("DOKU.md", "uv add proofbundle==6.1.0-post1"),
    ("requirements.txt", "proofbundle==6.1"),
])
def test_a_pin_the_gate_cannot_compare_is_reported_not_passed(datei, text):
    """PEP 440 reads each of these as the current release or near it; the gate compares text and runs
    without `packaging`, so it reports what it cannot compare. The direction is loud, and it holds
    whatever number stands there."""
    assert _trifft(text, datei=datei) == "pin the gate cannot compare", (datei, text,
                                                                         _trifft(text, datei=datei))
    assert _trifft(text.replace("6.1", "5.0"), datei=datei) == "pin the gate cannot compare"


@pytest.mark.parametrize("text", [
    "pip install proofbundle==6.1.0.",              # a sentence ends after a comparable version
    "pip install proofbundle==6.0.0rc1",            # a pre-release in the form the gate reads
    "pip install proofbundle==6.0.0.post1",         # a post-release in the form the gate reads
])
def test_CONTROL_a_comparable_version_is_not_reported_as_uncomparable(text):
    assert _trifft(text) in (None, "project pin"), (text, _trifft(text))


# ── CODEX ON PR 266, ROUND THIRTEEN (2026-09-25): the declared pin anchor ends where the version ends

_LAENGERE_SCHREIBWEISEN = ["6.1.0.0", "6.1.0-post1", "6.1.0+local", "6.1.0_foo"]


@pytest.mark.parametrize("pin", _LAENGERE_SCHREIBWEISEN)
def test_a_readme_pin_in_a_longer_spelling_is_not_the_current_pin(tmp_path, pin):
    """Check 4: with every other anchor at the current release, install lines pinned to a longer
    spelling of it no longer count as the current pin; the anchor is gone, and that is a finding."""
    funde = _readme_funde(tmp_path, _readme(AKTUELL, AKTUELL, pin, AKTUELL), version=AKTUELL)
    assert any("proofbundle==X.Y.Z" in f and "was not found" in f for f in funde), (pin, funde)


@pytest.mark.parametrize("pin", _LAENGERE_SCHREIBWEISEN)
def test_check_6_is_not_blinded_by_the_declared_anchor(pin):
    """Check 6 blanks what a declared anchor matches before it sweeps the rest of the line; the
    anchor that stopped at `6.1.0` blanked the uncomparable pin with it."""
    text = f"python -m pip install proofbundle=={pin}"
    assert _trifft(text, datei="README.md") == "pin the gate cannot compare", (pin, _trifft(text, datei="README.md"))


def test_CONTROL_the_current_readme_pin_is_still_the_anchor(tmp_path):
    assert _readme_funde(tmp_path, _readme(AKTUELL, AKTUELL, AKTUELL, AKTUELL), version=AKTUELL) == []
    assert _trifft(f"python -m pip install proofbundle=={AKTUELL}", datei="README.md") is None


# ── CODEX ON PR 266, ROUND FOURTEEN (2026-09-25): separator runs, command boundaries, routes, files ─

@pytest.mark.parametrize("pin", ["6.1.0..foo", "6.1.0--foo", "6.1.0.+local"])
def test_a_run_of_separators_continues_the_spelling(tmp_path, pin):
    funde = _readme_funde(tmp_path, _readme(AKTUELL, AKTUELL, pin, AKTUELL), version=AKTUELL)
    assert any("proofbundle==X.Y.Z" in f and "was not found" in f for f in funde), (pin, funde)
    text = f"python -m pip install proofbundle=={pin}"
    assert _trifft(text, datei="README.md") == "pin the gate cannot compare", pin
    assert _trifft(text) == "pin the gate cannot compare", pin


@pytest.mark.parametrize("text", [
    "git add notes; echo proofbundle==6.1.0",
    "Please add the text proofbundle==6.1.0 to the list.",
    "pip install cbor2 && echo proofbundle==6.1.0",
    "pip install cbor2 | tee log; proofbundle==6.1.0",
])
def test_a_pin_outside_the_install_or_add_command_is_not_its_argument(text):
    assert _trifft(text) is None, (text, _trifft(text))


@pytest.mark.parametrize("text", [
    "cd project && pip install proofbundle==6.1.0",
    "uv add proofbundle==6.1.0; uv sync",
    "conda run pip install proofbundle==6.1.0",
])
def test_CONTROL_a_pin_inside_the_command_is_still_read(text):
    assert _trifft(text) == "project pin", (text, _trifft(text))


@pytest.mark.parametrize("datei", ["requirements/env/dev.txt", "dev-requirements.txt",
                                   "ci/constraints-py312.txt", "requirements/a/b/c/lock.in"])
def test_a_requirement_file_is_recognised_at_any_depth_and_by_name(datei):
    assert _trifft("proofbundle==6.1.0", datei=datei) == "project pin", datei


@pytest.mark.parametrize("datei", ["docs/requirements.md", "requirements/notes.rst"])
def test_CONTROL_a_document_about_requirements_is_not_a_requirement_file(datei):
    assert _trifft("proofbundle==6.1.0", datei=datei) is None, datei


# ── CODEX ON PR 266, ROUND FIFTEEN (2026-09-25): global options before the add command ────────────

@pytest.mark.parametrize("text", [
    "uv --no-cache add proofbundle==6.1.0",
    "uv --directory app add 'proofbundle[eval]==6.1.0'",
    "poetry -C app add proofbundle==6.1.0",
])
def test_global_options_before_add_do_not_hide_the_pin(text):
    assert _trifft(text) == "project pin", (text, _trifft(text))


def test_CONTROL_the_tool_and_add_in_different_commands_are_not_one_instruction():
    assert _trifft("uv sync; git add notes proofbundle==6.1.0") is None


# ── CODEX ON PR 266, ROUND SIXTEEN (2026-09-25, fixed under R4): the subcommand, quoted separators ─

@pytest.mark.parametrize("text", [
    "uv run echo add proofbundle==6.1.0",
    "poetry run echo add proofbundle==6.1.0",
])
def test_add_as_an_argument_of_another_subcommand_is_no_add_command(text):
    assert _trifft(text) is None, (text, _trifft(text))


@pytest.mark.parametrize("text", [
    "uv --directory 'foo&bar' add proofbundle==6.1.0",
    "poetry -C 'a;b' add proofbundle==6.1.0",
    "uv --directory foo\\&bar add proofbundle==6.1.0",
    'python -m pip install --config-settings "x=1;y=2" proofbundle==6.1.0',
])
def test_a_quoted_or_escaped_separator_does_not_end_the_command(text):
    assert _trifft(text) == "project pin", (text, _trifft(text))


def test_CONTROL_an_unquoted_separator_still_ends_the_command():
    assert _trifft("uv --directory foo; add proofbundle==6.1.0") is None


# ── 6.2.1: the release notes of the source version carry its install line (2026-10-10) ──────────

_NOTIZ_621 = "release_notes/RELEASE_NOTES_v6.2.1.md"


def _notizbaum(tmp_path, rel: str, pin: str) -> pathlib.Path:
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "6.2.1"\n', encoding="utf-8")
    (tmp_path / "release_notes").mkdir(exist_ok=True)
    (tmp_path / rel).write_text(f"```\npython -m pip install --upgrade proofbundle=={pin}\n```\n",
                                encoding="utf-8")
    return tmp_path


def test_RED_the_notes_of_the_source_version_declare_their_install_line(tmp_path, monkeypatch):
    """The two-level release page of 6.2.1 opens with the install line of its own version. Check 6
    read that line as a place nobody declared, and the real tree failed the gate at the notes commit.
    The notes of the source version are a declared place for the project pin now."""
    g = _gate()
    repo = _notizbaum(tmp_path, _NOTIZ_621, "6.2.1")
    monkeypatch.setattr(g, "_tracked_files", lambda _repo: [_NOTIZ_621])
    assert g.check_undeclared_places(repo, "6.2.1") == []


def test_RED_a_stale_pin_in_the_notes_of_the_source_version_is_a_tracked_finding(tmp_path):
    """Declared means kept current: Check 4 compares the pin of these notes with the source version."""
    g = _gate()
    repo = _notizbaum(tmp_path, _NOTIZ_621, "6.2.0")
    funde = [f for f in g.check_tracked_places(repo, "6.2.1") if _NOTIZ_621 in f]
    assert funde and "6.2.0" in funde[0], funde


def test_CONTROL_the_notes_of_another_version_are_not_declared(tmp_path, monkeypatch):
    """The declaration is narrow: notes named after another version that pin the current one are a
    claim nobody declared, as before."""
    g = _gate()
    rel = "release_notes/RELEASE_NOTES_v6.2.0.md"
    repo = _notizbaum(tmp_path, rel, "6.2.1")
    monkeypatch.setattr(g, "_tracked_files", lambda _repo: [rel])
    funde = g.check_undeclared_places(repo, "6.2.1")
    assert funde and rel in funde[0], funde


def test_CONTROL_without_notes_of_the_source_version_nothing_is_tracked_for_them(tmp_path):
    """Between the bump and the notes commit the file does not exist yet, and that is no finding."""
    g = _gate()
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "6.2.1"\n', encoding="utf-8")
    assert not [f for f in g.check_tracked_places(tmp_path, "6.2.1") if "RELEASE_NOTES" in f]


# ── 7.0.0: the page of the source version in the house form carries its URLs at the tag (2026-12-12) ───────────────

_HAUS_700 = "release_notes/RELEASE_NOTES_v7.0.0_house_form.md"
_AM_TAG = "https://raw.githubusercontent.com/b7n0de/proofbundle/v7.0.0/assets/x.png"


def _hausbaum(tmp_path, rel: str) -> pathlib.Path:
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "7.0.0"\n', encoding="utf-8")
    (tmp_path / "release_notes").mkdir(exist_ok=True)
    (tmp_path / rel).write_text(f'<img alt="p" src="{_AM_TAG}">\n\n```sh\npython -m pip install --upgrade proofbundle==7.0.0\n'
                                f"```\n", encoding="utf-8")
    return tmp_path


def test_RED_the_house_form_page_of_the_source_version_declares_its_urls_at_the_tag(tmp_path, monkeypatch):
    """The house form asks for the image and the links of the head at the tag of the version. In the page of the source
    version that is declared, as the install line of its notes is."""
    g = _gate()
    repo = _hausbaum(tmp_path, _HAUS_700)
    monkeypatch.setattr(g, "_tracked_files", lambda _repo: [_HAUS_700])
    assert g.check_undeclared_places(repo, "7.0.0") == []


def test_CONTROL_a_url_at_the_tag_in_another_file_is_still_a_finding(tmp_path, monkeypatch):
    g = _gate()
    rel = "docs/PAGE.md"
    repo = _hausbaum(tmp_path, _HAUS_700)
    (tmp_path / "docs").mkdir()
    (tmp_path / rel).write_text(f"See {_AM_TAG}.\n", encoding="utf-8")
    monkeypatch.setattr(g, "_tracked_files", lambda _repo: [_HAUS_700, rel])
    funde = g.check_undeclared_places(repo, "7.0.0")
    assert funde and all(rel in f for f in funde), funde
