"""The release page is the reviewed file of the tag, held to the house form before the draft and read back from GitHub after it.

Owner word of 13 December 2026: the page of 7.0.0 is the last one swapped by hand; from the next release the page comes from
the release run itself. So the run takes `release_notes/RELEASE_NOTES_v<version>_house_form.md` from the commit of the tag,
holds it to the house form with the technical text rendered in the same run, gives exactly that file to the draft, and reads
the page back from the API twice: after the draft is created and after it is published. Each read must give the bytes of
the file, for this repository, this release and this tag.

THE FINDINGS OF WAY A ARE CASES HERE. Way A was a local gate in front of a swap by hand; three of its findings name classes
that a gate in the run must hold as well, and each has its cases below:
- an example quoted in code counted as the real thing (Codex wega_r7, P0 1): a technical block inside a fence never makes a
  page pass;
- the record named no repository (wega_r7, P0 2): a release object of another repository, release or tag never passes;
- two equal runs proved nothing (wega_r7, P1): the second read is compared with the digest recorded before the draft, never
  with the first read, and the check keeps no state between runs.

THE FINDINGS OF THE FIRST READING ARE CASES TOO (Codex, reading r1 of this change, 13 December 2026):
- a draft could lie unreported when its asset upload failed after it was created: once the draft step is reached, two
  steps of its job report a failed or cancelled draft step, and after a build that succeeded orphan-draft-notice reports a
  failed later job, each with what it reads on GitHub, also without a release id;
- the PATCH published whatever body the draft held after its read: it now sends the checked bytes itself, and a case
  changes the draft between its read and the publishing;
- the notice said "not published" after a failed read-back of a published page: it says what the listing shows;
- the case with the quoted example fell on the structure as well: a page whose real technical block alone differs must
  fall on the comparison.

AFTER A FAILED GATE NO CODE OF THE TAG RUNS WITH A TOKEN (16 December 2026). The notice first fired whenever a job did not
succeed, a failed build-and-attest included, and ran the script of the tag with a token that can write. That broke the rule
of tests/test_release_digests_resolve_at_the_tag.py that every job under always() needs the success of the job of the gate.
A failed draft step is now reported by the last two steps of build-and-attest, which run only after the draft step itself
failed, so after the gate, the step and the build had passed; orphan-draft-notice runs after a build that succeeded. In
both places the listing is a `gh api` call with the token and the notice script runs without it.

THE FIRST READING OF THE SLICE ON MAIN (Codex, 16 December 2026) adds cases for:
- a draft moved to another tag after its read-back: publishing reads the tag first and sets it in the PATCH (P1 1);
- a cancelled draft step: the two steps after it run on a mark that only a passed gate, step and build can set (P1 2);
- a notice that inferred what it did not read: it says what the listing holds and reads the release of the run by its id
  (P1 3);
- a step that held a token while it ran code from the package index: no step with a token installs a package, and the
  Python it runs is a script of the tag that imports only the standard library (P1 7).

WAY A (owner choice of 17 December 2026 on finding 1 of the second reading). The page check installed its parser in
build-and-attest, where every step can request an OIDC token and the steps share one runner. It now runs in its own job
check-release-page with `contents: read` alone; build-and-attest needs it, reads the page again with `git show` and holds
it to the digest of the check, and runs no package code for the page. Cases: the page code runs only in a job that can only
read, with a gate meta; and RUN, the step of build-and-attest builds only on the page the check recorded.

LIMITS. Most workflow cases read the text of `release.yml`; the cases marked RUN execute the shell of a step with bash
against a fake `gh` that keeps a release object in a file, so they measure the shell, not GitHub. What GitHub stores is
measured on the page of 7.0.0, whose body read through the API is byte for byte `release_notes/RELEASE_NOTES_v7.0.0.md`
at the tag (measured 13 December 2026 20:31Z, sha256 6e2bb5ab…, 72553 bytes, LF line ends); for a body sent with
`gh api -F body=@file` it is NOT MEASURED before the next release.
"""
from __future__ import annotations

import hashlib
import importlib.util
import itertools
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "release_page_matches_notes.py"
NOTICE = REPO / "scripts" / "release_orphan_notice.py"
HYGIENE = REPO / "scripts" / "release_text_hygiene.py"
WORKFLOW = REPO / ".github" / "workflows" / "release.yml"
#: The pages of 7.0.0 the cases below read are the fixtures of tests/test_release_page_house_form.py, the same bytes.
SEITEN_700 = REPO / "tests" / "fixtures" / "release_page_v7.0.0"
REPO_NAME = "b7n0de/proofbundle"
TAG = "v9.8.7"
REL_ID = 123456789


def _mod(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, str(path))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _release(body, *, repo: str = REPO_NAME, rel_id: int = REL_ID, tag: str = TAG, draft: bool = True,
             html_repo: str | None = None) -> dict:
    return {"id": rel_id, "tag_name": tag, "draft": draft, "body": body,
            "url": f"https://api.github.com/repos/{repo}/releases/{rel_id}",
            "html_url": f"https://github.com/{html_repo or repo}/releases/tag/{tag}"}


def _run(tmp_path: Path, release: object, notes: bytes, *extra: str, roh: str | None = None) -> tuple:
    rj = tmp_path / "release.json"
    rj.write_text(roh if roh is not None else json.dumps(release), encoding="utf-8")
    nf = tmp_path / "notes.md"
    nf.write_bytes(notes)
    args = ["--release-json", str(rj), "--repo", REPO_NAME, "--release-id", str(REL_ID), "--tag", TAG, *extra]
    if "--expect-sha256" not in extra:
        args += ["--notes-file", str(nf)]
    r = subprocess.run([sys.executable, "-I", str(SCRIPT), *args], capture_output=True, text=True, timeout=60)
    return r.returncode, r.stdout + r.stderr


NOTES = "# A page\n\nOne line, then the disclosure.\n\nAssisted by little helpers.\n".encode("utf-8")


# --- the read-back check ------------------------------------------------------------------------------------------


def test_a_page_whose_body_is_the_file_passes_and_both_digests_stand_in_the_log(tmp_path):
    rc, out = _run(tmp_path, _release(NOTES.decode("utf-8")), NOTES, "--expect-draft", "true")
    assert rc == 0, out
    assert hashlib.sha256(NOTES).hexdigest() in out


@pytest.mark.parametrize("body, grund", [
    (NOTES.decode("utf-8").replace("One line", "One Line"), "one character changed"),
    (NOTES.decode("utf-8").replace("\n", "\r\n"), "CRLF line ends"),
    (NOTES.decode("utf-8").rstrip("\n"), "the last line feed gone"),
    (NOTES.decode("utf-8") + "\n", "one more line feed"),
    (NOTES.decode("utf-8")[:-10], "cut short"),
])
def test_a_body_that_differs_from_the_file_is_refused(tmp_path, body, grund):
    rc, out = _run(tmp_path, _release(body), NOTES)
    assert rc == 1, (grund, out)


@pytest.mark.parametrize("body", [None, "", 7, ["x"]])
def test_an_absent_empty_or_non_text_body_is_refused(tmp_path, body):
    rc, out = _run(tmp_path, _release(body), NOTES)
    assert rc == 1, (body, out)


def test_a_release_object_without_a_body_key_is_refused(tmp_path):
    r = _release(NOTES.decode("utf-8"))
    del r["body"]
    rc, out = _run(tmp_path, r, NOTES)
    assert rc == 1, out


@pytest.mark.parametrize("roh", ["", "{", "[]", "null", "\"text\""])
def test_an_unreadable_or_non_object_answer_is_refused(tmp_path, roh):
    rc, out = _run(tmp_path, None, NOTES, roh=roh)
    assert rc == 1, (roh, out)


@pytest.mark.parametrize("aenderung, grund", [
    ({"repo": "someone/proofbundle"}, "another repository in the API url"),
    ({"html_repo": "someone/proofbundle"}, "another repository in the page url"),
    ({"rel_id": REL_ID + 1}, "another release"),
    ({"tag": "v9.8.8"}, "another tag"),
])
def test_a_page_of_another_repository_release_or_tag_is_refused(tmp_path, aenderung, grund):
    """Way A, wega_r7 P0 2: the record named no repository, so an approval for another one passed. Here every read is bound
    to the repository, the release id and the tag it is checked for."""
    rc, out = _run(tmp_path, _release(NOTES.decode("utf-8"), **aenderung), NOTES)
    assert rc == 1, (grund, out)


def test_the_draft_state_is_held_when_it_is_asked_for(tmp_path):
    assert _run(tmp_path, _release(NOTES.decode("utf-8"), draft=False), NOTES, "--expect-draft", "true")[0] == 1
    assert _run(tmp_path, _release(NOTES.decode("utf-8"), draft=True), NOTES, "--expect-draft", "false")[0] == 1
    assert _run(tmp_path, _release(NOTES.decode("utf-8"), draft=False), NOTES, "--expect-draft", "false")[0] == 0


def test_a_recorded_digest_can_stand_for_the_file(tmp_path):
    s = hashlib.sha256(NOTES).hexdigest()
    assert _run(tmp_path, _release(NOTES.decode("utf-8")), NOTES, "--expect-sha256", s)[0] == 0
    assert _run(tmp_path, _release(NOTES.decode("utf-8")), NOTES, "--expect-sha256", "0" * 64)[0] == 1
    for kaputt in ("", s[:63], s.upper(), s + "0", "g" * 64):
        assert _run(tmp_path, _release(NOTES.decode("utf-8")), NOTES, "--expect-sha256", kaputt)[0] != 0, kaputt


def test_an_empty_notes_file_is_refused_even_when_the_body_is_empty_too(tmp_path):
    rc, out = _run(tmp_path, _release(""), b"")
    assert rc == 1, out


def test_the_check_keeps_no_state_between_runs(tmp_path):
    """Way A, wega_r7 P1: two equal runs proved nothing, because a defective check that keeps state could pass both. This
    check reads nothing but its arguments: two runs with another home, temporary folder and working folder give the same
    answer, and its source reads no environment and writes no file."""
    eins = tmp_path / "eins"
    zwei = tmp_path / "zwei"
    for d in (eins, zwei):
        d.mkdir()
        (d / "home").mkdir()
        (d / "tmp").mkdir()
    rj = tmp_path / "release.json"
    rj.write_text(json.dumps(_release(NOTES.decode("utf-8"))), encoding="utf-8")
    nf = tmp_path / "notes.md"
    nf.write_bytes(NOTES)
    ergebnisse = []
    for d in (eins, zwei):
        env = {"HOME": str(d / "home"), "TMPDIR": str(d / "tmp"), "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        r = subprocess.run([sys.executable, "-I", str(SCRIPT), "--release-json", str(rj), "--repo", REPO_NAME,
                            "--release-id", str(REL_ID), "--tag", TAG, "--notes-file", str(nf)],
                           capture_output=True, text=True, timeout=60, cwd=str(d), env=env)
        ergebnisse.append((r.returncode, r.stdout, r.stderr))
    assert ergebnisse[0] == ergebnisse[1] and ergebnisse[0][0] == 0, ergebnisse
    quelle = SCRIPT.read_text(encoding="utf-8")
    for verboten in ("os.environ", "getenv", "write_text", "write_bytes", "open("):
        assert verboten not in quelle, verboten


# --- the house form of the page, with the example of Way A ---------------------------------------------------------


def test_a_technical_block_quoted_in_a_fence_never_makes_a_page_pass():
    """Way A, wega_r7 P0 1: the reader took a heading out of a code block, so a quoted example counted. Here the right
    technical block stands only inside a fence, and the block the page really ends with holds another text."""
    h = _mod(HYGIENE, "_hygiene_fuer_beispiel")
    seite = (SEITEN_700 / "RELEASE_NOTES_v7.0.0_house_form.md").read_text(encoding="utf-8")
    technisch = (SEITEN_700 / "RELEASE_NOTES_v7.0.0.md").read_text(encoding="utf-8")
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    assert h.hausform_befunde(seite, "7.0.0", readme, technisch, False, changelog) == []
    kopf, _, rest = seite.partition("\n## Technical details")
    echter_block = "## Technical details" + rest
    beispiel = "```\n" + echter_block.rstrip("\n") + "\n```\n"
    anderer = echter_block.replace(technisch, technisch.replace("proofbundle", "proofbundIe", 1))
    assert anderer != echter_block
    for falsch in (kopf + "\n" + beispiel + "\n" + anderer, kopf + "\n" + anderer + "\n" + beispiel):
        assert h.hausform_befunde(falsch, "7.0.0", readme, technisch, False, changelog), falsch[-200:]


def test_a_page_whose_real_technical_block_alone_differs_falls_on_the_comparison():
    """Codex r1: the fence cases above fall on the structure of the page as well, so they alone do not show that the
    content of the real block is compared. Here the page is valid but for one character in its real technical block, and
    the only finding must be the comparison with the technical text of the run."""
    h = _mod(HYGIENE, "_hygiene_fuer_block")
    seite = (SEITEN_700 / "RELEASE_NOTES_v7.0.0_house_form.md").read_text(encoding="utf-8")
    technisch = (SEITEN_700 / "RELEASE_NOTES_v7.0.0.md").read_text(encoding="utf-8")
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    kopf, _, rest = seite.partition("\n## Technical details")
    echter_block = "## Technical details" + rest
    assert kopf + "\n" + echter_block == seite
    anderer = echter_block.replace(technisch, technisch.replace("proofbundle", "proofbundIe", 1))
    assert anderer != echter_block
    assert h.hausform_befunde(kopf + "\n" + anderer, "7.0.0", readme, technisch, False, changelog) == [
        "the collapsed technical text is not the technical text byte for byte"]


# --- the workflow ---------------------------------------------------------------------------------------------------


def _jobs() -> dict:
    import yaml  # noqa: PLC0415 - as in the other workflow cases of this suite
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]


def _schritt(steps: list, anfang: str) -> tuple:
    treffer = [(i, s) for i, s in enumerate(steps) if str(s.get("name", "")).startswith(anfang)]
    assert len(treffer) == 1, (anfang, [s.get("name") for s in steps])
    return treffer[0]


def test_the_page_is_taken_from_the_commit_of_the_tag_and_held_to_the_house_form_before_the_draft():
    """The check of check-release-page takes the page from the commit of the tag and holds it to the house form with the
    technical text of the run; build-and-attest reads the page again from the commit, holds it to the digest of that check
    and gives exactly that file to the draft (Way A, 17 December 2026)."""
    jobs = _jobs()
    pruef = jobs["check-release-page"]["steps"]
    _, s = _schritt(pruef, "Formpruefer ueber Tag-Text und Release-Notiz")
    run = s["run"]
    assert 'git show "$GITHUB_SHA:release_notes/RELEASE_NOTES_v${V}_house_form.md" > /tmp/release_notes.md' in run
    assert "--aus /tmp/release_notes_technical.md" in run
    pruefung = run[run.index("--text-file /tmp/release_notes.md"):]
    for flag in ("--house-form", '--version "${GITHUB_REF_NAME#v}"', "--readme README.md", "--technical-text /tmp/release_notes_technical.md",
                 "--changelog CHANGELOG.md"):
        assert flag in pruefung, flag
    # the page is not rendered into the file the draft publishes: only the technical text is rendered
    assert "--aus /tmp/release_notes.md\n" not in run and "--aus /tmp/release_notes.md " not in run
    assert s.get("id") == "notes"
    assert 'echo "sha256=$notes_sha256" >> "$GITHUB_OUTPUT"' in run
    assert jobs["check-release-page"]["outputs"]["notes-sha256"] == "${{ steps.notes.outputs.sha256 }}"
    bau = jobs["build-and-attest"]
    assert bau["needs"] in ("check-release-page", ["check-release-page"])
    steps = bau["steps"]
    i, n = _schritt(steps, "The page of the tag is the page check-release-page checked")
    assert n.get("id") == "notes"
    assert n["env"] == {"CHECKED_SHA256": "${{ needs.check-release-page.outputs.notes-sha256 }}"}
    befehle = [z.strip() for z in n["run"].splitlines() if z.strip() and not z.strip().startswith("#")]
    assert 'git show "$GITHUB_SHA:release_notes/RELEASE_NOTES_v${V}_house_form.md" > /tmp/release_notes.md' in befehle
    assert 'if [ -z "${CHECKED_SHA256:-}" ] || [ "$notes_sha256" != "$CHECKED_SHA256" ]; then' in befehle
    assert befehle[-1] == 'echo "sha256=$notes_sha256" >> "$GITHUB_OUTPUT"'
    # no code of the checkout and no package for the page in the job that can request an OIDC token
    assert not any("python" in z or "pip" in z or "scripts/" in z for z in befehle), befehle
    j, d = _schritt(steps, "Create the GitHub Release as a DRAFT")
    assert i < j
    assert d["with"]["body_path"] == "/tmp/release_notes.md"
    assert d["with"]["generate_release_notes"] is False
    assert bau["outputs"]["notes-sha256"] == "${{ steps.notes.outputs.sha256 }}"


_SEITENCODE = ("--require-hashes -r .github/pr-form-requirements.txt", "scripts/release_text_hygiene.py", "scripts/render_release.py")
#: THE INSTALLERS THIS READING OF THE SHELL KNOWS, by the base name of a word (Codex, readings r3 and r4 of the slice: `pip3.12
#: install` and then `/usr/bin/pip3 install` passed a pattern that expected a separator before the name). A word is cut at
#: blanks and shell punctuation, its quotes dropped, and its last path segment compared, so a path, a relative path, a
#: quoted path or `$pythonLocation/bin/pip` reads like the bare name. `-m pip` and `-m ensurepip` count as well. NAMED
#: LIMIT: a program that installs from within its own code, or a command built at run time, is not seen by a static
#: reading of the shell.
_INSTALLER = re.compile(r"(?i)pip(?:3(?:\.\d+)*)?|uv|pipx|poetry|conda|mamba|micromamba|easy_install")


def _installiert(zeile: str) -> bool:
    woerter = [w.strip("\"'`") for w in re.split(r"[\s;&|()<>]+", zeile) if w.strip("\"'`")]
    if any(_INSTALLER.fullmatch(w.rsplit("/", 1)[-1]) for w in woerter):
        return True
    # a module of the installer run by -m, its package or any module in it (Codex, reading r7 of the slice, P1 1:
    # `python -m pip.__main__ install` passed)
    return any(a == "-m" and b.split(".")[0] in ("pip", "ensurepip") for a, b in zip(woerter, woerter[1:]))


def _befehle(run: str) -> list:
    """The logical command lines of a `run:` text: comment lines dropped, and a line ending in a backslash joined with the
    next one, as the shell reads a continued line (Codex, reading r5 of the slice, P1 2: `pip\\` and `3 install` on two
    lines ran as `pip3 install` and passed). NAMED LIMIT: a name assembled from parts inside one word (quotes or escapes
    within it) is not read; this reading finds the installers it knows by name, it does not decide every shell text."""
    zeilen, jetzt = [], ""
    for z in run.splitlines():
        if not jetzt and z.lstrip().startswith("#"):
            continue
        if z.endswith("\\") and not z.endswith("\\\\"):
            jetzt += z[:-1]
            continue
        jetzt += z
        if jetzt.strip():
            zeilen.append(" ".join(jetzt.split()))
        jetzt = ""
    if jetzt.strip():
        zeilen.append(" ".join(jetzt.split()))
    return zeilen


#: The three installs of build-and-attest, named until their own supply-chain slice before the tag of 7.1.0. Each is bound
#: to its job, to exactly one step of that job whose name starts as given, to the whole command text of that step and to
#: the `env` field of that step (Codex, reading r5 of the slice, P1 1: `PIP_REQUIREMENT` in the environment of an allowed
#: line adds packages to it, and a second step of the same name start passed as well).
#: NOT BOUND, A NAMED RESIDUAL RISK (Codex, reading r6 of the slice, P1 1): what earlier steps of the job leave on the
#: shared runner. A line an earlier step writes to $GITHUB_ENV or $GITHUB_PATH, a pip configuration file or a changed
#: site-packages reaches these installs, and no reading of one step sees it; more patterns would not close that. The
#: three installs stay beside `id-token: write` until their supply-chain slice moves them out of that job.
_BENANNTE_SCHRITTE = {
    ("build-and-attest", "Install cryptography"): (['python -m pip install "cryptography>=42"'], None),
    ("build-and-attest", "Build sdist and wheel"): (
        ["python -m pip install build",
         "python scripts/build_reproducible.py --outdir dist --with-wheel --expect-backend-from .github/build-constraints.txt"],
        {"PIP_CONSTRAINT": "${{ github.workspace }}/.github/build-constraints.txt"}),
    ("build-and-attest", "Built bytes"): (
        ['python -m pip install "rfc8785==0.1.4"',
         'python scripts/release_dist_matches_signed_candidate.py --version "${GITHUB_REF_NAME#v}"'], None),
}
#: Variables through which pip or uv take requirements, indexes or configuration from the environment.
_PIP_UMGEBUNG = re.compile(r"(?i)^(?:PIP_|UV_|PIPX_|PYTHONUSERBASE$|PYTHONPATH$|PYTHONSTARTUP$)")


def _benannt(job: str, steps: list, s: dict) -> bool:
    """Whether step `s` of `job` is one of the named three: the only step of its job with that name start, holding exactly
    the recorded command lines and exactly the recorded `env` field. What earlier steps leave on the runner is not read
    (see `_BENANNTE_SCHRITTE`)."""
    for (j, anfang), (befehle, umgebung) in _BENANNTE_SCHRITTE.items():
        if job != j or not str(s.get("name") or "").startswith(anfang):
            continue
        gleichnamig = [x for x in steps if str(x.get("name") or "").startswith(anfang)]
        return len(gleichnamig) == 1 and _befehle(s.get("run") or "") == befehle and (s.get("env") or None) == umgebung
    return False


def _seitencode_befunde(wf: dict) -> list:
    """WAY A AS A RULE OVER THE WHOLE WORKFLOW (finding 1 of Codex, reading r2 of the release page slice). In a job whose
    permissions are not exactly `contents: read` (write access, `id-token: write`, or the permissions of the workflow):
    no step runs the code that checks the page (the parser from its requirements file and the two scripts that render and
    check); a step that installs with an installer this reading knows by name (`_installiert`, over the logical lines of
    `_befehle`) is one of the three named steps (`_BENANNTE_SCHRITTE`), each bound to its job, to one step, to its whole
    command text and to its `env` field; and no `env` field of the workflow, the job or a step configures pip or uv
    (`_PIP_UMGEBUNG`) outside those steps. NAMED LIMITS: a program that installs from its own code, a command built at run
    time and a name assembled inside one word are not seen, and neither is what earlier steps leave on the shared runner
    ($GITHUB_ENV, $GITHUB_PATH, files), which reaches the three named installs; this is a reading of the workflow text,
    not a decision over every shell text or over the state of a runner."""
    befunde = []
    for name, job in (wf.get("jobs") or {}).items():
        if job.get("permissions") == {"contents": "read"}:
            continue
        steps = job.get("steps") or []
        for ort, umgebung in (("workflow", wf.get("env")), ("job " + name, job.get("env"))):
            for k in umgebung or {}:
                if _PIP_UMGEBUNG.match(str(k)):
                    befunde.append(((name, ort), f"configures pip or uv from the environment: {k}"))
        for s in steps:
            befehle = _befehle(s.get("run") or "")
            treffer = [c for c in _SEITENCODE if any(c in z for z in befehle)]
            if treffer:
                befunde.append(((name, s.get("name")), f"runs {treffer} with permissions {job.get('permissions')}"))
            benannt = _benannt(name, steps, s)
            if not benannt and any(_PIP_UMGEBUNG.match(str(k)) for k in s.get("env") or {}):
                befunde.append(((name, s.get("name")), "configures pip or uv from the environment"))
            for z in befehle:
                if _installiert(z) and not benannt:
                    befunde.append(((name, s.get("name")), f"installs outside the named three: {z[:80]!r}"))
    return befunde


def _knoten(n: object) -> object:
    """A YAML node as its kind, its tag, its style and its scalar text, children in source order (`yaml.compose`). The text
    of a plain scalar is kept before any resolution, so `false` and `no`, and the keys `on` and `true`, stay apart,
    whatever the YAML 1.1 resolution of PyYAML makes of them (Codex, reading r8 of the slice, P1 1); a quoted and a plain
    scalar differ by style. The scalar text is the text after the scanner has read line breaks and escapes; where YAML
    1.1 and 1.2 read characters apart, `_zeichen_befunde` refuses the source first (reading r10). Comments are no node:
    they do not run."""
    import yaml  # noqa: PLC0415
    if isinstance(n, yaml.ScalarNode):
        return ["S", n.tag, n.style, n.value]
    if isinstance(n, yaml.SequenceNode):
        return ["L", n.tag, n.flow_style, [_knoten(x) for x in n.value]]
    if isinstance(n, yaml.MappingNode):
        return ["M", n.tag, n.flow_style, [[_knoten(k), _knoten(v)] for k, v in n.value]]
    raise TypeError(f"no YAML node: {type(n).__name__}")


def _abdruck(knoten: object) -> str:
    """The SHA-256 of a node value of `_knoten` in one canonical JSON form, a record of what the node reads as."""
    return hashlib.sha256(json.dumps(knoten, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()


#: THE JOBS THAT CAN WRITE OR REQUEST AN OIDC TOKEN, AS REVIEWED, AND THE WORKFLOW AROUND THEM (Codex, reading r7 of the
#: slice, P1 1: `python -m pip.__main__ install` passed the installer reader; readings r3 to r7 each found the next form a
#: list of installers or of patterns missed, so the surface is closed by a record instead). Each such job is held by the
#: SHA-256 of its key node and its whole value node (`_knoten`: its name, its permissions, needs, conditions, environment
#: and every step with every key, each scalar with its tag, its style and its text before resolution, in a source that
#: holds no character two YAML readers read apart, `_zeichen_befunde`), and the workflow outside its jobs
#: (triggers, concurrency, permissions, defaults) by the same. A job name that stands twice (any job, one that can only
#: read included), a job of that kind that is not recorded, a recorded one that is missing or reads only, and any change
#: to one of them or to the workflow around them is a finding until the record changes with it, in the review of that
#: change. A job counts as one that can only read when its permissions are
#: exactly `contents: read`; any other job, one without `permissions` included, counts as one that can write. What the
#: recorded jobs do is the workflow itself, which the page-code and installer readers below judge as well. NOT HELD: the
#: code of a script a step runs from the repository, the code of a pinned action, and what earlier steps leave on the
#: runner (see `_BENANNTE_SCHRITTE`).
_GEPRUEFTE_JOBS = {
    "build-and-attest": "321622f7ab630c201b3903fa34036339ff486802088557e34cbb11d1f2802ae1",
    "check-draft-page": "443a5e06afdce7165f36c14f9afb630f6d71e664192e01e82faeb57e1da8b549",
    "orphan-draft-notice": "6f1b0f192d27e3f0f938639cf83f1f2c168408de3ed3b65df795f59534f38b28",
    "publish-pypi": "9c9ae0d42affa5ba06c9d3f90b9dae7755e281124555d936754943eda1fd4be7",
    "publish-release": "afb4d6550400ae1e4dc01d510b8c95f61a2b214df1673c00ef59416ee28dcc3a",
}
_GEPRUEFTER_RAHMEN = "4605a309e64499ee4b7cad5a98c81b57ecf1e1c5f9752fc773d8532f45b41aaa"


def _skalar(n: object, wert: str) -> bool:
    import yaml  # noqa: PLC0415
    return isinstance(n, yaml.ScalarNode) and n.style is None and n.value == wert


def _liest_nur(job: object) -> bool:
    """Whether the node of a job holds exactly the permissions `contents: read`, read from the node."""
    import yaml  # noqa: PLC0415
    if not isinstance(job, yaml.MappingNode):
        return False
    rechte = [v for k, v in job.value if _skalar(k, "permissions")]
    return (len(rechte) == 1 and isinstance(rechte[0], yaml.MappingNode) and len(rechte[0].value) == 1
            and _skalar(rechte[0].value[0][0], "contents") and _skalar(rechte[0].value[0][1], "read"))


#: The Unicode categories a workflow source holds no character of, beside tab and line feed: controls (carriage return
#: and NEL included), format characters (the byte order mark, bidirectional controls), line and paragraph separators,
#: surrogates, private use and unassigned code points.
_FREMDE_KATEGORIEN = frozenset({"Cc", "Cf", "Zl", "Zp", "Cs", "Co", "Cn"})


def _zeichen_befunde(quelle: str) -> list:
    """WHERE TWO YAML READERS READ THE SAME CHARACTERS APART, THE SOURCE IS REFUSED (Codex, reading r10 of the slice, P1:
    with U+0085 in place of a line feed between two lines of a `run` in build-and-attest, the record was unchanged, since
    PyYAML reads NEL as a line break under YAML 1.1, while YAML 1.2 reads it as content, which would make the `test` part
    of the `echo` before it). YAML 1.1 counts NEL, LS and PS as line breaks and YAML 1.2 does not; the rule is closed by
    category, not by a list of characters: beside tab and line feed, no character of `_FREMDE_KATEGORIEN` stands in the
    source, so carriage returns, a byte order mark and bidirectional controls are refused as well."""
    import unicodedata  # noqa: PLC0415
    befunde = []
    for nr, zeile in enumerate(quelle.split("\n"), 1):
        for ch in zeile:
            if ch != "\t" and unicodedata.category(ch) in _FREMDE_KATEGORIEN:
                befunde.append(("workflow", f"line {nr} holds U+{ord(ch):04X} ({unicodedata.category(ch)}), a character "
                                            "YAML readers read apart or that renders nothing"))
                break
    return befunde


def _quelle(pfad: Path) -> str:
    """THE ONE READING OF A WORKFLOW FILE FOR THE RECORD: its bytes decoded as UTF-8, with no newline translation (Codex,
    reading r11 of the slice, P1: `Path.read_text()` turned a carriage return and CRLF into a line feed before the
    character rule saw them, and the probe put the character in only after that reading)."""
    return pfad.read_bytes().decode("utf-8")


def _flaechen_befunde_datei(pfad: Path) -> list:
    """`_flaechen_befunde` over the file at PFAD, read by `_quelle`, the path every record test takes."""
    return _flaechen_befunde(_quelle(pfad))


def _flaechen_befunde(quelle: str) -> list:
    """Every way the workflow SOURCE leaves the recorded surface (`_GEPRUEFTE_JOBS`, `_GEPRUEFTER_RAHMEN`): a character
    two YAML readers read apart (`_zeichen_befunde`), then the YAML nodes, never the values one resolution makes of
    them."""
    import yaml  # noqa: PLC0415
    zeichen = _zeichen_befunde(quelle)
    if zeichen:
        return zeichen
    wurzel = yaml.compose(quelle)
    if not isinstance(wurzel, yaml.MappingNode):
        return [("workflow", "the workflow is not a mapping")]
    rahmen = [[_knoten(k), _knoten(v)] for k, v in wurzel.value if not _skalar(k, "jobs")]
    jobs = [v for k, v in wurzel.value if _skalar(k, "jobs")]
    befunde = []
    if _abdruck(["M", wurzel.tag, wurzel.flow_style, rahmen]) != _GEPRUEFTER_RAHMEN:
        befunde.append(("workflow", "the workflow outside its jobs is not the one recorded"))
    if len(jobs) != 1 or not isinstance(jobs[0], yaml.MappingNode):
        return befunde + [("workflow", "the workflow does not hold one mapping of jobs")]
    # EVERY JOB NAME ONCE, BEFORE ANY JOB IS SET ASIDE (Codex, reading r9 of the slice, P1: a second `publish-pypi` that
    # can only read stood before the recorded one and was set aside first, so the twice was not seen). A name is the
    # text of its scalar key, the name GitHub reads, so `publish-pypi` and `"publish-pypi"` are one name.
    namen: dict = {}
    for k, v in jobs[0].value:
        namen.setdefault(k.value if isinstance(k, yaml.ScalarNode) else repr(_knoten(k)), []).append((k, v))
    for n in sorted(n for n, paare in namen.items() if len(paare) != 1):
        befunde.append((n, "a job name stands twice"))
    priv = {n: paare[0] for n, paare in namen.items() if len(paare) == 1 and not _liest_nur(paare[0][1])}
    for n in sorted(set(priv) - set(_GEPRUEFTE_JOBS)):
        befunde.append((n, "a job that can write or request an OIDC token is not recorded"))
    for n in sorted(set(_GEPRUEFTE_JOBS) - set(priv)):
        befunde.append((n, "a recorded job is missing, stands twice or can only read"))
    for n in sorted(set(priv) & set(_GEPRUEFTE_JOBS)):
        k, v = priv[n]
        if _abdruck([_knoten(k), _knoten(v)]) != _GEPRUEFTE_JOBS[n]:   # the key node with the job (r9: its style)
            befunde.append((n, "the job is not the one recorded"))
    return befunde


def test_every_job_that_can_write_or_request_an_oidc_token_is_the_one_recorded():
    assert _flaechen_befunde_datei(WORKFLOW) == []


_PIP_SCHRITT = ("      - name: s\n        run: python -m pip.__main__ install markdown-it-py\n")
_IN_BUILD = "      - name: Install cryptography"


@pytest.mark.parametrize("alt, neu, grund", [
    (_IN_BUILD, _PIP_SCHRITT + _IN_BUILD, "build-and-attest', 'the job is not the one recorded"),
    ("  build-and-attest:\n", "  build-and-attest:\n    env:\n      PIP_REQUIREMENT: r.txt\n",
     "build-and-attest', 'the job is not the one recorded"),
    ("      - name: Install cryptography", "      - name: Install cryptographY",
     "build-and-attest', 'the job is not the one recorded"),
    ("          generate_release_notes: false", "          generate_release_notes: no",
     "build-and-attest', 'the job is not the one recorded"),
    ("    permissions:\n      id-token: write\n", "    permissions:\n      id-token: 'write'\n",
     "publish-pypi', 'the job is not the one recorded"),
    ("  cancel-in-progress: false", "  cancel-in-progress: no", "workflow', 'the workflow outside its jobs"),
    ("\non:\n", "\ntrue:\n", "workflow', 'the workflow outside its jobs"),
    ("\njobs:\n", "\nenv:\n  PIP_CONFIG_FILE: x\njobs:\n", "workflow', 'the workflow outside its jobs"),
    ("\n  check-draft-page:\n", "\n  extra:\n    permissions:\n      id-token: write\n    steps: []\n  check-draft-page:\n",
     "extra', 'a job that can write or request an OIDC token is not recorded"),
    ("\n  check-draft-page:\n", "\n  extra:\n    steps:\n      - run: echo\n  check-draft-page:\n",
     "extra', 'a job that can write or request an OIDC token is not recorded"),
    ("      contents: write        # a draft is visible only with write access",
     "      contents: read", "check-draft-page', 'a recorded job is missing, stands twice or can only read"),
    ("\n  publish-pypi:\n", "\n  publish-pypi:\n    runs-on: ubuntu-latest\n    steps: []\n  publish-pypi:\n",
     "publish-pypi', 'a job name stands twice"),
    ("\n  publish-pypi:\n", "\n  publish-pypi:\n    permissions:\n      contents: read\n    steps: []\n  publish-pypi:\n",
     "publish-pypi', 'a job name stands twice"),
    ("\n  orphan-draft-notice:\n",
     "\n  publish-pypi:\n    permissions:\n      contents: read\n    steps: []\n  orphan-draft-notice:\n",
     "publish-pypi', 'a job name stands twice"),
    ("\n  publish-pypi:\n", '\n  "publish-pypi":\n', "publish-pypi', 'the job is not the one recorded"),
], ids=["pip.__main__ step", "job env", "a renamed step", "false to no in a job", "a quoted permission",
        "false to no in the frame", "on to true", "workflow env", "a new OIDC job", "a job without permissions",
        "a recorded job reads only", "a job key twice", "a reading duplicate before", "a reading duplicate after",
        "a quoted job key"])
def test_a_change_to_the_recorded_surface_is_found(alt, neu, grund):
    """Gate meta of Codex, readings r7 to r9 of the slice: each change to a job that can write or request an OIDC token,
    or to the workflow around them, is a finding, in the source as GitHub reads it, a second job of a recorded name that
    can only read and a changed style of a job key included."""
    quelle = _quelle(WORKFLOW)
    assert quelle.count(alt) == 1, alt
    befunde = _flaechen_befunde(quelle.replace(alt, neu, 1))
    assert any(grund in str(b) for b in befunde), befunde


_NEL_ORT = 'echo "downloaded wheel: $got_wheel"\n          test "$got_wheel"'


def _als_datei(tmp_path: Path, quelle: str) -> Path:
    datei = tmp_path / "release.yml"
    datei.write_bytes(quelle.encode("utf-8"))
    return datei


@pytest.mark.parametrize("zeichen", ["\u0085", "\u2028", "\u2029"], ids=["NEL", "LS", "PS"])
def test_a_line_break_two_yaml_readers_read_apart_is_found(tmp_path, zeichen):
    """Codex, reading r10 of the slice, P1: U+0085 in place of the line feed between the `echo` and the `test` of the wheel
    digest left the record unchanged. Each line break YAML 1.1 and 1.2 read apart is a finding, in a job and in the frame,
    in a file read by the path of the real test (`_flaechen_befunde_datei`)."""
    quelle = _quelle(WORKFLOW)
    assert quelle.count(_NEL_ORT) == 1
    im_job = quelle.replace(_NEL_ORT, _NEL_ORT.replace("\n", zeichen, 1), 1)
    assert any("a character YAML readers read apart" in str(b) for b in _flaechen_befunde_datei(_als_datei(tmp_path, im_job)))
    im_rahmen = quelle.replace("\njobs:\n", f"\n# x{zeichen}y\njobs:\n", 1)
    assert any("a character YAML readers read apart" in str(b)
               for b in _flaechen_befunde_datei(_als_datei(tmp_path, im_rahmen)))


@pytest.mark.parametrize("art", ["CR", "CRLF", "CRLF throughout"])
def test_a_carriage_return_in_the_file_is_found_by_the_character_rule(tmp_path, art):
    """Codex, reading r11 of the slice, P1: a carriage return is a line break in both YAML versions, but the character
    rule refuses it, and the file reading of the test turned it into a line feed before the rule saw it. Each form is a
    finding through the reading path of the real test, and the control shows that `Path.read_text()` would have hidden
    it."""
    quelle = _quelle(WORKFLOW)
    if art == "CR":
        neu = quelle.replace(_NEL_ORT, _NEL_ORT.replace("\n", "\r", 1), 1)
    elif art == "CRLF":
        neu = quelle.replace(_NEL_ORT, _NEL_ORT.replace("\n", "\r\n", 1), 1)
    else:
        neu = quelle.replace("\n", "\r\n")
    datei = _als_datei(tmp_path, neu)
    assert any("U+000D" in str(b) for b in _flaechen_befunde_datei(datei))
    assert datei.read_text(encoding="utf-8") != neu, "control: read_text translates the newline the rule must see"


@pytest.mark.parametrize("zeichen", ["\ufeff", "\u202e", "\u200b", "\x00", "\x1b"],
                         ids=["byte order mark", "right-to-left override", "zero width space", "NUL", "escape"])
def test_a_format_or_control_character_in_the_source_is_found(tmp_path, zeichen):
    quelle = _quelle(WORKFLOW)
    neu = quelle.replace("      - name: Install cryptography", f"      - name: Install{zeichen} cryptography", 1)
    befunde = _flaechen_befunde_datei(_als_datei(tmp_path, neu))
    assert any("a character YAML readers read apart" in str(b) for b in befunde), befunde


def test_a_comment_is_no_part_of_the_record():
    """The control: a comment does not run, so a changed comment in a recorded job is no finding."""
    quelle = _quelle(WORKFLOW)
    anker = "      contents: write        # create the GitHub Release"
    assert quelle.count(anker) == 1
    assert _flaechen_befunde(quelle.replace(anker, "      contents: write        # another comment", 1)) == []


def test_the_code_of_the_page_check_runs_only_in_a_job_that_can_only_read():
    """Way A: the page check, with the parser from the index, runs in check-release-page, whose permissions are exactly
    `contents: read`, which hands no token to a step and leaves no credential in .git/config; the gate job needs it. The
    jobs that can write or request an OIDC token are held to their recorded state (`_flaechen_befunde`), and in that state
    no step runs that code and the only installs the reader finds are the named three. A `python -m pip.__main__` step is
    found by both (Codex, reading r7 of the slice, P1 1)."""
    import yaml  # noqa: PLC0415
    quelle = _quelle(WORKFLOW)
    wf = yaml.safe_load(quelle)
    assert _flaechen_befunde(quelle) == [] and _seitencode_befunde(wf) == []
    zusatz = quelle.replace(_IN_BUILD, _PIP_SCHRITT + _IN_BUILD, 1)
    assert _seitencode_befunde(yaml.safe_load(zusatz)) and _flaechen_befunde(zusatz)
    job = wf["jobs"]["check-release-page"]
    assert job["permissions"] == {"contents": "read"}
    assert "needs" not in job and "if" not in job and "environment" not in job
    c = job["steps"][0]
    assert str(c["uses"]).startswith("actions/checkout@") and c["with"]["persist-credentials"] is False
    assert c["with"]["fetch-depth"] == 0
    assert not _TOKEN.search(json.dumps(job)), "a token is handed to or named in check-release-page"
    gezaehlt = sum(1 for j in wf["jobs"].values() for s in j.get("steps") or [] for c in _SEITENCODE if c in (s.get("run") or ""))
    assert gezaehlt == 3, "the page check no longer runs all three pieces in one place: the test reads the wrong file"


@pytest.mark.parametrize("permissions, grund", [
    ({"contents": "write", "id-token": "write", "attestations": "write"}, "the gate job as it was"),
    ({"contents": "read", "id-token": "write"}, "read access with OIDC"),
    ({"contents": "write"}, "write access"),
    (None, "the permissions of the workflow"),
], ids=["gate job", "oidc", "write", "inherited"])
def test_the_page_code_rule_finds_the_check_in_a_job_that_can_do_more(permissions, grund):
    """Gate meta: the check moved back next to `id-token: write`, or into a job with write access or inherited permissions,
    is found."""
    job = {"steps": [{"name": "s", "run": "python -m pip install --no-deps --require-hashes -r .github/pr-form-requirements.txt\n"
                                          "python scripts/release_text_hygiene.py --text-file x"}]}
    if permissions is not None:
        job["permissions"] = permissions
    assert _seitencode_befunde({"jobs": {"j": job}}), grund
    job["permissions"] = {"contents": "read"}
    assert _seitencode_befunde({"jobs": {"j": job}}) == []


_KANN_MEHR = {"contents": "write", "id-token": "write"}


@pytest.mark.parametrize("befehl", [
    "pip3.12 install markdown-it-py", "pip install markdown-it-py", "uv pip install markdown-it-py",
    "python3.12 -m pip install -r other-requirements.txt", "pipx run markdown-it", "python -m ensurepip",
    "cd x && pip3 install mdurl", "/usr/bin/pip3 install markdown-it-py", "./venv/bin/pip install mdurl",
    '"$pythonLocation/bin/pip" install markdown-it-py', "~/.local/bin/pipx run markdown-it",
    "/opt/py/bin/python3 -m pip install x", 'python -m pip install "cryptography>=42"',
], ids=["pip3.12", "pip", "uv", "python3.12 -m pip", "pipx", "ensurepip", "after cd", "absolute path", "relative path",
        "quoted variable path", "home path", "python by path", "a named install in another step"])
def test_an_install_outside_the_named_three_is_found_in_a_job_that_can_do_more(befehl):
    """Gate meta of reading r3, P1 2: a parser installed in another spelling, by another installer or from another file, in
    a job that can write or request an OIDC token, is found by the page rule and, once a token is handed to the step, by the
    token rule as well; the three named installs alone are no finding."""
    wf = {"jobs": {"j": {"permissions": _KANN_MEHR, "steps": [{"name": "s", "run": befehl}]}}}
    assert _seitencode_befunde(wf), befehl
    wf["jobs"]["j"]["steps"][0]["env"] = {"GH_TOKEN": "${{ github.token }}"}
    assert any("installs a package" in b for _, b in _token_befunde(wf, REPO)), befehl
    benannt = {"jobs": {"build-and-attest": {"permissions": _KANN_MEHR, "steps": [
        {"name": anfang + " and more", "run": "\n".join(befehle), **({"env": umgebung} if umgebung else {})}
        for (_, anfang), (befehle, umgebung) in sorted(_BENANNTE_SCHRITTE.items())]}}}
    assert _seitencode_befunde(benannt) == []


def _baujob(**aenderung) -> dict:
    """build-and-attest with the three named steps as the workflow holds them, and `aenderung` applied."""
    steps = [{"name": anfang + " (named)", "run": "\n".join(befehle), **({"env": dict(umgebung)} if umgebung else {})}
             for (_, anfang), (befehle, umgebung) in sorted(_BENANNTE_SCHRITTE.items())]
    job = {"permissions": _KANN_MEHR, "steps": steps}
    for k, v in aenderung.items():
        if k == "schritt":
            steps.append(v)
        elif k == "env_des_bauschritts":
            next(s for s in steps if s["name"].startswith("Build sdist"))["env"].update(v)
        else:
            job[k] = v
    return {"jobs": {"build-and-attest": job}}


def test_the_three_named_steps_pass_as_they_stand():
    assert _seitencode_befunde(_baujob()) == []


@pytest.mark.parametrize("aenderung, grund", [
    ({"env_des_bauschritts": {"PIP_REQUIREMENT": "page-requirements.txt"}}, "requirements from the environment"),
    ({"env": {"PIP_CONFIG_FILE": "x.conf"}}, "pip configured for the job"),
    ({"schritt": {"name": "Install cryptography again", "run": 'python -m pip install "cryptography>=42"'}},
     "a second step of the same name start"),
    ({"schritt": {"name": "s", "run": "pip\\\n3 install markdown-it-py\npython3 -c 'import markdown_it'"}},
     "an installer on a continued line"),
    ({"schritt": {"name": "s", "run": "echo a && \\\n  /usr/bin/pip install x"}}, "a path on a continued line"),
], ids=["PIP_REQUIREMENT", "PIP_CONFIG_FILE", "second step", "continued pip3", "continued path"])
def test_a_named_install_moved_out_of_its_bounds_is_found(aenderung, grund):
    """Gate meta of Codex, reading r5 of the slice, P1 1 and P1 2: each way out of the three bound steps is found."""
    assert _seitencode_befunde(_baujob(**aenderung)), grund


def test_the_workflow_holds_the_three_named_steps_exactly():
    """The binding is read against the workflow itself: each named step exists once, with the recorded commands and `env`
    field, so a change to one of them is a finding until the binding is changed with it in review."""
    import yaml  # noqa: PLC0415
    jobs = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
    for (job, anfang), (befehle, umgebung) in _BENANNTE_SCHRITTE.items():
        steps = jobs[job]["steps"]
        s = [x for x in steps if str(x.get("name") or "").startswith(anfang)]
        assert len(s) == 1 and _befehle(s[0].get("run") or "") == befehle and (s[0].get("env") or None) == umgebung, anfang
        assert _benannt(job, steps, s[0]), anfang


def test_build_and_attest_builds_only_on_the_page_the_check_recorded(tmp_path):
    """RUN: the step of build-and-attest that reads the page again, against a tagged commit that holds it. The digest of the
    check makes it pass and write that digest as its output; no digest, another one, or a page missing at the tag stops it
    before it writes an output."""
    roh = _schritt_run("build-and-attest", "The page of the tag is the page check-release-page checked")
    arbeit = tmp_path / "t"
    arbeit.mkdir()
    skript = roh.replace("/tmp/", f"{arbeit}/")
    assert skript != roh
    fuer = {"gleich": hashlib.sha256(NOTES).hexdigest(), "leer": "", "anders": "0" * 64}
    for fall, digest in fuer.items():
        welt = _welt(tmp_path / fall, NOTES.decode("utf-8"))
        ausgabe = tmp_path / fall / "github_output"
        rc, out = _lauf(welt, skript, welt["tagrepo"], CHECKED_SHA256=digest, GITHUB_OUTPUT=str(ausgabe))
        geschrieben = ausgabe.read_text(encoding="utf-8") if ausgabe.exists() else ""
        if fall == "gleich":
            assert rc == 0 and geschrieben == f"sha256={digest}\n", (fall, out)
        else:
            assert rc != 0 and geschrieben == "", (fall, out)
    welt = _welt(tmp_path / "ohne_seite", NOTES.decode("utf-8"))
    ausgabe = tmp_path / "ohne_seite" / "github_output"
    rc, out = _lauf(welt, skript, welt["tagrepo"], CHECKED_SHA256=fuer["gleich"], GITHUB_OUTPUT=str(ausgabe),
                    GITHUB_REF_NAME="v1.2.3")
    assert rc != 0 and not ausgabe.exists(), out


def test_the_draft_page_is_read_back_in_its_own_job_before_anything_is_uploaded():
    """The read-back of the draft is its own job, so a page that is not the checked file is a failed job of its own name.
    publish-pypi needs this job, so nothing is uploaded unless the draft page is the checked file, and the notice names
    this job too."""
    jobs = _jobs()
    job = jobs["check-draft-page"]
    assert job["needs"] == "build-and-attest" or job["needs"] == ["build-and-attest"]
    assert job["permissions"] == {"contents": "write"}
    steps = job["steps"]
    _, c = _schritt(steps, "Check out the tag for the read-back check")
    assert c["with"]["persist-credentials"] is False
    _, s = _schritt(steps, "The draft page is the checked file, read back from GitHub")
    assert s["env"]["REL_ID"] == "${{ needs.build-and-attest.outputs.release-id }}"
    assert s["env"]["NOTES_SHA256"] == "${{ needs.build-and-attest.outputs.notes-sha256 }}"
    run = " ".join(s["run"].replace("\\\n", " ").split())
    assert 'test -n "$REL_ID"' in run
    assert 'gh api "repos/$GITHUB_REPOSITORY/releases/$REL_ID" > "$RUNNER_TEMP/release_page_draft.json"' in run
    assert ('python3 -I scripts/release_page_matches_notes.py --release-json "$RUNNER_TEMP/release_page_draft.json" '
            '--repo "$GITHUB_REPOSITORY" --release-id "$REL_ID" --tag "$GITHUB_REF_NAME" '
            '--expect-sha256 "$NOTES_SHA256" --expect-draft true') in run
    pypi = jobs["publish-pypi"]["needs"]
    assert "check-draft-page" in ([pypi] if isinstance(pypi, str) else pypi)
    assert "check-draft-page" in jobs["orphan-draft-notice"]["needs"]


def test_the_published_page_is_compared_with_the_digest_recorded_before_the_draft_not_with_the_first_read():
    """Way A, wega_r7 P1: the second read is held against the digest the run recorded from the checked file, so a defect
    that made the first read pass cannot make the second one equal by itself."""
    job = _jobs()["publish-release"]
    steps = job["steps"]
    _, c = _schritt(steps, "Check out the tag for the read-back check")
    assert c["with"]["persist-credentials"] is False
    i, p = _schritt(steps, "Publish the draft release")
    k, s = _schritt(steps, "The published page is the checked file, read back from GitHub")
    assert i < k
    assert s["env"]["NOTES_SHA256"] == "${{ needs.build-and-attest.outputs.notes-sha256 }}"
    run = " ".join(s["run"].replace("\\\n", " ").split())
    assert 'gh api "repos/$GITHUB_REPOSITORY/releases/$REL_ID" > "$RUNNER_TEMP/release_page_published.json"' in run
    assert ('python3 -I scripts/release_page_matches_notes.py --release-json "$RUNNER_TEMP/release_page_published.json" '
            '--repo "$GITHUB_REPOSITORY" --release-id "$REL_ID" --tag "$TAG" --expect-sha256 "$NOTES_SHA256" '
            '--expect-draft false') in run
    assert "release_page_draft.json" not in run


def test_no_step_writes_the_page_another_way():
    """Read from the parsed workflow, so a comment that quotes an old form is no finding: no `run` edits a release or
    renders the page into the published file, and no `with` hands GitHub another body or lets it write one."""
    for name, job in _jobs().items():
        for step in job.get("steps", []):
            run = step.get("run") or ""
            for verboten in ("gh release edit", "gh release create", "--aus /tmp/release_notes.md\n"):
                assert verboten not in run + "\n", (name, step.get("name"), verboten)
            mit = step.get("with") or {}
            assert mit.get("generate_release_notes") in (None, False), (name, step.get("name"))
            assert "body" not in mit, (name, step.get("name"))
            if "body_path" in mit:
                assert mit["body_path"] == "/tmp/release_notes.md", (name, step.get("name"))
            # A body sent through the API is the checked file of the tag, compared with the recorded digest before;
            # counted over the commands of the step, without its comment lines.
            befehle = "\n".join(z for z in run.splitlines() if not z.lstrip().startswith("#"))
            assert befehle.count("body=") == befehle.count(_PATCH_BODY), (name, step.get("name"))
            if "-X PATCH" in befehle:
                assert _PATCH_BODY in befehle, (name, step.get("name"))
                assert befehle.index(_VERGLEICH) < befehle.index("-X PATCH"), (name, step.get("name"))


# --- the publishing sends the checked bytes, and the notice measures what is left (Codex r1) -----------------------

_PATCH_BODY = '-F body=@"$RUNNER_TEMP/release_notes.md"'
_VERGLEICH = 'if [ -z "${NOTES_SHA256:-}" ] || [ "$got" != "$NOTES_SHA256" ]; then'

# A fake `gh` for the RUN cases: it keeps one release object in a state file, answers the reads the steps make, applies a
# PATCH to that object the way the REST API does for these fields, and can fail the listing.
_FAKE_GH = '''#!{python}
import json, os, sys
pfad = os.environ["FAKE_GH_STATE"]
with open(pfad, encoding="utf-8") as h:
    st = json.load(h)
a = sys.argv[1:]
st.setdefault("calls", []).append(a)
def fertig(rc, out=None):
    with open(pfad, "w", encoding="utf-8") as h:
        json.dump(st, h)
    if out is not None:
        print(out)
    sys.exit(rc)
if not a or a[0] != "api":
    fertig(2)
a = a[1:]
methode = "GET"
if "-X" in a:
    i = a.index("-X")
    methode = a[i + 1]
    del a[i:i + 2]
pfad_api, rest = a[0], a[1:]
rel = st["release"]
if pfad_api.endswith("/releases?per_page=100"):
    if st.get("listing_fails"):
        fertig(1)
    fertig(0, json.dumps([rel] + st.get("others", [])))
if methode == "PATCH":
    for flag, kv in zip(rest[0::2], rest[1::2]):
        k, _, v = kv.partition("=")
        if flag == "-F" and v.startswith("@"):
            with open(v[1:], "rb") as h:
                v = h.read().decode("utf-8")
        elif flag == "-F" and v in ("true", "false"):
            v = v == "true"
        rel[k] = v
    fertig(0, json.dumps(rel))
if "--jq" in rest:
    feld = rest[rest.index("--jq") + 1]
    if feld == ".tag_name":
        fertig(0, rel["tag_name"])
    fertig(0, "true" if rel["draft"] is True else "false")
fertig(0, json.dumps(rel))
'''


def _welt(tmp_path: Path, body: str, *, draft: bool = True, notes: bytes = NOTES, **state) -> dict:
    """A tagged commit that holds the page, a fake gh with one release object, and the env of the steps."""
    tagrepo = tmp_path / "tag"
    (tagrepo / "release_notes").mkdir(parents=True)
    (tagrepo / "release_notes" / f"RELEASE_NOTES_{TAG}_house_form.md").write_bytes(notes)
    home = tmp_path / "home"
    home.mkdir()
    git_env = {"HOME": str(home), "XDG_CONFIG_HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1",
               "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    for befehl in (["init", "-q"], ["add", "-A"],
                   ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                    "-c", "core.hooksPath=/dev/null", "commit", "-q", "-m", "tag"]):
        subprocess.run(["git", *befehl], cwd=str(tagrepo), env=git_env, check=True, capture_output=True, timeout=60)
    sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(tagrepo), env=git_env, check=True, capture_output=True,
                         text=True, timeout=60).stdout.strip()
    binord = tmp_path / "bin"
    binord.mkdir()
    gh = binord / "gh"
    gh.write_text(_FAKE_GH.replace("{python}", sys.executable), encoding="utf-8")
    gh.chmod(0o755)
    zustand = tmp_path / "gh_state.json"
    zustand.write_text(json.dumps({"release": _release(body, draft=draft), **state}), encoding="utf-8")
    runner = tmp_path / "runner"
    runner.mkdir()
    env = dict(git_env, PATH=f"{binord}{os.pathsep}{git_env['PATH']}", FAKE_GH_STATE=str(zustand),
               GITHUB_REPOSITORY=REPO_NAME, GITHUB_REF_NAME=TAG, TAG=TAG, REL_ID=str(REL_ID), MAKE_LATEST="true",
               NOTES_SHA256=hashlib.sha256(notes).hexdigest(), GITHUB_SHA=sha, RUNNER_TEMP=str(runner))
    return {"env": env, "tagrepo": tagrepo, "zustand": zustand}


def _lauf(welt: dict, script: str, cwd: Path, **env) -> tuple:
    """RUN: the shell of a step as GitHub runs it (bash --noprofile --norc -eo pipefail)."""
    r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script], cwd=str(cwd),
                       env=dict(welt["env"], **env), capture_output=True, text=True, timeout=120)
    return r.returncode, r.stdout + r.stderr


def _zustand(welt: dict) -> dict:
    return json.loads(welt["zustand"].read_text(encoding="utf-8"))


def _schritt_run(job: str, anfang: str) -> str:
    return _schritt(_jobs()[job]["steps"], anfang)[1]["run"]


def test_publishing_sends_the_checked_bytes_even_when_the_draft_changed_after_its_read(tmp_path):
    """RUN. Codex r1 P0 2: the draft page was read before the upload, and a PATCH with only draft=false published whatever
    body the draft held by then. Here the draft is changed after its read; publishing must put the checked file of the tag
    on the page, and the read-back of the published page must pass. The second half removes the body from the PATCH and
    shows that the case falls without it."""
    geaendert = NOTES.decode("utf-8").replace("One line", "Another line")
    publish = _schritt_run("publish-release", "Publish the draft release")
    rueck = _schritt_run("publish-release", "The published page is the checked file, read back from GitHub")
    welt = _welt(tmp_path / "mit", geaendert)
    rc, out = _lauf(welt, publish, welt["tagrepo"])
    assert rc == 0, out
    rel = _zustand(welt)["release"]
    assert rel["body"].encode("utf-8") == NOTES and rel["draft"] is False and rel["make_latest"] == "true"
    rc, out = _lauf(welt, rueck, REPO)
    assert rc == 0, out
    assert publish.count(_PATCH_BODY) == 1
    ohne = publish.replace(" " + _PATCH_BODY, "")
    welt = _welt(tmp_path / "ohne", geaendert)
    rc, out = _lauf(welt, ohne, welt["tagrepo"])
    assert rc == 0, out
    assert _zustand(welt)["release"]["body"] == geaendert
    rc, out = _lauf(welt, rueck, REPO)
    assert rc == 1, out


def test_publishing_holds_the_tag_of_the_draft_and_sends_it(tmp_path):
    """RUN. Codex, reading r1 of the release page slice, P1 1: the URL binds the repository and the id, not the tag. A draft
    moved to another tag after its read-back is not published; a draft at the tag of the run is published with that tag
    set in the same PATCH, which closes the time between the read and the PATCH."""
    publish = _schritt_run("publish-release", "Publish the draft release")
    welt = _welt(tmp_path / "verschoben", NOTES.decode("utf-8"))
    st = _zustand(welt)
    st["release"]["tag_name"] = "v9.9.9"
    welt["zustand"].write_text(json.dumps(st), encoding="utf-8")
    rc, out = _lauf(welt, publish, welt["tagrepo"])
    assert rc != 0 and "carries the tag 'v9.9.9'" in out, out
    st = _zustand(welt)
    assert st["release"]["draft"] is True and not any("PATCH" in c for c in st["calls"]), st["calls"]
    welt = _welt(tmp_path / "gleich", NOTES.decode("utf-8"))
    rc, out = _lauf(welt, publish, welt["tagrepo"])
    assert rc == 0, out
    patch = [c for c in _zustand(welt)["calls"] if "PATCH" in c]
    assert len(patch) == 1 and f"tag_name={TAG}" in patch[0], patch


@pytest.mark.parametrize("notes_sha256", ["", "0" * 64, hashlib.sha256(b"another file").hexdigest()])
def test_publishing_stops_before_the_patch_when_the_page_of_the_tag_is_not_the_checked_file(tmp_path, notes_sha256):
    """RUN. No recorded digest, or one the page of the tag does not have: nothing is published."""
    welt = _welt(tmp_path, NOTES.decode("utf-8"))
    rc, out = _lauf(welt, _schritt_run("publish-release", "Publish the draft release"), welt["tagrepo"],
                    NOTES_SHA256=notes_sha256)
    assert rc != 0, out
    st = _zustand(welt)
    assert st["release"]["draft"] is True
    assert not any("PATCH" in c for c in st["calls"]), st["calls"]


def test_the_draft_read_back_step_refuses_a_changed_draft(tmp_path):
    """RUN: the step of check-draft-page against a draft whose body is not the checked file."""
    welt = _welt(tmp_path, NOTES.decode("utf-8") + "\n")
    rc, out = _lauf(welt, _schritt_run("check-draft-page", "The draft page is the checked file"), REPO)
    assert rc == 1, out
    welt = _welt(tmp_path / "gleich", NOTES.decode("utf-8"))
    rc, out = _lauf(welt, _schritt_run("check-draft-page", "The draft page is the checked file"), REPO)
    assert rc == 0, out


_NACH_DEM_ENTWURF = ("List the releases after a failed draft step", "Say what the failed draft step left behind")
_MELDER = ("List the releases of the repository", "Say what the run left behind")


def _schritte_run(job: str, anfaenge: tuple) -> str:
    """The shells of consecutive steps of one job, joined in their order, as the runner runs them one after the other."""
    steps = _jobs()[job]["steps"]
    treffer = [_schritt(steps, a) for a in anfaenge]
    assert [i for i, _ in treffer] == list(range(treffer[0][0], treffer[0][0] + len(treffer))), treffer
    return "\n".join(s["run"] for _, s in treffer)


def _notiz(tmp_path: Path, **state) -> tuple:
    """RUN: the two steps that build-and-attest runs after its draft step failed, as the python of this suite runs them."""
    welt = _welt(tmp_path, NOTES.decode("utf-8"), **state)
    skript = _schritte_run("build-and-attest", _NACH_DEM_ENTWURF).replace("python scripts/", f"{sys.executable} scripts/")
    return _lauf(welt, skript, REPO, REL_ID="")


def test_the_notice_names_a_draft_that_a_failed_upload_left_without_a_release_id(tmp_path):
    """RUN. Codex r1 P0 1: the draft step creates the draft and then uploads; a failed upload fails the build and names no
    release id. The notice finds the draft by its tag and names its id, with the remedy by that id."""
    rc, out = _notiz(tmp_path)
    assert rc == 0, out
    assert "title=A draft of this tag is not published" in out and f"(id {REL_ID})" in out
    assert "no DOI" not in out and "no public release" not in out and "Whether this run made it is NOT MEASURED" in out
    assert f"gh api -X DELETE repos/{REPO_NAME}/releases/{REL_ID}" in out
    assert "build-and-attest=failure" in out


def test_the_notice_says_the_release_is_public_after_a_failed_read_back_of_the_published_page(tmp_path):
    """RUN. Codex r1 P1 1: after a failed read-back of the published page the release IS public; the notice says that and
    offers no deletion."""
    welt = _welt(tmp_path, NOTES.decode("utf-8"), draft=False)
    rc, out = _lauf(welt, _schritte_run("orphan-draft-notice", _MELDER), REPO,
                    BUILD="success", PAGE="success", PYPI="success", PUB="failure")
    assert rc == 0, out
    assert "IS public" in out and "DELETE" not in out and "is not published" not in out


def test_the_notice_says_not_measured_when_the_listing_cannot_be_read(tmp_path):
    rc, out = _notiz(tmp_path, listing_fails=True)
    assert rc == 0, out
    assert "NOT MEASURED" in out and "No release" not in out and "left behind" not in out


def _notice(tmp_path: Path, roh: str, *extra: str) -> tuple:
    lj = tmp_path / "releases.json"
    lj.write_text(roh, encoding="utf-8")
    r = subprocess.run([sys.executable, "-I", str(NOTICE), "--releases-json", str(lj), "--repo", REPO_NAME, "--tag", TAG,
                        *extra], capture_output=True, text=True, timeout=60)
    return r.returncode, r.stdout + r.stderr


@pytest.mark.parametrize("roh", ["", "{", "null", "{}", "[1]", '"x"'])
def test_a_listing_that_is_no_list_of_releases_is_not_measured(tmp_path, roh):
    rc, out = _notice(tmp_path, roh)
    assert rc == 0, out
    assert "NOT MEASURED" in out and "No release" not in out


@pytest.mark.parametrize("objekte, erwartet", [
    ([{}], "without a readable tag"),
    ([{"id": 7, "tag_name": 9, "draft": True}], "without a readable tag"),
    ([{"id": 12, "tag_name": ""}], "without a readable tag"),
    ([_release("x") | {"draft": 1}], "names no draft state"),
    ([_release("x") | {"draft": "true"}], "names no draft state"),
], ids=["empty object", "tag not a string", "empty tag", "draft 1", "draft a string"])
def test_an_entry_the_notice_cannot_read_is_not_measured(tmp_path, objekte, erwartet):
    """Codex, reading r4 of the release page slice, P2 4: an object without a readable tag made the notice say that no
    release carries the tag, and `draft: 1` compared equal to True and fell out of every list. Now each is NOT MEASURED."""
    rc, out = _notice(tmp_path, json.dumps(objekte), "--release-id", str(REL_ID))
    assert rc == 0, out
    assert erwartet in out and "NOT MEASURED" in out, out
    assert "title=No release of this tag" not in out, out
    assert "not published now" not in out and "IS public" not in out, out
    if erwartet == "names no draft state":   # the id of the run IS listed with the tag, so it is not said to be missing
        assert "is not listed" not in out, out


def test_the_release_read_by_its_id_without_a_tag_names_the_tag_not_measured(tmp_path):
    """Codex, reading r5 of the slice, P2 5: the release read by its id without a tag was said to carry the tag None."""
    for objekt in ({"id": REL_ID, "draft": True}, {"id": REL_ID, "draft": True, "tag_name": ""}):
        eins = tmp_path / "eins.json"
        eins.write_text(json.dumps(objekt), encoding="utf-8")
        rc, out = _notice(tmp_path, json.dumps([]), "--release-id", str(REL_ID), "--release-by-id-json", str(eins))
        assert rc == 0 and "has a tag that is NOT MEASURED and is a draft" in out, out
        assert "the tag None" not in out and "the tag ''" not in out, out


@pytest.mark.parametrize("ohne_id", [None, "12", True, 0, -3, 1.5], ids=["missing", "a string", "true", "zero", "negative",
                                                                     "a float"])
def test_a_release_whose_id_is_not_read_is_never_named_by_an_id(tmp_path, ohne_id):
    """Codex, reading r6 of the slice, P2 2: a draft of the tag without an id was named `id None`, and the line offered a
    DELETE path ending in /None. An id is a positive integer; anything else is NOT MEASURED and gets no command."""
    r = _release("x")
    if ohne_id is None:
        del r["id"]
    else:
        r["id"] = ohne_id
    rc, out = _notice(tmp_path, json.dumps([r]), "--release-id", str(REL_ID))
    assert rc == 0, out
    assert "not published now" in out and "1 whose id is NOT MEASURED" in out, out
    assert "DELETE" not in out and "None" not in out.replace("None of the", ""), out
    assert "no command to discard it is given" in out, out
    # the id of the run is not said to be missing while a release of the listing has no readable id
    assert "is not listed" not in out and "whether the listing shows it is NOT MEASURED" in out, out
    # the same release read by its id without a readable id is not read
    eins = tmp_path / "eins.json"
    eins.write_text(json.dumps(r), encoding="utf-8")
    rc, out = _notice(tmp_path, json.dumps([]), "--release-id", str(REL_ID), "--release-by-id-json", str(eins))
    assert rc == 0 and "could not be read directly; its state is NOT MEASURED" in out, out


def test_the_release_of_the_run_under_another_tag_is_named_with_that_tag(tmp_path):
    """Codex, reading r7 of the slice, P2 3: the release of the run, listed under another tag, was titled "not listed";
    and an unread id under another tag was not counted as an uncertainty."""
    rc, out = _notice(tmp_path, json.dumps([_release("x", tag="v9.8.8")]), "--release-id", str(REL_ID))
    assert rc == 0 and "carries another tag" in out and "'v9.8.8', not " + TAG in out, out
    assert "is not listed" not in out, out
    ohne = _release("x", tag="v9.8.8")
    del ohne["id"]
    rc, out = _notice(tmp_path, json.dumps([ohne]), "--release-id", str(REL_ID))
    assert rc == 0 and "whether the listing shows it is NOT MEASURED" in out and "is not listed" not in out, out
    rc, out = _notice(tmp_path, json.dumps([_release("x", tag="v9.8.8", rel_id=7)]), "--release-id", str(REL_ID))
    assert rc == 0 and "is not listed" in out and "none of the 1 releases read shows" in out, out


def test_a_draft_with_a_read_id_keeps_its_command_beside_one_without(tmp_path):
    ohne = _release("x", rel_id=REL_ID + 1)
    del ohne["id"]
    rc, out = _notice(tmp_path, json.dumps([ohne, _release("x")]), "--release-id", str(REL_ID))
    assert rc == 0, out
    assert f"id {REL_ID} and 1 whose id is NOT MEASURED" in out, out
    assert f"gh api -X DELETE repos/{REPO_NAME}/releases/{REL_ID}" in out and "is not listed" not in out, out


@pytest.mark.parametrize("draft", [1, [], {}, None, "false"])
def test_the_release_read_by_its_id_names_a_draft_state_only_as_a_boolean(tmp_path, draft):
    eins = tmp_path / "eins.json"
    eins.write_text(json.dumps(_release("x") | {"draft": draft}), encoding="utf-8")
    rc, out = _notice(tmp_path, json.dumps([]), "--release-id", str(REL_ID), "--release-by-id-json", str(eins))
    assert rc == 0, out
    assert "is of no readable draft state, read directly by its id" in out, out


def test_a_release_of_another_tag_counts_for_nothing(tmp_path):
    rc, out = _notice(tmp_path, json.dumps([_release("x", tag="v9.8.8")]))
    assert rc == 0, out
    assert "title=No release of this tag" in out and "left behind" not in out


@pytest.mark.parametrize("objekt", [
    _release("x", repo="someone/proofbundle"),
    {"id": REL_ID, "tag_name": TAG, "draft": True, "body": "x"},
    {"id": REL_ID, "tag_name": TAG, "draft": True, "body": "x", "url": None},
], ids=["another repository", "no url", "url null"])
def test_a_release_of_the_tag_whose_repository_is_not_readable_is_not_measured(tmp_path, objekt):
    """Codex, reading r3 of the release page slice, P2 4: an object with the tag whose url is missing or names another
    repository was dropped, and the notice said none of the releases carries the tag. Now its state is NOT MEASURED, and
    "no release of this tag" is said only when no object carries the tag."""
    rc, out = _notice(tmp_path, json.dumps([objekt]))
    assert rc == 0, out
    assert "whose repository is not readable as" in out and "NOT MEASURED" in out, out
    assert "title=No release of this tag" not in out and "not published now" not in out, out


def test_a_release_without_a_draft_state_and_an_unlisted_release_id_are_said(tmp_path):
    r = _release("x")
    del r["draft"]
    rc, out = _notice(tmp_path, json.dumps([r]), "--release-id", "42")
    assert rc == 0, out
    assert "names no draft state" in out and "release id 42" in out
    rc, out = _notice(tmp_path, json.dumps([]), "--release-id", "")
    assert "title=No release of this tag" in out and "release id" not in out


def test_the_notice_job_fires_after_a_built_run_whenever_a_later_job_did_not_succeed():
    """The `if` of the notice job, evaluated for every combination of the four results it reads: it fires exactly when the
    build succeeded and one of the three later jobs did not. A failed build is the case of the steps below."""
    job = _jobs()["orphan-draft-notice"]
    assert job["permissions"] == {"contents": "write"}
    _, c = _schritt(job["steps"], "Check out the tag for the notice")
    assert c["with"]["persist-credentials"] is False
    namen = ["build-and-attest", "check-draft-page", "publish-pypi", "publish-release"]
    assert job["needs"] == namen
    ausdruck = " ".join(job["if"].split())
    assert ausdruck.startswith("always() && needs.build-and-attest.result == 'success' && ")
    py = ausdruck.replace("always()", "True").replace("&&", " and ").replace("||", " or ")
    py = re.sub(r"needs\.([a-z-]+)\.result", lambda m: f"R[{m.group(1)!r}]", py)
    assert re.fullmatch(r"[\sA-Za-z\[\]'()=!-]+", py), py
    for werte in itertools.product(["success", "failure", "cancelled", "skipped"], repeat=4):
        R = dict(zip(namen, werte))
        soll = werte[0] == "success" and any(w != "success" for w in werte[1:])
        assert eval(py, {"__builtins__": {}}, {"R": R}) == soll, R  # noqa: S307


_BEDINGUNG = "(failure() || cancelled()) && steps.before_draft.outputs.reached == 'true'"


def test_a_failed_or_cancelled_draft_step_is_reported_by_the_last_steps_of_its_own_job():
    """Codex r1 P0 1 without a job under always() that runs after a failed gate, and a cancelled draft step as well (reading
    r1 of the slice, P1 2): a mark without a condition stands right before the draft step, so it is set only when the gate,
    the audit-output step and the build passed; the two steps stand last and run on that mark after a failure or a
    cancellation. Evaluated for every combination: they never run without the mark."""
    steps = _jobs()["build-and-attest"]["steps"]
    i, marke = _schritt(steps, "The draft step is reached")
    j, _ = _schritt(steps, "Create the GitHub Release as a DRAFT")
    assert steps[j].get("id") == "draft" and marke.get("id") == "before_draft"
    assert "if" not in marke and not marke.get("continue-on-error", False)
    assert marke["run"].strip() == 'echo "reached=true" >> "$GITHUB_OUTPUT"'
    k, liste = _schritt(steps, _NACH_DEM_ENTWURF[0])
    m, notiz = _schritt(steps, _NACH_DEM_ENTWURF[1])
    assert (i, j, k, m) == (len(steps) - 4, len(steps) - 3, len(steps) - 2, len(steps) - 1)
    for s in (liste, notiz):
        assert " ".join(s["if"].split()) == _BEDINGUNG, s["if"]
    assert notiz["env"]["REL_ID"] == liste["env"]["REL_ID"] == "${{ steps.draft.outputs.id }}"
    for fehlschlag, abbruch, erreicht in itertools.product([True, False], repeat=3):
        py = _BEDINGUNG.replace("failure()", str(fehlschlag)).replace("cancelled()", str(abbruch)).replace(
            "steps.before_draft.outputs.reached == 'true'", str(erreicht)).replace("||", " or ").replace("&&", " and ")
        assert eval(py, {"__builtins__": {}}, {}) == ((fehlschlag or abbruch) and erreicht)  # noqa: S307


@pytest.mark.parametrize("job, anfaenge", [("build-and-attest", _NACH_DEM_ENTWURF), ("orphan-draft-notice", _MELDER)])
def test_the_script_of_the_tag_reads_the_listing_without_a_token(job, anfaenge):
    """The step with the token runs `gh api` and no code of the repository; the step that runs the notice script of the
    tag carries no token in its environment and names none in its shell."""
    steps = _jobs()[job]["steps"]
    _, liste = _schritt(steps, anfaenge[0])
    _, notiz = _schritt(steps, anfaenge[1])
    assert liste["env"]["GH_TOKEN"] == "${{ github.token }}" and set(liste["env"]) == {"GH_TOKEN", "REL_ID"}
    befehle = [z.strip() for z in liste["run"].splitlines() if z.strip() and not z.strip().startswith("#")]
    assert not any("python" in z or "scripts/" in z for z in befehle), befehle
    assert any(z.startswith("if ! gh api ") for z in befehle), befehle
    alles = json.dumps(notiz)
    for wort in ("GH_TOKEN", "GITHUB_TOKEN", "github.token", "secrets."):
        assert wort not in alles, (job, wort)
    assert "scripts/release_orphan_notice.py" in notiz["run"]


def test_the_notice_says_what_the_listing_holds_and_reads_the_release_of_the_run_by_its_id(tmp_path):
    """Codex, reading r1 of the release page slice, P1 3. A listing without the tag does not show that the run stopped
    before a draft, and a public release in it does not show when it was published. The release named by the run is read
    directly by its id when the step could read it, and is NOT MEASURED when it could not."""
    rc, out = _notice(tmp_path, json.dumps([]))
    assert rc == 0 and "title=No release of this tag" in out and "NOT MEASURED" in out, out
    assert "stopped before a draft" not in out
    rc, out = _notice(tmp_path, json.dumps([_release("x", draft=False)]))
    assert "IS public" in out and "not determined by this listing" in out and "after publishing" not in out, out
    eins = tmp_path / "eins.json"
    eins.write_text(json.dumps(_release("x", tag="v9.9.9")), encoding="utf-8")
    rc, out = _notice(tmp_path, json.dumps([]), "--release-id", str(REL_ID), "--release-by-id-json", str(eins))
    assert f"The release id {REL_ID} carries the tag 'v9.9.9' and is a draft, read directly by its id" in out, out
    leer = tmp_path / "leer.json"
    leer.write_text("", encoding="utf-8")
    rc, out = _notice(tmp_path, json.dumps([]), "--release-id", str(REL_ID), "--release-by-id-json", str(leer))
    assert f"The release id {REL_ID} of this run could not be read directly; its state is NOT MEASURED" in out, out
    rc, out = _notice(tmp_path, json.dumps([]), "--release-id", str(REL_ID))
    assert "read directly" not in out


#: A token in any notation GitHub reads (Codex, reading r3 of the slice, P1 1, found `${{ github['token'] }}` past a list of
#: fixed strings): the property `token` of the github context by dot or index, the secrets context by dot or index, and
#: the names of the runner's tokens. The exception in tests/test_release_digests_resolve_at_the_tag.py reads a closed surface
#: instead (reading r4, P1 1: `toJSON(github)` hands the whole context over); this list only finds a step that is handed one.
_TOKEN = re.compile(r"(?i)github\s*(?:\.\s*token\b|\[\s*['\"]token['\"]\s*\])|secrets\s*[.\[]|GITHUB_TOKEN|GH_TOKEN"
                    r"|ACTIONS_(?:ID_TOKEN|RUNTIME_TOKEN)")
_PYTHON = re.compile(r"(?:^|[\s;&|(])(python(?:3(?:\.\d+)?)?(?:\s+-[A-Za-z]+)*\s+\S+)")


#: An expression that hands over a whole context or anything of `secrets` (Codex, reading r4 of the slice, P1 1:
#: `${{ toJSON(github) }}` holds github.token). Read inside `${{ ... }}` only, so a plain word `github` is no finding.
_GANZER_KONTEXT = re.compile(r"\bgithub\b(?!\s*[.\[])|\bsecrets\b")


def _hat_token(*bereiche) -> bool:
    texte = [str(k) + "=" + str(v) for b in bereiche for k, v in (b or {}).items()]
    return any(_TOKEN.search(x) for x in texte) or any(
        _GANZER_KONTEXT.search(a) for x in texte for a in re.findall(r"\$\{\{(.*?)\}\}", x, re.S))


def _token_befunde(wf: dict, repo: Path) -> list:
    """What breaks the rule in a parsed workflow: a step that is handed a token, through its own `env`, the `env` of its job
    or of the workflow, or its `with:`, installs a package or runs Python other than a script of the tag in isolated mode
    that imports only the standard library."""
    import ast  # noqa: PLC0415
    befunde = []
    for name, job in (wf.get("jobs") or {}).items():
        for s in job.get("steps") or []:
            if not _hat_token(wf.get("env"), job.get("env"), s.get("env"), s.get("with")):
                continue
            wer = (name, s.get("name"))
            befehle = _befehle(s.get("run") or "")
            if any(_installiert(z) for z in befehle):   # every installer this reading knows (readings r3 to r5, P1 2)
                befunde.append((wer, "installs a package"))
            for z in befehle:
                for aufruf in _PYTHON.findall(z):
                    m = re.fullmatch(r"python3? -I (scripts/[A-Za-z0-9_]+\.py)", aufruf)
                    if not m:
                        befunde.append((wer, f"runs {aufruf!r}"))
                        continue
                    try:
                        baum = ast.parse((repo / m.group(1)).read_text(encoding="utf-8"))
                    except (OSError, SyntaxError):
                        befunde.append((wer, f"runs {m.group(1)}, which cannot be read"))
                        continue
                    module = {a.name.split(".")[0] for n in ast.walk(baum) if isinstance(n, ast.Import) for a in n.names}
                    module |= {(n.module or "").split(".")[0] for n in ast.walk(baum)
                               if isinstance(n, ast.ImportFrom) and n.level == 0}
                    fremd = sorted(x for x in module if x != "__future__" and x not in sys.stdlib_module_names)
                    if fremd:
                        befunde.append((wer, f"runs {m.group(1)}, which imports {fremd}"))
    return befunde


def test_no_step_handed_a_token_installs_a_package_or_runs_code_of_the_index():
    """THE CLASS OF P1 7 AS FAR AS A STEP IS HANDED A TOKEN (Codex, readings r1 and r2 of the release page slice). A token
    handed to a step through its `env`, the `env` of its job or of the workflow, or its `with:` reaches no package from the
    index: such a step installs nothing, and every Python it runs is a script of the tag in isolated mode that imports only
    the standard library.

    WHAT THIS DOES NOT COVER, NAMED (reading r2, P1 1 and P1 2): a job with `id-token: write` lets every step request an
    OIDC token, an action reaches `github.token` without being handed it, and the steps of a job share one runner. For the
    CommonMark parser that is closed by Way A (17 December 2026, the case above): the page check runs in a job that can
    only read. In build-and-attest, pip still installs cryptography, build and rfc8785 next to `id-token: write`; that
    class has its own supply-chain slice before the tag of 7.1.0."""
    import yaml  # noqa: PLC0415
    wf = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    gezaehlt = sum(1 for j in wf["jobs"].values() for s in j.get("steps") or []
                   if _hat_token(wf.get("env"), j.get("env"), s.get("env"), s.get("with")))
    assert gezaehlt >= 5, "fewer steps are handed a token than release.yml has: the test reads the wrong file"
    assert _token_befunde(wf, REPO) == []


@pytest.mark.parametrize("wf, grund", [
    ({"jobs": {"j": {"env": {"GH_TOKEN": "${{ github.token }}"}, "steps": [{"name": "s", "run": "pip install x"}]}}},
     "installs a package"),
    ({"env": {"T": "${{ secrets.X }}"}, "jobs": {"j": {"steps": [{"name": "s", "run": "python3.12 -I scripts/a.py"}]}}},
     "runs 'python3.12 -I scripts/a.py'"),
    ({"jobs": {"j": {"steps": [{"name": "s", "with": {"token": "${{ github.token }}"}, "run": "python -m pip list"}]}}},
     "installs a package"),
    ({"jobs": {"j": {"steps": [{"name": "s", "env": {"GH_TOKEN": "x"}, "run": "python3 -I scripts/does_not_exist.py"}]}}},
     "cannot be read"),
    ({"jobs": {"j": {"steps": [{"name": "s", "env": {"GH_TOKEN": "x"}, "run": "python3 scripts/release_orphan_notice.py"}]}}},
     "runs 'python3 scripts/release_orphan_notice.py'"),
    ({"jobs": {"j": {"steps": [{"name": "s", "env": {"GH_TOKEN": "x"}, "run": "python3 -I scripts/release_text_hygiene.py"}]}}},
     "imports"),
    ({"jobs": {"j": {"steps": [{"name": "s", "env": {"T": "${{ github['token'] }}"}, "run": "pip3.12 install markdown-it-py"}]}}},
     "installs a package"),
    ({"jobs": {"j": {"steps": [{"name": "s", "env": {"T": "${{ secrets['X'] }}"}, "run": "uv pip install x"}]}}},
     "installs a package"),
    ({"jobs": {"j": {"steps": [{"name": "s", "env": {"C": "${{ toJSON(github) }}"}, "run": "/usr/bin/pip3 install x"}]}}},
     "installs a package"),
    ({"jobs": {"j": {"steps": [{"name": "s", "env": {"C": "${{ toJSON(secrets) }}"}, "run": "pip install x"}]}}},
     "installs a package"),
], ids=["job env", "workflow env and a versioned python", "with", "a script that cannot be read",
        "python without -I", "a script that imports a package", "token by index and pip3.12", "secret by index and uv",
        "the whole github context", "the whole secrets context"])
def test_the_class_check_finds_each_way_a_token_and_index_code_meet(wf, grund):
    """Gate meta: each counterexample of reading r2, P1 2 is found (job env, workflow env, `with:`, `python3.12`), and so are
    a call without -I and a script of the tag that imports a package."""
    befunde = _token_befunde(wf, REPO)
    assert any(grund in b for _, b in befunde), befunde


def test_a_draft_and_a_public_release_of_one_tag_are_each_said_as_they_are(tmp_path):
    """Codex, reading r2 of the release page slice, P1 3: a draft beside a public release of the same tag. Each is reported
    by its id; the line of the draft says nothing about a DOI or the absence of a public release."""
    zwei = [_release("x", rel_id=1, draft=True), _release("y", rel_id=2, draft=False)]
    rc, out = _notice(tmp_path, json.dumps(zwei))
    assert rc == 0 and "(id 1)" in out and "IS public" in out and "(id 2)" in out, out
    assert "no DOI" not in out and "no public release" not in out


def test_an_unreadable_listing_leaves_the_read_by_id_standing(tmp_path):
    """Codex, reading r2 of the release page slice, P1 4: the two reads are judged apart."""
    eins = tmp_path / "eins.json"
    eins.write_text(json.dumps(_release("x", draft=True)), encoding="utf-8")
    rc, out = _notice(tmp_path, "", "--release-id", str(REL_ID), "--release-by-id-json", str(eins))
    assert rc == 0 and "could not be read, so which releases" in out and "NOT MEASURED" in out, out
    assert f"The release id {REL_ID} carries the tag '{TAG}' and is a draft, read directly by its id" in out, out
