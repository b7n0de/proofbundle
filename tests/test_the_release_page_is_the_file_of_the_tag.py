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

LIMITS. The workflow cases read the text of `release.yml`, not a run of it; what GitHub stores is measured on the page of
7.0.0, whose body read through the API is byte for byte `release_notes/RELEASE_NOTES_v7.0.0.md` at the tag (measured
13 December 2026 20:31Z, sha256 6e2bb5ab…, 72553 bytes, LF line ends).
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "release_page_matches_notes.py"
HYGIENE = REPO / "scripts" / "release_text_hygiene.py"
WORKFLOW = REPO / ".github" / "workflows" / "release.yml"
RN = REPO / "release_notes"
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
    seite = (RN / "RELEASE_NOTES_v7.0.0_house_form.md").read_text(encoding="utf-8")
    technisch = (RN / "RELEASE_NOTES_v7.0.0.md").read_text(encoding="utf-8")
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


# --- the workflow ---------------------------------------------------------------------------------------------------


def _jobs() -> dict:
    import yaml  # noqa: PLC0415 - as in the other workflow cases of this suite
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]


def _schritt(steps: list, anfang: str) -> tuple:
    treffer = [(i, s) for i, s in enumerate(steps) if str(s.get("name", "")).startswith(anfang)]
    assert len(treffer) == 1, (anfang, [s.get("name") for s in steps])
    return treffer[0]


def test_the_page_is_taken_from_the_commit_of_the_tag_and_held_to_the_house_form_before_the_draft():
    steps = _jobs()["build-and-attest"]["steps"]
    i, s = _schritt(steps, "Formpruefer ueber Tag-Text und Release-Notiz")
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
    j, d = _schritt(steps, "Create the GitHub Release as a DRAFT")
    assert i < j
    assert d["with"]["body_path"] == "/tmp/release_notes.md"
    assert d["with"]["generate_release_notes"] is False
    assert _jobs()["build-and-attest"]["outputs"]["notes-sha256"] == "${{ steps.notes.outputs.sha256 }}"


def test_the_draft_page_is_read_back_in_its_own_job_before_anything_is_uploaded():
    """The read-back of the draft is its own job: a failed check inside the job that made the draft would leave a draft
    behind that orphan-draft-notice, which fires only after a build that succeeded, would not report. publish-pypi needs
    this job, so nothing is uploaded unless the draft page is the checked file, and the notice names this job too."""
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
    run = " ".join(s["run"].split())
    assert 'test -n "$REL_ID"' in run
    assert 'gh api "repos/$GITHUB_REPOSITORY/releases/$REL_ID" > /tmp/release_page_draft.json' in run
    assert ('python3 -I scripts/release_page_matches_notes.py --release-json /tmp/release_page_draft.json '
            '--repo "$GITHUB_REPOSITORY" --release-id "$REL_ID" --tag "$GITHUB_REF_NAME" '
            '--expect-sha256 "$NOTES_SHA256" --expect-draft true') in run
    pypi = jobs["publish-pypi"]["needs"]
    assert "check-draft-page" in ([pypi] if isinstance(pypi, str) else pypi)
    notice = jobs["orphan-draft-notice"]
    assert "check-draft-page" in notice["needs"]
    assert "needs.check-draft-page.result != 'success'" in notice["if"]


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
    run = " ".join(s["run"].split())
    assert 'gh api "repos/$GITHUB_REPOSITORY/releases/$REL_ID" > /tmp/release_page_published.json' in run
    assert ('python3 -I scripts/release_page_matches_notes.py --release-json /tmp/release_page_published.json '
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
