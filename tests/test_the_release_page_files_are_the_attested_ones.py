"""The files a tag run attaches to the draft release are exactly the attested ones, checked right before the draft.

Owner answer B on card OA-969bbef1b7 (reading of the 7.0.0 release plan, round 30): the core rule asks that each
artifact made after the signing GO is checked before it is published and that its SHA-256 stands in the log of the
run. `scripts/release_page_files_match_attested.py` is that check for every file the draft step uploads;
`release.yml` runs it and then `gh attestation verify --bundle` on the same attestation output, before the draft.

Each case below changes one thing in a set of files that passes, and the check must refuse it for that reason. The
passing set was also measured against the real files of release v6.6.1 (wheel, sdist, SHA256SUMS and the
provenance asset): every check held there, and `gh attestation verify --bundle` passed for both files without a
login and refused a bundle with one byte of its payload changed.

LIMITS, said here. The bundles below are built by this file and carry no valid signature; the signature is the
part `gh attestation verify` checks in the workflow, which no test of this file runs. The workflow cases read the
text of `release.yml`, not a run of it.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "release_page_files_match_attested.py"
WORKFLOW = REPO / ".github" / "workflows" / "release.yml"
VERSION = "9.8.7"
WHEEL = f"proofbundle-{VERSION}-py3-none-any.whl"
SDIST = f"proofbundle-{VERSION}.tar.gz"
PROV = f"proofbundle-{VERSION}-provenance.intoto.jsonl"


def _mod():
    spec = importlib.util.spec_from_file_location("_release_page_files", str(SCRIPT))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _bundle_line(subjects: list, *, payload_type: str = "application/vnd.in-toto+json",
                 statement_type: str = "https://in-toto.io/Statement/v1", payload: str | None = None) -> str:
    statement = {"_type": statement_type, "subject": subjects, "predicateType": "https://slsa.dev/provenance/v1",
                 "predicate": {}}
    body = payload if payload is not None else base64.b64encode(json.dumps(statement).encode()).decode()
    return json.dumps({"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "verificationMaterial": {},
                       "dsseEnvelope": {"payload": body, "payloadType": payload_type, "signatures": []}})


def _pair(s: dict) -> list:
    return [{"name": WHEEL, "digest": {"sha256": s["wheel"]}}, {"name": SDIST, "digest": {"sha256": s["sdist"]}}]


def _make(tmp_path: Path) -> dict:
    """A passing set: dist/ with a wheel and an sdist, release-assets/ with SHA256SUMS and the provenance copy,
    and the attestation output beside them."""
    (tmp_path / "dist").mkdir()
    (tmp_path / "release-assets").mkdir()
    (tmp_path / "dist" / WHEEL).write_bytes(b"wheel bytes")
    (tmp_path / "dist" / SDIST).write_bytes(b"sdist bytes")
    s = {"wheel": hashlib.sha256(b"wheel bytes").hexdigest(), "sdist": hashlib.sha256(b"sdist bytes").hexdigest(),
         "bundle": tmp_path / "bundle.jsonl"}
    (tmp_path / "release-assets" / "SHA256SUMS").write_text(f"{s['wheel']}  {WHEEL}\n{s['sdist']}  {SDIST}\n",
                                                            encoding="utf-8")
    _write_both(tmp_path, _bundle_line(_pair(s)) + "\n")
    return s


def _write_both(tmp_path: Path, text: str) -> None:
    (tmp_path / "bundle.jsonl").write_text(text, encoding="utf-8")
    (tmp_path / "release-assets" / PROV).write_text(text, encoding="utf-8")


def _run(tmp_path: Path, s: dict, capsys) -> tuple[int, str]:
    rc = _mod().main(["--repo", str(tmp_path), "--version", VERSION, "--wheel-sha256", s["wheel"],
                      "--sdist-sha256", s["sdist"], "--bundle", str(s["bundle"])])
    return rc, capsys.readouterr().out


def _digest_lines(tmp_path: Path, s: dict) -> list:
    """The lines the log must carry, each digest computed here from the bytes of its file."""
    rel = {"wheel": f"dist/{WHEEL}", "sdist": f"dist/{SDIST}", "sums": "release-assets/SHA256SUMS",
           "provenance": f"release-assets/{PROV}"}
    lines = [f"sha256 {_sha(tmp_path / r)}  {role} {r}" for role, r in rel.items()]
    if s["bundle"].exists():
        lines.append(f"sha256 {_sha(s['bundle'])}  attestation output {s['bundle']}")
    return lines


def _refused(tmp_path, s, capsys, grund: str) -> str:
    rc, out = _run(tmp_path, s, capsys)
    assert rc == 1, out
    assert "NOT THE ATTESTED FILES" in out and grund in out, out
    return out


def test_the_attested_files_pass_and_each_digest_stands_in_the_log(tmp_path, capsys):
    s = _make(tmp_path)
    rc, out = _run(tmp_path, s, capsys)
    assert rc == 0, out
    assert out.splitlines()[:5] == _digest_lines(tmp_path, s), out
    assert out.splitlines()[5] == "OK: the files for the release page are exactly the attested ones"


def test_the_digests_stand_in_the_log_before_a_check_fails(tmp_path, capsys):
    """A failing check comes after the five lines, also when the recorded digest is empty."""
    s = _make(tmp_path)
    p = tmp_path / "release-assets" / "SHA256SUMS"
    p.write_text(p.read_text(encoding="utf-8").replace(s["wheel"], "5" * 64), encoding="utf-8")
    out = _refused(tmp_path, s, capsys, "SHA256SUMS names")
    assert out.splitlines()[:5] == _digest_lines(tmp_path, s), out
    out = _refused(tmp_path, dict(s, wheel=""), capsys, "not a recorded sha256 digest")
    assert out.splitlines()[:5] == _digest_lines(tmp_path, s), out


def test_an_absent_attestation_output_is_said_after_the_four_digests(tmp_path, capsys):
    s = _make(tmp_path)
    s["bundle"].unlink()
    out = _refused(tmp_path, s, capsys, "the attestation output")
    assert out.splitlines()[:4] == _digest_lines(tmp_path, s)[:4], out
    assert out.splitlines()[4] == f"absent attestation output {s['bundle']}", out


def test_a_wheel_other_than_the_recorded_one_is_refused(tmp_path, capsys):
    s = _make(tmp_path)
    (tmp_path / "dist" / WHEEL).write_bytes(b"other wheel bytes")
    _refused(tmp_path, s, capsys, f"the wheel {WHEEL} is not the one the step `digests` recorded")


@pytest.mark.parametrize("extra, muster", [
    (f"release-assets/other-{PROV}", "release-assets/*-provenance.intoto.jsonl"),
    ("release-assets/other-provenance.intoto.jsonl", "release-assets/*-provenance.intoto.jsonl"),
    (f"dist/proofbundle-{VERSION}-py3-none-manylinux.whl", "dist/*.whl"),
    ("dist/other.tar.gz", "dist/*.tar.gz"),
])
def test_a_second_file_the_draft_would_upload_is_refused_and_logged(tmp_path, capsys, extra, muster):
    """The draft uploads what its patterns match; a file beside the checked one would go out unchecked."""
    s = _make(tmp_path)
    (tmp_path / extra).write_bytes(b"not checked")
    out = _refused(tmp_path, s, capsys, f"the draft pattern {muster} matches 2 files")
    assert f"sha256 {hashlib.sha256(b'not checked').hexdigest()}  " in out, out


def test_a_file_of_another_version_is_refused(tmp_path, capsys):
    s = _make(tmp_path)
    (tmp_path / "release-assets" / PROV).rename(tmp_path / "release-assets" / "proofbundle-9.8.6-provenance.intoto.jsonl")
    _refused(tmp_path, s, capsys, "is not the provenance of version 9.8.7")


def test_a_changed_digest_in_sha256sums_is_refused(tmp_path, capsys):
    s = _make(tmp_path)
    p = tmp_path / "release-assets" / "SHA256SUMS"
    p.write_text(p.read_text(encoding="utf-8").replace(s["sdist"], "0" * 64), encoding="utf-8")
    _refused(tmp_path, s, capsys, "SHA256SUMS names")


def test_an_extra_line_in_sha256sums_is_refused(tmp_path, capsys):
    s = _make(tmp_path)
    p = tmp_path / "release-assets" / "SHA256SUMS"
    p.write_text(p.read_text(encoding="utf-8") + f"{'1' * 64}  extra.txt\n", encoding="utf-8")
    _refused(tmp_path, s, capsys, "SHA256SUMS names")


def test_sha256sums_in_another_form_is_refused(tmp_path, capsys):
    s = _make(tmp_path)
    p = tmp_path / "release-assets" / "SHA256SUMS"
    p.write_text(p.read_text(encoding="utf-8").replace("  ", " *"), encoding="utf-8")
    _refused(tmp_path, s, capsys, "is not of the form")


def test_a_provenance_copy_that_differs_from_the_action_output_is_refused(tmp_path, capsys):
    s = _make(tmp_path)
    p = tmp_path / "release-assets" / PROV
    p.write_text(p.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    _refused(tmp_path, s, capsys, "is not byte for byte the attestation output")


def _subjects_refused(tmp_path, capsys, mach) -> None:
    s = _make(tmp_path)
    _write_both(tmp_path, _bundle_line(mach(s)) + "\n")
    _refused(tmp_path, s, capsys, "the statement names the subjects")


def test_a_subject_with_another_digest_is_refused(tmp_path, capsys):
    _subjects_refused(tmp_path, capsys, lambda s: [_pair(s)[0], {"name": SDIST, "digest": {"sha256": "2" * 64}}])


def test_an_extra_subject_is_refused(tmp_path, capsys):
    _subjects_refused(tmp_path, capsys, lambda s: _pair(s) + [{"name": "other.whl", "digest": {"sha256": "3" * 64}}])


def test_a_missing_subject_is_refused(tmp_path, capsys):
    _subjects_refused(tmp_path, capsys, lambda s: _pair(s)[:1])


def test_a_repeated_subject_is_refused(tmp_path, capsys):
    """The same wheel twice with the same digest is three entries, not the pair (Codex round 12, finding 2)."""
    _subjects_refused(tmp_path, capsys, lambda s: _pair(s) + _pair(s)[:1])


def test_the_pair_split_over_two_bundles_is_refused(tmp_path, capsys):
    """One statement for the wheel and one for the sdist do not make one statement over the pair (Codex round 12,
    finding 2); the file must hold exactly one bundle."""
    s = _make(tmp_path)
    _write_both(tmp_path, _bundle_line(_pair(s)[:1]) + "\n" + _bundle_line(_pair(s)[1:]) + "\n")
    _refused(tmp_path, s, capsys, "the provenance holds 2 bundles, expected exactly one")


def test_a_subject_with_a_second_digest_algorithm_is_refused(tmp_path, capsys):
    s = _make(tmp_path)
    _write_both(tmp_path, _bundle_line([{"name": WHEEL, "digest": {"sha256": s["wheel"], "sha512": "4" * 128}},
                                        _pair(s)[1]]) + "\n")
    _refused(tmp_path, s, capsys, "exactly one sha256 digest")


@pytest.mark.parametrize("zeile, grund", [
    ("", "holds 0 bundles"),
    ('{"mediaType": "application/json"}', "not a Sigstore bundle"),
    ("NICHT_BASE64", "not canonical base64 text"),
    ("NICHT_KANONISCH", "not canonical base64 text"),
    ("OTHER_PAYLOAD_TYPE", "carries no DSSE envelope"),
    ("STATEMENT_V01", "not an in-toto Statement v1"),
    ('{"mediaType": "a", "mediaType": "b"}', "not valid strict JSON"),
])
def test_a_malformed_bundle_is_refused(tmp_path, capsys, zeile, grund):
    s = _make(tmp_path)
    kanonisch = base64.b64encode(json.dumps({"_type": "https://in-toto.io/Statement/v1", "subject": _pair(s)}).encode()).decode()
    text = {"NICHT_BASE64": _bundle_line(_pair(s), payload="nicht base64!"),
            "NICHT_KANONISCH": _bundle_line(_pair(s), payload=kanonisch + "\n"),
            "OTHER_PAYLOAD_TYPE": _bundle_line(_pair(s), payload_type="application/json"),
            "STATEMENT_V01": _bundle_line(_pair(s), statement_type="https://in-toto.io/Statement/v0.1")}.get(zeile, zeile)
    _write_both(tmp_path, text + ("\n" if text else ""))
    _refused(tmp_path, s, capsys, grund)


def _steps(text: str | None = None) -> dict:
    """``{name: body}`` of the steps of release.yml (or of ``text``) at the indentation of its jobs' steps."""
    text = WORKFLOW.read_text(encoding="utf-8") if text is None else text
    teile = re.split(r"(?m)^      - name: ", text)[1:]
    return {t.split("\n", 1)[0]: t for t in teile}


def _one(steps: dict, teil: str) -> str:
    treffer = [n for n in steps if teil in n]
    assert len(treffer) == 1, (teil, treffer)
    return treffer[0]


def _draft_patterns(text: str) -> tuple:
    """Every pattern the `files:` input of the draft step hands the action, read from the whole value.

    The value is a literal block scalar (`files: |`). By the rule of such a block it holds every following line that is
    empty or indented deeper than the key `files:`, and it ends at the first non-empty line indented no deeper; a line
    beginning with `#` inside it is content, not a comment, and the action globs it like any other line (Codex round
    13). This reading needs no YAML library, so the comparison below cannot be skipped where none is installed (Codex
    round 14); a key in another form than `files: |` fails the reading. Commas and line breaks are treated as
    separators before comparison; changing one into the other can leave the comparison unchanged."""
    zeilen = _steps(text)[_one(_steps(text), "Create the GitHub Release as a DRAFT")].split("\n")
    kopf = [n for n, z in enumerate(zeilen) if z.strip() == "files: |"]
    assert len(kopf) == 1, kopf
    einzug = len(zeilen[kopf[0]]) - len(zeilen[kopf[0]].lstrip(" "))
    wert = []
    for zeile in zeilen[kopf[0] + 1:]:
        if zeile.strip() and len(zeile) - len(zeile.lstrip(" ")) <= einzug:
            break
        wert.append(zeile)
    return tuple(p.strip() for zeile in wert for p in zeile.split(",") if p.strip())


def test_the_check_selects_the_files_the_draft_uploads():
    """The whole `files:` value of the draft step is the script's DRAFT_GLOBS, pattern for pattern and in order (Codex
    round 12, finding 1, and round 13): a pattern changed or added on one side only would let a file out unchecked."""
    assert _draft_patterns(WORKFLOW.read_text(encoding="utf-8")) == tuple(g for _, g in _mod().DRAFT_GLOBS)


def test_a_pattern_after_a_hash_line_in_the_files_block_is_seen():
    """The counter-check of the case above (Codex round 13): a line beginning with `#` inside the literal block and a
    pattern after it both reach the action, and both must make the comparison fail."""
    text = WORKFLOW.read_text(encoding="utf-8")
    alt = "            release-assets/*-provenance.intoto.jsonl\n"
    assert text.count(alt) == 1
    neu = text.replace(alt, alt + "            # a note\n            release-assets/extra.bin\n")
    gelesen = _draft_patterns(neu)
    assert gelesen[-2:] == ("# a note", "release-assets/extra.bin"), gelesen
    assert gelesen != tuple(g for _, g in _mod().DRAFT_GLOBS)


def test_the_reading_of_the_files_block_agrees_with_a_yaml_parser():
    """An independent oracle for the reading above, where PyYAML is installed: the value YAML gives the action, split the
    same way, equals what the reading takes, for the workflow as it is and with a line beginning with `#` and a pattern
    after it. The comparison above does not depend on this case and runs without PyYAML."""
    yaml = pytest.importorskip("yaml")
    text = WORKFLOW.read_text(encoding="utf-8")
    alt = "            release-assets/*-provenance.intoto.jsonl\n"
    for fassung in (text, text.replace(alt, alt + "            # a note\n            release-assets/extra.bin\n")):
        schritte = [s for s in yaml.safe_load(fassung)["jobs"]["build-and-attest"]["steps"]
                    if str(s.get("name", "")).startswith("Create the GitHub Release as a DRAFT")]
        assert len(schritte) == 1, schritte
        wert = schritte[0]["with"]["files"]
        assert _draft_patterns(fassung) == tuple(p.strip() for z in wert.splitlines() for p in z.split(",") if p.strip())


def test_release_yml_runs_the_check_and_verifies_the_same_bundle_before_the_draft():
    """Both steps stand after the digests, the provenance and its copy, and before the draft; neither gets a token,
    and gh verifies the bundle the check read (Codex round 12, finding 3), bound to this tag's release workflow."""
    steps = _steps()
    namen = list(steps)
    pruef = _one(steps, "The files for the release page are the attested ones")
    verify = _one(steps, "The attestation output verifies for the wheel and the sdist")
    for vorher in ("Record artifact digests", "Generate SLSA build provenance",
                   "Also place the provenance next to the release assets"):
        assert namen.index(_one(steps, vorher)) < namen.index(pruef)
    assert namen.index(pruef) < namen.index(verify) < namen.index(_one(steps, "Create the GitHub Release as a DRAFT"))
    schritt = steps[pruef]
    assert "scripts/release_page_files_match_attested.py" in schritt
    assert "BUNDLE_PATH: ${{ steps.provenance.outputs.bundle-path }}" in schritt
    assert "WHEEL_SHA256: ${{ steps.digests.outputs.wheel }}" in schritt
    assert "SDIST_SHA256: ${{ steps.digests.outputs.sdist }}" in schritt
    zweiter = steps[verify]
    assert "BUNDLE_PATH: ${{ steps.provenance.outputs.bundle-path }}" in zweiter
    assert ('gh attestation verify "$f" --repo "$GITHUB_REPOSITORY" --bundle "$BUNDLE_PATH" \\\n'
            '                --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/release.yml" --source-ref "$GITHUB_REF"'
            ) in zweiter
    assert "for f in dist/*.whl dist/*.tar.gz; do" in zweiter and "exit 1" in zweiter
    for body in (schritt, zweiter):
        assert "GH_TOKEN" not in body and "github.token" not in body
