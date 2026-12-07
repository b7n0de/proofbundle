"""The four files a tag run attaches to the draft release are the attested ones, checked right before the draft.

Owner answer B on card OA-969bbef1b7 (reading of the 7.0.0 release plan, round 30): the core rule asks that each
artifact made after the signing GO is checked before it is published and that its SHA-256 stands in the log of the
run. `scripts/release_page_files_match_attested.py` is that check for the wheel, the sdist, SHA256SUMS and the copy
of the provenance; `release.yml` runs it, and `gh attestation verify` beside it, before the draft.

Each case below changes one thing in a set of files that passes, and the check must refuse it for that reason. The
passing set was also measured against the real files of release v6.6.1 (wheel, sdist, SHA256SUMS and the
provenance asset): every check held there.

LIMITS, said here. The bundles below are built by this file and carry no valid signature; the signature is the
part `gh attestation verify` checks in the workflow, which no test of this file runs. The workflow case reads the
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


def _mod():
    spec = importlib.util.spec_from_file_location("_release_page_files", str(SCRIPT))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _bundle_line(subjects: list, *, payload_type: str = "application/vnd.in-toto+json",
                 statement_type: str = "https://in-toto.io/Statement/v1", payload: str | None = None) -> str:
    statement = {"_type": statement_type, "subject": subjects, "predicateType": "https://slsa.dev/provenance/v1",
                 "predicate": {}}
    body = payload if payload is not None else base64.b64encode(json.dumps(statement).encode()).decode()
    return json.dumps({"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "verificationMaterial": {},
                       "dsseEnvelope": {"payload": body, "payloadType": payload_type, "signatures": []}})


def _make(tmp_path: Path) -> dict:
    """A passing set: dist/ with a wheel and an sdist, release-assets/ with SHA256SUMS and the provenance copy,
    and the attestation output beside them."""
    (tmp_path / "dist").mkdir()
    (tmp_path / "release-assets").mkdir()
    (tmp_path / "dist" / WHEEL).write_bytes(b"wheel bytes")
    (tmp_path / "dist" / SDIST).write_bytes(b"sdist bytes")
    wh = hashlib.sha256(b"wheel bytes").hexdigest()
    sd = hashlib.sha256(b"sdist bytes").hexdigest()
    (tmp_path / "release-assets" / "SHA256SUMS").write_text(f"{wh}  {WHEEL}\n{sd}  {SDIST}\n", encoding="utf-8")
    bundle = _bundle_line([{"name": WHEEL, "digest": {"sha256": wh}}, {"name": SDIST, "digest": {"sha256": sd}}]) + "\n"
    (tmp_path / "bundle.jsonl").write_text(bundle, encoding="utf-8")
    (tmp_path / "release-assets" / f"proofbundle-{VERSION}-provenance.intoto.jsonl").write_text(bundle, encoding="utf-8")
    return {"wheel": wh, "sdist": sd, "bundle": tmp_path / "bundle.jsonl"}


def _run(tmp_path: Path, s: dict, capsys) -> tuple[int, str]:
    rc = _mod().main(["--repo", str(tmp_path), "--version", VERSION, "--wheel-sha256", s["wheel"],
                      "--sdist-sha256", s["sdist"], "--bundle", str(s["bundle"])])
    return rc, capsys.readouterr().out


def _write_both(tmp_path: Path, text: str) -> None:
    (tmp_path / "bundle.jsonl").write_text(text, encoding="utf-8")
    (tmp_path / "release-assets" / f"proofbundle-{VERSION}-provenance.intoto.jsonl").write_text(text, encoding="utf-8")


def test_the_attested_files_pass_and_their_digests_stand_in_the_log(tmp_path, capsys):
    s = _make(tmp_path)
    rc, out = _run(tmp_path, s, capsys)
    assert rc == 0, out
    assert len(re.findall(r"(?m)^sha256 [0-9a-f]{64}  ", out)) == 5
    assert "OK: the four files for the release page are the attested ones" in out


def _refused(tmp_path, s, capsys, grund: str) -> str:
    rc, out = _run(tmp_path, s, capsys)
    assert rc == 1, out
    assert "NOT THE ATTESTED FILES" in out and grund in out, out
    return out


def test_a_wheel_other_than_the_recorded_one_is_refused(tmp_path, capsys):
    s = _make(tmp_path)
    (tmp_path / "dist" / WHEEL).write_bytes(b"other wheel bytes")
    _refused(tmp_path, s, capsys, "not the one the step `digests` recorded")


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
    p = tmp_path / "release-assets" / f"proofbundle-{VERSION}-provenance.intoto.jsonl"
    p.write_text(p.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    _refused(tmp_path, s, capsys, "is not byte for byte the attestation output")


def test_a_subject_with_another_digest_is_refused(tmp_path, capsys):
    s = _make(tmp_path)
    _write_both(tmp_path, _bundle_line([{"name": WHEEL, "digest": {"sha256": s["wheel"]}},
                                        {"name": SDIST, "digest": {"sha256": "2" * 64}}]) + "\n")
    _refused(tmp_path, s, capsys, "the provenance attests")


def test_an_extra_subject_is_refused(tmp_path, capsys):
    s = _make(tmp_path)
    _write_both(tmp_path, _bundle_line([{"name": WHEEL, "digest": {"sha256": s["wheel"]}},
                                        {"name": SDIST, "digest": {"sha256": s["sdist"]}},
                                        {"name": "other.whl", "digest": {"sha256": "3" * 64}}]) + "\n")
    _refused(tmp_path, s, capsys, "the provenance attests")


def test_a_missing_subject_is_refused(tmp_path, capsys):
    s = _make(tmp_path)
    _write_both(tmp_path, _bundle_line([{"name": WHEEL, "digest": {"sha256": s["wheel"]}}]) + "\n")
    _refused(tmp_path, s, capsys, "the provenance attests")


def test_a_subject_with_a_second_digest_algorithm_is_refused(tmp_path, capsys):
    s = _make(tmp_path)
    _write_both(tmp_path, _bundle_line([{"name": WHEEL, "digest": {"sha256": s["wheel"], "sha512": "4" * 128}},
                                        {"name": SDIST, "digest": {"sha256": s["sdist"]}}]) + "\n")
    _refused(tmp_path, s, capsys, "exactly one sha256 digest")


@pytest.mark.parametrize("zeile, grund", [
    ("", "holds no bundle"),
    ('{"mediaType": "application/json"}', "not a Sigstore bundle"),
    ("NICHT_BASE64", "not base64 text"),
    ("OTHER_PAYLOAD_TYPE", "carries no DSSE envelope"),
    ("STATEMENT_V01", "not an in-toto Statement v1"),
    ('{"mediaType": "a", "mediaType": "b"}', "not valid strict JSON"),
])
def test_a_malformed_bundle_is_refused(tmp_path, capsys, zeile, grund):
    s = _make(tmp_path)
    subjects = [{"name": WHEEL, "digest": {"sha256": s["wheel"]}}, {"name": SDIST, "digest": {"sha256": s["sdist"]}}]
    text = {"NICHT_BASE64": _bundle_line(subjects, payload="nicht base64!"),
            "OTHER_PAYLOAD_TYPE": _bundle_line(subjects, payload_type="application/json"),
            "STATEMENT_V01": _bundle_line(subjects, statement_type="https://in-toto.io/Statement/v0.1")}.get(zeile, zeile)
    _write_both(tmp_path, text + ("\n" if text else ""))
    _refused(tmp_path, s, capsys, grund)


def test_the_digests_stand_in_the_log_also_when_a_check_fails(tmp_path, capsys):
    s = _make(tmp_path)
    p = tmp_path / "release-assets" / "SHA256SUMS"
    p.write_text(p.read_text(encoding="utf-8").replace(s["wheel"], "5" * 64), encoding="utf-8")
    out = _refused(tmp_path, s, capsys, "SHA256SUMS names")
    assert len(re.findall(r"(?m)^sha256 [0-9a-f]{64}  ", out)) == 5, out


def test_release_yml_runs_the_check_and_gh_attestation_verify_before_the_draft():
    """Both steps stand after the digests, the provenance and its copy, and before the draft; only the second has a token."""
    text = WORKFLOW.read_text(encoding="utf-8")
    namen = re.findall(r"(?m)^      - name: (.+)$", text)
    def stelle(teil: str) -> int:
        treffer = [i for i, n in enumerate(namen) if teil in n]
        assert len(treffer) == 1, (teil, treffer)
        return treffer[0]
    pruef = stelle("The files for the release page are the attested ones")
    assert stelle("Record artifact digests") < pruef
    assert stelle("Generate SLSA build provenance") < pruef
    assert stelle("Also place the provenance next to the release assets") < pruef
    verify = stelle("The attestation of the wheel and the sdist verifies against this repository")
    assert pruef < verify < stelle("Create the GitHub Release as a DRAFT")
    def koerper(name: str) -> str:
        return text.split("      - name: " + name, 1)[1].split("\n      - ", 1)[0]
    schritt = koerper("The files for the release page are the attested ones")
    assert "scripts/release_page_files_match_attested.py" in schritt
    assert "steps.provenance.outputs.bundle-path" in schritt
    assert "steps.digests.outputs.wheel" in schritt and "steps.digests.outputs.sdist" in schritt
    assert "GH_TOKEN" not in schritt and "github.token" not in schritt
    zweiter = koerper("The attestation of the wheel and the sdist verifies against this repository")
    assert "GH_TOKEN: ${{ github.token }}" in zweiter
    assert 'gh attestation verify "$f" --repo "$GITHUB_REPOSITORY"' in zweiter
    assert "for f in dist/*.whl dist/*.tar.gz; do" in zweiter and "exit 1" in zweiter
