"""The joint acceptance vectors of issue 55: generated, deterministic, and judged by the runner the way they claim.

Four cases over one synthetic obligation: the outcome for delivery attempt A bound to its decision, effect, audience and nonce;
the acceptance statement (amends) over that outcome; the same valid outcome presented under attempt B; and the acceptance
statement checked again for B. The two outcome cases differ only in the relying party's nonce, so the tests below also show
that the nonce, and nothing else, decides between them.
"""
import base64
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[1]
REL = REPO / "conformance" / "relation"
OUTCOME_CASES = ("joint-acceptance-a-outcome-bound", "joint-acceptance-a-under-b-outcome-nonce-mismatch")
STATEMENT_CASES = ("joint-acceptance-a-statement-amends-verified", "joint-acceptance-a-under-b-statement-unchanged")
CASES = OUTCOME_CASES + STATEMENT_CASES


def _runner():
    sys.path.insert(0, str(REPO / "conformance"))
    import run_conformance  # noqa: PLC0415
    return run_conformance


def _case(d: pathlib.Path) -> dict:
    return json.loads((d / "case.json").read_text(encoding="utf-8"))


def _copy(name: str, tmp_path: pathlib.Path) -> pathlib.Path:
    d = tmp_path / name
    shutil.copytree(REL / name, d)
    return d


def test_the_generator_rewrites_the_committed_bytes(tmp_path):
    env = dict(os.environ, PYTHONPATH=str(REPO / "src"))
    subprocess.run([sys.executable, str(REL / "generate_joint_acceptance_vectors.py"), str(tmp_path)],
                   check=True, env=env, capture_output=True)
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted(CASES)
    for name in CASES:
        want = sorted(p.name for p in (REL / name).iterdir())
        assert sorted(p.name for p in (tmp_path / name).iterdir()) == want
        for f in want:
            assert (tmp_path / name / f).read_bytes() == (REL / name / f).read_bytes(), f"{name}/{f} differs"


def test_the_specimen_bytes_are_the_published_ones():
    for name in OUTCOME_CASES:
        agreement = (REL / name / "agreement.json").read_bytes()
        report = (REL / name / "artifact.json").read_bytes()
        assert len(agreement) == 227
        assert hashlib.sha256(agreement).hexdigest() == "03a331737fdbc6b540910bd4af64fa063ba1b64caf8a23df0b4005b5a078f81f"
        assert len(report) == 66
        assert hashlib.sha256(report).hexdigest() == "1a6ca38f85141292da7bcc9e30dff82cdd2ed1de1740d83134fa84487aab23b6"


def test_the_decision_carries_the_agreement_and_the_outcome_points_at_the_decision():
    d = REL / OUTCOME_CASES[0]
    decision = json.loads((d / "decision.json").read_text(encoding="utf-8"))
    outcome = json.loads((d / "receipt.json").read_text(encoding="utf-8"))
    dp = json.loads(base64.b64decode(decision["payload"]))["predicate"]
    op = json.loads(base64.b64decode(outcome["payload"]))["predicate"]
    assert dp["inputSnapshot"] == [{"name": "agreement-revision-r1", "digest": {
        "sha256": "03a331737fdbc6b540910bd4af64fa063ba1b64caf8a23df0b4005b5a078f81f"}, "mediaType": "application/json"}]
    assert op["decisionRef"]["sha256"] == hashlib.sha256(base64.b64decode(decision["payload"])).hexdigest()
    assert op["requestedActionDigest"] == dp["proposedAction"]["parametersDigest"]
    assert op["validity"] == {"audience": ["relying-party-test"], "nonce": "challenge-attempt-A"}


def test_every_case_is_in_the_manifest_and_passes_the_runner():
    rc = _runner()
    manifest = json.loads((REPO / "conformance" / "manifest.json").read_text(encoding="utf-8"))["cases"]
    for name in CASES:
        assert "relation/" + name in manifest
        case = _case(REL / name)
        result = rc._DISPATCH[case["kind"]](case, REL / name)
        assert result["ok"] is True, result


def test_the_nonce_alone_decides_between_a_and_a_under_b(tmp_path):
    rc = _runner()
    a = _copy(OUTCOME_CASES[0], tmp_path)
    case = _case(a)
    case["binding"]["nonce"] = "challenge-attempt-B"
    assert rc._check_outcome_binding(case, a)["ok"] is False
    b = _copy(OUTCOME_CASES[1], tmp_path)
    case = _case(b)
    case["binding"]["nonce"] = "challenge-attempt-A"
    assert rc._check_outcome_binding(case, b)["ok"] is False
    case["expected"] = {"exitCode": 0}
    assert rc._check_outcome_binding(case, b)["ok"] is True


#: every axis the relying party binds, as the generator writes it; dropping one from the cases must fail here
BINDING_AXES = {"aud", "nonce", "decision", "decisionPub", "decisionMakerId", "executorId", "effect", "verificationTime"}


def test_both_outcome_cases_bind_every_axis():
    for name in OUTCOME_CASES:
        assert set(_case(REL / name)["binding"]) == BINDING_AXES, name


def test_each_axis_of_the_binding_is_checked(tmp_path):
    """The matched case with one axis wrong at a time: each must fail, so no axis is carried without being checked."""
    rc = _runner()
    d = _copy(OUTCOME_CASES[0], tmp_path)
    (d / "other_effect.json").write_bytes(b'{"failed":1,"passed":2,"suite":"demo-suite","tests":["a","b","c"]}')
    (d / "other_pub.b64").write_text((REL / STATEMENT_CASES[0] / "pub.b64").read_text(encoding="utf-8"), encoding="utf-8")
    base = _case(d)
    wrong = {"aud": "another-relying-party", "nonce": "challenge-attempt-B", "decisionMakerId": "https://example.org/someone-else",
             "executorId": "https://example.org/another-executor", "effect": "other_effect.json",
             "decisionPub": "other_pub.b64", "verificationTime": "2026-12-16T00:00:00Z", "decision": "receipt.json"}
    assert rc._check_outcome_binding(base, d)["ok"] is True
    for axis, value in wrong.items():
        case = {**base, "binding": {**base["binding"], axis: value}}
        assert rc._check_outcome_binding(case, d)["ok"] is False, axis


def test_the_binding_object_is_fail_closed(tmp_path):
    rc = _runner()
    d = _copy(OUTCOME_CASES[0], tmp_path)
    (d / "not_base64.b64").write_text("not base64 !", encoding="utf-8")
    base = _case(d)
    variants = {
        "no binding": ({k: v for k, v in base.items() if k != "binding"}, "declares no binding"),
        "empty binding": ({**base, "binding": {}}, "declares no binding"),
        "unknown key": ({**base, "binding": {**base["binding"], "policy": "x"}}, "unknown binding keys"),
        "empty value": ({**base, "binding": {**base["binding"], "nonce": ""}}, "non-empty string"),
        "file outside the case": ({**base, "binding": {**base["binding"], "decision": "../outside.json"}}, "escapes the case directory"),
        "missing file": ({**base, "binding": {**base["binding"], "effect": "absent.json"}}, "escapes the case directory"),
        "key not base64": ({**base, "binding": {**base["binding"], "decisionPub": "not_base64.b64"}}, "not valid base64"),
    }
    (tmp_path / "outside.json").write_text("{}", encoding="utf-8")
    for what, (case, reason) in variants.items():
        result = rc._check_outcome_binding(case, d)
        assert result["ok"] is False and reason in result["detail"], (what, result)


def test_a_value_that_starts_with_a_dash_is_judged_not_parsed_as_an_option(tmp_path):
    rc = _runner()
    d = _copy(OUTCOME_CASES[0], tmp_path)
    case = _case(d)
    case["binding"]["nonce"] = "--challenge-starting-with-dashes"
    result = rc._check_outcome_binding(case, d)
    assert result["ok"] is False and "exit 2" in result["detail"], result


def test_the_kind_is_known_to_vocabulary_schema_runner_and_crosscheck():
    sys.path.insert(0, str(REPO / "conformance"))
    import common_vocabulary  # noqa: PLC0415
    assert "outcome_binding" in common_vocabulary.CASE_KINDS
    schema = json.loads((REPO / "conformance" / "vector_schema.json").read_text(encoding="utf-8"))
    assert "outcome_binding" in schema["properties"]["kind"]["enum"]
    assert "binding" in schema["properties"]
    assert "outcome_binding" in _runner()._DISPATCH
    crosscheck = (REPO / "tools" / "pb_verify_rs" / "crosscheck.py").read_text(encoding="utf-8")
    assert '"outcome_binding": (' in crosscheck
