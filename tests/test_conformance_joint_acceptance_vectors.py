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

import pytest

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


def _generator():
    sys.path.insert(0, str(REL))
    import generate_joint_acceptance_vectors  # noqa: PLC0415
    return generate_joint_acceptance_vectors


def _verify(rc, case: dict, d: pathlib.Path, monkeypatch) -> tuple:
    """(runner result, exit, the set of `*_ok` checks that are False, the error list) of one outcome_binding run.
    The CLI runs in-process inside the runner; its --json report is read here so each test can name the check
    that refused, not only that something did (Codex issue55 r1, P1)."""
    import contextlib  # noqa: PLC0415
    import io  # noqa: PLC0415

    import proofbundle.cli as cli  # noqa: PLC0415
    real, seen = cli.main, {}

    def spy(argv):
        # the runner redirects stdout itself; catch the report here and hand it on, so the runner judges the same bytes
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rcode = real(argv)
        seen.update(rc=rcode, out=buf.getvalue())
        sys.stdout.write(buf.getvalue())
        return rcode
    monkeypatch.setattr(cli, "main", spy)
    result = rc._check_outcome_binding(case, d)
    monkeypatch.setattr(cli, "main", real)
    try:
        report = json.loads(seen.get("out") or "{}")
    except ValueError:
        report = {}
    false = {k for k, v in report.items() if k.endswith("_ok") and v is False}
    return result, seen.get("rc"), false, [str(e) for e in report.get("errors") or []]


def test_the_nonce_alone_decides_between_a_and_a_under_b(tmp_path, monkeypatch):
    rc = _runner()
    a = _copy(OUTCOME_CASES[0], tmp_path)
    result, code, false, errors = _verify(rc, _case(a), a, monkeypatch)
    assert result["ok"] is True and code == 0 and false == set() and errors == []
    case = _case(a)
    case["binding"]["nonce"] = "challenge-attempt-B"
    result, code, false, errors = _verify(rc, case, a, monkeypatch)
    assert result["ok"] is False and code == 2 and false == {"nonce_ok"}, (false, errors)
    assert len(errors) == 1 and errors[0].startswith("nonce mismatch"), errors
    b = _copy(OUTCOME_CASES[1], tmp_path)
    case = _case(b)
    case["binding"]["nonce"] = "challenge-attempt-A"
    case["expected"] = {"exitCode": 0}
    result, code, false, errors = _verify(rc, case, b, monkeypatch)
    assert result["ok"] is True and code == 0 and false == set()


#: every axis the relying party binds, as the generator writes it; dropping one from the cases must fail here
BINDING_AXES = {"aud", "nonce", "decision", "decisionPub", "decisionMakerId", "executorId", "effect", "verificationTime"}


def test_both_outcome_cases_bind_every_axis():
    for name in OUTCOME_CASES:
        assert set(_case(REL / name)["binding"]) == BINDING_AXES, name


#: one wrong input at a time, every other input still matching: the check that refuses and the start of its reason
AXIS_REFUSALS = {
    "aud": ("another-relying-party", {"audience_ok"}, "audience mismatch"),
    "nonce": ("challenge-attempt-B", {"nonce_ok"}, "nonce mismatch"),
    "decisionMakerId": ("https://example.org/someone-else", {"bound_decision_ok"},
                        "decisionMaker.id of the bound decision is not the expected decision maker"),
    "executorId": ("https://example.org/another-executor", {"executor_id_ok"}, "executor.id is not the expected executor"),
    "effect": ("other_effect.json", {"effect_bytes_ok"}, "effect bytes do not match effectDigest"),
    "decisionPub": ("other_pub.b64", {"bound_decision_ok"},
                    "the bound decision receipt does not pass decision verify under the decision key"),
    "decision": ("other_decision.json", {"bound_decision_ok"},
                 "decisionRef is not the content root of the bound decision receipt"),
}


def test_each_axis_fails_for_its_own_reason(tmp_path, monkeypatch):
    """Each binding input wrong on its own, every other input matching and the wrong one still well formed (a
    validly signed other decision, a real other key, other effect bytes): the refusal names that axis."""
    rc, gen = _runner(), _generator()
    d = _copy(OUTCOME_CASES[0], tmp_path)
    other = gen.build(decision_overrides={"decisionId": "urn:uuid:5a1e5a1e-0001-4001-8001-0000000000ff"})
    (d / "other_effect.json").write_bytes(b'{"failed":1,"passed":2,"suite":"demo-suite","tests":["a","b","c"]}')
    (d / "other_pub.b64").write_text(other["service_pub"], encoding="utf-8")
    (d / "other_decision.json").write_text(json.dumps(other["decision"], indent=1) + "\n", encoding="utf-8")
    base = _case(d)
    result, code, false, errors = _verify(rc, base, d, monkeypatch)
    assert result["ok"] is True and code == 0 and false == set() and errors == [], (false, errors)
    assert set(AXIS_REFUSALS) | {"verificationTime"} == BINDING_AXES
    for axis, (value, expect_false, reason) in AXIS_REFUSALS.items():
        case = {**base, "binding": {**base["binding"], axis: value}}
        result, code, false, errors = _verify(rc, case, d, monkeypatch)
        assert result["ok"] is False and code == 2, (axis, result)
        assert false == expect_false, (axis, false, errors)
        assert any(e.startswith(reason) for e in errors), (axis, errors)


def test_decision_reference_and_action_digest_fail_apart(tmp_path, monkeypatch):
    """Two validly re-signed outcomes under the same executor key: one points decisionRef at another decision, the
    other requests another action. Each refuses with its own step-4 reason, the other inputs unchanged."""
    import hashlib as _h  # noqa: PLC0415
    rc, gen = _runner(), _generator()
    sys.path.insert(0, str(REL))
    from generate_vectors import content_root_hex  # noqa: PLC0415
    other = gen.build(decision_overrides={"decisionId": "urn:uuid:5a1e5a1e-0001-4001-8001-0000000000ff"})
    variants = {
        "decisionRef": ({"decisionRef": {"sha256": content_root_hex(other["decision"])}},
                        "decisionRef is not the content root of the bound decision receipt"),
        "requestedActionDigest": ({"requestedActionDigest": {"sha256": _h.sha256(b"another action").hexdigest()}},
                                  "requestedActionDigest is not the parametersDigest of the bound decision"),
    }
    for name, (override, reason) in variants.items():
        d = tmp_path / name
        shutil.copytree(REL / OUTCOME_CASES[0], d)
        signed = gen.build(outcome_overrides=override)["outcome"]
        (d / "receipt.json").write_text(json.dumps(signed, indent=1) + "\n", encoding="utf-8")
        result, code, false, errors = _verify(rc, _case(d), d, monkeypatch)
        assert result["ok"] is False and code == 2 and false == {"bound_decision_ok"}, (name, false, errors)
        assert errors == [reason + " (step 4), fail-closed"], (name, errors)


def test_the_evaluation_time_binds_the_decision_window(tmp_path, monkeypatch):
    """A validly signed decision that expires at 09:08Z: evaluated AS OF 09:07Z the case holds, AS OF 09:10Z the
    bound decision is expired. (A future instant is refused as a usage error before any binding is checked, so it
    cannot stand for this axis.)"""
    rc, gen = _runner(), _generator()
    v = gen.build(decision_overrides={"validity": {"audience": [gen.AUDIENCE], "nonce": "decision-obl-001-r1",
                                                   "expiresAt": "2026-12-14T09:08:00Z"}})
    d = _copy(OUTCOME_CASES[0], tmp_path)
    (d / "decision.json").write_text(json.dumps(v["decision"], indent=1) + "\n", encoding="utf-8")
    (d / "receipt.json").write_text(json.dumps(v["outcome"], indent=1) + "\n", encoding="utf-8")
    base = _case(d)
    result, code, false, errors = _verify(rc, {**base, "binding": {**base["binding"], "verificationTime": "2026-12-14T09:07:00Z"}},
                                          d, monkeypatch)
    assert result["ok"] is True and code == 0 and false == set(), (false, errors)
    result, code, false, errors = _verify(rc, {**base, "binding": {**base["binding"], "verificationTime": "2026-12-14T09:10:00Z"}},
                                          d, monkeypatch)
    assert result["ok"] is False and code == 2 and false == {"bound_decision_ok"}, (false, errors)
    assert any("decision receipt is expired" in e for e in errors), errors


def test_every_axis_is_required(tmp_path):
    rc = _runner()
    d = _copy(OUTCOME_CASES[0], tmp_path)
    base = _case(d)
    for axis in sorted(BINDING_AXES):
        case = {**base, "binding": {k: v for k, v in base["binding"].items() if k != axis}}
        result = rc._check_outcome_binding(case, d)
        assert result["ok"] is False and f"binding lacks keys ['{axis}']" in result["detail"], (axis, result)


def test_the_decision_key_must_be_a_32_byte_key(tmp_path):
    rc = _runner()
    d = _copy(OUTCOME_CASES[0], tmp_path)
    base = _case(d)
    for name, text in {"empty": "", "blank": "  \n\t ", "31_bytes": base64.b64encode(b"k" * 31).decode(),
                       "33_bytes": base64.b64encode(b"k" * 33).decode()}.items():
        (d / f"key_{name}.b64").write_text(text, encoding="utf-8")
        case = {**base, "binding": {**base["binding"], "decisionPub": f"key_{name}.b64"}}
        result = rc._check_outcome_binding(case, d)
        assert result["ok"] is False and "is not a 32-byte Ed25519 public key" in result["detail"], (name, result)


def test_the_written_out_test_seeds_are_the_documented_ones():
    """The generator ships with its three TEST seeds written out (the sdist must not carry a key-loading path);
    each must still be exactly the derivation its comment names, so the keys stay reproducible from the text."""
    gen = _generator()
    assert set(gen._TEST_SEEDS) == {"decision maker", "executor", "acceptance service"}
    for role, seed in gen._TEST_SEEDS.items():
        assert seed == hashlib.sha256(b"proofbundle joint-acceptance vector, issue 55, TEST KEY, role: "
                                      + role.encode("ascii")).digest(), role


def _run_generator(out: pathlib.Path):
    env = dict(os.environ, PYTHONPATH=str(REPO / "src"))
    return subprocess.run([sys.executable, str(REL / "generate_joint_acceptance_vectors.py"), str(out)],
                          env=env, capture_output=True, text=True)


def test_the_generator_does_not_write_through_a_folder_link(tmp_path):
    out, outside = tmp_path / "out", tmp_path / "outside"
    out.mkdir()
    outside.mkdir()
    (outside / "receipt.json").write_text("untouched", encoding="utf-8")
    (out / OUTCOME_CASES[0]).symlink_to(outside, target_is_directory=True)
    p = _run_generator(out)
    assert p.returncode != 0 and "is not a plain directory" in (p.stdout + p.stderr), p
    assert sorted(x.name for x in outside.iterdir()) == ["receipt.json"]
    assert (outside / "receipt.json").read_text(encoding="utf-8") == "untouched"


def test_the_generator_does_not_write_through_a_file_link_or_a_hard_link(tmp_path):
    for kind in ("symlink", "hardlink"):
        out, outside = tmp_path / f"out_{kind}", tmp_path / f"outside_{kind}.json"
        (out / OUTCOME_CASES[0]).mkdir(parents=True)
        outside.write_text("untouched", encoding="utf-8")
        target = out / OUTCOME_CASES[0] / "receipt.json"
        if kind == "symlink":
            target.symlink_to(outside)
        else:
            os.link(outside, target)
        p = _run_generator(out)
        assert p.returncode != 0 and "HALT" in (p.stdout + p.stderr), (kind, p)
        assert outside.read_text(encoding="utf-8") == "untouched", kind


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


def test_an_unusable_path_or_a_key_that_is_not_utf8_is_a_case_fail(tmp_path):
    """A binding file name with a NUL character and a key file that is not UTF-8 text: each is a FAIL of this case
    with its own reason, returned by the handler, not an exception (Codex issue55 r2, P1)."""
    rc = _runner()
    d = _copy(OUTCOME_CASES[0], tmp_path)
    (d / "key_not_utf8.b64").write_bytes(b"\xff\xfe" + (d / "decision_pub.b64").read_bytes())
    base = _case(d)
    variants = {
        "NUL in a file name": ({**base, "binding": {**base["binding"], "decision": "decision.json\x00x"}},
                               "no usable path"),
        "key file not UTF-8": ({**base, "binding": {**base["binding"], "decisionPub": "key_not_utf8.b64"}},
                               "cannot be read as UTF-8 text"),
    }
    for what, (case, reason) in variants.items():
        result = rc._check_outcome_binding(case, d)
        assert result["ok"] is False and reason in result["detail"], (what, result)


def test_the_same_inputs_fail_per_case_in_the_neighbouring_handlers(tmp_path):
    """The same class at the other places that take a file name from a case: the relation harness (a related file
    name with a NUL, a pub file that is not UTF-8), the content-root vectors and the native bundles (an input with a
    NUL). Each returns a FAIL of its case with a reason."""
    rc = _runner()
    s = _copy(STATEMENT_CASES[0], tmp_path)
    case = _case(s)
    result = rc._check_relation_statement({**case, "related": ["related_o.json\x00x"]}, s)
    assert result["ok"] is False and "missing or escapes" in result["detail"], result
    (s / "pub_not_utf8.b64").write_bytes(b"\xff" + (s / "pub.b64").read_bytes())
    result = rc._check_relation_statement({**case, "pub": "pub_not_utf8.b64"}, s)
    assert result["ok"] is False and "cannot be read as UTF-8 text" in result["detail"], result
    c = tmp_path / "content_root"
    shutil.copytree(REPO / "conformance" / "action_chain_content_roots" / "key-order", c)
    case = _case(c)
    result = rc._check_content_root_vector({**case, "input": "statement.json\x00x"}, c)
    assert result["ok"] is False and "missing or escapes" in result["detail"], result
    b = tmp_path / "bundle"
    shutil.copytree(REPO / "conformance" / "bundle" / "corrupted-signature", b)
    case = _case(b)
    result = rc._check_native_bundle({**case, "input": "bundle.json\x00x"}, b)
    assert result["ok"] is False and "is no usable path" in result["detail"], result


def test_a_link_made_between_the_check_and_the_write_changes_nothing_outside(tmp_path, monkeypatch):
    """The window between checking an existing file and writing it (Codex issue55 r2, P1). Right after the check of
    receipt.json, a second hard link to it appears, or the name is replaced by a symbolic link to an outside file.
    The generator never writes into the old file: the second name keeps the old bytes, the outside file is unchanged,
    and receipt.json is a plain file with the new bytes."""
    gen = _generator()
    want = (REL / OUTCOME_CASES[0] / "receipt.json").read_bytes()
    real_lstat, real_fstat = os.lstat, os.fstat
    for kind in ("hardlink", "symlink"):
        out = tmp_path / f"out_{kind}"
        folder = out / OUTCOME_CASES[0]
        folder.mkdir(parents=True)
        target = folder / "receipt.json"
        target.write_bytes(b"old bytes")
        old_ino = target.stat().st_ino
        second, outside = tmp_path / f"second_{kind}.json", tmp_path / f"outside_{kind}.json"
        outside.write_bytes(b"untouched")
        fired = []

        def act(kind=kind, target=target, second=second, outside=outside, fired=fired):
            if fired:
                return
            fired.append(kind)
            if kind == "hardlink":
                os.link(target, second)
            else:
                os.rename(target, second)
                os.symlink(outside, target)

        def lstat(path, *a, **k):
            st = real_lstat(path, *a, **k)
            if path == "receipt.json" and k.get("dir_fd") is not None:
                act()
            return st

        def fstat(fd):
            # the form before round 2 checked an opened file with fstat; the same moment, so the probe also fits it
            st = real_fstat(fd)
            if st.st_ino == old_ino:
                act()
            return st
        monkeypatch.setattr(os, "lstat", lstat)
        monkeypatch.setattr(os, "fstat", fstat)
        try:
            gen.main(out)
        finally:
            monkeypatch.undo()
        assert fired == [kind], (kind, "the check of receipt.json never ran")
        assert second.read_bytes() == b"old bytes", kind
        assert outside.read_bytes() == b"untouched", kind
        assert not target.is_symlink() and target.read_bytes() == want, kind
        assert sorted(p.name for p in folder.iterdir()) == sorted(p.name for p in (REL / OUTCOME_CASES[0]).iterdir())


def test_an_out_dir_open_to_other_users_stops_the_generator(tmp_path):
    """The precondition of the write boundary (owner's choice A after Codex issue55 r3): OUT_DIR writable by others
    stops the run before anything is written."""
    out = tmp_path / "out"
    out.mkdir()
    out.chmod(0o777)
    p = _run_generator(out)
    assert p.returncode != 0 and "open to other users" in (p.stdout + p.stderr), p
    assert list(out.iterdir()) == []


def test_a_case_folder_open_to_other_users_stops_the_generator(tmp_path):
    out = tmp_path / "out"
    folder = out / OUTCOME_CASES[0]
    folder.mkdir(parents=True)
    folder.chmod(0o777)
    p = _run_generator(out)
    assert p.returncode != 0 and "open to other users" in (p.stdout + p.stderr), p
    assert list(folder.iterdir()) == []
    assert sorted(x.name for x in out.iterdir()) == [OUTCOME_CASES[0]]


def _hook_new_file(monkeypatch, act):
    """Call ACT(name, dir_fd) once, right after the generator created a new file in its staging directory."""
    real_open, fired = os.open, []

    def wrapper(path, flags, mode=0o777, *, dir_fd=None):
        fd = real_open(path, flags, mode, dir_fd=dir_fd)
        if not fired and isinstance(path, str) and path.endswith(".new") and dir_fd is not None:
            fired.append(path)
            act(path, dir_fd)
        return fd
    monkeypatch.setattr(os, "open", wrapper)
    return fired


def test_a_second_name_for_the_new_file_is_refused_before_its_bytes(tmp_path, monkeypatch):
    """Codex issue55 r3, P1: a hard link to the new file made right after it was created. The generator halts before
    writing a byte; the second name outside OUT_DIR holds no result bytes, and nothing reaches the case folder."""
    gen = _generator()
    out, outside = tmp_path / "out", tmp_path / "outside"
    out.mkdir()
    outside.mkdir()
    fired = _hook_new_file(monkeypatch, lambda name, dfd: os.link(name, outside / "second_name", src_dir_fd=dfd))
    with pytest.raises(SystemExit) as e:
        gen.main(out)
    monkeypatch.undo()
    assert fired and "second name" in str(e.value.code), e.value.code
    assert (outside / "second_name").read_bytes() == b""
    assert sorted(x.name for x in out.iterdir()) == [OUTCOME_CASES[0]]
    assert list((out / OUTCOME_CASES[0]).iterdir()) == []


def test_a_moved_case_folder_is_refused_before_the_rename(tmp_path, monkeypatch):
    """Codex issue55 r3, P1: the open case folder is moved out of OUT_DIR before its file is put in place. The
    generator halts before the rename; the moved folder outside OUT_DIR receives no result file."""
    gen = _generator()
    out, outside = tmp_path / "out", tmp_path / "outside"
    out.mkdir()
    outside.mkdir()
    fired = _hook_new_file(monkeypatch, lambda name, dfd: os.rename(out / OUTCOME_CASES[0], outside / OUTCOME_CASES[0]))
    with pytest.raises(SystemExit) as e:
        gen.main(out)
    monkeypatch.undo()
    assert fired and "no longer the folder" in str(e.value.code), e.value.code
    assert list((outside / OUTCOME_CASES[0]).iterdir()) == []
    assert list(out.iterdir()) == []
