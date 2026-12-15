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
import stat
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


#: The generator checks a new folder for an ACL through os.listxattr (Linux). Where that is missing it stops by design
#: (the owner's choice A after Codex issue55 r4), so the tests that run it cannot run there either.
NEEDS_ACL_CHECK = pytest.mark.skipif(not hasattr(os, "listxattr"),
                                     reason="the generator stops where it cannot check a folder for an ACL (no os.listxattr)")


@NEEDS_ACL_CHECK
def test_the_generator_rewrites_the_committed_bytes(tmp_path):
    out = tmp_path / "out"
    env = dict(os.environ, PYTHONPATH=str(REPO / "src"))
    subprocess.run([sys.executable, str(REL / "generate_joint_acceptance_vectors.py"), str(out)],
                   check=True, env=env, capture_output=True)
    assert sorted(p.name for p in out.iterdir()) == sorted(CASES)
    for name in CASES:
        want = sorted(p.name for p in (REL / name).iterdir())
        assert sorted(p.name for p in (out / name).iterdir()) == want
        for f in want:
            assert (out / name / f).read_bytes() == (REL / name / f).read_bytes(), f"{name}/{f} differs"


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


def _run_generator(out: pathlib.Path, umask=None):
    env = dict(os.environ, PYTHONPATH=str(REPO / "src"))
    pre = (lambda: os.umask(umask)) if umask is not None else None
    return subprocess.run([sys.executable, str(REL / "generate_joint_acceptance_vectors.py"), str(out)],
                          env=env, capture_output=True, text=True, preexec_fn=pre)


def test_out_dir_must_be_a_new_folder(tmp_path):
    """The owner's choice A after Codex issue55 r4: the generator writes only into a folder it creates itself. An OUT_DIR
    that already exists, as a folder, as a link to a folder, as a file or as a dangling link, stops it before anything
    is written, and whatever the name points to stays as it was."""
    target = tmp_path / "target"
    target.mkdir()
    (target / "receipt.json").write_text("untouched", encoding="utf-8")
    folder, link, file_, dangling = (tmp_path / n for n in ("folder", "link", "file", "dangling"))
    folder.mkdir()
    link.symlink_to(target, target_is_directory=True)
    file_.write_text("untouched", encoding="utf-8")
    dangling.symlink_to(tmp_path / "nowhere")
    for out in (folder, link, file_, dangling):
        p = _run_generator(out)
        assert p.returncode != 0 and "already exists" in (p.stdout + p.stderr), (out.name, p)
    assert list(folder.iterdir()) == []
    assert sorted(x.name for x in target.iterdir()) == ["receipt.json"]
    assert (target / "receipt.json").read_text(encoding="utf-8") == "untouched"
    assert file_.read_text(encoding="utf-8") == "untouched"
    assert not (tmp_path / "nowhere").exists()


def test_no_out_dir_is_a_usage_error():
    env = dict(os.environ, PYTHONPATH=str(REPO / "src"))
    p = subprocess.run([sys.executable, str(REL / "generate_joint_acceptance_vectors.py")], env=env, capture_output=True, text=True)
    assert p.returncode == 2 and "usage" in p.stderr, p


@NEEDS_ACL_CHECK
def test_the_new_folders_are_private_whatever_the_umask(tmp_path):
    for umask in (0o000, 0o022, 0o077):
        out = tmp_path / f"out_{umask:03o}"
        p = _run_generator(out, umask)
        assert p.returncode == 0, (umask, p)
        for d in [out] + [out / n for n in CASES]:
            st = d.stat()
            assert stat.S_IMODE(st.st_mode) == 0o700 and st.st_uid == os.geteuid(), (umask, d, oct(st.st_mode))


def _default_acl_for_another_user(parent: pathlib.Path) -> str | None:
    """Give PARENT a default ACL that grants another user write access to every new folder in it, with setfacl. Returns
    None when that works, else the reason it cannot be set here."""
    setfacl = shutil.which("setfacl")
    if setfacl is None:
        return "setfacl is not installed"
    other = 65534 if os.geteuid() != 65534 else 65533
    p = subprocess.run([setfacl, "-d", "-m", f"u:{other}:rwx", str(parent)], capture_output=True, text=True)
    if p.returncode != 0:
        return f"setfacl failed: {p.stderr.strip()[:120]}"
    probe = parent / "probe"
    probe.mkdir()
    has = "system.posix_acl_access" in os.listxattr(probe)
    probe.rmdir()
    return None if has else "a new folder did not inherit the default ACL on this file system"


@NEEDS_ACL_CHECK
def test_an_inherited_acl_stops_before_anything_is_written(tmp_path):
    """Codex issue55 r4, P1: mode bits alone do not prove that no other user may write. The parent of OUT_DIR hands a
    default ACL for another user to every new folder; the new OUT_DIR inherits it, and the generator stops before the
    first byte. The folder it created stays empty."""
    parent = tmp_path / "with_acl"
    parent.mkdir()
    why = _default_acl_for_another_user(parent)
    if why:
        pytest.skip(why)
    out = parent / "out"
    p = _run_generator(out)
    assert p.returncode != 0 and "carries an ACL" in (p.stdout + p.stderr), p
    assert list(out.iterdir()) == []


def test_a_platform_without_an_acl_check_stops_before_anything_is_written(tmp_path, monkeypatch):
    gen = _generator()
    monkeypatch.delattr(os, "listxattr", raising=False)
    out = tmp_path / "out"
    with pytest.raises(SystemExit) as e:
        gen.main(out)
    monkeypatch.undo()
    assert "cannot be checked for an ACL on this platform" in str(e.value.code), e.value.code
    assert list(out.iterdir()) == []


def test_a_folder_that_is_not_the_users_own_stops_before_anything_is_written(tmp_path, monkeypatch):
    """A folder that does not belong to the user running the generator (simulated: the generator sees another user id
    than the owner of the new folder; a real second user needs root) stops it before the first byte."""
    gen = _generator()
    real = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: real + 1)
    out = tmp_path / "out"
    with pytest.raises(SystemExit) as e:
        gen.main(out)
    monkeypatch.undo()
    assert "does not belong to the user running the generator" in str(e.value.code), e.value.code
    assert list(out.iterdir()) == []


def _after_first_file(monkeypatch, act):
    """Call ACT() once, right after the generator created its first result file."""
    real_open, fired = os.open, []

    def wrapper(path, flags, mode=0o777, *, dir_fd=None):
        fd = real_open(path, flags, mode, dir_fd=dir_fd)
        if not fired and dir_fd is not None and flags & os.O_CREAT:
            fired.append(path)
            act()
        return fd
    monkeypatch.setattr(os, "open", wrapper)
    return fired


@NEEDS_ACL_CHECK
def test_a_moved_out_dir_is_reported_and_the_path_gets_no_result(tmp_path, monkeypatch):
    """Codex issue55 r4, P1: OUT_DIR is moved while the generator writes, once to another place and once with another
    folder put at its path. The generator cannot prevent the move; it reports at the end that the path no longer names
    the folder it wrote, and no result byte reaches the path or the folder now at it."""
    gen = _generator()
    for kind in ("moved", "replaced"):
        out, elsewhere = tmp_path / f"out_{kind}", tmp_path / f"elsewhere_{kind}"

        def act(out=out, elsewhere=elsewhere, kind=kind):
            os.rename(out, elsewhere)
            if kind == "replaced":
                out.mkdir()
        fired = _after_first_file(monkeypatch, act)
        with pytest.raises(SystemExit) as e:
            gen.main(out)
        monkeypatch.undo()
        assert fired and "no longer names the folder the generator wrote" in str(e.value.code), (kind, e.value.code)
        if kind == "moved":
            assert not out.exists(), kind
        else:
            assert list(out.iterdir()) == [], kind
        assert sorted(x.name for x in elsewhere.iterdir()) == sorted(CASES), kind


@NEEDS_ACL_CHECK
def test_a_stop_in_the_middle_names_what_was_written(tmp_path, monkeypatch):
    """Codex issue55 r4, P1 (scope of "nothing written"): a write error in the third case folder. The message names the
    two folders written before the stop and the ones not written; it does not claim that nothing was written."""
    gen = _generator()
    real_open = os.open
    seen = {"folders": 0, "open": {}}

    def wrapper(path, flags, mode=0o777, *, dir_fd=None):
        # case folders are opened relative to OUT_DIR; count them in order (a closed descriptor number can come back)
        if flags & os.O_CREAT and dir_fd is not None and path == "receipt.json" and seen["open"].get(dir_fd) == 3:
            raise OSError(28, "No space left on device")
        fd = real_open(path, flags, mode, dir_fd=dir_fd)
        if flags & os.O_DIRECTORY and dir_fd is not None:
            seen["folders"] += 1
            seen["open"][fd] = seen["folders"]
        return fd
    monkeypatch.setattr(os, "open", wrapper)
    out = tmp_path / "out"
    with pytest.raises(SystemExit) as e:
        gen.main(out)
    monkeypatch.undo()
    msg = str(e.value.code)
    assert "No space left on device" in msg and "written before the stop:" in msg, msg
    order = ["joint-acceptance-a-outcome-bound", "joint-acceptance-a-under-b-outcome-nonce-mismatch",
             "joint-acceptance-a-statement-amends-verified", "joint-acceptance-a-under-b-statement-unchanged"]
    assert f"written before the stop: {order[0]}, {order[1]}; not written: {order[2]}, {order[3]}" in msg, msg
    assert "nothing written" not in msg, msg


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
