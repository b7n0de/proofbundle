"""interop/three-cases-receiptos-checker-2026-12-24: the three cases give their answers, and each answer can turn.

check_cases.py answers four questions for cases A, B and C (signature, policy, removal, prior approval) and compares them
with expected.json. That alone could come from a checker that answers from the expected values, so each planted change
below, made to a copy of the folder, must turn exactly the answers it touches and leave every other one as it is. The
report of the independent check is kept byte for byte, and the manifest names every other file of the folder with its hash.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

# The repository root by name, as tests/conftest.py derives repo-context modules: the sdist does not ship interop/,
# and from an extracted sdist this module is then skipped as N/A instead of failing on a missing file.
ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "interop" / "three-cases-receiptos-checker-2026-12-24"
CHECKER = FOLDER / "check_cases.py"
REPORT = FOLDER / "independent" / "ReceiptOS-Three-Cases-EN.pdf"
REPORT_SHA256 = "d14b75606db63f23e0223cd7b31256cf69f7c2e39bc7b94a688374906e2122cf"
FIELDS = ("signature", "policy", "removal", "prior")


def _module():
    """check_cases.py as a module, loaded without writing a bytecode cache into the folder."""
    old, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        spec = importlib.util.spec_from_file_location("three_cases_check_cases", CHECKER)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = old
    return mod


def _copy(tmp_path: Path) -> Path:
    dst = tmp_path / "folder"
    shutil.copytree(FOLDER, dst, ignore=shutil.ignore_patterns("__pycache__"))
    return dst


def _answers(folder: Path) -> tuple[dict, dict]:
    cases, named = _module().report(folder)
    return {c: {k: line[k] for k in FIELDS} for c, line in cases.items()}, named


def _expected() -> dict:
    return json.loads((FOLDER / "expected.json").read_text(encoding="utf-8"))


def _turned(folder: Path) -> set:
    """The (case, question) pairs whose answer differs from expected.json."""
    got, _named = _answers(folder)
    want = _expected()
    return {(c, k) for c in "ABC" for k in FIELDS if got[c][k] != want[c][k]}


# ---------------------------------------------------------------------------------------------------------------


def test_the_manifest_names_every_other_file_with_its_hash():
    listed = {}
    for line in (FOLDER / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        listed[name] = digest
    on_disk = {x.relative_to(FOLDER).as_posix() for x in FOLDER.rglob("*")
               if x.is_file() and "__pycache__" not in x.parts} - {"MANIFEST.sha256"}
    assert set(listed) == on_disk
    for name, digest in listed.items():
        assert hashlib.sha256((FOLDER / name).read_bytes()).hexdigest() == digest, name


def test_the_report_of_the_independent_check_is_kept_byte_for_byte():
    data = REPORT.read_bytes()
    assert data.startswith(b"%PDF-")
    assert hashlib.sha256(data).hexdigest() == REPORT_SHA256


def test_the_three_cases_give_the_expected_answers():
    got, named = _answers(FOLDER)
    assert got == _expected()
    assert [got[c]["prior"] for c in "ABC"] == ["before", "after", "open"]
    assert named == {"A": "named", "B": "not named"}


def test_the_script_prints_as_expected_and_exits_with_0():
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(filter(None, [str(ROOT / "src"), os.environ.get("PYTHONPATH")])))
    p = subprocess.run([sys.executable, "-B", str(CHECKER), str(FOLDER)], capture_output=True, text=True, timeout=300,
                       env=env, cwd=str(ROOT))
    assert p.returncode == 0, (p.stdout + p.stderr)[-800:]
    assert p.stdout.splitlines()[-1] == "as expected"


# ---------------------------------------------------------------------------------------------------------------
# Planted changes to a copy of the folder: each one turns exactly the answers it touches.


def _start_b_after_the_witness(folder):
    (folder / "case_B" / "run.json").write_bytes(
        b'{"run_id":"demo-run-1","started_at":"2026-12-24T10:30:00Z"}\n')


def _proof_of_a_given_to_c(folder):
    shutil.copyfile(folder / "case_A" / "approval.tlog-proof", folder / "case_C" / "approval.tlog-proof")


def _one_more_row_gone_in_a(folder):
    path = folder / "case_A" / "output.csv"
    path.write_text("".join(z for z in path.read_text(encoding="utf-8").splitlines(True) if not z.startswith("k2,")),
                    encoding="utf-8")


def _policy_of_a_edited(folder):
    path = folder / "case_A" / "policy.csv"
    path.write_bytes(path.read_bytes() + b"k2,p102\n")


def _witness_line_of_a_edited(folder):
    # The cosignature carries its time in its first eight bytes after the key ID; one bit of it changes the signed time.
    path = folder / "case_A" / "approval.tlog-proof"
    lines = path.read_text(encoding="utf-8").split("\n")
    at = [i for i, z in enumerate(lines) if z.startswith("\u2014 witness.example/test ")]
    assert len(at) == 1
    head, sig = lines[at[0]].rsplit(" ", 1)
    raw = bytearray(base64.b64decode(sig))
    raw[11] ^= 1
    lines[at[0]] = head + " " + base64.b64encode(bytes(raw)).decode("ascii")
    path.write_text("\n".join(lines), encoding="utf-8")


def _action_of_b_names_another_row(folder):
    path = folder / "case_B" / "action.json"
    action = json.loads(path.read_bytes())
    action["row_id"] = "k2"
    path.write_bytes((json.dumps(action, sort_keys=True, separators=(",", ":")) + "\n").encode())


def _witness_key(name):
    def change(folder):
        path = folder / "keys.json"
        keys = json.loads(path.read_bytes())
        keys["witness_vkey"] = keys[name]
        path.write_text(json.dumps(keys, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return change


PLANTED = {
    "B started after its witness": (_start_b_after_the_witness, {("B", "prior")}),
    "C given the proof of A": (_proof_of_a_given_to_c, {("C", "prior")}),
    "one more row gone in A": (_one_more_row_gone_in_a, {("A", "removal")}),
    "the policy of A edited": (_policy_of_a_edited, {("A", "policy")}),
    "one bit of the witness time in A": (_witness_line_of_a_edited, {("A", "prior")}),
    "the action of B names another row": (_action_of_b_names_another_row, {("B", "signature"), ("B", "removal")}),
    "the log key taken as the witness key": (_witness_key("log_key_as_witness_vkey"), {("A", "prior"), ("B", "prior")}),
    "an unknown key taken as the witness key": (_witness_key("unknown_witness_vkey"), {("A", "prior"), ("B", "prior")}),
}


@pytest.mark.parametrize("name", sorted(PLANTED))
def test_a_planted_change_turns_exactly_the_answers_it_touches(tmp_path, name):
    change, expected = PLANTED[name]
    folder = _copy(tmp_path)
    change(folder)
    assert _turned(folder) == expected


def test_a_prior_answer_that_turns_to_open_says_why(tmp_path):
    folder = _copy(tmp_path)
    _witness_line_of_a_edited(folder)
    cases, _named = _module().report(folder)
    assert (cases["A"]["prior"], cases["A"]["why"]) == ("open", "the evidence supplied does not verify")


def test_the_signed_start_record_turns_when_its_payload_is_edited(tmp_path):
    folder = _copy(tmp_path)
    path = folder / "run_names_anchor" / "run_start.json"
    path.write_bytes(path.read_bytes().replace(b"10:00:00Z", b"09:00:00Z"))
    _got, named = _answers(folder)
    assert named == {"A": "record not valid", "B": "record not valid"}


def test_the_script_exits_with_1_when_an_answer_differs(tmp_path):
    folder = _copy(tmp_path)
    _proof_of_a_given_to_c(folder)
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(filter(None, [str(ROOT / "src"), os.environ.get("PYTHONPATH")])))
    p = subprocess.run([sys.executable, "-B", str(folder / "check_cases.py"), str(folder)], capture_output=True,
                       text=True, timeout=300, env=env, cwd=str(ROOT))
    assert p.returncode == 1, (p.stdout + p.stderr)[-800:]
    assert p.stdout.splitlines()[-1] == "NOT as expected"
