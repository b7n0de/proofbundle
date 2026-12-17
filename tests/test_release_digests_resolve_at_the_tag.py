"""Every digest of the signed pre-tag receipt resolves at the tag (lesson 2 of 18 November 2026).

An outside reader asked for the audit output of 6.6.0 and found none: the receipt verified, and its
`audit_output_digest` named no tracked file until pull request 538 put the output into the tree. From
6.6.1 on the release answers this before the tag and again in the release workflow:

- release.yml runs `scripts/audit_output_aufloesbar.py --repo . --version "${GITHUB_REF_NAME#v}"`
  once, after the pre-tag gate (which recomputes the tree and the gate source) and before the build;
- before the gate, release.yml runs the outside verifier `python -I scripts/verify_pre_tag_receipt.py --commit`
  for the tagged commit, which compares scripts/ and src/ with the commit before any of them runs (Codex on
  pull request 541, round lx4, P0 3);
- the release gate of RELEASE.md, answered before the owner GO, asks for that check and for the
  outside view `scripts/verify_pre_tag_receipt.py --commit`.

The behaviour of the check itself is tested in `tests/test_audit_output_aufloesbar.py`.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
RELEASE = ROOT / "RELEASE.md"
SCHRITT = 'python scripts/audit_output_aufloesbar.py --repo . --version "${GITHUB_REF_NAME#v}"'


def _run_lines(text: str) -> list[tuple[int, str]]:
    """(line number, command) of every one-line `run:` in the workflow."""
    aus = []
    for nr, zeile in enumerate(text.splitlines(), 1):
        kern = zeile.strip()
        if kern.startswith("run: ") and not kern.endswith("|"):
            aus.append((nr, kern[len("run: "):]))
    return aus


def test_the_release_workflow_asks_for_the_audit_output_once_between_gate_and_build():
    text = WORKFLOW.read_text(encoding="utf-8")
    runs = _run_lines(text)
    schritt = [nr for nr, cmd in runs if cmd == SCHRITT]
    assert len(schritt) == 1, f"release.yml runs the audit-output step {len(schritt)} times, not once"
    # Every line that names the tool, inside a multi-line `run: |` block too; comments do not count.
    genannt = [nr for nr, zeile in enumerate(text.splitlines(), 1)
               if "scripts/audit_output_aufloesbar.py" in zeile and not zeile.strip().startswith("#")]
    assert genannt == schritt, f"release.yml names the audit-output tool on lines {genannt}, only {schritt} is the step"
    tor = [nr for nr, cmd in runs if cmd.startswith("python scripts/pre_tag_audit_gate.py ")]
    assert len(tor) == 1, "release.yml no longer runs the pre-tag gate as one step"
    bau = [nr for nr, zeile in enumerate(text.splitlines(), 1) if "scripts/build_reproducible.py" in zeile]
    assert bau, "release.yml no longer builds with build_reproducible.py"
    assert tor[0] < schritt[0] < min(bau), (
        "the audit-output step must stand after the pre-tag gate and before the build: "
        f"gate {tor[0]}, step {schritt[0]}, build {min(bau)}")


def test_gate_step_and_build_run_in_one_job_unconditionally_and_in_that_order():
    """THE STRUCTURE, not the text (Codex on pull request 541, round lx2, P1 5). The line order above holds
    for a step that a condition skips or whose failure is allowed. Read as YAML: the step stands in the
    job of the gate and the build, between the two; neither the job, nor the gate, nor the step, nor any
    step before the build carries a condition or `continue-on-error`; and every other job of the workflow
    needs that job, so nothing is published when the step fails. The one exception is named in
    `_ausnahme_vor_dem_tor`: a job the gate job itself needs, which writes nothing and holds no token (Way A of the
    release page, 17 December 2026)."""
    import yaml

    wf = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    jobs = wf["jobs"]
    halter = [n for n, job in jobs.items() for s in job.get("steps") or [] if (s.get("run") or "").strip() == SCHRITT]
    assert len(halter) == 1, f"the audit-output step stands in {len(halter)} jobs, not one"
    name = halter[0]
    job = jobs[name]
    steps = job["steps"]
    tor = [i for i, s in enumerate(steps) if (s.get("run") or "").strip().startswith("python scripts/pre_tag_audit_gate.py ")]
    schritt = [i for i, s in enumerate(steps) if (s.get("run") or "").strip() == SCHRITT]
    bau = [i for i, s in enumerate(steps) if "scripts/build_reproducible.py" in (s.get("run") or "")]
    assert len(tor) == 1 and len(schritt) == 1 and bau, (tor, schritt, bau)
    assert tor[0] < schritt[0] < min(bau), f"gate {tor[0]}, step {schritt[0]}, build {min(bau)} in job {name}"
    assert "if" not in job and not job.get("continue-on-error", False), f"job {name} runs under a condition"
    for i, s in enumerate(steps[:max(bau) + 1]):
        assert not s.get("continue-on-error", False), f"step {i} of {name} lets its failure through"
        # NO CONDITION UP TO THE LAST BUILD STEP (Codex on pull request 541, round lx4, P1 4): a build step with
        # `if: always()` would run after a failed gate or step.
        assert "if" not in s, f"step {i} of {name} runs under a condition: {s['if']!r}"
    for i in (tor[0], schritt[0]):
        assert "if" not in steps[i], f"step {i} of {name} runs under a condition: {steps[i]['if']!r}"
    assert _brauchen_den_torjob(wf, name) == []


def _liste(needs) -> list:
    return [needs] if isinstance(needs, str) else list(needs or [])


#: THE CLOSED SURFACE OF THE JOB BEFORE THE GATE (Codex, reading r4 of the release page slice, P1 1: `${{ toJSON(github) }}`
#: passed a list of token notations, and any list of forbidden forms misses the next one). What the job may hold is named,
#: everything else is refused: these keys of the job and of a step, these inputs of the two actions, and no expression but
#: the output of one of its own steps under `outputs`.
_JOB_SCHLUESSEL = {"runs-on", "timeout-minutes", "permissions", "outputs", "steps"}
_SCHRITT_SCHLUESSEL = {"name", "id", "run", "uses", "with"}
_ACTION_EINGABEN = {"actions/checkout": {"fetch-depth", "persist-credentials"}, "actions/setup-python": {"python-version"}}
_AUSGABE = re.compile(r"\$\{\{\s*steps\.([A-Za-z0-9_-]+)\.outputs\.[A-Za-z0-9_-]+\s*\}\}")
#: The runners the exception assumes: GitHub-hosted Ubuntu images, a fresh virtual machine per job (Codex, reading r5 of
#: the slice, P1 3: a self-hosted runner can hold files, processes or credentials whatever the permissions of the job).
_GEHOSTETE_RUNNER = {"ubuntu-latest", "ubuntu-24.04", "ubuntu-22.04"}


def _ausdruecke(wert) -> list:
    """Every `${{ ... }}` in a value of the parsed workflow, at any depth."""
    import json  # noqa: PLC0415
    return re.findall(r"\$\{\{.*?\}\}", json.dumps(wert), re.S)


def _ausnahme_vor_dem_tor(wf: dict, tor: str, andere: str) -> bool:
    """THE ONE EXCEPTION TO "EVERY OTHER JOB NEEDS THE JOB OF THE GATE" (Way A of the release page, owner choice of
    17 December 2026). The check of the release page installs a parser from the index; it runs in a job of its own
    before the gate job, so that no package code runs next to `id-token: write`. Such a job is admitted only when all of
    this holds, read as a closed surface: the gate job needs it; it has no key but `_JOB_SCHLUESSEL` (so no `needs`, `if`,
    `environment`, `env`, `container`, `services`, `defaults` or `strategy`), it runs on a GitHub-hosted Ubuntu image
    (`_GEHOSTETE_RUNNER`), its permissions are exactly `contents: read`, and the workflow has no `env`; each step has no key but `_SCHRITT_SCHLUESSEL` (so no `env`); every
    action is the checkout or the setup of Python pinned to a full commit, with no input but `_ACTION_EINGABEN`, and the
    checkout keeps no credential in .git/config; and the only expressions are outputs of steps this job has, under
    `outputs`.
    Anything else must need the gate job.

    THE BOUNDARY THIS HOLDS, NAMED (Codex, readings r3 and r4): no expression reaches a context such as `github` or
    `secrets`, so nothing beyond the job token is passed in. The job token itself can only read: the checkout action
    receives it as its default input, and its post step runs on the same runner after the other steps. ASSUMED, not
    measured here: that a GitHub-hosted runner is a fresh machine per job, as GitHub documents it."""
    jobs = wf.get("jobs") or {}
    j = jobs.get(andere) or {}
    if andere not in _liste((jobs.get(tor) or {}).get("needs")) or "env" in wf:
        return False
    if set(j) - _JOB_SCHLUESSEL or j.get("permissions") != {"contents": "read"}:
        return False
    if not isinstance(j.get("runs-on"), str) or j.get("runs-on") not in _GEHOSTETE_RUNNER:
        return False
    schritte = j.get("steps") or []
    eigene_ids = {s.get("id") for s in schritte if isinstance(s, dict) and isinstance(s.get("id"), str)}
    ausgaben = j.get("outputs") or {}
    if not isinstance(ausgaben, dict):
        return False
    for w in ausgaben.values():
        m = _AUSGABE.fullmatch(w.strip()) if isinstance(w, str) else None
        if not m or m.group(1) not in eigene_ids:   # the output of a step this job has (reading r5, P2 4)
            return False
    if _ausdruecke({k: w for k, w in j.items() if k != "outputs"}):
        return False
    auschecken = 0
    for s in schritte:
        if not isinstance(s, dict) or set(s) - _SCHRITT_SCHLUESSEL:
            return False
        if "uses" in s:
            m = re.fullmatch(r"(actions/(?:checkout|setup-python))@[0-9a-f]{40}", str(s.get("uses")))
            eingaben = s.get("with") or {}
            if not m or not isinstance(eingaben, dict) or set(eingaben) - _ACTION_EINGABEN[m.group(1)]:
                return False
            if m.group(1) == "actions/checkout":
                if eingaben.get("persist-credentials") is not False:
                    return False
                auschecken += 1
        elif "with" in s:
            return False
    return auschecken >= 1


def _brauchen_den_torjob(wf: dict, name: str) -> list[str]:
    """What breaks the contract: a job that does not need the job of the gate, unless it is the named exception, and a job
    whose condition lets it run after the gate job failed."""
    befunde = []
    for andere, j in (wf.get("jobs") or {}).items():
        if andere == name:
            continue
        if name not in _liste(j.get("needs")):
            if not _ausnahme_vor_dem_tor(wf, name, andere):
                befunde.append(f"job {andere} does not need {name}, so it could run without the step")
            continue
        # A NEED IS NOT ENOUGH (Codex on pull request 541, round lx3, P1 4): a job with `if: always()` runs after a
        # failed need. Such a condition must itself ask for the success of the job that holds the step.
        bedingung = str(j.get("if") or "")
        if re.search(r"\b(?:always|failure|cancelled)\s*\(", bedingung):
            # A NECESSARY condition, not a substring (round lx4, P1 4): the expression is a pure conjunction, so
            # `... || true` cannot make the success comparison optional, and the comparison is one of its terms.
            glieder, oder = _oberste_glieder(bedingung)
            if oder:
                befunde.append(f"job {andere} runs under `{bedingung}`, whose top level is not a conjunction")
            elif f"needs.{name}.result == 'success'" not in glieder:
                befunde.append(f"job {andere} runs under `{bedingung}` even when {name} failed")
    return befunde


_CO, _SP = "actions/checkout@" + "3d" * 20, "actions/setup-python@" + "6d" * 20


def _vor_dem_tor(**aenderung) -> dict:
    """A workflow with a gate job `t`, a job `p` before it as Way A shapes it, and a job `n` after it; `aenderung` replaces
    or removes (value None) keys of `p`, or of the gate job with the key `t_needs`."""
    p = {"runs-on": "ubuntu-latest", "permissions": {"contents": "read"},
         "steps": [{"uses": _CO, "with": {"persist-credentials": False}}, {"uses": _SP}, {"run": "python scripts/a.py"}]}
    t_needs = aenderung.pop("t_needs", "p")
    for k, v in aenderung.items():
        if v is None:
            p.pop(k, None)
        else:
            p[k] = v
    t = {"runs-on": "x", "steps": [{"run": "true"}]}
    if t_needs is not None:
        t["needs"] = t_needs
    return {"jobs": {"p": p, "t": t, "n": {"needs": "t", "steps": [{"run": "true"}]}}}


def test_the_job_before_the_gate_is_admitted_as_way_a_shapes_it():
    assert _brauchen_den_torjob(_vor_dem_tor(), "t") == []
    mit_ausgabe = _vor_dem_tor(outputs={"o": "${{ steps.s.outputs.x }}"},
                               steps=[{"uses": _CO, "with": {"persist-credentials": False}}, {"id": "s", "run": "true"}])
    assert _brauchen_den_torjob(mit_ausgabe, "t") == []


def test_a_workflow_env_takes_the_exception_away():
    wf = _vor_dem_tor()
    wf["env"] = {"A": "b"}
    assert _brauchen_den_torjob(wf, "t") == ["job p does not need t, so it could run without the step"]


@pytest.mark.parametrize("aenderung, grund", [
    ({"t_needs": None}, "the gate job does not need it"),
    ({"permissions": {"contents": "write"}}, "it can write"),
    ({"permissions": {"contents": "read", "id-token": "write"}}, "it can request an OIDC token"),
    ({"permissions": None}, "it takes the permissions of the workflow"),
    ({"env": {"GH_TOKEN": "${{ github.token }}"}}, "a token is handed to it"),
    ({"steps": [{"uses": _CO, "with": {"persist-credentials": False}},
                {"run": "gh api x", "env": {"T": "${{ secrets.X }}"}}]}, "a step is handed a secret"),
    ({"steps": [{"uses": _CO, "with": {"persist-credentials": False}},
                {"run": "x", "env": {"T": "${{ github['token'] }}"}}]}, "the token by index"),
    ({"steps": [{"uses": _CO, "with": {"persist-credentials": False}},
                {"run": "x", "env": {"T": "${{ secrets['X'] }}"}}]}, "a secret by index"),
    ({"steps": [{"uses": _CO, "with": {"persist-credentials": False}}, {"uses": "someone/action@" + "ab" * 20}]},
     "another action, which reaches github.token unasked"),
    ({"steps": [{"uses": "actions/checkout@v4", "with": {"persist-credentials": False}}]}, "a checkout by tag"),
    ({"steps": [{"uses": _CO, "with": {"persist-credentials": False, "token": "x"}}]}, "a checkout given a token"),
    ({"steps": [{"uses": _CO, "with": {"persist-credentials": False, "ssh-key": "x"}}]}, "a checkout given a key"),
    ({"steps": [{"uses": _CO, "with": {"persist-credentials": False}}, {"run": "x", "env": {"C": "${{ toJSON(github) }}"}}]},
     "the whole github context"),
    ({"steps": [{"uses": _CO, "with": {"persist-credentials": False}}, {"run": "echo '${{ toJSON(secrets) }}'"}]},
     "the secrets context in the shell"),
    ({"steps": [{"uses": _CO, "with": {"persist-credentials": False}}, {"run": "echo ${{ github.event.pull_request.title }}"}]},
     "any expression in the shell"),
    ({"outputs": {"o": "${{ github.token }}"}}, "an output that is no output of a step"),
    ({"container": "x"}, "a container"),
    ({"defaults": {"run": {"shell": "x"}}}, "defaults of its own"),
    ({"steps": [{"uses": _CO, "with": {"persist-credentials": False, "repository": "someone/x"}}]}, "another input"),
    ({"steps": [{"uses": _CO, "with": {"persist-credentials": False}}, {"run": "x", "with": {"a": "b"}}]}, "with on a run"),
    ({"runs-on": "self-hosted"}, "a self-hosted runner"),
    ({"runs-on": ["self-hosted", "linux"]}, "runner labels"),
    ({"outputs": {"o": "${{ steps.foreign.outputs.value }}"}}, "the output of a step the job does not have"),
    ({"if": "always()"}, "it runs under a condition"),
    ({"needs": "n"}, "it needs another job"),
    ({"environment": "pypi"}, "it runs in an environment"),
    ({"steps": [{"uses": _CO}, {"run": "true"}]}, "its checkout keeps the credential"),
    ({"steps": [{"run": "true"}]}, "it has no checkout to bind"),
], ids=["not needed by the gate", "write", "id-token", "inherited permissions", "job env token", "step secret",
        "token by index", "secret by index", "another action", "checkout by tag", "checkout token", "checkout key",
        "github context", "secrets in the shell", "expression in the shell", "foreign output", "container", "defaults",
        "another input", "with on a run", "self-hosted", "labels", "missing step",
        "condition", "needs a job", "environment", "credential kept", "no checkout"])
def test_a_job_that_is_not_the_named_exception_must_need_the_gate(aenderung, grund):
    """Gate meta: each way out of the exception falls back on the contract, so the job must need the gate job."""
    befunde = _brauchen_den_torjob(_vor_dem_tor(**aenderung), "t")
    assert befunde == ["job p does not need t, so it could run without the step"], (grund, befunde)


AUSSEN = 'python -I scripts/verify_pre_tag_receipt.py --repo . --commit "$GITHUB_SHA" --version "${GITHUB_REF_NAME#v}"'


def test_the_outside_verifier_runs_once_isolated_and_before_the_gate():
    """[COUNTS] Lesson 2, Codex on pull request 541, round lx4, P0 3, owner choice B. The gate and the step run from the
    files of the checkout; the third-party verifier compares every file under scripts/ and src/ with the commit before
    it loads one of them. It runs once, isolated (`-I`), for the tagged commit and version, in the job of the gate and
    BEFORE the gate, so the gate never runs from code nobody compared, and with no condition and no allowed failure.
    The release workflow names the verifier nowhere else outside a comment."""
    import yaml

    text = WORKFLOW.read_text(encoding="utf-8")
    genannt = [nr for nr, zeile in enumerate(text.splitlines(), 1)
               if "scripts/verify_pre_tag_receipt.py" in zeile and not zeile.strip().startswith("#")]
    schritt = [nr for nr, cmd in _run_lines(text) if cmd == AUSSEN]
    assert len(schritt) == 1 and genannt == schritt, (genannt, schritt)
    jobs = yaml.safe_load(text)["jobs"]
    halter = [n for n, job in jobs.items() for s in job.get("steps") or [] if (s.get("run") or "").strip() == AUSSEN]
    assert len(halter) == 1, halter
    steps = jobs[halter[0]]["steps"]
    aussen = [i for i, s in enumerate(steps) if (s.get("run") or "").strip() == AUSSEN]
    tor = [i for i, s in enumerate(steps) if (s.get("run") or "").strip().startswith("python scripts/pre_tag_audit_gate.py ")]
    assert len(aussen) == 1 and len(tor) == 1 and aussen[0] < tor[0], f"verifier {aussen}, gate {tor}"
    s = steps[aussen[0]]
    assert "if" not in s and not s.get("continue-on-error", False), s


def test_every_python_process_of_the_release_job_reads_bytecode_from_a_fresh_directory():
    """[COUNTS] Codex on pull request 541, round lx5, P0 2: a `__pycache__/*.pyc` beside a source runs in place of it, git
    ignores it and the outside verifier skips it. The job of the gate sets PYTHONPYCACHEPREFIX to a directory it makes
    with `mktemp -d`, refuses an empty or missing one, and does so before its first step that runs Python, with no
    condition and no allowed failure. Since Way A (17 December 2026) the job that checks the release page runs scripts of
    the checkout as well, outside isolated mode, so the same holds for it; no other place of the workflow sets the
    variable, and each of the two jobs sets it once."""
    import yaml

    text = WORKFLOW.read_text(encoding="utf-8")
    jobs = yaml.safe_load(text)["jobs"]
    tor = [n for n, job in jobs.items() for s in job.get("steps") or []
           if (s.get("run") or "").strip().startswith("python scripts/pre_tag_audit_gate.py ")][0]
    seite = [n for n, job in jobs.items() for s in job.get("steps") or []
             if "scripts/release_text_hygiene.py --text-file /tmp/release_notes.md" in (s.get("run") or "")]
    assert len(seite) == 1, seite
    for name in (tor, seite[0]):
        steps = jobs[name]["steps"]
        setzt = [i for i, s in enumerate(steps) if "PYTHONPYCACHEPREFIX" in (s.get("run") or "")]
        assert len(setzt) == 1, (name, setzt)
        lauf = steps[setzt[0]]["run"]
        assert 'd="$(mktemp -d)"' in lauf and 'test -n "$d" && test -d "$d"' in lauf, lauf
        assert 'echo "PYTHONPYCACHEPREFIX=$d" >> "$GITHUB_ENV"' in lauf, lauf
        zeilen = [z.strip() for z in lauf.splitlines() if z.strip()]
        assert zeilen.index('test -n "$d" && test -d "$d"') < zeilen.index('echo "PYTHONPYCACHEPREFIX=$d" >> "$GITHUB_ENV"')
        python = [i for i, s in enumerate(steps) if re.search(r"(^|\s)python3?(\s|$)", s.get("run") or "")]
        assert python and setzt[0] < min(python), f"{name}: the variable is set at step {setzt[0]}, Python first runs at {min(python)}"
        assert "if" not in steps[setzt[0]] and not steps[setzt[0]].get("continue-on-error", False)
        # EVERY PROCESS THAT RUNS PYTHON READS THE VARIABLE (Codex on pull request 541, round lx6, P1 5): `-E` and `-I`
        # make Python ignore it, so such a call would read a cache beside a source again. The only one allowed is the
        # outside verifier, which keeps its own fresh bytecode directory before it loads anything of the checkout.
        erlaubt = {AUSSEN}
        abweichend = [aufruf for s in steps for aufruf in _python_aufrufe(s.get("run") or "")
                      if aufruf[1] & {"-E", "-I"} and aufruf[0] not in erlaubt]
        assert not abweichend, f"a Python call of job {name} ignores PYTHONPYCACHEPREFIX: {abweichend}"
    nennungen = [nr for nr, z in enumerate(text.splitlines(), 1)
                 if "PYTHONPYCACHEPREFIX" in z and not z.strip().startswith("#")]
    assert len(nennungen) == 2, f"PYTHONPYCACHEPREFIX is named outside a comment on lines {nennungen}"


def _python_aufrufe(lauf: str) -> list[tuple[str, frozenset]]:
    """(the command line, its options before the script or `-m`) of every Python call in a `run:` text."""
    aus = []
    for zeile in lauf.splitlines():
        kern = zeile.strip()
        for m in re.finditer(r"(?:^|[\s;&|(])(python3?)((?:\s+-[A-Za-z]+)*)\s", kern + " "):
            optionen = frozenset(o for o in m.group(2).split() if o.startswith("-"))
            aus.append((kern, optionen))
    return aus


def test_the_python_call_reader_sees_an_option_that_ignores_the_environment():
    """[COUNTS] The reader the bytecode contract relies on: `-E` and `-I` are seen, in a chain and at the start."""
    assert _python_aufrufe("python -E scripts/x.py")[0][1] == {"-E"}
    assert _python_aufrufe("cd a && python3 -I -B scripts/x.py --json")[0][1] == {"-I", "-B"}
    assert _python_aufrufe("python scripts/pre_tag_audit_gate.py --strict")[0][1] == frozenset()
    # A mention reads as a call without options, which the contract allows: the reader errs towards counting.
    assert _python_aufrufe("echo python is here")[0][1] == frozenset()


def _oberste_glieder(ausdruck: str) -> tuple[list[str], bool]:
    """(the conjuncts at the top level of a GitHub expression, whether `||` occurs at the top level). Brackets
    nest; a conjunct wrapped in one pair of brackets is unwrapped, so `(a == b)` and `a == b` compare alike."""
    glieder, tiefe, start, oder, i = [], 0, 0, False, 0
    while i < len(ausdruck):
        c = ausdruck[i]
        if c == "(":
            tiefe += 1
        elif c == ")":
            tiefe -= 1
        elif tiefe == 0 and ausdruck.startswith("&&", i):
            glieder.append(ausdruck[start:i])
            start, i = i + 2, i + 2
            continue
        elif tiefe == 0 and ausdruck.startswith("||", i):
            oder = True
        i += 1
    glieder.append(ausdruck[start:])
    aus = []
    for g in glieder:
        g = g.strip()
        while g.startswith("(") and g.endswith(")") and _oberste_glieder(g[1:-1])[0] == [g[1:-1].strip()]:
            g = g[1:-1].strip()
        aus.append(g)
    return aus, oder


def test_the_conjunction_reader_refuses_an_optional_success_test():
    """The reader the contract test relies on: `|| true` around the comparison, or at the top level, hides it."""
    ok = "always() && needs.b.result == 'success' && (needs.p.result != 'success' || needs.r.result != 'success')"
    assert _oberste_glieder(ok) == ([
        "always()", "needs.b.result == 'success'", "needs.p.result != 'success' || needs.r.result != 'success'"], False)
    assert "needs.b.result == 'success'" not in _oberste_glieder("always() && (needs.b.result == 'success' || true)")[0]
    assert _oberste_glieder("always() && needs.b.result == 'success' || true")[1] is True


def _release_gate() -> list[str]:
    lines = RELEASE.read_text(encoding="utf-8").splitlines()
    start = [i for i, z in enumerate(lines) if z.startswith("## Release gate")]
    assert len(start) == 1, "RELEASE.md carries no single `## Release gate` section"
    assert "before asking for the Owner-GO" in lines[start[0]], lines[start[0]]
    rest = lines[start[0] + 1:]
    ende = next((i for i, z in enumerate(rest) if z.startswith("## ")), len(rest))
    return rest[:ende]


def test_the_release_gate_asks_for_both_checks_in_one_item_before_the_owner_go():
    """ONE CHECKLIST ITEM, AND IT COMES BEFORE THE GO (Codex on pull request 541, round lx2, P1 6). The first
    form of this test found both commands anywhere in the section, so a quotation after the GO sentence
    passed. Now both stand in one `- [ ]` item of the list, and that item comes before the sentence that
    says the Owner-GO is asked for after the list is answered."""
    zeilen = _release_gate()
    punkte, aktuell = [], None
    for i, z in enumerate(zeilen):
        if z.startswith("- [ ] "):
            aktuell = [i, z]
            punkte.append(aktuell)
        elif aktuell is not None and z.startswith("      "):
            aktuell[1] += "\n" + z
        else:
            aktuell = None
    beide = [start for start, text in punkte
             if "scripts/audit_output_aufloesbar.py --repo . --version X.Y.Z" in text
             and "scripts/verify_pre_tag_receipt.py --commit <sha> --version X.Y.Z" in text]
    assert len(beide) == 1, f"{len(beide)} checklist items ask for both checks, not one"
    go = [i for i, z in enumerate(zeilen) if z.startswith("The Owner-GO is asked for after this list is answered")]
    assert len(go) == 1, "the release gate no longer says when the Owner-GO is asked for"
    assert beide[0] < go[0], "the item with both checks stands after the GO sentence"
