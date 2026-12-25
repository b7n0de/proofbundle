"""The lock between Verify and Guard (Nachtrag 3, point 5, and Nachtrag 4, point 2; review of -1, K-1 and finding 1).

Verify lands as a release of its own, Guard Preview after it. A tree without the Guard's Claude Code registration,
plugins/proofbundle/hooks/hooks.json, is a Verify state: the Guard comes in with that file and the gate program
together. In a Verify state:
- the plugin folder holds no hooks/ folder, so no gate program and no hooks/hooks.json, which Claude Code would load
  without a manifest field, and neither host manifest carries a "hooks" field: a Verify-only install registers no
  Guard hook under Claude Code or under Codex;
- no text a user reads names hooks or the gate: the strings of both manifests and of the marketplace entry, the plugin
  catalog, the plugin's README, its skills, every other Markdown file in the plugin folder (DECISIONS.md among them),
  the string constants of its MCP server, and the lines of the repository README that link the catalog.
In a Guard state the gate program is there, and every hook either host registers starts a program of the plugin that
exists. The planted cases below show that each check finds what it is for.

Red first, measured on 2026-10-26 at the four Verify slices of review package -1: 01 has 72 findings (its hooks/
folder with the gate program, and 71 Guard words in the server and the skills); 02a and 08a 101 (the Codex manifest's
hooks as well, the selftest skill and the hooks sentences of both manifests); 13a 308 (with the catalog, the
marketplace entry, the plugin README and the repository README's task row). The re-cut 13a of owner answer 1, without
the Codex hooks block, still has 293 Guard words. The cut of delivery -2 has none at each of its four Verify slices, and
the top of the Guard slices of -1 is a whole Guard (0).

A third state since D134 (owner choice F2 A), the split: the Guard is the plugin proofbundle-guard in
plugins/proofbundle-guard, a house marketplace of its own (owner choice N2 B), whose hooks/hooks.json registers its
Claude Code hooks. In a split state
plugins/proofbundle has no hooks/hooks.json and neither of its host manifests carries "hooks", so installing it
registers no hook; it holds no hooks/ folder at all, since the bundle after D134 moved the gate programs into the
Guard's folder (owner answer C, the profile the release generator of delivery -2 checks), and every hook either host
registers for the Guard starts a program the Guard's folder holds. The Guard's texts stand there, as in a Guard
state: the Guard is whole, in a plugin of its own.
"""
from __future__ import annotations

import ast
import json
import pathlib
import re
import shutil

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PLUGIN = pathlib.Path("plugins") / "proofbundle"
CLAUDE_HOOKS = PLUGIN / "hooks" / "hooks.json"
GATE = PLUGIN / "hooks" / "proofbundle_gate.py"
MANIFESTS = (PLUGIN / ".claude-plugin" / "plugin.json", PLUGIN / ".codex-plugin" / "plugin.json")
MARKETPLACE = pathlib.Path(".claude-plugin") / "marketplace.json"
#: The Guard as a plugin of its own (D134): its folder, its Claude Code registration and its Codex manifest.
GUARD = pathlib.Path("plugins") / "proofbundle-guard"
GUARD_HOOKS = GUARD / "hooks" / "hooks.json"
GUARD_GATE = GUARD / "hooks" / "proofbundle_gate.py"
GUARD_CODEX = GUARD / ".codex-plugin" / "plugin.json"
GUARD_MARKET = GUARD / ".claude-plugin" / "marketplace.json"
CATALOG = pathlib.Path("plugins") / "README.md"
#: The words that name the Guard in a text a user reads. The catalog's "Inspect AI hook" is the package's own hook for
#: Inspect AI, not the plugin's.
GUARD_WORDS = re.compile(r"(?<!Inspect AI )\bhooks?\b|\bgate[sd]?\b|\bgating\b|\bpre-push\b|\bdone check\b|"
                         r"\bself-?test\b", re.IGNORECASE)
#: A program of the plugin that a hook command starts, as both hosts write it.
_PROGRAM = re.compile(r"(?:\$\{CLAUDE_PLUGIN_ROOT\}/|(?<![\w/.-]))(hooks/[\w.-]+\.py)")


def _strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


def _texts(root: pathlib.Path) -> dict[str, str]:
    """Each text a user of the plugin reads, by the file it comes from."""
    texts = {}
    for manifest in MANIFESTS:
        if (root / manifest).is_file():
            texts[str(manifest)] = "\n".join(_strings(json.loads((root / manifest).read_text(encoding="utf-8"))))
    if (root / MARKETPLACE).is_file():
        market = json.loads((root / MARKETPLACE).read_text(encoding="utf-8"))
        texts[str(MARKETPLACE)] = "\n".join([market.get("description", "")] + _strings(market.get("plugins", [])))
    for doc in (CATALOG, PLUGIN / "README.md"):
        if (root / doc).is_file():
            texts[str(doc)] = (root / doc).read_text(encoding="utf-8")
    for skill in sorted((root / PLUGIN / "skills").rglob("*")) if (root / PLUGIN / "skills").is_dir() else []:
        if skill.is_file() and skill.suffix in (".md", ".yaml"):
            texts[str(skill.relative_to(root))] = skill.read_text(encoding="utf-8")
    # Every Markdown file the plugin folder ships, not a list of them: DECISIONS.md carried a Guard word the list never
    # read (review of G-1, line 3, F1).
    for doc in sorted((root / PLUGIN).rglob("*.md")) if (root / PLUGIN).is_dir() else []:
        texts.setdefault(str(doc.relative_to(root)), doc.read_text(encoding="utf-8"))
    server = root / PLUGIN / "server" / "proofbundle_mcp.py"
    if server.is_file():
        tree = ast.parse(server.read_text(encoding="utf-8"))
        texts[str(server.relative_to(root))] = "\n".join(
            node.value for node in ast.walk(tree) if isinstance(node, ast.Constant) and isinstance(node.value, str))
    if (root / "README.md").is_file():
        texts["README.md"] = "\n".join(line for line in (root / "README.md").read_text(encoding="utf-8").split("\n")
                                       if "plugins/README.md" in line)
    return texts


def verify_findings(root: pathlib.Path) -> list[str]:
    """What a Verify state may not carry: a hooks/ folder, a "hooks" field in a host manifest, a Guard word."""
    found = []
    if (root / PLUGIN / "hooks").exists():
        found.append(f"{PLUGIN / 'hooks'} holds " + ", ".join(sorted(p.name for p in (root / PLUGIN / "hooks").iterdir())))
    for manifest in MANIFESTS:
        if (root / manifest).is_file() and "hooks" in json.loads((root / manifest).read_text(encoding="utf-8")):
            found.append(f"{manifest} registers hooks")
    for name, text in _texts(root).items():
        for match in GUARD_WORDS.finditer(text):
            line = text[:match.start()].count("\n") + 1
            found.append(f"{name}:{line} names {match.group(0)!r}")
    return found


def guard_findings(root: pathlib.Path) -> list[str]:
    """What a Guard state must hold: the gate program, and for every hook either host registers the program it
    starts."""
    found = [] if (root / GATE).is_file() else [f"{CLAUDE_HOOKS} without {GATE}"]
    commands = _strings(json.loads((root / CLAUDE_HOOKS).read_text(encoding="utf-8")).get("hooks", {}))
    codex = root / MANIFESTS[1]
    if codex.is_file():
        commands += _strings(json.loads(codex.read_text(encoding="utf-8")).get("hooks", {}))
    for command in commands:
        for program in _PROGRAM.findall(command):
            if not (root / PLUGIN / program).is_file():
                found.append(f"a hook starts {program}, which the plugin does not hold")
    return found


def split_findings(root: pathlib.Path) -> list[str]:
    """What a split state must hold (D134): the Guard's folder as a house marketplace whose entry is the folder itself,
    no entry of the public marketplace for it, no hook of the verifier under either host, no hooks/ folder in the
    verifier, the gate program in the Guard's folder, and for every hook either host registers for the Guard the
    program it starts in the Guard's folder."""
    found = []
    house = json.loads((root / GUARD_MARKET).read_text(encoding="utf-8")) if (root / GUARD_MARKET).is_file() else {}
    if [e.get("source") for e in house.get("plugins", [])] != ["./"]:
        found.append(f"{GUARD_HOOKS} without a house marketplace {GUARD_MARKET} whose one entry is ./")
    market = json.loads((root / MARKETPLACE).read_text(encoding="utf-8")) if (root / MARKETPLACE).is_file() else {}
    if any(e.get("source") == f"./{GUARD.as_posix()}" for e in market.get("plugins", [])):
        found.append(f"{MARKETPLACE} lists {GUARD}, which belongs to no public catalog")
    for manifest in MANIFESTS:
        if (root / manifest).is_file() and "hooks" in json.loads((root / manifest).read_text(encoding="utf-8")):
            found.append(f"{manifest} registers hooks")
    if (root / PLUGIN / "hooks").exists():
        found.append(f"{PLUGIN / 'hooks'} holds " + ", ".join(sorted(p.name for p in (root / PLUGIN / "hooks").iterdir())))
    if not (root / GUARD_GATE).is_file():
        found.append(f"{GUARD_HOOKS} without {GUARD_GATE}")
    commands = _strings(json.loads((root / GUARD_HOOKS).read_text(encoding="utf-8")).get("hooks", {}))
    if (root / GUARD_CODEX).is_file():
        commands += _strings(json.loads((root / GUARD_CODEX).read_text(encoding="utf-8")).get("hooks", {}))
    for command in commands:
        for program in _PROGRAM.findall(command):
            if not (root / GUARD / program).is_file():
                found.append(f"a hook of the Guard starts {program}, which {GUARD} does not hold")
    return found


def findings(root: pathlib.Path) -> list[str]:
    if (root / CLAUDE_HOOKS).is_file():
        return guard_findings(root)
    return split_findings(root) if (root / GUARD_HOOKS).is_file() else verify_findings(root)


def not_shipped_here(root: pathlib.Path) -> str | None:
    """Why this tree has no plugin to judge, or None, and then the test measures it.

    hermetic-cleanroom on PR 441 at 6527a024 ran this test from the extracted sdist, which prunes plugins/: without
    hooks.json the tree read as a Verify state, and G-2's README task row "Gate a push or pull request from an AI
    coding agent" became a finding. Listing the test in conftest's _REPO_CONTEXT_TESTS skipped it wherever the
    checkout markers are missing, also in a tree that carries the plugin (ninth reading of PR 441, sol-pro, P1,
    measured: a copied Verify slice skipped where it should be red). So the tree is asked instead: where anything
    stands at the plugin folder, the test runs; only a distribution (conftest's baumkontext, positive evidence) whose
    MANIFEST.in does not promise the plugin folder is NOT MEASURED, the rule test_strict_decoding_guard judges an
    absent path by."""
    try:
        (root / PLUGIN).lstat()
    except FileNotFoundError:
        pass
    else:
        return None
    try:
        import conftest  # noqa: PLC0415 - tests/ is on sys.path under both runners
    except Exception:  # noqa: BLE001 - without conftest there is no basis, and no basis measures
        return None
    art, _why = conftest.baumkontext(root)
    if art == "distribution" and not conftest._manifest_verspricht_verzeichnis(PLUGIN.as_posix(), root):
        return f"NOT MEASURED: {PLUGIN.as_posix()} is not in this distribution, whose MANIFEST.in does not ship it"
    return None


def test_the_tree_is_a_clean_verify_state_or_a_whole_guard():
    why = not_shipped_here(ROOT)
    if why:
        pytest.skip(why)
    assert findings(ROOT) == []


# --- planted cases: each check finds what it is for ----------------------------------------------------------------

def _verify_copy(tmp_path: pathlib.Path) -> pathlib.Path:
    """A Verify state of its own: the manifests, the catalog and a README without a Guard word."""
    root = tmp_path / "tree"
    for manifest in MANIFESTS:
        (root / manifest).parent.mkdir(parents=True, exist_ok=True)
        (root / manifest).write_text(json.dumps({"name": "proofbundle", "description": "Verify receipts."}),
                                     encoding="utf-8")
    (root / CATALOG).write_text("The package's own pytest plugin and Inspect AI hook ship inside the package.\n",
                                encoding="utf-8")
    return root


def test_planted_a_clean_verify_state_has_no_finding(tmp_path):
    assert findings(_verify_copy(tmp_path)) == []


def test_planted_a_codex_manifest_with_hooks_is_found(tmp_path):
    root = _verify_copy(tmp_path)
    data = json.loads((root / MANIFESTS[1]).read_text(encoding="utf-8"))
    data["hooks"] = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "python3 hooks/x.py"}]}]}}
    (root / MANIFESTS[1]).write_text(json.dumps(data), encoding="utf-8")
    assert any("registers hooks" in f for f in findings(root))


def test_planted_a_claude_hooks_file_without_the_gate_is_found(tmp_path):
    root = _verify_copy(tmp_path)
    (root / CLAUDE_HOOKS).parent.mkdir(parents=True)
    (root / CLAUDE_HOOKS).write_text(json.dumps({"hooks": {"Stop": [{"hooks": [
        {"type": "command", "command": 'python3 -I "${CLAUDE_PLUGIN_ROOT}/hooks/proofbundle_gate.py" stop'}]}]}}),
        encoding="utf-8")
    assert findings(root) == [f"{CLAUDE_HOOKS} without {GATE}",
                              "a hook starts hooks/proofbundle_gate.py, which the plugin does not hold"]


def test_planted_a_gate_program_without_its_registration_is_found(tmp_path):
    root = _verify_copy(tmp_path)
    (root / GATE).parent.mkdir(parents=True)
    (root / GATE).write_text("", encoding="utf-8")
    assert findings(root) == [f"{PLUGIN / 'hooks'} holds proofbundle_gate.py"]


def test_planted_a_text_that_names_hooks_or_the_gate_is_found(tmp_path):
    root = _verify_copy(tmp_path)
    (root / MANIFESTS[0]).write_text(json.dumps({"description": "Active hooks check declared evidence."}),
                                     encoding="utf-8")
    skill = root / PLUGIN / "skills" / "verify" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("Never state that the pre-push gate ran.\n", encoding="utf-8")
    found = findings(root)
    assert f"{MANIFESTS[0]}:1 names 'hooks'" in found
    assert f"{skill.relative_to(root)}:1 names 'pre-push'" in found and f"{skill.relative_to(root)}:1 names 'gate'" in found


def test_planted_a_guard_word_in_any_markdown_of_the_plugin_is_found(tmp_path):
    root = _verify_copy(tmp_path)
    decisions = root / PLUGIN / "DECISIONS.md"
    decisions.parent.mkdir(parents=True, exist_ok=True)
    decisions.write_text("Both manifests say 0.4.0, and the gate's GATE_VERSION follows.\n", encoding="utf-8")
    assert f"{PLUGIN / 'DECISIONS.md'}:1 names 'gate'" in findings(root)


def test_planted_a_whole_guard_has_no_finding_and_a_missing_program_is_found(tmp_path):
    root = _verify_copy(tmp_path)
    (root / GATE).parent.mkdir(parents=True)
    (root / GATE).write_text("", encoding="utf-8")
    command = 'python3 -I "${CLAUDE_PLUGIN_ROOT}/hooks/proofbundle_gate.py"'
    (root / CLAUDE_HOOKS).write_text(json.dumps({"hooks": {"PreToolUse": [{"hooks": [
        {"type": "command", "command": command}]}]}}), encoding="utf-8")
    assert findings(root) == []
    shutil.copy(root / CLAUDE_HOOKS, root / "hooks.json.bak")
    (root / CLAUDE_HOOKS).write_text((root / CLAUDE_HOOKS).read_text(encoding="utf-8").replace(
        "proofbundle_gate.py", "proofbundle_missing.py"), encoding="utf-8")
    assert findings(root) == ["a hook starts hooks/proofbundle_missing.py, which the plugin does not hold"]


def _split_copy(tmp_path: pathlib.Path) -> pathlib.Path:
    """A whole split state of its own (D134): the verifier without a hooks/ folder and without a registration, the
    Guard's folder with its hooks, the program they start and its house marketplace."""
    root = _verify_copy(tmp_path)
    (root / GUARD_HOOKS).parent.mkdir(parents=True)
    (root / GUARD_GATE).write_text("", encoding="utf-8")
    (root / GUARD_HOOKS).write_text(json.dumps({"hooks": {"PreToolUse": [{"hooks": [
        {"type": "command", "command": 'python3 -I "${CLAUDE_PLUGIN_ROOT}/hooks/proofbundle_gate.py" --autonomous'}]}]}}),
        encoding="utf-8")
    (root / MARKETPLACE).parent.mkdir(parents=True)
    (root / MARKETPLACE).write_text(json.dumps({"plugins": [{"name": "proofbundle", "source": "./plugins/proofbundle"}]}),
                                    encoding="utf-8")
    (root / GUARD_MARKET).parent.mkdir(parents=True)
    (root / GUARD_MARKET).write_text(json.dumps({"plugins": [{"name": "proofbundle-guard", "source": "./"}]}),
                                     encoding="utf-8")
    return root


def test_planted_a_whole_split_has_no_finding(tmp_path):
    assert findings(_split_copy(tmp_path)) == []


def test_planted_a_split_whose_verifier_registers_hooks_is_found(tmp_path):
    root = _split_copy(tmp_path)
    data = json.loads((root / MANIFESTS[1]).read_text(encoding="utf-8"))
    data["hooks"] = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "python3 hooks/x.py"}]}]}}
    (root / MANIFESTS[1]).write_text(json.dumps(data), encoding="utf-8")
    assert findings(root) == [f"{MANIFESTS[1]} registers hooks"]


def test_planted_a_split_whose_verifier_keeps_a_hooks_folder_is_found(tmp_path):
    """Owner answer C: the gate programs left the verifier; a gate program there, registered or not, is a finding."""
    root = _split_copy(tmp_path)
    (root / GATE).parent.mkdir(parents=True)
    (root / GATE).write_text("", encoding="utf-8")
    assert findings(root) == [f"{PLUGIN / 'hooks'} holds proofbundle_gate.py"]


def test_planted_a_split_whose_guard_lacks_a_program_or_its_house_marketplace_is_found(tmp_path):
    root = _split_copy(tmp_path)
    (root / GUARD_GATE).unlink()
    (root / GUARD_MARKET).unlink()
    assert findings(root) == [f"{GUARD_HOOKS} without a house marketplace {GUARD_MARKET} whose one entry is ./",
                              f"{GUARD_HOOKS} without {GUARD_GATE}",
                              f"a hook of the Guard starts hooks/proofbundle_gate.py, which {GUARD} does not hold"]


def test_planted_a_split_whose_public_marketplace_lists_the_guard_is_found(tmp_path):
    """Owner choice N2 B: the Guard belongs to no public catalog."""
    root = _split_copy(tmp_path)
    (root / MARKETPLACE).write_text(json.dumps({"plugins": [{"name": "proofbundle", "source": "./plugins/proofbundle"},
                                                            {"name": "proofbundle-guard",
                                                             "source": "./plugins/proofbundle-guard"}]}),
                                    encoding="utf-8")
    assert findings(root) == [f"{MARKETPLACE} lists {GUARD}, which belongs to no public catalog"]


# --- where the tree test measures: the plugin folder decides, not the checkout markers (ninth reading of PR 441) -----

def _tree(tmp_path: pathlib.Path, *, plugin: bool, pkg_info: bool, git: bool, manifest: str = "prune plugins\n",
          readme: str = "") -> pathlib.Path:
    """A tree without the checkout markers (.github, tools) and without SPEC.md, with or without the plugin folder of a Verify
    state, a PKG-INFO of this project or a .git, and a README whose lines may link the plugin catalog."""
    root = _verify_copy(tmp_path) if plugin else tmp_path / "tree"
    root.mkdir(parents=True, exist_ok=True)
    (root / "pyproject.toml").write_text('[project]\nname = "proofbundle"\n', encoding="utf-8")
    (root / "MANIFEST.in").write_text(manifest, encoding="utf-8")
    if pkg_info:
        (root / "PKG-INFO").write_text("Metadata-Version: 2.1\nName: proofbundle\n", encoding="utf-8")
    if git:
        (root / ".git").mkdir()
    (root / "README.md").write_text(readme, encoding="utf-8")
    return root


GATE_ROW = "| Gate a push or pull request from an AI coding agent | [Plugin catalog](plugins/README.md) |\n"


def test_planted_an_sdist_without_the_plugin_is_not_measured(tmp_path):
    root = _tree(tmp_path, plugin=False, pkg_info=True, git=False, readme=GATE_ROW)
    why = not_shipped_here(root)
    assert why is not None and why.startswith("NOT MEASURED"), why


def test_planted_a_tree_without_markers_that_carries_the_plugin_is_measured_and_red(tmp_path):
    """sol-pro's case: no .git, no PKG-INFO, no checkout markers, but the plugin folder of a Verify state is there. The
    test measures it, and a Guard word in the README row that links the catalog is a finding."""
    root = _tree(tmp_path, plugin=True, pkg_info=False, git=False, readme=GATE_ROW)
    assert not_shipped_here(root) is None
    assert findings(root) == ["README.md:1 names 'Gate'"]


@pytest.mark.parametrize("case", ["distribution_with_plugin", "checkout_without_plugin", "neither_without_plugin",
                                  "distribution_promising_plugins"])
def test_control_anywhere_else_the_tree_test_measures(tmp_path, case):
    root = _tree(tmp_path, plugin=case == "distribution_with_plugin",
                 pkg_info=case in ("distribution_with_plugin", "distribution_promising_plugins"),
                 git=case == "checkout_without_plugin",
                 manifest="graft plugins\n" if case == "distribution_promising_plugins" else "prune plugins\n")
    assert not_shipped_here(root) is None
