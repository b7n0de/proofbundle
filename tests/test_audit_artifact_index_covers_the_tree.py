"""The audit artifact index names every entry of the audit folders, and names nothing that is not there.

`docs/audit/ARTIFACT_INDEX.md` maps each folder and loose file under `audit_artifacts/` and each file under
`docs/audit/` to a version and a purpose. An index typed once drifts: a loose file added next month has no row, and a
row outlives its file. This test derives the entries from the tree and holds the index to them in both directions.

WHAT IS DERIVED, NOT TYPED. The files are the ones git lists under the two roots (tracked, or untracked and not
ignored), in a work tree of its own, and every file the folders hold where there is no such work tree. A numeric folder
of `audit_artifacts/` is one entry; the files of `audit_artifacts/development_history/` and every file of `docs/audit/`
at any depth are one entry each; a dotfile counts like any other file.

WHAT IS HELD. Every table row below the first section, but for the header, names exactly one audit path in its first
cell. Every audit path the index names anywhere, in a header, a table cell, a heading or a sentence, with backticks or
without, exists, a folder with a trailing slash and a file without one; a path is a whole token, so a suffix makes it
another path, and a path with a `./` or `../` prefix is a finding because the index writes no relative path. Two forms that stand for a path, not for a file, are allowed, spelled out below
and compared whole. A history folder holds only files that were moved there from the folder above it, so the moved table
has one row per file at the top of a history folder, with the old path the folder above gives, an old path that does
not exist any more and a new path that does. A name that stands in a history folder does not stand above it as well;
that is read from the tree, so a deleted row does not unguard it.

WHAT IS NOT HELD. That a row says the true thing about its file: the purpose, version and class are read by a person.

Skipped where the tree has no `audit_artifacts/`: the sdist prunes it. A tree that has it and lacks the index is red.
"""
import os
import pathlib
import re
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]

_ROOTS = ("audit_artifacts", "docs/audit")
#: An audit path in running text: a whole token from a root that is no part of a longer name. The token runs to a space, a
#: backtick, a bracket, a quote, a pipe or one of `<>*{},;`, so a suffix such as `@x` belongs to the path and makes it a
#: different one. A `./` or `../` prefix is captured, because the index writes no relative path.
_AUDIT_PATH = re.compile(
    r"(?<![\w./-])((?:\.{1,2}/)*)((?:audit_artifacts|docs/audit)(?:/[^\s`|()\[\]\"'<>*{},;]*)?)(?![\w-])")
#: The two forms the index writes for a path that is a pattern, not a file. Compared whole, not as a prefix.
_PATTERNS = frozenset({"audit_artifacts/NNN/README.md", "audit_artifacts/NNN/pre_tag_receipt_vX.Y.Z.json"})
_SEPARATOR = re.compile(r"\|(?:\s*:?-+:?\s*\|)+\s*")
_MOVED_SECTION = "Moved into the history folders"
#: The one section whose table is no list of paths: the three classes.
_SECTIONS_WITHOUT_PATH_ROWS = ("How to read this index",)
#: A history folder and the folder above it, where the moved names must not stand again.
_HISTORIES = (("audit_artifacts/development_history/", "audit_artifacts/"), ("docs/audit/history/", "docs/audit/"))


def _files(repo: pathlib.Path) -> list[str]:
    """The files under the two roots: what git lists in a work tree of its own, else what the folders hold."""
    try:
        top = subprocess.run(["git", "-C", str(repo), "rev-parse", "--show-toplevel"],
                             capture_output=True, text=True, check=True).stdout.strip()
        if top and pathlib.Path(top).resolve() == repo.resolve():
            raw = subprocess.run(["git", "-C", str(repo), "ls-files", "-z", "--cached", "--others",
                                  "--exclude-standard", "--", *_ROOTS], capture_output=True, check=True).stdout
            return sorted({p for p in raw.decode("utf-8").split("\0") if p and (repo / p).is_file()})
    except (OSError, subprocess.CalledProcessError):
        pass
    found = []
    for root in _ROOTS:
        for folder, _subfolders, names in os.walk(repo / root):
            found += [os.path.relpath(os.path.join(folder, n), repo).replace(os.sep, "/") for n in names]
    return sorted(found)


def _entries(files: list[str]) -> set[str]:
    """The paths the index has to name."""
    wanted: set[str] = set()
    for p in files:
        if p.startswith("audit_artifacts/"):
            head, _, rest = p[len("audit_artifacts/"):].partition("/")
            wanted.add(p if head == "development_history" or not rest else f"audit_artifacts/{head}/")
        else:
            wanted.add(p)
    return wanted


def _paths(text: str) -> list[str]:
    """The audit paths of a text, a path with a relative prefix as the string `<prefix><path>`, which exists nowhere."""
    found = []
    for m in _AUDIT_PATH.finditer(text):
        path = m.group(2) if m.group(2).endswith("/") else m.group(2).rstrip(".,;:")
        found.append(m.group(1) + path)
    return [p for p in found if p not in _PATTERNS]


def _why_missing(repo: pathlib.Path, p: str) -> str:
    """The finding for a path of the index that does not exist."""
    if p.startswith("."):
        return f"{p}: named in the index, not in the tree (written with a relative prefix)"
    as_such = " as such (a trailing slash marks a folder)" if (repo / p.rstrip("/")).exists() else ""
    return f"{p}: named in the index, not in the tree{as_such}"


def _exists(repo: pathlib.Path, p: str) -> bool:
    if p.startswith("."):       # a relative spelling: the index writes none, and `./x` would resolve to `x`
        return False
    return (repo / p.rstrip("/")).is_dir() if p.endswith("/") else (repo / p).is_file()


def findings(repo: pathlib.Path) -> list[str]:
    index = repo / "docs" / "audit" / "ARTIFACT_INDEX.md"
    if not index.is_file():
        return ["docs/audit/ARTIFACT_INDEX.md: the index is missing"]
    lines = index.read_text(encoding="utf-8").splitlines()
    out: list[str] = []
    named: list[str] = []
    moved: dict[str, str] = {}
    section = ""
    for i, line in enumerate(lines):
        if line.startswith("## "):
            section = line[3:].strip()
        names = _paths(line)
        if line.startswith("|"):
            if _SEPARATOR.fullmatch(line.strip()) or (i + 1 < len(lines) and _SEPARATOR.fullmatch(lines[i + 1].strip())):
                # the separator row and the header row above it: no first-cell rule, but a path in it must exist
                out += [_why_missing(repo, p) for p in names if not _exists(repo, p)]
                continue
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if section not in _SECTIONS_WITHOUT_PATH_ROWS:
                first = _paths(cells[0])
                if len(first) != 1:
                    out.append(f"{cells[0][:60]!r}: the first cell of a row names {len(first)} audit paths, expected 1")
                    continue
                if section == _MOVED_SECTION:
                    old, new = first[0], (_paths(cells[1]) if len(cells) > 1 else [])
                    if (repo / old).exists():
                        out.append(f"{old}: listed as moved, but it is present again")
                    if len(new) != 1 or not _exists(repo, new[0]):
                        out.append(f"{old}: its new path is missing in the tree")
                    elif new[0] in moved:
                        out.append(f"{new[0]}: more than one row in the moved table")
                    else:
                        moved[new[0]] = old
                    names = [p for c in cells[2:] for p in _paths(c)]
                else:
                    named.append(first[0])
        out += [_why_missing(repo, p) for p in names if not _exists(repo, p)]
    for p in sorted({p for p in named if named.count(p) > 1}):
        out.append(f"{p}: more than one row")
    files = _files(repo)
    for p in sorted(_entries(files) - set(named)):
        out.append(f"{p}: in the tree, no row in the index")
    expected = {}
    for p in files:
        for history, above in _HISTORIES:
            if p.startswith(history) and "/" not in p[len(history):]:
                expected[p] = above + p[len(history):]
                if (repo / expected[p]).exists():
                    out.append(f"{expected[p]}: stands above {history} again, where it was moved")
    for new, old in sorted(expected.items()):
        if new not in moved:
            out.append(f"{new}: in a history folder, no row in the moved table")
        elif moved[new] != old:
            out.append(f"{new}: the moved table says it came from {moved[new]}, the folder above gives {old}")
    for new in sorted(set(moved) - set(expected)):
        out.append(f"{new}: in the moved table, but not a file at the top of a history folder")
    return list(dict.fromkeys(out))


def test_the_index_covers_the_tree_and_names_nothing_else():
    if not (REPO / "audit_artifacts").is_dir():
        pytest.skip("audit_artifacts/ is not in this tree: the sdist prunes it (repo-context test)")
    assert findings(REPO) == []


# ── The check catches what it is meant to catch, on a tree made for the purpose ──────────────────────────────────

_INDEX = """# Audit artifact index

## How to read this index

| Class | Meaning |
|---|---|
| Release evidence | one folder per version, see `audit_artifacts/<token>/` |

## Release evidence

| Path | Version |
|---|---|
| `audit_artifacts/700/` | 7.0.0 |

## Loose records

| Path | Purpose |
|---|---|
| `audit_artifacts/klassen_ledger.md` | ledger |
| `audit_artifacts/development_history/old.md` | notes, read with `audit_artifacts/700/` |

## `docs/audit/`

| Path | Purpose |
|---|---|
| `docs/audit/ARTIFACT_INDEX.md` | this index |
| `docs/audit/history/BASELINE.md` | baseline |

## Moved into the history folders

| Old path | New path |
|---|---|
| `audit_artifacts/old.md` | `audit_artifacts/development_history/old.md` |
| `docs/audit/BASELINE.md` | `docs/audit/history/BASELINE.md` |
"""

_MOVED_OLD_ROW = "| `audit_artifacts/old.md` | `audit_artifacts/development_history/old.md` |\n"
_LEDGER_ROW = "| `audit_artifacts/klassen_ledger.md` | ledger |"


def _file(root: pathlib.Path, rel: str) -> None:
    (root / rel).parent.mkdir(parents=True, exist_ok=True)
    (root / rel).write_text("x\n", encoding="utf-8")


def _tree(root: pathlib.Path, index: str = _INDEX) -> pathlib.Path:
    for rel in ("audit_artifacts/700/README.md", "audit_artifacts/klassen_ledger.md",
                "audit_artifacts/development_history/old.md", "docs/audit/history/BASELINE.md"):
        _file(root, rel)
    (root / "docs/audit/ARTIFACT_INDEX.md").write_text(index, encoding="utf-8")
    return root


def test_a_tree_that_matches_its_index_is_clean(tmp_path):
    assert findings(_tree(tmp_path)) == []


def test_a_tree_without_its_index_is_red_not_skipped(tmp_path):
    _tree(tmp_path)
    (tmp_path / "docs" / "audit" / "ARTIFACT_INDEX.md").unlink()
    assert findings(tmp_path) == ["docs/audit/ARTIFACT_INDEX.md: the index is missing"]


def test_a_new_loose_file_without_a_row_is_found(tmp_path):
    _tree(tmp_path)
    _file(tmp_path, "audit_artifacts/new_notes.md")
    assert findings(tmp_path) == ["audit_artifacts/new_notes.md: in the tree, no row in the index"]


def test_a_new_release_folder_without_a_row_is_found(tmp_path):
    _tree(tmp_path)
    _file(tmp_path, "audit_artifacts/710/README.md")
    assert findings(tmp_path) == ["audit_artifacts/710/: in the tree, no row in the index"]


def test_a_dotfile_without_a_row_is_found(tmp_path):
    _tree(tmp_path)
    _file(tmp_path, "audit_artifacts/.notes")
    assert findings(tmp_path) == ["audit_artifacts/.notes: in the tree, no row in the index"]


def test_a_file_in_a_folder_named_pycache_without_a_row_is_found(tmp_path):
    _tree(tmp_path)
    _file(tmp_path, "docs/audit/__pycache__/record.md")
    assert findings(tmp_path) == ["docs/audit/__pycache__/record.md: in the tree, no row in the index"]


def test_a_file_in_a_history_folder_without_a_row_is_found(tmp_path):
    _tree(tmp_path)
    _file(tmp_path, "docs/audit/history/EXTRA.md")
    assert sorted(findings(tmp_path)) == ["docs/audit/history/EXTRA.md: in a history folder, no row in the moved table",
                                          "docs/audit/history/EXTRA.md: in the tree, no row in the index"]


def test_a_file_in_a_subfolder_of_a_history_folder_without_a_row_is_found(tmp_path):
    _tree(tmp_path)
    _file(tmp_path, "docs/audit/history/sub/record.md")
    _file(tmp_path, "audit_artifacts/development_history/sub/record.md")
    assert sorted(findings(tmp_path)) == [
        "audit_artifacts/development_history/sub/record.md: in the tree, no row in the index",
        "docs/audit/history/sub/record.md: in the tree, no row in the index"]


def test_a_row_for_a_path_that_is_gone_is_found(tmp_path):
    _tree(tmp_path)
    (tmp_path / "audit_artifacts" / "klassen_ledger.md").unlink()
    assert findings(tmp_path) == ["audit_artifacts/klassen_ledger.md: named in the index, not in the tree"]


def test_a_moved_file_that_comes_back_is_found(tmp_path):
    _tree(tmp_path)
    _file(tmp_path, "audit_artifacts/old.md")
    assert "audit_artifacts/old.md: listed as moved, but it is present again" in findings(tmp_path)


def test_a_moved_file_that_comes_back_is_found_without_its_row_in_the_moved_table(tmp_path):
    _tree(tmp_path, _INDEX.replace(_MOVED_OLD_ROW, ""))
    _file(tmp_path, "audit_artifacts/old.md")
    assert "audit_artifacts/old.md: stands above audit_artifacts/development_history/ again, where it was moved" \
        in findings(tmp_path)


def test_a_missing_row_of_the_moved_table_is_found(tmp_path):
    _tree(tmp_path, _INDEX.replace(_MOVED_OLD_ROW, ""))
    assert findings(tmp_path) == ["audit_artifacts/development_history/old.md: in a history folder, no row in the moved table"]


def test_a_wrong_old_path_in_the_moved_table_is_found(tmp_path):
    _tree(tmp_path, _INDEX.replace("| `audit_artifacts/old.md` |", "| `audit_artifacts/older.md` |"))
    assert findings(tmp_path) == ["audit_artifacts/development_history/old.md: the moved table says it came from "
                                  "audit_artifacts/older.md, the folder above gives audit_artifacts/old.md"]


def test_a_row_named_twice_is_found(tmp_path):
    _tree(tmp_path, _INDEX.replace(_LEDGER_ROW + "\n", _LEDGER_ROW + "\n| `audit_artifacts/klassen_ledger.md` | again |\n"))
    assert findings(tmp_path) == ["audit_artifacts/klassen_ledger.md: more than one row"]


def test_an_extra_row_for_a_missing_path_is_found(tmp_path):
    _tree(tmp_path, _INDEX.replace("| `audit_artifacts/700/` | 7.0.0 |\n",
                                   "| `audit_artifacts/700/` | 7.0.0 |\n| `audit_artifacts/gone.md` | extra |\n"))
    assert findings(tmp_path) == ["audit_artifacts/gone.md: named in the index, not in the tree"]


@pytest.mark.parametrize("cell", [
    "ledger, see `audit_artifacts/gone.md`",
    "ledger, see audit_artifacts/gone.md",
    "ledger, see audit_artifacts/gone.md.",
    "ledger, see audit_artifacts/NNNotes.md",
])
def test_a_missing_path_in_a_later_cell_is_found_with_or_without_backticks(tmp_path, cell):
    _tree(tmp_path, _INDEX.replace(_LEDGER_ROW, f"| `audit_artifacts/klassen_ledger.md` | {cell} |"))
    got = findings(tmp_path)
    assert len(got) == 1 and "named in the index, not in the tree" in got[0], got


@pytest.mark.parametrize("line", [
    "A sentence that names audit_artifacts/gone.md without backticks.",
    "A sentence that names `audit_artifacts/gone.md` with backticks.",
    "## `docs/audit/gone/`",
])
def test_a_missing_path_in_a_sentence_or_a_heading_is_found(tmp_path, line):
    _tree(tmp_path, _INDEX + "\n" + line + "\n")
    got = findings(tmp_path)
    assert len(got) == 1 and "named in the index, not in the tree" in got[0], got


def test_the_two_spelled_out_patterns_are_allowed_and_a_longer_name_is_not(tmp_path):
    ok = _INDEX + "\nThe links `audit_artifacts/NNN/README.md` and `audit_artifacts/NNN/pre_tag_receipt_vX.Y.Z.json`.\n"
    assert findings(_tree(tmp_path / "a", ok)) == []
    got = findings(_tree(tmp_path / "b", _INDEX + "\nThe name `audit_artifacts/NNN/README.md.bak`.\n"))
    assert len(got) == 1 and "audit_artifacts/NNN/README.md.bak" in got[0], got


@pytest.mark.parametrize("header", [
    "| Path `audit_artifacts/gone.md` | Version |",
    "| Path | Version audit_artifacts/gone.md |",
])
def test_a_missing_path_in_a_table_header_is_found(tmp_path, header):
    _tree(tmp_path, _INDEX.replace("| Path | Version |", header))
    got = findings(tmp_path)
    assert got == ["audit_artifacts/gone.md: named in the index, not in the tree"], got


@pytest.mark.parametrize("sentence, expected", [
    ("See `./audit_artifacts/klassen_ledger.md`.", "./audit_artifacts/klassen_ledger.md: named in the index, "
                                                   "not in the tree (written with a relative prefix)"),
    ("See ../audit_artifacts/klassen_ledger.md here.", "../audit_artifacts/klassen_ledger.md: named in the index, "
                                                       "not in the tree (written with a relative prefix)"),
    ("See `audit_artifacts/klassen_ledger.md@missing`.", "audit_artifacts/klassen_ledger.md@missing: named in the "
                                                          "index, not in the tree"),
    ("See `audit_artifacts/klassen_ledger.md=x`.", "audit_artifacts/klassen_ledger.md=x: named in the index, "
                                                    "not in the tree"),
])
def test_a_path_spelled_with_a_prefix_or_a_suffix_is_another_path_and_is_found(tmp_path, sentence, expected):
    _tree(tmp_path, _INDEX + "\n" + sentence + "\n")
    assert findings(tmp_path) == [expected]


def test_a_row_without_a_path_in_its_first_cell_is_found(tmp_path):
    _tree(tmp_path, _INDEX.replace("| `audit_artifacts/700/` | 7.0.0 |\n",
                                   "| `audit_artifacts/700/` | 7.0.0 |\n| a path without any | unquoted |\n"))
    got = findings(tmp_path)
    assert len(got) == 1 and "names 0 audit paths" in got[0], got


def test_a_row_with_two_paths_in_its_first_cell_is_found(tmp_path):
    _tree(tmp_path, _INDEX.replace("| `audit_artifacts/700/` | 7.0.0 |\n",
                                   "| `audit_artifacts/700/` `audit_artifacts/gone.md` | 7.0.0 |\n"))
    got = findings(tmp_path)
    assert "names 2 audit paths" in got[0], got
    assert got[1:] == ["audit_artifacts/700/: in the tree, no row in the index"], got


def test_a_file_named_as_a_folder_is_found(tmp_path):
    _tree(tmp_path, _INDEX.replace(_LEDGER_ROW,
                                   "| `audit_artifacts/klassen_ledger.md` | ledger, not `audit_artifacts/klassen_ledger.md/` |"))
    assert findings(tmp_path) == ["audit_artifacts/klassen_ledger.md/: named in the index, not in the tree "
                                  "as such (a trailing slash marks a folder)"]
