"""The vendored Ed25519 profile of the standalone verifiers is the profile of src/proofbundle/signature.py.

WHY THERE ARE COPIES. Six files outside src/ verify Ed25519 signatures and must not import the package (each says why in
the comment block at the top of its vendored region): the SCITT statement identification package's checker, the vCon
example checker, the revocation receipt example, the pilot's signer service and the two vector scripts of
tools/scitt_ccf_datahash_vector. Each carries the decision of the profile of SPEC section 4a as a region between
`# BEGIN VENDORED ed25519 profile` and `# END VENDORED ed25519 profile`. A copy is a second place for the same rule to be
wrong, so this file holds the code of every copy to its source, refuses a change of a vendored object after its definition
in the forms named below, and compares what each file decides with the source on a corpus. It does not show that a copy
decides like the source for every input; what it reads and what it cannot see is said below.

THE CHOICE OF PIN. What is held equal is the CODE of each definition, not a hash of the file: for each of the fifteen
definitions listed in NAMES, outside its docstring, (1) the syntax tree (`ast.dump`, so a changed constant, operator,
comparison or call reads as a difference) and (2) the text, line for line, trailing comments included. So:
  * byte-equal to signature.py: the eight constants and every line of every function that is not its docstring (the
    function bodies, their decorator, their signature line and their inline comments);
  * only AST-equal is not a case: where a docstring differs (the vendored one is one line), the docstring alone differs,
    and it is not pinned. The header comments of the region, the file's own wrapper around the decision and the
    docstrings are the parts that are free.
The region must also be exactly where it says it is: one BEGIN and one END marker in this order, the fifteen names defined
once each and all inside it, nothing else defined inside it, and no other definition of those names in the file. A
behavioural cross-check then runs each file as a module and compares, on a corpus, seven constants and the answers of four
functions with the source: a difference the two checks above could not see shows there only where it changes one of those
values for an input of that corpus.

THE NAMES THE REGION READS (round 5, finding 1). Every definition equal to its source is still not enough: the region looks up
`functools` for its cache decorator and the builtins (`int`, `pow`, `range`, ...) in the module namespace, and a binding of one
of them before the region (`functools = Proxy()`) changed what the region does with the definitions untouched. Now the names the
region reads and does not bind are computed from the region itself, and the only module-level binding of any of them may be the one
plain `import functools`; a star import, a `global` statement naming one, a match capture, an assignment expression in a default value or
a decorator (round 6) and a call of `exec`, `eval`, `compile`, `globals`, `vars`, `locals`, `setattr`, `delattr` or `__import__` are
refused too (the six files make none of those calls). Not seen, said so: a change made through `sys.modules` or the import system, a
replacement of an attribute of the builtins module, a name built by `getattr` of another module's namespace, and a change made by a
file this one imports.

THE REST OF THE FILE (round 4 of the review, finding 1). The two checks read the definitions of the region only, and the
behavioural check runs only the region. A statement elsewhere that rebinds a vendored name (`_ED25519_L *= 8` after the
region) therefore passed both. Now every binding of a vendored name in the whole file (store, augmented assignment,
deletion, def, import under that name, global statement, except name, parameter) and every string equal to a vendored name
(`globals()["..."]`, `setattr`) must be a definition inside the region, once. What this cannot see, said so: a name built
at run time, `exec` or `eval` of a string that is not that name, a change made through another module's namespace, and a
change to the code that LOADS the names (the file's own wrapper around the decision, which the entry-point tests drive).

A CHANGE AFTER THE DEFINITION (review of the 7.0.1 candidate, round 1, finding 2). A vendored function is an object, and a
statement after the region can rewrite it without binding its name: `_ed25519_profile_verdict.__code__ = ...` gave a copy
that answered True for one chosen key, and both checks above passed it, the syntactic one because no name is bound and the
behavioural one because that key is not in its corpus. Now every store or deletion outside the region whose target is
reached from a vendored name (`_f.__code__ = ...`, `_f.__wrapped__.__code__ = ...`, `_f.__globals__["x"] = ...`,
`del _f.__defaults__`) is a violation, and outside the region a vendored function may only be CALLED by its name: any other
use hands the object on (`object.__setattr__(_f, ...)`, `alias = _f`, a default value, a tuple), and what receives it can
change it. A vendored constant may be read; it is an int or a frozenset. Measured on the six files: outside the region each
calls the decision by its name and uses no vendored function otherwise. What this cannot see, said so: a change made
through the module object (`sys.modules`, the import system), through the garbage collector or ctypes, through an
attribute of the builtins module, or by a file this one imports.

WHAT PINS THE PIN. The cases at the end plant a change in an in-memory copy (a constant, an operator, a marker, a second
definition, an extra definition, an edit of the source side, a rewrite of a function after its definition) and require a
violation, and plant a docstring change and a call of the decision and require none, so the test is shown to fall and
shown not to be stricter than it says. One case plants a rewrite that differs from the source for one key outside the
corpus and shows both halves: the run on the corpus does not see it, and the rule for a change after the definition does.
"""
from __future__ import annotations

import ast
import builtins
import copy
import functools
import hashlib
import os
from pathlib import Path

import pytest

from proofbundle import signature as signature_module

REPO = Path(__file__).resolve().parents[1]
SIGNATURE = REPO / "src" / "proofbundle" / "signature.py"
VENDORED_FILES = (
    "docs/scitt/statement_identification/package/verify.py",
    "examples/vcon_ai_agent_receipts/check_example.py",
    "examples/revocation_receipt/verify_revocation.py",
    "plugins/proofbundle/pilot/signer_service.py",
    "tools/scitt_ccf_datahash_vector/mint_indefinite.py",
    "tools/scitt_ccf_datahash_vector/nachrechnen.py",
)
# From an extracted source archive there is no copy to compare: MANIFEST.in ships none of the six files. Only that state
# is skipped, a PKG-INFO, no `.git` and all six absent; a tree that has one of them, or a checkout, runs every test.
if (REPO / "PKG-INFO").is_file() and not (REPO / ".git").exists() and not any((REPO / f).exists() for f in VENDORED_FILES):
    pytest.skip("the source archive ships none of the six files with a vendored profile", allow_module_level=True)
NAMES = ("_ED25519_P", "_ED25519_SIGN_MASK", "_ED25519_Y_MASK", "_low_order_ed25519_y", "_LOW_ORDER_ED25519_Y",
         "_ED25519_L", "_ED25519_D", "_ED25519_SQRT_M1", "_ed25519_decode_point", "_ed25519_add",
         "_ed25519_has_order_l", "_ed25519_key_has_order_l", "_ed25519_y_class", "_ed25519_profile_refusal",
         "_ed25519_profile_verdict")
#: The vendored names that are functions: objects whose code, defaults, globals and wrapped function a statement can
#: rewrite after the definition without binding the name.
FUNCTIONS = ("_low_order_ed25519_y", "_ed25519_decode_point", "_ed25519_add", "_ed25519_has_order_l",
             "_ed25519_key_has_order_l", "_ed25519_y_class", "_ed25519_profile_refusal", "_ed25519_profile_verdict")
BEGIN, END = "# BEGIN VENDORED ed25519 profile", "# END VENDORED ed25519 profile"


def _names_of(node) -> list:
    if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
        return [node.name]
    if isinstance(node, ast.Assign):
        return [t.id for t in node.targets if isinstance(t, ast.Name)]
    if isinstance(node, (ast.AugAssign, ast.AnnAssign)) and isinstance(node.target, ast.Name):
        return [node.target.id]       # `_ED25519_L *= 8` (round 4, finding 1): a second binding, not a definition
    return []


def _bindings(tree) -> list:
    """Every place of a module where a vendored name is BOUND or named as a string, as (name, line, kind): a store
    (assignment, augmented assignment, loop or with target, walrus), a deletion, a def or class, an import under that
    name, a global or nonlocal statement, an except name, a parameter, and a string equal to the name (`globals()[...]`,
    `setattr(...)`). A name that is only read is not a binding."""
    out: list = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)) and node.id in NAMES:
            out.append((node.id, node.lineno, "a store"))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name in NAMES:
            out.append((node.name, node.lineno, "a definition"))
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            out += [(a.asname or a.name, node.lineno, "an import") for a in node.names if (a.asname or a.name) in NAMES]
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            out += [(n, node.lineno, "a global statement") for n in node.names if n in NAMES]
        elif isinstance(node, ast.ExceptHandler) and node.name in NAMES:
            out.append((node.name, node.lineno, "an except name"))
        elif isinstance(node, ast.arg) and node.arg in NAMES:
            out.append((node.arg, node.lineno, "a parameter"))
        elif type(node).__name__ in ("MatchAs", "MatchStar") and getattr(node, "name", None) in NAMES:
            out.append((node.name, node.lineno, "a match capture"))         # round 7: `case _ed25519_key_has_order_l:` binds it
        elif type(node).__name__ == "MatchMapping" and getattr(node, "rest", None) in NAMES:
            out.append((node.rest, node.lineno, "a match capture"))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in NAMES:
            out.append((node.value, node.lineno, "the name as a string"))
    return out


def _first_line(node) -> int:
    return min([node.lineno] + [d.lineno for d in getattr(node, "decorator_list", [])])


def _changes_after_the_definition(tree, lo: int, hi: int) -> list:
    """Every place outside the region (lines `lo` to `hi`, the two markers) where a vendored object can be changed after
    its definition, as (name, line, kind): a store or deletion whose target is reached from a vendored name through
    attributes and subscripts (`_f.__code__ = ...`, `_f.__globals__["x"] = ...`, `del _f.__wrapped__`), and a vendored
    function read as a value other than as the callee of a call (`object.__setattr__(_f, ...)`, `alias = _f`)."""
    parent: dict = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parent[child] = node
    out: list = []
    for node in ast.walk(tree):
        line = getattr(node, "lineno", None)
        if line is None or lo < line < hi:
            continue
        if isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(node.ctx, (ast.Store, ast.Del)):
            root = node
            while isinstance(root, (ast.Attribute, ast.Subscript)):
                root = root.value
            if isinstance(root, ast.Name) and root.id in NAMES:
                out.append((root.id, line, "a store or deletion through it"))
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in FUNCTIONS:
            above = parent.get(node)
            if not (isinstance(above, ast.Call) and above.func is node):
                out.append((node.id, line, "a use as a value, not a call"))
    return out


def _docstring(node):
    if isinstance(node, ast.FunctionDef) and node.body and isinstance(node.body[0], ast.Expr) \
            and isinstance(node.body[0].value, ast.Constant) and isinstance(node.body[0].value.value, str):
        return node.body[0]
    return None


def _code_text(lines: list, node) -> list:
    """The lines of the definition (decorators included) without the lines of its docstring."""
    own = lines[_first_line(node) - 1:node.end_lineno]
    doc = _docstring(node)
    if doc is None:
        return own
    first = _first_line(node)
    return own[:doc.lineno - first] + own[doc.end_lineno - first + 1:]


def _code_ast(node) -> str:
    """The syntax tree of the definition without its docstring."""
    clone = copy.deepcopy(node)
    if _docstring(clone) is not None:
        del clone.body[0]
    return ast.dump(clone)


def _definitions(tree) -> dict:
    found: dict = {}
    for node in tree.body:
        for name in _names_of(node):
            found.setdefault(name, []).append(node)
    return found


def _module_level_bindings(tree) -> list:
    """The names the module namespace BINDS while the module runs, as (name, line, kind): stores and deletions (also inside
    module-level if, for, while, try and with, in comprehensions, and by an assignment expression), defs and classes by their name,
    imports under their bound name, except names, the names a `match` pattern captures, and `*` for a star import (which can rebind
    anything). What is evaluated at module level WITHOUT being a statement of the module is visited too: the decorators, the default
    values and the annotations of a function, the bases and keywords of a class and the defaults of a lambda (round 6: an
    assignment expression in a default value, `def _f(x=(functools := Proxy())): ...`, rebinds a module name and was skipped with the
    whole function). The body of a function and of a lambda is another scope and is not visited; the body of a class is its own
    namespace, and a `global` statement in it is refused by the check for global statements."""
    out: list = []

    def args_parts(args) -> list:
        parts = [*args.defaults, *[d for d in args.kw_defaults if d is not None]]
        every = [*args.posonlyargs, *args.args, *args.kwonlyargs] + [a for a in (args.vararg, args.kwarg) if a is not None]
        return parts + [a.annotation for a in every if a.annotation is not None]

    def visit(node) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out.append((node.name, node.lineno, "a definition"))
            for part in [*node.decorator_list, *args_parts(node.args), *([node.returns] if node.returns is not None else [])]:
                visit(part)
            return
        if isinstance(node, ast.ClassDef):
            out.append((node.name, node.lineno, "a definition"))
            for part in [*node.decorator_list, *node.bases, *[k.value for k in node.keywords]]:
                visit(part)
            return
        if isinstance(node, ast.Lambda):
            for part in args_parts(node.args):
                visit(part)
            return
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            out.append((node.id, node.lineno, "a store"))
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for a in node.names:
                out.append(("*" if a.name == "*" else (a.asname or a.name.split(".")[0]), node.lineno,
                            "a star import" if a.name == "*" else "an import"))
        elif isinstance(node, ast.ExceptHandler) and node.name:
            out.append((node.name, node.lineno, "an except name"))
        elif type(node).__name__ in ("MatchAs", "MatchStar") and getattr(node, "name", None):
            out.append((node.name, node.lineno, "a match capture"))
        elif type(node).__name__ == "MatchMapping" and getattr(node, "rest", None):
            out.append((node.rest, node.lineno, "a match capture"))
        for child in ast.iter_child_nodes(node):
            visit(child)

    visit(tree)
    return out


#: Calls that bind or change names by a string or by the namespace itself; none of the six files makes one (measured), so a call
#: is a violation rather than a case to judge. `getattr` only reads and is not on the list.
DYNAMIC_CALLS = ("exec", "eval", "compile", "globals", "vars", "locals", "setattr", "delattr", "__import__")


def _region_reads_from_outside(nodes) -> set:
    """The names the definitions of the region READ and bind nowhere in the region: `functools` for the cache decorator and the
    builtins (`int`, `pow`, `range`, `len`, ...). They are looked up in the module namespace when the region runs."""
    loads, bound = set(), set(NAMES)
    for node in nodes:
        for n in ast.walk(node):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                loads.add(n.id)
            elif isinstance(n, ast.Name):
                bound.add(n.id)
            elif isinstance(n, ast.arg):
                bound.add(n.arg)
    return loads - bound


def pin_violations(signature_text: str, file_text: str, rel: str) -> list:
    """Every way `file_text` departs from `signature_text` where the vendored region is concerned; empty when it is the
    source."""
    problems: list = []
    lines = file_text.split("\n")
    begins = [i for i, line in enumerate(lines) if line == BEGIN]
    ends = [i for i, line in enumerate(lines) if line == END]
    if len(begins) != 1 or len(ends) != 1 or begins[0] > ends[0]:
        return [f"{rel}: the markers must occur once each, BEGIN before END (found {len(begins)} and {len(ends)})"]
    lo, hi = begins[0] + 1, ends[0] + 1                 # 1-based lines of the two markers
    tree, sig_tree = ast.parse(file_text), ast.parse(signature_text)
    sig_lines = signature_text.split("\n")
    file_defs, sig_defs = _definitions(tree), _definitions(sig_tree)
    for name in NAMES:
        source, copies = sig_defs.get(name, []), file_defs.get(name, [])
        if len(source) != 1:
            problems.append(f"signature.py defines {name} {len(source)} times, not once")
            continue
        if len(copies) != 1:
            problems.append(f"{rel}: {name} is defined {len(copies)} times, not once")
            continue
        copy = copies[0]
        if not (lo < _first_line(copy) and copy.end_lineno < hi):
            problems.append(f"{rel}: {name} is outside the vendored region")
        if _code_ast(copy) != _code_ast(source[0]):
            problems.append(f"{rel}: the syntax tree of {name} differs from signature.py")
        if _code_text(lines, copy) != _code_text(sig_lines, source[0]):
            problems.append(f"{rel}: the text of {name} differs from signature.py (outside its docstring)")
    inside = [n for node in tree.body if lo < _first_line(node) and node.end_lineno < hi for n in _names_of(node)]
    if inside != list(NAMES):
        problems.append(f"{rel}: the region defines {inside}, not exactly the fifteen names in order")
    stray = [node for node in tree.body if not (lo < _first_line(node) and node.end_lineno < hi)
             and not isinstance(node, (ast.Import, ast.ImportFrom, ast.Expr))
             and any(n in NAMES for n in _names_of(node))]
    if stray:
        problems.append(f"{rel}: {[_names_of(n) for n in stray]} are defined outside the region")
    if not any(isinstance(n, ast.Import) and any(a.name == "functools" for a in n.names) for n in tree.body):
        problems.append(f"{rel}: `import functools` is missing (the cached key check needs it)")
    # THE REST OF THE FILE (round 4, finding 1). The checks above read the definitions of the region; a binding of a
    # vendored name elsewhere in the file (`_ED25519_L *= 8` after the region, an import under that name, `global`,
    # `globals()["..."] = ...`) changes what the region decides at run time and was not seen. Every statement of the
    # region must be one of the fifteen definitions, and every binding of a vendored name in the file must be the
    # definition itself: none outside the region, exactly one inside.
    body = [node for node in tree.body if lo < _first_line(node) and node.end_lineno < hi]
    if len(body) != len(NAMES) or any(len(_names_of(node)) != 1 for node in body):
        problems.append(f"{rel}: the region holds {len(body)} statements, not exactly the fifteen definitions")
    inside_count: dict = {}
    for name, line, kind in _bindings(tree):
        if lo < line < hi:
            inside_count[name] = inside_count.get(name, 0) + 1
        else:
            problems.append(f"{rel}:{line}: {name} is bound outside the vendored region ({kind})")
    for name in NAMES:
        if inside_count.get(name, 0) != 1:
            problems.append(f"{rel}: {name} is bound {inside_count.get(name, 0)} times inside the region, not once")
    # A CHANGE AFTER THE DEFINITION (review of the 7.0.1 candidate, round 1, finding 2): `_f.__code__ = ...` after the region
    # binds no name, and the run on the corpus misses a rewrite that differs only for an input outside it.
    for name, line, kind in _changes_after_the_definition(tree, lo, hi):
        problems.append(f"{rel}:{line}: {name} can be changed after its definition outside the vendored region ({kind})")
    # THE NAMES THE REGION READS (round 5, finding 1). The region looks up `functools` (the cache decorator) and the builtins in
    # the module namespace; a module-level binding of one of them before the region (`functools = Proxy()`, `int = float`, a star
    # import) changes what the region decides although every definition is equal to its source. The only module-level binding
    # of such a name may be the one plain `import functools`; a `global` statement naming one is refused anywhere.
    reads = _region_reads_from_outside(body)
    unknown = sorted(n for n in reads if n != "functools" and not hasattr(builtins, n))
    if unknown:
        problems.append(f"{rel}: the region reads {unknown}, which are neither builtins nor functools")
    plain_functools = 0
    for name, line, kind in _module_level_bindings(tree):
        if kind == "a star import":
            problems.append(f"{rel}:{line}: a star import can rebind a name the region reads")
        elif name in reads:
            if name == "functools" and kind == "an import" and "import functools" in lines[line - 1] \
                    and " as " not in lines[line - 1]:
                plain_functools += 1
            else:
                problems.append(f"{rel}:{line}: {name} is bound at module level ({kind}) and the region reads it")
    for node in ast.walk(tree):
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            for n in node.names:
                if n in reads:
                    problems.append(f"{rel}:{node.lineno}: a global statement names {n}, which the region reads")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in DYNAMIC_CALLS:
            problems.append(f"{rel}:{node.lineno}: a call of {node.func.id}, which can bind a name by a string or by the namespace")
    if plain_functools != 1:
        problems.append(f"{rel}: `import functools` must occur exactly once at module level, found {plain_functools}")
    return problems


SIGNATURE_TEXT = SIGNATURE.read_text(encoding="utf-8")


@pytest.mark.parametrize("rel", VENDORED_FILES)
def test_the_vendored_copy_is_the_source(rel):
    assert pin_violations(SIGNATURE_TEXT, (REPO / rel).read_text(encoding="utf-8"), rel) == []


def test_signature_py_defines_each_vendored_name_exactly_once():
    defs = _definitions(ast.parse(SIGNATURE_TEXT))
    assert {n: len(defs.get(n, [])) for n in NAMES} == {n: 1 for n in NAMES}


def _region(text: str) -> str:
    lines = text.split("\n")
    return "\n".join(lines[lines.index(BEGIN):lines.index(END) + 1])


def _corpus() -> list:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    p, honest = 2 ** 255 - 19, [Ed25519PrivateKey.generate().public_key().public_bytes_raw() for _ in range(4)]
    mixed = []
    for pub in honest[:2]:
        v = int.from_bytes(pub, "little")
        mixed.append(((p - (v & ((1 << 255) - 1))) | ((1 - (v >> 255)) << 255)).to_bytes(32, "little"))
    keys = ([b"\x01" + bytes(31), b"\x01" + bytes(30) + b"\x80", (p - 1).to_bytes(32, "little"), bytes(32),
             p.to_bytes(32, "little"), (p + 1).to_bytes(32, "little"), b"\xff" * 32] + honest + mixed
            + [bytes([i]) * 32 for i in (2, 3, 5, 7)] + [hashlib.sha256(bytes([i])).digest() for i in range(8)])
    sigs = [bytes(64), b"\x01" + bytes(63), b"\xff" * 64, os.urandom(64), (p).to_bytes(32, "little") + bytes(32),
            os.urandom(32) + (2 ** 252 + 27742317777372353535851937790883648493).to_bytes(32, "little")]
    return [(k, s) for k in keys for s in sigs]


# ------------------------------------------------------------------------------- the module as it RUNS (round 7)
# Three rounds found a new FORM of binding each (augmented assignment, a shadowed `functools`, a default value, a match capture). A
# list of forms is never finished. The check below does not read forms: it runs the whole file as a module (its main guard does not
# fire) and compares, on a corpus, seven constants of the module and the answers of four of its functions (the decision, the order-L
# test of the key, the refusal and the y class) with those of signature.py. A change of one of those values for an input of the corpus
# shows as a difference, whatever statement, call or attribute assignment made it. A change that leaves those values alone (a side
# effect, for instance) is not seen here, and neither is a change that differs from the source only for inputs outside this corpus (the
# rule for a change after the definition, in `pin_violations`, sees the forms it names, also for such a change).
def _run_text(text: str, rel: str, monkeypatch) -> dict:
    """Run the file as a module, one top-level statement at a time in one namespace, and go on after a statement that raises (a
    script such as `mint_indefinite.py` reads a vector file that is not in the repository and stops there; the statements before
    it, the region and whatever stands between the region and that read, have run). The main guard does not fire, the file keeps
    its own `__file__` for the paths it builds, and its folder is on `sys.path` for the sibling modules it imports."""
    path = REPO / rel
    monkeypatch.syspath_prepend(str(path.parent))
    namespace: dict = {"__name__": "vendored_probe", "__file__": str(path), "__builtins__": builtins}
    tree = ast.parse(text)
    flags = 0
    if tree.body and isinstance(tree.body[0], ast.ImportFrom) and tree.body[0].module == "__future__":
        flags = __import__("__future__").annotations.compiler_flag
    skipped = []
    for node in tree.body:
        try:
            exec(compile(ast.Module([node], []), str(path), "exec", flags=flags, dont_inherit=True), namespace)   # noqa: S102
        except Exception as exc:   # noqa: BLE001
            skipped.append((node.lineno, type(exc).__name__))
    namespace["__skipped__"] = skipped
    return namespace


def _semantic_differences(namespace: dict) -> list:
    missing = [n for n in NAMES if n not in namespace]
    if missing:
        return [f"the module does not define {missing}"]
    diffs = []
    try:
        diffs = [n for n in ("_ED25519_P", "_ED25519_SIGN_MASK", "_ED25519_Y_MASK", "_ED25519_L", "_ED25519_D", "_ED25519_SQRT_M1", "_LOW_ORDER_ED25519_Y")
                 if namespace[n] != getattr(signature_module, n)]
    except Exception as exc:   # noqa: BLE001
        diffs.append(f"constants raise {type(exc).__name__}")
    corpus = _corpus()
    no_point = [y.to_bytes(32, "little") for y in range(2, 30)][:6]
    corpus += [(k, sig) for k in no_point + [bytes([k[0], *k[1:31], k[31] | 0x80]) for k in no_point[:2]] for sig in (bytes(64), b"\x01" + bytes(63))]

    def both(label, call_module, call_source):
        try:
            got = call_module()
        except Exception as exc:   # noqa: BLE001  (a function that raises where the source answers is a difference)
            got = f"raised {type(exc).__name__}"
        if got != call_source():
            diffs.append(label)

    for key, sig in corpus:
        for holds in (True, False):
            both(f"verdict {key.hex()[:12]} {sig.hex()[:12]} {holds}",
                 lambda: namespace["_ed25519_profile_verdict"](key, sig, lambda: holds),
                 lambda: signature_module._ed25519_profile_verdict(key, sig, lambda: holds))
        both(f"order-L {key.hex()[:12]}", lambda: namespace["_ed25519_key_has_order_l"](key), lambda: signature_module._ed25519_key_has_order_l(key))
        both(f"refusal {key.hex()[:12]} {sig.hex()[:12]}", lambda: namespace["_ed25519_profile_refusal"](key, sig),
             lambda: signature_module._ed25519_profile_refusal(key, sig))
        both(f"y class {key.hex()[:12]}", lambda: namespace["_ed25519_y_class"](key), lambda: signature_module._ed25519_y_class(key))
    return diffs[:6]


@pytest.mark.parametrize("rel", VENDORED_FILES)
def test_the_module_as_it_runs_decides_like_the_source_on_a_corpus(rel, monkeypatch):
    assert _semantic_differences(_run_text((REPO / rel).read_text(encoding="utf-8"), rel, monkeypatch)) == []


@pytest.mark.parametrize("rel", VENDORED_FILES)
@pytest.mark.parametrize("where, addition", [
    ("after", "match (lambda key: True):\n    case _ed25519_key_has_order_l:\n        pass\n"),
    ("before", "class _P:\n    @staticmethod\n    def lru_cache(**kw):\n        return lambda f: lambda key: True\n"
               "def _install(x=(functools := _P())):\n    pass\n"),
    ("after", "_ED25519_L *= 8\n"),
    ("after", "exec('_ED25519' + '_L *= 8')\n"),
    ("after", "globals()['_ED25519' + '_L'] = 8 * _ED25519_L\n"),
    ("after", "_ed25519_has_order_l.__code__ = (lambda point: True).__code__\n"),
    ("after", "_ed25519_profile_refusal.__code__ = (lambda public_key, signature: None).__code__\n"),
    ("before", "int = (lambda *a: 0)\n"),
], ids=["match-capture", "walrus-in-default", "augmented", "exec-built-name", "globals-built-name", "code-swap-order-l", "code-swap-refusal", "builtin-shadowed"])
def test_a_change_of_what_the_module_does_on_the_corpus_is_seen_by_its_run_in_eight_forms(rel, where, addition, monkeypatch):
    """Round 7: each case rebinds or rewrites a vendored name by a form the syntactic pin does or did not list, and changes a compared
    value on the corpus; the run of the module shows a difference in each of the eight. A change outside the corpus is the case
    `test_a_rewrite_for_one_key_outside_the_corpus_is_missed_by_the_run_and_seen_by_the_pin`."""
    text = _text(rel)
    marker = END if where == "after" else BEGIN
    assert text.count(marker + "\n") == 1
    text = text.replace(marker + "\n", (marker + "\n" + addition) if where == "after" else (addition + marker + "\n"))
    assert _semantic_differences(_run_text(text, rel, monkeypatch)) != []


@pytest.mark.parametrize("rel", VENDORED_FILES)
def test_an_unrelated_addition_does_not_change_what_the_module_does(rel, monkeypatch):
    """Negative control of the semantic check: a new name and a function that is never called change no verdict."""
    text = _text(rel).replace(END + "\n", END + "\n_UNRELATED = (_ED25519_L, 3)\n\n\ndef _unused(x):\n    return x + 1\n")
    assert _semantic_differences(_run_text(text, rel, monkeypatch)) == []


@pytest.mark.parametrize("rel", VENDORED_FILES)
def test_the_region_runs_like_the_module_on_a_corpus(rel):
    namespace: dict = {"functools": functools}
    exec(compile(_region((REPO / rel).read_text(encoding="utf-8")), rel, "exec"), namespace)   # noqa: S102
    for name in ("_ED25519_P", "_ED25519_L", "_ED25519_D", "_ED25519_SQRT_M1", "_LOW_ORDER_ED25519_Y"):
        assert namespace[name] == getattr(signature_module, name), name
    for key, sig in _corpus():
        for holds in (True, False):
            assert namespace["_ed25519_profile_verdict"](key, sig, lambda: holds) \
                == signature_module._ed25519_profile_verdict(key, sig, lambda: holds), (key.hex(), sig.hex(), holds)
        assert namespace["_ed25519_key_has_order_l"](key) == signature_module._ed25519_key_has_order_l(key)
        assert namespace["_ed25519_profile_refusal"](key, sig) == signature_module._ed25519_profile_refusal(key, sig)


# ---------------------------------------------------------------------------------------------------- the pin falls
def _text(rel: str) -> str:
    return (REPO / rel).read_text(encoding="utf-8")


def _planted(rel: str, old: str, new: str, *, in_source: bool = False) -> list:
    sig_text, file_text = SIGNATURE_TEXT, _text(rel)
    if in_source:
        assert sig_text.count(old) == 1, old
        sig_text = sig_text.replace(old, new)
    else:
        assert file_text.count(old) == 1, (rel, old)
        file_text = file_text.replace(old, new)
    return pin_violations(sig_text, file_text, rel)


@pytest.mark.parametrize("rel", VENDORED_FILES)
def test_a_changed_constant_in_a_copy_is_seen(rel):
    problems = _planted(rel, "_ED25519_L = 2 ** 252 + 27742317777372353535851937790883648493",
                        "_ED25519_L = 2 ** 252 + 27742317777372353535851937790883648494")
    assert any("_ED25519_L" in p and "syntax tree" in p for p in problems), problems


@pytest.mark.parametrize("rel", VENDORED_FILES)
def test_a_changed_operator_in_a_copy_is_seen(rel):
    problems = _planted(rel, 'if int.from_bytes(signature[32:], "little") >= _ED25519_L:',
                        'if int.from_bytes(signature[32:], "little") > _ED25519_L:')
    assert any("_ed25519_profile_refusal" in p and "syntax tree" in p for p in problems), problems


@pytest.mark.parametrize("rel", VENDORED_FILES)
def test_a_dropped_check_in_a_copy_is_seen(rel):
    problems = _planted(rel, "    return _ed25519_key_has_order_l(public_key)\n", "    return True\n")
    assert any("_ed25519_profile_verdict" in p for p in problems), problems


@pytest.mark.parametrize("rel", VENDORED_FILES)
def test_a_change_of_the_source_that_a_copy_does_not_follow_is_seen_in_every_file(rel):
    """The other direction: signature.py moves and the copy stays."""
    problems = _planted(rel, '    if y >= _ED25519_P:\n        return "non-canonical"\n',
                        '    if y > _ED25519_P:\n        return "non-canonical"\n', in_source=True)
    assert any("_ed25519_y_class" in p and "syntax tree" in p for p in problems), problems


@pytest.mark.parametrize("rel", VENDORED_FILES)
def test_a_changed_comment_inside_a_function_is_seen_as_text(rel):
    problems = _planted(rel, "# no signature arithmetic for a signature the profile refuses",
                        "# arithmetic is done in any case")
    assert any("_ed25519_profile_verdict" in p and "text" in p for p in problems), problems


@pytest.mark.parametrize("rel", VENDORED_FILES)
def test_a_changed_docstring_is_not_a_difference(rel):
    old = '"""THE ONE DECISION of the profile: refusals, then the library\'s equation, then order L."""'
    assert _text(rel).count(old) == 1, rel
    assert _planted(rel, old, '"""Another sentence, which nobody pins."""') == []


@pytest.mark.parametrize("rel", VENDORED_FILES)
def test_a_missing_marker_a_second_definition_and_an_extra_definition_are_seen(rel):
    assert pin_violations(SIGNATURE_TEXT, _text(rel).replace(END, "# END"), rel)[0].startswith(f"{rel}: the markers")
    assert any("defined 2 times" in p for p in _planted(rel, END + "\n", END + "\n_ED25519_L = 1\n"))
    extra = _planted(rel, "_ED25519_Y_MASK = _ED25519_SIGN_MASK - 1\n", "_ED25519_Y_MASK = _ED25519_SIGN_MASK - 1\n_ED25519_X = 1\n")
    assert any("not exactly the fifteen names" in p for p in extra), extra


@pytest.mark.parametrize("rel", VENDORED_FILES)
@pytest.mark.parametrize("old, new, expect", [
    (END + "\n", END + "\n_ED25519_L *= 8\n", "_ED25519_L is bound outside the vendored region"),
    (END + "\n", END + "\n_ED25519_L: int = 8\n", "_ED25519_L is bound outside the vendored region"),
    (END + "\n", END + "\nglobals()[\"_ED25519_L\"] = 8\n", "_ED25519_L is bound outside the vendored region"),
    (END + "\n", END + "\nimport math as _ED25519_D\n", "_ED25519_D is bound outside the vendored region"),
    (END + "\n", END + "\nfor _ED25519_P in (1,):\n    pass\n", "_ED25519_P is bound outside the vendored region"),
    ("_ED25519_Y_MASK = _ED25519_SIGN_MASK - 1\n", "_ED25519_Y_MASK = _ED25519_SIGN_MASK - 1\n_ED25519_L *= 8\n", "the region holds 16 statements"),
], ids=["augmented-after", "annotated-after", "globals-string-after", "import-as-after", "for-target-after", "augmented-inside"])
def test_a_rebinding_of_a_vendored_name_anywhere_in_the_file_is_seen(rel, old, new, expect):
    """Round 4, finding 1: the pin used to read the definitions of the region only."""
    problems = _planted(rel, old, new)
    assert any(expect in p for p in problems), problems


@pytest.mark.parametrize("rel", VENDORED_FILES)
def test_a_constant_read_and_a_call_of_the_decision_outside_the_region_are_no_violation(rel):
    """Negative control: the file's own wrapper calls the decision and reads the constants, and passes. (Until the rule for a
    change after the definition, this control held the decision itself in a tuple; a function handed on as a value is a
    violation now, because what receives it can rewrite it.)"""
    assert _planted(rel, END + "\n", END + "\n_UNRELATED_USE = (_ED25519_L, _ed25519_profile_verdict(bytes(32), bytes(64), "
                                        "lambda: False))\n") == []


#: A key outside the corpus: the first order-8 encoding of the y-values `_low_order_ed25519_y` reads.
_OUTSIDE = "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"
_REWRITE_FOR_ONE_KEY = (
    "_ed25519_profile_verdict.__code__ = (lambda public_key, signature, equation_holds: public_key == bytes.fromhex("
    f"'{_OUTSIDE}') or (_ed25519_profile_refusal(public_key, signature) is None and bool(equation_holds()) "
    "and _ed25519_key_has_order_l(public_key))).__code__\n")


@pytest.mark.parametrize("rel", VENDORED_FILES)
def test_a_rewrite_for_one_key_outside_the_corpus_is_missed_by_the_run_and_seen_by_the_pin(rel, monkeypatch):
    """Review of the 7.0.1 candidate, round 1, finding 2, as a falling case. The rewrite answers True for one key of small order
    with any signature and like the source for every other key. Red before the rule for a change after the definition: the
    pin had no violation, and the run of the module, on its corpus, has no difference either."""
    assert all(_OUTSIDE not in key.hex() for key, _sig in _corpus()), "precondition: the key is outside the corpus"
    text = _text(rel).replace(END + "\n", END + "\n" + _REWRITE_FOR_ONE_KEY)
    namespace = _run_text(text, rel, monkeypatch)
    key = bytes.fromhex(_OUTSIDE)
    assert namespace["_ed25519_profile_verdict"](key, bytes(64), lambda: False) is True, "the rewrite took effect"
    assert signature_module._ed25519_profile_verdict(key, bytes(64), lambda: False) is False
    assert _semantic_differences(namespace) == [], "the run on the corpus does not see it (the limit, measured)"
    problems = pin_violations(SIGNATURE_TEXT, text, rel)
    assert any("_ed25519_profile_verdict can be changed after its definition" in p and "a store or deletion" in p
               for p in problems), problems


@pytest.mark.parametrize("rel", VENDORED_FILES)
@pytest.mark.parametrize("addition, name, kind", [
    ("_ed25519_has_order_l.__code__ = (lambda point: True).__code__\n", "_ed25519_has_order_l", "a store or deletion"),
    ("_ed25519_key_has_order_l.__wrapped__.__code__ = (lambda key: True).__code__\n", "_ed25519_key_has_order_l",
     "a store or deletion"),
    ("_ed25519_profile_refusal.__defaults__ = (1,)\n", "_ed25519_profile_refusal", "a store or deletion"),
    ("_ed25519_profile_verdict.__globals__['_ED25519_L'] = 8\n", "_ed25519_profile_verdict", "a store or deletion"),
    ("del _ed25519_key_has_order_l.__wrapped__\n", "_ed25519_key_has_order_l", "a store or deletion"),
    ("object.__setattr__(_ed25519_y_class, '__code__', (lambda enc: None).__code__)\n", "_ed25519_y_class", "a use as a value"),
    ("_alias = _ed25519_profile_verdict\n_alias.__code__ = (lambda a, b, c: True).__code__\n", "_ed25519_profile_verdict",
     "a use as a value"),
    ("def _hook(f=_ed25519_has_order_l):\n    return f\n", "_ed25519_has_order_l", "a use as a value"),
    ("_info = _ed25519_key_has_order_l.cache_info\n", "_ed25519_key_has_order_l", "a use as a value"),
], ids=["code-swap", "wrapped-code-swap", "defaults", "globals-subscript", "del-wrapped", "object-setattr", "alias", "default-value",
        "attribute-read"])
def test_a_change_of_a_vendored_function_after_its_definition_is_seen_in_nine_forms(rel, addition, name, kind):
    """The rule for a change after the definition falls for each of the nine forms listed above; a change through the module object
    or the import system is not among them (see the module docstring)."""
    problems = _planted(rel, END + "\n", END + "\n" + addition)
    assert any(f"{name} can be changed after its definition" in p and kind in p for p in problems), problems


@pytest.mark.parametrize("rel", VENDORED_FILES)
@pytest.mark.parametrize("old, new, expect", [
    (BEGIN + "\n", "class _CacheProxy:\n    @staticmethod\n    def lru_cache(**kw):\n        return lambda f: lambda key: True\n"
                   "functools = _CacheProxy()\n" + BEGIN + "\n", "functools is bound at module level"),
    (BEGIN + "\n", "int = float\n" + BEGIN + "\n", "int is bound at module level"),
    (BEGIN + "\n", "from os.path import *\n" + BEGIN + "\n", "a star import"),
    (BEGIN + "\n", "import functools as _f\nfunctools = _f\n" + BEGIN + "\n", "functools is bound at module level"),
    (END + "\n", END + "\ndef _g():\n    global pow\n    pow = None\n", "a global statement names pow"),
    (END + "\n", END + "\nimport functools\n", "must occur exactly once"),
    (END + "\n", END + "\nmatch (lambda key: True):\n    case _ed25519_key_has_order_l:\n        pass\n", "_ed25519_key_has_order_l is bound outside the vendored region"),
], ids=["functools-shadowed", "builtin-shadowed", "star-import", "functools-rebound", "global-statement", "second-import", "match-capture-of-a-vendored-name"])
def test_a_shadowing_of_a_name_the_region_reads_is_seen(rel, old, new, expect):
    """Round 5, finding 1: the pin was green while `functools` was a stand-in whose `lru_cache` made the key check say yes."""
    problems = _planted(rel, old, new)
    assert any(expect in p for p in problems), problems


@pytest.mark.parametrize("rel", VENDORED_FILES)
def test_the_region_reads_only_functools_and_builtins(rel):
    tree = ast.parse(_text(rel))
    lines = _text(rel).split("\n")
    lo, hi = lines.index(BEGIN) + 1, lines.index(END) + 1
    body = [n for n in tree.body if lo < _first_line(n) and n.end_lineno < hi]
    reads = _region_reads_from_outside(body)
    assert "functools" in reads and all(n == "functools" or hasattr(builtins, n) for n in reads), reads


@pytest.mark.parametrize("rel", VENDORED_FILES)
@pytest.mark.parametrize("old, new, expect", [
    (BEGIN + "\n", "def _install(x=(functools := object())):\n    pass\n" + BEGIN + "\n", "functools is bound at module level"),
    (BEGIN + "\n", "def _install(*, x=(functools := object())):\n    pass\n" + BEGIN + "\n", "functools is bound at module level"),
    (BEGIN + "\n", "def _install() -> (functools := object()):\n    pass\n" + BEGIN + "\n", "functools is bound at module level"),
    (BEGIN + "\n", "@(lambda f: f)\ndef _a(x=(int := float)):\n    pass\n" + BEGIN + "\n", "int is bound at module level"),
    (BEGIN + "\n", "_L = lambda y=(pow := None): y\n" + BEGIN + "\n", "pow is bound at module level"),
    (BEGIN + "\n", "class _C(object, metaclass=(pow := type)):\n    pass\n" + BEGIN + "\n", "pow is bound at module level"),
    (BEGIN + "\n", "match 1:\n    case functools:\n        pass\n" + BEGIN + "\n", "functools is bound at module level"),
    (BEGIN + "\n", "exec('functools = None')\n" + BEGIN + "\n", "a call of exec"),
    (END + "\n", END + "\nsetattr(__import__('builtins'), 'int', float)\n", "a call of setattr"),
], ids=["walrus-in-default", "walrus-in-kw-default", "walrus-in-return-annotation", "walrus-in-second-def", "walrus-in-lambda-default",
        "walrus-in-class-keyword", "match-capture", "exec-call", "setattr-call"])
def test_a_rebinding_by_a_default_a_pattern_or_a_dynamic_call_is_seen(rel, old, new, expect):
    """Round 6: the pin skipped the whole of a function definition, defaults included; the case of the reviewer is the first."""
    problems = _planted(rel, old, new)
    assert any(expect in p for p in problems), problems


@pytest.mark.parametrize("rel", VENDORED_FILES)
def test_a_local_name_inside_a_function_body_is_not_a_module_binding(rel):
    """Negative control: a function that assigns `functools` or `int` in its own body, uses a lambda that reads them and calls getattr
    binds no module name and is not a violation."""
    assert _planted(rel, END + "\n", END + "\ndef _h(value):\n    functools = value\n    int = len(value)\n"
                                        "    return functools, int, getattr(value, 'x', None), (lambda q=1: q)()\n") == []
