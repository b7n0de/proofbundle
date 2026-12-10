"""No public function lets a value from outside escape unrendered, five sibling-branch files aside.

THE CLASS, stated as the violated assumption: *a value that reaches a message, a subject name or a
serializer can be rendered.* It cannot always be. CPython caps int->str at 4300 digits
(CVE-2020-10735), so `str(10**5000)` raises ValueError; `repr` of a list nested deeper than the
interpreter's recursion guard raises RecursionError; `json.dumps` refuses a set or bytes with
TypeError; an object's own `__repr__` can raise anything. When such a value comes from outside (a
caller argument, a policy key or value, a receipt field) and is rendered without `budget.render_safe`
or serialized without a mapping to the module's typed error, the raw exception leaves a function
whose contract is a verdict or a typed refusal, or a never-raise verify surface answers
`internal_error`.

THE FAMILY IS DERIVED, NOT LISTED: every public function (no leading underscore, defined in the module
that holds it) of every module under `proofbundle`, but `cli` and `pytest_plugin` (`_EXCLUDED_MODULES`
says why). A function without parameters takes nothing from a caller and is left out by that rule.

THE SEEDS. `tests/fixtures/public_surface_seeds.json` holds, per family member, one or two calls the
suite itself makes to it from outside the package (recorded from the suite of d6d89763, and for 25
functions again from the suite of main 570dd164 with the commits carried before this change, on
2026-10-18: 21 public functions that main added, and four whose recorded call no longer returned
there): the smallest recorded call that returns, and the largest under 6,000 bytes. A function whose recorded calls all
refuse borrows a returning call of a sibling in its module. Values JSON cannot hold are written as
markers (`_decode`); a private key is written as the name of one of two fixed test keys, never as key
material, because this file ships in the sdist and must not read a key from a file. Two entries are
written rather than recorded and say so in their `note`: the lineage value
`evaluate_relations_policy` renders under `reject_superseded`, which no recorded call reaches, and
the second seed of `loads_strict`, whose recorded integer literal the parser refuses since
2026-10-22 (I-JSON). A
function that needs a file, a key object or a callable is seeded in `_HAND_SEEDS`.
`test_every_family_member_is_seeded` is the forcing function: a new public function without a seed
or a named reason turns it red.

THE GENERATOR. Into every parameter of every seed, into every node of a dict or list argument (up to
150 nodes, evenly spaced), and as a new key of every dict in it (up to 50), it plants 10**5000,
-10**5000, a list too deep to render (`_DEPTH`, measured on the running interpreter), a tuple
holding 10**5000, a set, bytes, and an object whose `__repr__`, `__str__` and `__format__` raise
(keys: the hashable five). A new key is planted twice, once with the value 1 and once with a copy of
the dict's first value, so that it also reaches the code that reads an entry shaped like its siblings
(a relation name whose rule is an object). Each call must return an answer that is no
`internal_error`, or raise an exception class the package defines (or the builtin one its module
documents, `_DOCUMENTED_BUILTIN`), whose message renders.

WHAT A RAW RAISE IS, by kind:
* A CLASS ESCAPE: the planted object was rendered, the digit cap or the recursion limit was hit, or
  `json.dumps` refused the value. Never allowed, but for the five files another branch of the same
  release changes (`_SIBLING_BRANCH_FILES`), where the sites are an upper bound (`_SIBLING_BRANCH`).
* A WRONG TYPE IN A COMPUTATION (an AttributeError, a comparison TypeError, `open()` of an int, ...):
  outside this class, and pinned per function in `_WRONG_TYPE_GAPS`, by (innermost package function,
  exception). The pin is an upper bound always, and exact where every seed of the function returned
  at baseline, so a gap that closes has to leave the list.

MEASURED on main 570dd164 with the six commits carried before this change, the tree before it,
2026-10-18, with CPython 3.10: 37 of 336 functions let a planted value out raw or answered
`internal_error`, in 997 of 58,054 calls, and 39 of the 343 cases this file has there are red (37
with class escapes, `load_statement_strict` with its raw raises only, and the forcing test, since
the two renderers this change adds do not exist there). After it: 0 of 340 functions, in 58,247
calls. `pqsig.verify_slhdsa` is not measurable there, its optional dependency not being installed,
and its 28 calls are named, not counted; the file passes under 3.11, 3.12, 3.13 and 3.14 as well.
(On d6d89763, where this change was first
written, 52 of 307 functions escaped in 2,237 of 54,785 calls.)
The meta tests show that the generator catches a planted raw renderer and a planted raw serializer,
and that a generator with nothing to plant fails instead of passing.

HONEST LIMITS: a seed reaches the code its one or two calls reach, so a branch only other inputs take
is not measured; a parameter taken by `*args` or `**kwargs` is not planted into; a planted value
inside a tuple, a set or an object other than a dict or list is not reached; and `str(exc)` is asked of
a typed error, not of every answer a function returns.
"""
from __future__ import annotations

import base64
import binascii
import copy
import dataclasses
import importlib
import inspect
import itertools
import json
import pkgutil
import shutil
import signal
import socket
import traceback
import warnings
from pathlib import Path

import pytest

import proofbundle
from proofbundle.errors import BundleFormatError

REPO = Path(__file__).resolve().parents[1]
PKG = Path(proofbundle.__file__).resolve().parent
SEEDS = REPO / "tests" / "fixtures" / "public_surface_seeds.json"

#: Modules whose functions are not called by a caller of the library.
_EXCLUDED_MODULES = {
    "proofbundle.cli": "the command line: its functions take argv and print, and every library function "
                       "it calls is in the family",
    "proofbundle.pytest_plugin": "pytest hooks: pytest calls them with its own objects",
}

#: Five files the change that wrote this test left alone, because another branch rewrote them. That
#: branch has landed on main since (the rounds of 2026-09-27 to 2026-10-02), and on main 570dd164 four
#: functions still let a planted value out raw from these files (`_SIBLING_BRANCH` names each site).
#: They are open, and pinned here as an upper bound until a change of this class closes them; the
#: name of the table stays, since it names where the sites are, not why.
_SIBLING_BRANCH_FILES = frozenset({"intoto.py", "_verdict.py", "sdjwt_issue.py", "canonical.py",
                                   "evalclaim.py"})

#: A module, or one function of it, that documents a builtin exception as its refusal.
_DOCUMENTED_BUILTIN = {
    "proofbundle._wire_b64": (binascii.Error,),       # module docstring, EXCEPTIONS
    "proofbundle.adapters._provenance": (ValueError,),  # _als_text, add_provenance, bind_reported_version
    # One function, not the module: verify_trace_record never raises in its body, and a module-wide
    # entry would let a planted ValueError there pass as typed (counter-reading 2026-10-22, F-1).
    "proofbundle.adapters.trace_record.jwk_thumbprint": (ValueError,),  # "Raises ValueError otherwise"
    # Three functions from the branch of PR 356, each documenting its builtin refusal at the function.
    "proofbundle.receipt_cose.cose_key_thumbprint": (ValueError,),  # "Raises ValueError for a key that is not ..."
    "proofbundle.signed_eval_receipt.payload_bytes": (ValueError,),  # "Raises ValueError naming the first violation"
    "proofbundle.signed_eval_receipt.salted_commitment": (ValueError,),  # "Raises ValueError for an identifier ..."
    # "Raises ValueError ... and TypeError for a signer that is not an Ed25519PrivateKey"
    "proofbundle.signed_eval_receipt.emit_signed_eval_receipt": (ValueError, TypeError),
    # One function again: "Raises ValueError for a scheme or algorithm this reader does not know or an input that
    # is not bytes"; its other refusal, NoVerdict, is a class of the package.
    "proofbundle.scitt_statement_id.match_statement": (ValueError,),
}

#: Per-call time limit in seconds, and the functions with a shorter one because a planted number is
#: a loop bound there (outside this class; the timeout is pinned as a gap).
_TIME_LIMIT = 30.0
_SHORT_TIME_LIMIT = {
    "proofbundle.outcome.detect_outcome_sequence_gaps":
        (1.0, "range() between the smallest and largest planted sequence number: a compute bound"),
}

_MAX_NODES = 150
_MAX_DICTS = 50
_NEW_KEY = object()   # the last step of a path that plants a key with the value 1
_NEW_KEY_LIKE_A_SIBLING = object()   # ... a key with a copy of the first value beside it


# ── planted values ─────────────────────────────────────────────────────────────────────────────────
class _Rendered(Exception):
    """Raised by `_Hostile` when anything renders it."""


class _Hostile:
    """An object whose text forms raise: it stands for any value whose rendering is not safe."""

    def __repr__(self):
        raise _Rendered("__repr__ of a value from outside")

    def __str__(self):
        raise _Rendered("__str__ of a value from outside")

    def __format__(self, spec):
        raise _Rendered("__format__ of a value from outside")


def _deep(n: int) -> list:
    """A list nested `n` levels deep, built by a loop, so that building it never recurses."""
    wert: list = []
    for _ in range(n):
        wert = [wert]
    return wert


#: HOW DEEP IS TOO DEEP DEPENDS ON THE INTERPRETER, so the depth is measured here, not written down.
#: The recursion guard of `repr` and `json.dumps` is the Python recursion limit on 3.10 and 3.11, a
#: fixed C recursion limit on 3.12 and 3.13, and a limit derived from the C stack on 3.14. Measured on
#: 27.09.2026 (smallest refused depth, `repr` / `json.dumps`): 996 / 993 on 3.10.12 and 3.11.15,
#: 9,997 / 9,997 on 3.12.14, 9,998 / 9,998 on 3.13.15, 40,121 / 74,509 on 3.14.7. The fixed 3000 of
#: the first form was refused on 3.10 and 3.11 only, so on the CI interpreter (3.12) the
#: RecursionError half of the class was never exercised, and the meta test below was red there.
#:
#: The depth is 1.5 times the smallest depth `json.dumps` refuses (found to within 1/64 by
#: doubling and halving), a margin for a call site with more of the guard left than this import had
#: (one with less refuses earlier), and never below the 3000 the lens brief names. `repr` is then
#: asked once at that depth, and searched the same way only if it does not refuse there: its cost
#: grows with the square of the depth (`Py_ReprEnter` scans a list of the objects being rendered),
#: measured at 567 ms for a list 38,000 deep on 3.14.7, so a search over it costs seconds per
#: process. The search stops at `_DEPTH_CAP`; past it the meta test is red, not skipped. The meta
#: test asserts both refusals at the planted depth, in the process the sweep runs in.
_DEPTH_FLOOR = 3000
_DEPTH_CAP = 1 << 20


def _refused(render, n: int) -> bool:
    try:
        render(_deep(n))
    except RecursionError:
        return True
    return False


def _smallest_refused_depth(render) -> int | None:
    """A depth at which `render` raises RecursionError, at most 1/64 above the smallest one, or None
    when none up to `_DEPTH_CAP` does."""
    unten, oben = 0, 1
    while not _refused(render, oben):
        if oben >= _DEPTH_CAP:
            return None
        unten, oben = oben, min(2 * oben, _DEPTH_CAP)
    while oben - unten > max(1, oben // 64):
        mitte = (unten + oben) // 2
        unten, oben = (unten, mitte) if _refused(render, mitte) else (mitte, oben)
    return oben


def _with_margin(tiefe: int) -> int:
    return max(_DEPTH_FLOOR, (3 * tiefe + 1) // 2)


def _derive_depth() -> tuple[int, dict]:
    """(the planted depth, what was measured to choose it)."""
    json_tiefe = _smallest_refused_depth(json.dumps)
    gemessen: dict = {"json.dumps refuses at": json_tiefe}
    if json_tiefe is None:
        return _DEPTH_CAP, gemessen
    tiefe = _with_margin(json_tiefe)
    if _refused(repr, tiefe):
        gemessen["repr refuses at"] = f"<= {tiefe}"
        return tiefe, gemessen
    repr_tiefe = _smallest_refused_depth(repr)
    gemessen["repr refuses at"] = repr_tiefe
    return (_DEPTH_CAP if repr_tiefe is None else max(tiefe, _with_margin(repr_tiefe))), gemessen


_DEPTH, _REFUSED_AT = _derive_depth()

#: Every level of one chain `_DEPTH - 1` lists deep, outermost first, built once per process: built
#: per call, the planted list cost 2.8 ms on 3.12.14 and 13 ms on 3.14.7 (measured, build and free)
#: for each of about 7,000 plants a run makes. Every call gets a fresh outer list around the shared
#: chain, and before each hand-out the top `_KETTE_GEPRUEFT` levels and the innermost list are
#: checked and the chain rebuilt if a call changed them. A change deeper than that and above the
#: innermost list is not seen: that is the stated limit of the sharing.
_KETTE: list = []
_KETTE_GEPRUEFT = 4096


def _kette_intakt() -> bool:
    if len(_KETTE) != _DEPTH:
        return False
    for i in range(min(_KETTE_GEPRUEFT, _DEPTH - 1)):
        ebene = _KETTE[i]
        if type(ebene) is not list or len(ebene) != 1 or ebene[0] is not _KETTE[i + 1]:
            return False
    return type(_KETTE[-1]) is list and not _KETTE[-1]


def _planted_deep_list() -> list:
    """A fresh list `_DEPTH` levels deep: a new outer list around the shared chain."""
    if not _kette_intakt():
        ebenen: list = [[]]
        for _ in range(_DEPTH - 1):
            ebenen.append([ebenen[-1]])
        ebenen.reverse()
        _KETTE[:] = ebenen
    return [_KETTE[0]]


_VALUES = {
    "10**5000": lambda: 10**5000,
    "-10**5000": lambda: -10**5000,
    f"a list {_DEPTH} deep": _planted_deep_list,
    "a tuple holding 10**5000": lambda: (10**5000,),
    "a set": lambda: {1, 2},
    "bytes": lambda: b"x",
    "an object whose repr raises": _Hostile,
}
_KEYS = {k: _VALUES[k] for k in ("10**5000", "-10**5000", "a tuple holding 10**5000", "bytes",
                                 "an object whose repr raises")}


# ── the family ─────────────────────────────────────────────────────────────────────────────────────
#: Modules this environment cannot import, because an optional dependency is missing (the
#: `inspect_ai` hook without `inspect_ai`). Their functions are not measured here, and said so.
_UNIMPORTABLE: dict = {}


def _family() -> dict:
    familie = {}
    for m in pkgutil.walk_packages(proofbundle.__path__, "proofbundle."):
        if m.name in _EXCLUDED_MODULES:
            continue
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                mod = importlib.import_module(m.name)
        except ImportError as exc:
            if (exc.name or "proofbundle").split(".")[0] == "proofbundle":
                raise
            _UNIMPORTABLE[m.name] = f"{type(exc).__name__}: {exc}"
            continue
        for name, obj in vars(mod).items():
            if not name.startswith("_") and inspect.isfunction(obj) and obj.__module__ == m.name:
                familie[f"{m.name}.{name}"] = obj
    return familie


_FAMILY = _family()


def _takes_something(fn) -> bool:
    return any(p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)
               for p in inspect.signature(fn).parameters.values())


# ── seeds ──────────────────────────────────────────────────────────────────────────────────────────
_MARKERS = {"$bytes", "$bytearray", "$tuple", "$set", "$frozenset", "$ed25519_private",
            "$ed25519_public", "$object"}


#: The two private keys a seed can hold, written out here. A PRIVATE KEY IS NEVER READ FROM THE
#: CORPUS: this file ships in the sdist, and a shipped test that loads a private key from a file is a
#: signing path `tests/test_sdist_ohne_signierwerkzeug.py` refuses. The corpus names a key "a" or "b"
#: (a seed holds at most two, the two signers of a trust pack), and these constants stand for them.
_FIXED_SEED_A = bytes(range(32))
_FIXED_SEED_B = bytes(range(32, 64))


def _fixed_key(welcher: str):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    if welcher == "b":
        return Ed25519PrivateKey.from_private_bytes(_FIXED_SEED_B)
    return Ed25519PrivateKey.from_private_bytes(_FIXED_SEED_A)


def _decode(o):
    """A fresh object for a seed value: every call gets its own, so a function that changes its
    argument cannot change the next call's."""
    if isinstance(o, list):
        return [_decode(v) for v in o]
    if not isinstance(o, dict):
        return o
    if o and next(iter(o)) in _MARKERS:
        marke, wert = next(iter(o.items()))
        if marke == "$bytes":
            return base64.b64decode(wert)
        if marke == "$bytearray":
            return bytearray(base64.b64decode(wert))
        if marke == "$tuple":
            return tuple(_decode(v) for v in wert)
        if marke == "$set":
            return {_decode(v) for v in wert}
        if marke == "$frozenset":
            return frozenset(_decode(v) for v in wert)
        if marke == "$ed25519_private":
            return _fixed_key(wert)
        if marke == "$ed25519_public":
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            return Ed25519PublicKey.from_public_bytes(bytes.fromhex(wert))
        modul, name = wert.rsplit(".", 1)
        assert modul.startswith("proofbundle"), wert
        return getattr(importlib.import_module(modul), name)(
            **{k: _decode(v) for k, v in o["fields"].items()})
    return {k: _decode(v) for k, v in o.items()}


_RECORDED = json.loads(SEEDS.read_text(encoding="utf-8"))

_TS = "2026-07-01T00:00:00Z"
_SALTS = {"model_salt": b"0" * 16, "dataset_salt": b"1" * 16}


def _fixture(tmp: Path, name: str, root: Path = REPO / "tests" / "fixtures") -> Path:
    """A copy of a test fixture under `tmp`, so that no call can change the original."""
    ziel = tmp / "fixtures" / Path(name).name
    ziel.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(root / name, ziel)
    return ziel


_FRESH = itertools.count()


def _fresh_path(tmp: Path, name: str) -> str:
    """A path no earlier call wrote to: a writer that creates its file is measured on every call."""
    ziel = tmp / "fresh" / f"{next(_FRESH)}-{name}"
    ziel.parent.mkdir(parents=True, exist_ok=True)
    return str(ziel)


def _test_key():
    return _fixed_key("a")


def _signer_file(tmp: Path):
    from proofbundle import emit
    pfad = _fresh_path(tmp, "signer.key")
    emit.save_signer(_test_key(), pfad)
    return [((pfad,), {})]


def _text_file(tmp: Path, name: str, text: str) -> Path:
    ziel = tmp / "files" / name
    ziel.parent.mkdir(parents=True, exist_ok=True)
    ziel.write_text(text, encoding="utf-8")
    return ziel


def _recorded_args(qual: str, i: int = 0) -> tuple:
    seed = _RECORDED[qual][i]
    return tuple(_decode(seed["args"])), _decode(seed["kwargs"])


def _agt_authorized_receipt(tmp: Path):
    (receipt,), _k = _recorded_args("proofbundle.adapters.agt_receipt.payload_hash")
    receipt.update(authorizer_id="authorizer-1", authorization_expires_at="2026-12-31T00:00:00Z",
                   authorization_nonce="n-1")
    return [((receipt,), {})]


def _refusing_verifier(*_a, **_k) -> dict:
    return {"ok": False, "detail": "a verifier registered by the sweep"}


def _mldsa_key(tmp: Path):
    from proofbundle import pqsig
    try:
        return [((pqsig.generate_mldsa("mldsa65"), b"message"), {})]
    except Exception as exc:  # noqa: BLE001 - an optional backend; the case says it did not measure
        pytest.skip(f"no ML-DSA backend in this environment: {type(exc).__name__}")


def _issuer_claim(tmp: Path):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    key = _test_key()
    roh = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return [(({"issuer": "ed25519:" + base64.b64encode(roh).decode("ascii")}, key), {})]


def _disclosure_body(tmp: Path):
    from proofbundle import agent_review as AR
    body = AR.prepare_body_for_disclosure("A pull request body.\n")
    return [((body, f"{AR.DISCLOSURE_BEGIN}\nrendered\n{AR.DISCLOSURE_END}"), {})]


def _lm_eval_jsonl(tmp: Path):
    zeilen = [{"doc_id": i, "filter": "strict-match", "doc_hash": f"d{i}", "prompt_hash": f"p{i}",
               "target_hash": f"t{i}", "filtered_resps": [str(i)], "metrics": ["exact_match"],
               "exact_match": 1.0} for i in (2, 0, 1)]
    return [((_text_file(tmp, "samples.jsonl", "\n".join(json.dumps(z) for z in zeilen)),), {})]


def _emit_claim(tmp: Path):
    (claim, _signer), _k = _recorded_args("proofbundle.evalclaim.emit_eval_receipt")
    return [((claim, "sweep.receipt.json"), {})]


def _claim_of_the_test_key() -> dict:
    """An eval claim whose issuer is the fixed test key "a", for the functions that check the claim's
    issuer against the signer."""
    from proofbundle.evalclaim import build_eval_claim, issuer_fingerprint
    claim, _ = build_eval_claim(suite="arc_easy", suite_version="1", metric="acc", comparator=">=",
                                threshold="0.30", score="0.55", n=100, model_id="m", dataset_id="d",
                                issuer=issuer_fingerprint(_test_key()), timestamp=_TS, **_SALTS)
    return claim


_SCITT = REPO / "tests" / "fixtures" / "scitt_ccf"


def _scitt_keyset(b64: str) -> list:
    """The service key set of a vector. WITHOUT THE [scitt] EXTRA THE SEED IS NOT MEASURED, BY NAME (the second
    counter-reading of pull request 406, F-A): the `[test]` extra carries no cbor2 on purpose, so the run of the
    sdist shows the suite without it, and a seed that raised ScittUnavailable turned six cases red there."""
    from proofbundle import scitt_ccf
    try:
        return scitt_ccf.load_cose_keyset(base64.b64decode(b64))
    except scitt_ccf.ScittUnavailable as exc:
        pytest.skip(f"NOT MEASURED: the scitt-ccf reader needs the [scitt] extra here ({exc})")


def _scitt_control() -> tuple:
    """(vector, rp_trust) of the local-ledger control: the bytes a CCF ledger wrote and the key set of
    the service, as `tests/test_scitt_ccf_profile.py` reads them."""
    v = json.loads((_SCITT / "local_ledger_control.json").read_text(encoding="utf-8"))
    rp = {"scitt_ccf_services": {v["issuer"]: _scitt_keyset(v["service_keyset_b64"])},
          "scitt_statement_keys": [base64.b64decode(v["statement_signer_spki_b64"])]}
    return v, rp


def _scitt_statement(tmp: Path):
    v, rp = _scitt_control()
    return [((base64.b64decode(v["transparent_statement_b64"]),),
             {"canonical_root": bytes.fromhex(v["canonical_root_hex"]), "rp_trust": rp})]


def _scitt_consistency(tmp: Path):
    """The consistency receipt of the local ledger against the older state, whose root the caller has
    verified from its inclusion receipt first, as `tests/test_scitt_ccf_consistency.py` does."""
    from proofbundle import scitt_ccf
    v = json.loads((_SCITT / "local_ledger_consistency.json").read_text(encoding="utf-8"))
    rp = {"scitt_ccf_services": {v["issuer"]: _scitt_keyset(v["service_keyset_b64"])},
          "scitt_statement_keys": [base64.b64decode(v["statement_signer_spki_b64"])]}
    older = scitt_ccf.verify_transparent_statement(
        base64.b64decode(v["states"]["older"]["transparent_statement_b64"]),
        canonical_root=bytes.fromhex(v["canonical_root_hex"]), rp_trust=rp).receipts[0]
    return [((base64.b64decode(v["consistency_receipt_b64"]),),
             {"older_root": older.merkle_root, "older_issuer": older.issuer, "rp_trust": rp})]


def _scitt_match(tmp: Path):
    """A reference and a candidate of draft-gruszka-scitt-statement-identification-03 that MATCH under ToBeSigned
    with SHA-256, written here in bytes rather than read from interop/, which the sdist does not ship: tag 18 over
    [h'a10127', {}, h'payload', 64 zero bytes], and [-16, "ToBeSigned", the SHA-256 of its Sig_structure]."""
    import hashlib
    payload = b"payload"
    candidate = b"\xd2\x84\x43\xa1\x01\x27\xa0\x47" + payload + b"\x58\x40" + bytes(64)
    sig_structure = b"\x84\x6aSignature1\x43\xa1\x01\x27\x40\x47" + payload
    reference = b"\x83\x2f\x6aToBeSigned\x58\x20" + hashlib.sha256(sig_structure).digest()
    public = _fixed_key("a").public_key().public_bytes_raw()
    return [((reference, candidate), {"scheme": "ToBeSigned", "alg": -16, "external_aad": b"",
                                      "public_key": public})]


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _trace_jwk() -> dict:
    """The public JWK of the fixed test key "a", the key the TRACE seeds sign with."""
    return {"kty": "OKP", "crv": "Ed25519", "x": _b64url(_test_key().public_key().public_bytes_raw())}


_TRACE_NOW = 1792000000


def _trace_record_call():
    """A TRACE v0.2 record in the embedded form, signed by the fixed test key "a" over its RFC 8785 form,
    and a call that supplies every expectation, so a seed reaches freshness and each expectation check."""
    import rfc8785
    from proofbundle.adapters.trace_record import TRACE_PROFILE_V0_2
    body = {
        "eat_profile": TRACE_PROFILE_V0_2, "iat": _TRACE_NOW - 60,
        "subject": "spiffe://trust.example.org/agent/payments/prod",
        "model": {"provider": "example-provider", "model_id": "example-model"},
        "runtime": {"platform": "software-only", "measurement": "sha384:" + "c9" * 48, "nonce": "challenge-1"},
        "policy": {"bundle_hash": "sha256:" + "b2" * 32, "enforcement_mode": "enforce"},
        "data_class": "confidential",
        "tool_transcript": {"hash": "sha256:" + "d4" * 32, "call_count": 3},
        "build_provenance": {"slsa_level": 2, "digest": "sha256:" + "e5" * 32},
        "appraisal": {"status": "none", "verifier": "https://verifier.example.org"},
        "cnf": {"jwk": _trace_jwk()},
    }
    signed = dict(body, signature=_b64url(_test_key().sign(rfc8785.dumps(body))))
    return (json.dumps(signed).encode("utf-8"),), dict(
        trusted_keys=[_trace_jwk()], now=_TRACE_NOW, max_age_seconds=86400, max_future_skew_seconds=300,
        expected_nonce="challenge-1", expected_policy_hashes=["sha256:" + "b2" * 32],
        expected_subjects=["spiffe://trust.example.org/agent/payments/prod"],
        expected_transcript_hash="sha256:" + "d4" * 32, accepted_profiles=[TRACE_PROFILE_V0_2])


def _trace_verdict(tmp: Path):
    from proofbundle.adapters.trace_record import verify_trace_record
    a, k = _trace_record_call()
    return [((verify_trace_record(*a, **k),), {})]


def _sigstore_call():
    """The npm provenance of sigstore@3.0.0 as the registry serves it, against the public-good trusted root:
    a call that passes every check of `adapters.sigstore_bundle` (tests/fixtures/sigstore_bundle)."""
    fix = Path(__file__).resolve().parent / "fixtures"
    case = next(c for c in json.loads((fix / "sigstore_bundle" / "public_cases.json").read_text(encoding="utf-8"))["cases"]
                if c["caseId"] == "pub-npm-sigstore-3.0.0-provenance")
    return ((fix / "sigstore_bundle" / case["input"]).read_bytes(),), dict(
        trusted_root=(fix / "checkpoint" / "trusted_root.json").read_bytes(), artifact_digest=case["artifactDigest"],
        profile=case["profile"], identity=case["identity"])


def _sigstore_verdict(tmp: Path):
    from proofbundle.adapters.sigstore_bundle import verify_sigstore_bundle
    a, k = _sigstore_call()
    return [((verify_sigstore_bundle(*a, **k),), {})]


def _ser_call():
    """Vector P1 of tests/fixtures/signed_eval_receipt/draft1_vectors.json, expanded as the conformance test
    expands it: each @NAME@ of the receipt text becomes the base64 of its payload."""
    fix = Path(__file__).resolve().parent / "fixtures" / "signed_eval_receipt" / "draft1_vectors.json"
    doc = json.loads(fix.read_text(encoding="utf-8"))
    v = next(x for x in doc["vectors"] if x["id"] == "P1")
    raw = v["receipt_text"].encode("utf-8")
    for name, p in doc["payloads"].items():
        b = p["text"].encode("utf-8") if "text" in p else base64.b64decode(p["b64"])
        raw = raw.replace(b"@" + name.encode("ascii") + b"@", base64.b64encode(b))
    return (raw, base64.b64decode(v["key_b64"])), {}


def _ser_payload() -> dict:
    """The Payload of vector P1, read back from the receipt `_ser_call` expands."""
    (raw, _key), _ = _ser_call()
    return json.loads(base64.b64decode(json.loads(raw)["payload_b64"]))


def _receipt_cose_needs_cbor2():
    """The receipt <-> COSE_Sign1 translator reads back with cbor2, the [scitt] extra. WITHOUT IT THE SEED IS NOT
    MEASURED, BY NAME, as for the scitt-ccf reader above."""
    import importlib.util
    if importlib.util.find_spec("cbor2") is None:
        pytest.skip("NOT MEASURED: the receipt <-> COSE_Sign1 translator needs the [scitt] extra here")


def _receipt_cose_statement() -> tuple:
    """(statement, receipt, receipt key, issuer) of the translator's forward direction over a receipt the producer
    writes for the Payload of P1 under fixed key a."""
    from proofbundle import receipt_cose, signed_eval_receipt
    _receipt_cose_needs_cbor2()
    signer = _fixed_key("a")
    pub = signer.public_key().public_bytes_raw()
    receipt = signed_eval_receipt.emit_signed_eval_receipt(_ser_payload(), signer)
    issuer = "https://issuer.example"
    return receipt_cose.receipt_to_statement(receipt, pub, signer, issuer=issuer), receipt, pub, issuer


def _receipt_cose_check(tmp: Path):
    statement, receipt, pub, issuer = _receipt_cose_statement()
    return [((statement,), {"receipt": receipt, "receipt_key": pub, "statement_keys": [(issuer, pub)]})]


def _receipt_cose_forward(tmp: Path):
    from proofbundle import signed_eval_receipt
    _receipt_cose_needs_cbor2()
    signer = _fixed_key("a")
    pub = signer.public_key().public_bytes_raw()
    receipt = signed_eval_receipt.emit_signed_eval_receipt(_ser_payload(), signer)
    return [((receipt, pub, signer), {"issuer": "https://issuer.example"})]


def _p384_call(tmp: Path):
    """A P-384 key derived from a fixed scalar, never read from a file, and its signature over a message."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    key = ec.derive_private_key(int.from_bytes(_FIXED_SEED_A, "big"), ec.SECP384R1())
    nums = key.public_key().public_numbers()
    r, s = decode_dss_signature(key.sign(b"message", ec.ECDSA(hashes.SHA384())))
    return [((b"\x04" + nums.x.to_bytes(48, "big") + nums.y.to_bytes(48, "big"),
              r.to_bytes(48, "big") + s.to_bytes(48, "big"), b"message"), {})]


#: Seeds built at run time: a file, a key object or a callable, which the recording cannot hold.
_HAND_SEEDS = {
    "proofbundle._integration.emit_claim_receipt": _emit_claim,
    "proofbundle._integration.emit_enabled": lambda tmp: [((False,), {})],
    "proofbundle._schema_shapes.is_sha256_digest": lambda tmp: [(({"sha256": "0" * 64},), {})],
    "proofbundle.adapters.agt_receipt.canonical_authorization_payload": _agt_authorized_receipt,
    "proofbundle.adapters.inspect_ai.from_inspect_ai_log": lambda tmp: [(
        (_fixture(tmp, "inspect_logs/safety_refusal_demo.eval"), "accuracy"),
        dict(comparator=">=", threshold="0.00", timestamp=_TS, **_SALTS))],
    "proofbundle.adapters.lm_eval.from_lm_eval_results": lambda tmp: [(
        (_fixture(tmp, "lm_eval_arc_easy_real.json"), "arc_easy", "acc"),
        dict(comparator=">=", threshold="0.30", timestamp=_TS, **_SALTS))],
    "proofbundle.adapters.promptfoo.from_promptfoo_results": lambda tmp: [(
        (_fixture(tmp, "promptfoo_results_v3.json"),),
        dict(comparator=">=", threshold="0.50", timestamp=_TS, **_SALTS))],
    "proofbundle.adapters.samples.samples_from_lm_eval_jsonl": _lm_eval_jsonl,
    "proofbundle.adapters.samples.samples_from_promptfoo_results": lambda tmp: [(
        (_fixture(tmp, "promptfoo_results_v3.json"),), {})],
    "proofbundle.agent_review.replace_disclosure_block": _disclosure_body,
    "proofbundle.anchors.register_anchor_type": lambda tmp: [(("sweep-anchor/v1", _refusing_verifier), {})],
    # With a subject since pull request 379, whose one Statement oracle refuses a statement without one;
    # the seed of part 2 had only `_type` and raised there.
    "proofbundle._statement_payload.load_statement_strict": lambda tmp: [(
        (b'{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"x","digest":{"sha256":"'
         + b"a" * 64 + b'"}}]}',), {})],
    "proofbundle.bundle.load_bundle": lambda tmp: [(
        (str(_fixture(tmp, "example_bundle.json", REPO / "examples")),), {})],
    "proofbundle.emit.load_signer": _signer_file,
    "proofbundle.emit.save_signer": lambda tmp: [((_test_key(), _fresh_path(tmp, "signer.key")), {})],
    "proofbundle.evalclaim.load_claim_text": lambda tmp: [(('{"suite": "arc_easy", "n": 3}',), {})],
    "proofbundle.anchors_rootcommit.build_preimage": lambda tmp: [(
        ("example.org/log", "7", "ab" * 32, "0x" + "00" * 20), {})],
    "proofbundle.evalcard.evaluation_card_hash": lambda tmp: [(
        (_text_file(tmp, "card.md", "# An eval card\n"),), {})],
    "proofbundle.prereg.prereg_hash": lambda tmp: [((_text_file(tmp, "protocol.md", "# A protocol\n"),), {})],
    "proofbundle.pqsig.sign_mldsa": _mldsa_key,
    "proofbundle.sdjwt_issue.issuer_matches": _issuer_claim,
    "proofbundle.verifier_block.measure_vector_set": lambda tmp: [((REPO / "conformance",), {})],
    # Public on main 570dd164 and called by the suite only from inside the package, so no call of the
    # suite was recorded for them (2026-10-18); each seed is the smallest call that returns. The
    # recorded calls of `issue_sd_jwt` all refused, since a returning one signs with a key the
    # recording cannot write; its seed signs with the fixed test key.
    "proofbundle._membership.stored_str_items": lambda tmp: [(({"a": 1, 2: "b"},), {})],
    "proofbundle._membership.type_name": lambda tmp: [((5,), {})],
    "proofbundle._plain_value.plain_int": lambda tmp: [((5,), {})],
    "proofbundle._plain_value.plain_json": lambda tmp: [(({"a": [1, "x"]},),
                                                         {"what": "the value", "error": BundleFormatError})],
    "proofbundle._plain_value.plain_list": lambda tmp: [(([1, "x"],), {})],
    # The approval record of Case 1 of Section 3.3 (finding B3), read by decision verify --approval.
    "proofbundle._approval_record.read_approval_record": lambda tmp: [((b'{"approvalId":"a"}',), {})],
    "proofbundle._statement_payload.statement_type_problem": lambda tmp: [(
        ({"_type": "https://in-toto.io/Statement/v1"},), {})],
    # Public since pull request 379, the subject rule of the one Statement oracle and its emitter side.
    "proofbundle._statement_payload.statement_subject_problem": lambda tmp: [(
        ({"subject": [{"name": "x", "digest": {"sha256": "a" * 64}}]},), {})],
    "proofbundle._statement_payload.refuse_an_unwritable_subject": lambda tmp: [(
        ({"subject": [{"name": "x", "digest": {"sha256": "a" * 64}}]}, BundleFormatError), {})],
    # Section 4 (finding B4): the readers of the approval identity, the consumption state and the received copies.
    "proofbundle._approval_record.approval_identity": lambda tmp: [(({"approvalId": "a", "session": "s",
                                                                      "actionDigest": {"sha256": "a" * 64}},), {})],
    "proofbundle._approval_record.read_consumption_state": lambda tmp: [((b'{"current": []}',), {})],
    "proofbundle._approval_record.read_received_copies": lambda tmp: [((b'[{"approvalId": "a"}]',), {})],
    "proofbundle._verdict.require_eval_claim": lambda tmp: [((_claim_of_the_test_key(),), {"wo": "sweep"})],
    "proofbundle._wire_b64.wire_value": lambda tmp: [(("AAAA",), {})],
    # The budget check every producer runs before it signs (deep gate 6.6.0 at c71eeb12, finding Z7B), called by the
    # suite only through its producers; the smallest call that returns.
    "proofbundle._strict_json.enforce_budget_only": lambda tmp: [(('{"a": [1, "x"]}',), {})],
    "proofbundle.sdjwt.issuer_key_fingerprint": lambda tmp: [(
        ("EdDSA", _test_key().public_key().public_bytes_raw()), {})],
    "proofbundle.sdjwt_issue.issue_sd_jwt": lambda tmp: [(
        (_claim_of_the_test_key(), _test_key()), {"root_b64": base64.b64encode(b"\x00" * 32).decode()})],
    # The scitt-ccf/v1 reader of ADR 0009, its strict pre-scan and its second reader (2026-10-24, the
    # r2 stack of pull request 406): no suite call was recorded for them. A reader of bytes from a
    # Transparency Service gets the bytes a local CCF ledger wrote; the pre-scan and the second reader
    # get the smallest call that returns.
    "proofbundle._cbor_prescan.encode_head": lambda tmp: [((0, 5), {})],
    "proofbundle._cbor_prescan.no_tags": lambda tmp: [(((), 1), {})],
    "proofbundle._cbor_prescan.scan": lambda tmp: [((b"\xa1\x01\x82\x02\x03",), {"max_bytes": 64})],
    "proofbundle._scitt_second_reader.disagreement": lambda tmp: [((b"\xa1\x01\x02", {1: 2}), {"max_depth": 4})],
    "proofbundle._scitt_second_reader.same": lambda tmp: [(({1: [2, b"x"]}, {1: (2, b"x")}, type), {})],
    "proofbundle.scitt_ccf.decode_cose_sign1": lambda tmp: [(
        (base64.b64decode(_scitt_control()[0]["transparent_statement_b64"]),), {})],
    "proofbundle.scitt_ccf.load_cose_keyset": lambda tmp: [(
        (base64.b64decode(_scitt_control()[0]["service_keyset_b64"]),), {})],
    "proofbundle.scitt_ccf.recompute_data_hash": lambda tmp: [(
        (base64.b64decode(_scitt_control()[0]["transparent_statement_b64"]),), {})],
    "proofbundle.scitt_ccf.verify_consistency_receipt": _scitt_consistency,
    "proofbundle.scitt_ccf.verify_statement_signature": lambda tmp: [(
        (base64.b64decode(_scitt_control()[0]["transparent_statement_b64"]),),
        {"statement_keys": _scitt_control()[1]["scitt_statement_keys"]})],
    "proofbundle.scitt_ccf.verify_transparent_statement": _scitt_statement,
    "proofbundle.scitt_statement_id.match_statement": _scitt_match,

    # The TRACE v0.2 verifier and its ES384 primitive, public since they were cut from main before this
    # file seeded every family member; a signed record and a P-384 signature need a key at run time.
    "proofbundle.adapters.trace_record.exit_code": _trace_verdict,
    "proofbundle.adapters.trace_record.jwk_thumbprint": lambda tmp: [((_trace_jwk(),), {})],
    "proofbundle.adapters.trace_record.verify_trace_record": lambda tmp: [_trace_record_call()],
    "proofbundle.signature.verify_ecdsa_p384": _p384_call,
    # The Sigstore bundle reader for GitHub Artifact Attestations and npm provenance (2026-10-26).
    "proofbundle.adapters.sigstore_bundle.exit_code": _sigstore_verdict,
    "proofbundle.adapters.sigstore_bundle.verify_sigstore_bundle": lambda tmp: [_sigstore_call()],
    # The verifier of draft-gruszka-signed-evaluation-receipts-04 behind EXPERIMENTAL (2026-11-01):
    # vector P1 of the draft as the conformance test reads it.
    "proofbundle.signed_eval_receipt.verify_signed_eval_receipt": lambda tmp: [_ser_call()],
    # The producer and the dispatch of the same module, and the receipt <-> COSE_Sign1 translator, from the branch
    # of PR 356 (merged tree, not main).
    "proofbundle.signed_eval_receipt.pae": lambda tmp: [(("application/vnd.signed-evidence.eval-receipt+json",
                                                          b"{}"), {})],
    "proofbundle.signed_eval_receipt.payload_bytes": lambda tmp: [((_ser_payload(),), {})],
    "proofbundle.signed_eval_receipt.emit_signed_eval_receipt": lambda tmp: [((_ser_payload(), _fixed_key("a")),
                                                                              {})],
    # sha256-salted-v1 of -04 Section 3.3, with the PURE TEST salt of Appendix A.1.
    "proofbundle.signed_eval_receipt.salted_commitment": lambda tmp: [(("acme/model-x@2026-09",
                                                                        bytes.fromhex("2d1845bc523b3c2635ab90af343f33eb")),
                                                                       {})],
    "proofbundle.receipt_cose.cose_key_thumbprint": lambda tmp: [((_fixed_key("a").public_key().public_bytes_raw(),),
                                                                  {})],
    "proofbundle.receipt_cose.receipt_to_statement": _receipt_cose_forward,
    "proofbundle.receipt_cose.check_statement": _receipt_cose_check,
}

#: Family members with parameters that are not planted into, each with the reason.
_NOT_SEEDED: dict = {
    "proofbundle._receipt_cose_cbor2.read_back_problem": "the second reader of receipt_cose, called only by "
                                                          "receipt_to_statement on bytes it wrote itself; it is "
                                                          "swept through that seed",
}


def _seed_count(qual: str, tmp: Path) -> int:
    return len(_HAND_SEEDS[qual](tmp)) if qual in _HAND_SEEDS else len(_RECORDED[qual])


def _seed(qual: str, tmp: Path, nummer: int) -> tuple:
    """(args, kwargs, must_return) of seed `nummer` of `qual`, built fresh."""
    if qual in _HAND_SEEDS:
        a, k = _HAND_SEEDS[qual](tmp)[nummer]
        return a, k, True
    s = _RECORDED[qual][nummer]
    return tuple(_decode(s["args"])), _decode(s["kwargs"]), s["returns"] is True


_SEEDED = sorted(q for q, fn in _FAMILY.items()
                 if (q in _RECORDED or q in _HAND_SEEDS) and _takes_something(fn))


# ── one sweep ──────────────────────────────────────────────────────────────────────────────────────
class _Timeout(BaseException):
    """The per-call time limit ran out (a BaseException, so no `except Exception` swallows it)."""


def _alarm(_signum, _frame):
    raise _Timeout()


@dataclasses.dataclass
class _Report:
    qual: str
    calls: int = 0
    escapes: list = dataclasses.field(default_factory=list)
    sibling: set = dataclasses.field(default_factory=set)
    gaps: set = dataclasses.field(default_factory=set)
    baseline: list = dataclasses.field(default_factory=list)
    absent: int = 0      # calls that raised because an optional dependency is not installed here


#: Frames Python 3.12 inlines into the function around them (PEP 709). They are skipped, so that a
#: site reads the same on every interpreter the CI matrix runs.
_INLINED = frozenset({"<listcomp>", "<dictcomp>", "<setcomp>"})


def _site(exc: BaseException) -> str:
    """`file.py:function` of the innermost frame in the package, the site a raise is pinned by."""
    wo = "<outside the package>"
    for rahmen in traceback.extract_tb(exc.__traceback__):
        try:
            rel = Path(rahmen.filename).resolve().relative_to(PKG)
        except ValueError:
            continue
        if rahmen.name not in _INLINED:
            wo = f"{rel.as_posix()}:{rahmen.name}"
    return wo


def _message(exc: BaseException) -> str | None:
    try:
        return str(exc)
    except Exception:  # noqa: BLE001 - a message that does not render is the finding
        return None


def _class_escape(exc: BaseException) -> bool:
    if isinstance(exc, (_Rendered, RecursionError)):
        return True
    text = _message(exc) or ""
    return ((isinstance(exc, ValueError) and "integer string conversion" in text)
            or (isinstance(exc, TypeError) and "is not JSON serializable" in text))


def _typed(qual: str, exc: BaseException) -> bool:
    if type(exc).__module__.split(".")[0] == "proofbundle":
        return True
    erlaubt = _DOCUMENTED_BUILTIN.get(qual, ()) + _DOCUMENTED_BUILTIN.get(qual.rsplit(".", 1)[0], ())
    return isinstance(exc, erlaubt)


def _internal_error(antwort) -> bool:
    try:
        if isinstance(antwort, dict):
            codes = antwort.get("reason_codes")
            return (antwort.get("reason_code") == "internal_error"
                    or (isinstance(codes, (list, tuple)) and "internal_error" in codes))
        return getattr(antwort, "reason_code", None) == "internal_error"
    except Exception:  # noqa: BLE001 - an answer that cannot be asked is judged elsewhere
        return False


def _call(fn, bound: inspect.BoundArguments, limit: float):
    """(answer, exception) of one call, under a time limit where the platform has one."""
    uhr = hasattr(signal, "setitimer")
    if uhr:
        vorher = signal.signal(signal.SIGALRM, _alarm)
        signal.setitimer(signal.ITIMER_REAL, limit)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return fn(*bound.args, **bound.kwargs), None
    except (Exception, SystemExit, _Timeout) as exc:  # noqa: BLE001 - every raise is judged
        return None, exc
    finally:
        if uhr:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, vorher)


def _nodes(o, pfad=(), tiefe=0):
    yield pfad
    if tiefe > 12:
        return
    if isinstance(o, dict):
        for k, v in list(o.items()):
            yield from _nodes(v, pfad + (k,), tiefe + 1)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from _nodes(v, pfad + (i,), tiefe + 1)


def _at(o, pfad):
    for schritt in pfad:
        o = o[schritt]
    return o


def _spaced(liste: list, n: int) -> list:
    if len(liste) <= n:
        return liste
    schritt = len(liste) / n
    return [liste[int(i * schritt)] for i in range(n)]


def _label(pfad: tuple) -> str:
    def schritt(s) -> str:
        if s is _NEW_KEY:
            return "<a new key>"
        if s is _NEW_KEY_LIKE_A_SIBLING:
            return "<a new key, a sibling's value>"
        return repr(s) if isinstance(s, (str, int)) and len(str(s)) < 40 else "..."
    return "".join(f"[{schritt(s)}]" for s in pfad)


def _judge(rep: _Report, qual: str, wo: str, antwort, exc) -> None:
    if exc is None:
        if _internal_error(antwort):
            rep.escapes.append((wo, "internal_error answer", ""))
        return
    if isinstance(exc, _Timeout):
        rep.gaps.add(("<time limit>", "timeout"))
        return
    if _absent_dependency(exc):
        # AN OPTIONAL DEPENDENCY THAT IS NOT INSTALLED is no raw raise of the function: the call never
        # reached its code. Measured on 2026-10-18 in the environment of the CI test matrix (`.[dev]`,
        # no `anchors` extra): `create_rfc3161_anchor` raised ModuleNotFoundError for `rfc3161_client`
        # on every call. Counted, and the case skips when no call reached the code at all.
        rep.absent += 1
        return
    if _class_escape(exc):
        site = _site(exc)
        if site.split(":")[0] in _SIBLING_BRANCH_FILES:
            rep.sibling.add((site, type(exc).__name__))
        else:
            rep.escapes.append((wo, type(exc).__name__, site))
        return
    if _typed(qual, exc):
        if _message(exc) is None:
            rep.escapes.append((wo, f"{type(exc).__name__} whose message does not render", _site(exc)))
        return
    rep.gaps.add((_site(exc), type(exc).__name__))


def _kopie(wert):
    """A copy of a seed value for one call, or the value itself where this interpreter cannot copy it.

    A KEY OBJECT IS SHARED, NOT COPIED, WHERE IT CANNOT BE COPIED (fifth delta reading of deep gate E for 7.0.0, the
    ceremony of its fixes). `cryptography` before 47 cannot deep-copy an Ed25519 private key ("cannot pickle"), so on
    the house interpreter, with `cryptography` 46.0.5, the plant of a new key beside a signer raised TypeError in this
    file and three cases were red there (sign_trust_pack, renew_hashtree, renew_timestamp) while they passed with
    `cryptography` 49. A key object is immutable, so a call that gets the sibling's own key changes nothing another
    call sees. Any other value that cannot be copied still raises here."""
    try:
        return copy.deepcopy(wert)
    except TypeError:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        if isinstance(wert, Ed25519PrivateKey):
            return wert
        raise


def _sweep(qual: str, tmp: Path, values: dict | None = None, keys: dict | None = None) -> _Report:
    values = _VALUES if values is None else values
    keys = _KEYS if keys is None else keys
    fn = _FAMILY[qual]
    sig = inspect.signature(fn)
    limit = _SHORT_TIME_LIMIT.get(qual, (_TIME_LIMIT, ""))[0]
    rep = _Report(qual)
    params = [p for p in sig.parameters.values() if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]
    for nummer in range(_seed_count(qual, tmp)):
        args, kwargs, must_return = _seed(qual, tmp, nummer)
        antwort, exc = _call(fn, sig.bind(*args, **kwargs), _TIME_LIMIT)
        rep.baseline.append((must_return, exc))

        def frisch(p=None):
            a, k, _m = _seed(qual, tmp, nummer)
            argumente = dict(sig.bind(*a, **k).arguments)
            if p is not None and p.name not in argumente and p.default is not p.empty:
                argumente[p.name] = _kopie(p.default)   # never the function's own default
            return argumente

        for p in params:
            probe = frisch(p).get(p.name)
            ziele: list = [((), label) for label in values]
            if isinstance(probe, (dict, list)):
                knoten = _spaced([k for k in _nodes(probe) if k], _MAX_NODES)
                ziele += [(k, label) for k in knoten for label in values]
                dicts = _spaced([k for k in _nodes(probe) if isinstance(_at(probe, k), dict)], _MAX_DICTS)
                ziele += [(k + (_NEW_KEY,), label) for k in dicts for label in keys]
                ziele += [(k + (_NEW_KEY_LIKE_A_SIBLING,), label) for k in dicts if _at(probe, k)
                          for label in keys]
            for pfad, label in ziele:
                argumente = frisch(p)
                if not pfad:
                    argumente[p.name] = values[label]()
                elif pfad[-1] is _NEW_KEY:
                    _at(argumente[p.name], pfad[:-1])[keys[label]()] = 1
                elif pfad[-1] is _NEW_KEY_LIKE_A_SIBLING:
                    ziel = _at(argumente[p.name], pfad[:-1])
                    ziel[keys[label]()] = _kopie(next(iter(ziel.values())))
                else:
                    _at(argumente[p.name], pfad[:-1])[pfad[-1]] = values[label]()
                gebunden = inspect.BoundArguments(sig, {n: argumente[n] for n in sig.parameters
                                                        if n in argumente})
                rep.calls += 1
                antwort, exc = _call(fn, gebunden, limit)
                _judge(rep, qual, f"seed {nummer}, {p.name}{_label(pfad)}={label}", antwort, exc)
    return rep


def _absent_dependency(exc: BaseException | None) -> bool:
    while exc is not None:
        if isinstance(exc, ImportError):
            return True
        exc = exc.__cause__ or exc.__context__
    return False


@pytest.fixture
def _quiet_world(tmp_path, monkeypatch):
    """No network, no chia binary, no writes outside `tmp_path`, and an anchor registry of its own."""
    from proofbundle import anchors, anchors_chia_add

    def _no_network(*_a, **_k):
        raise OSError("network disabled for the public surface sweep")

    monkeypatch.setattr(socket.socket, "connect", _no_network)
    monkeypatch.setattr(socket, "create_connection", _no_network)
    monkeypatch.setattr(socket, "getaddrinfo", _no_network)
    monkeypatch.setattr(anchors_chia_add, "_CHIA_BIN", str(tmp_path / "no-chia-binary"))
    monkeypatch.setattr(anchors, "_VERIFIERS", dict(anchors._VERIFIERS))
    for name in ("PROOFBUNDLE_EMIT", "PROOFBUNDLE_KEY", "PROOFBUNDLE_ANCHOR_LOCK_PATH"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PROOFBUNDLE_OUT", str(tmp_path / "out"))
    monkeypatch.chdir(tmp_path)
    return tmp_path


# ── the pins ───────────────────────────────────────────────────────────────────────────────────────
# Keyed by the function without the `proofbundle.` prefix; each entry is "<innermost package function>
# <exception>". Measured again on main 570dd164 with the commits carried before this one and this
# change, 2026-10-18 (CPython 3.10; the same pins hold under 3.11 to 3.14): written from that run,
# not by hand.

#: Class escapes whose innermost package frame is in one of the five files `_SIBLING_BRANCH_FILES`
#: names. Open on main, and an upper bound here, never exact, so that the change which closes one
#: turns nothing red.
_SIBLING_BRANCH: dict = {
    "_verdict.require_bool_verdict": {
        "_verdict.py:require_bool_verdict RecursionError", "_verdict.py:require_bool_verdict ValueError",
        "_verdict.py:require_bool_verdict _Rendered",
    },
    "evalclaim.build_eval_claim": {
        "evalclaim.py:build_eval_claim RecursionError", "evalclaim.py:build_eval_claim ValueError",
    },
    "evalclaim.check_freshness": {"evalclaim.py:check_freshness ValueError"},
    "intoto.export_eval_result_v02_dsse": {"intoto.py:to_eval_result_v02_predicate RecursionError"},
    "intoto.to_eval_result_v02_predicate": {"intoto.py:to_eval_result_v02_predicate RecursionError"},
    "intoto.to_eval_result_v02_statement": {"intoto.py:to_eval_result_v02_predicate RecursionError"},
    "sdjwt_issue.issue_sd_jwt": {"sdjwt_issue.py:_make_disclosure ValueError"},
    "sdjwt_issue.present_with_key_binding": {
        "sdjwt_issue.py:present_with_key_binding RecursionError",
        "sdjwt_issue.py:present_with_key_binding TypeError",
        "sdjwt_issue.py:present_with_key_binding ValueError",
    },
}

#: Raw raises OUTSIDE this class: a value of the wrong type used in a computation (a method it does
#: not have, a comparison or an arithmetic operation it does not support, `open()` or `len()` of an
#: int, `bytes + int`, a JSONDecodeError on bytes where text belongs), a third-party exception that
#: crossed unmapped (rfc8785's CanonicalizationError, urllib's URLError), and the one timeout
#: (`_SHORT_TIME_LIMIT`). Each is the next class to close, not this one. The pin is an upper bound, so a
#: new raw raise turns the case red, and exact wherever every seed of the function returned at
#: baseline, so a gap that closes must leave the list; a site in a sibling-branch file is upper bound
#: only.
_WRONG_TYPE_GAPS: dict = {
    "_inflate.inflate_whole_stream": {
        "_inflate.py:inflate_whole_stream OverflowError", "_inflate.py:inflate_whole_stream TypeError",
        "_inflate.py:inflate_whole_stream ValueError",
    },
    "_plain_value.plain_json": {"_plain_value.py:_depth_and_nodes AttributeError"},
    "_strict_cbor.load_item_strict": {
        "_strict_cbor.py:_count TypeError", "_strict_cbor.py:item TypeError",
        "_strict_cbor.py:load_item_strict TypeError",
    },
    "_strict_cbor.loads_strict_cbor": {
        "_strict_cbor.py:_count TypeError", "_strict_cbor.py:item TypeError",
        "_strict_cbor.py:load_item_strict TypeError",
    },
    "_strict_json.enforce_structural_budget": {"_strict_json.py:enforce_structural_budget AttributeError"},
    # Measured with its seed on 13.11.2026 (14 calls, no class escape): a budget without the budget's attributes and
    # data that is neither text nor bytes, the two kinds its siblings above are pinned for.
    "_strict_json.enforce_budget_only": {
        "_strict_json.py:enforce_budget_only AttributeError", "_strict_json.py:enforce_budget_only TypeError",
    },
    "_strict_json.loads_reject_duplicate_keys": {
        "_strict_json.py:loads_reject_duplicate_keys JSONDecodeError",
        "_strict_json.py:loads_reject_duplicate_keys TypeError",
    },
    "_strict_json.loads_strict": {
        "_strict_json.py:loads_strict AttributeError", "_strict_json.py:loads_strict JSONDecodeError",
        "_strict_json.py:loads_strict TypeError",
    },
    "adapters._provenance.add_provenance": {"adapters/_provenance.py:add_provenance TypeError"},
    "adapters._provenance.bind_reported_version": {
        "adapters/_provenance.py:bind_reported_version AttributeError",
        "adapters/_provenance.py:bind_reported_version TypeError",
    },
    "adapters.agt_receipt.exit_code": {"adapters/agt_receipt.py:exit_code AttributeError"},
    "adapters.trace_record.exit_code": {"adapters/trace_record.py:exit_code AttributeError"},
    "adapters.sigstore_bundle.exit_code": {"adapters/sigstore_bundle.py:exit_code AttributeError"},
    "adapters.eee.from_eee_dataset": {
        "adapters/eee.py:_extract_score TypeError", "adapters/eee.py:_load TypeError",
        "adapters/eee.py:_pick_metric AttributeError", "adapters/eee.py:from_eee_dataset AttributeError",
    },
    "adapters.inspect_ai.from_inspect_ai_log": {"adapters/inspect_ai.py:from_inspect_ai_log TypeError"},
    "adapters.lm_eval.from_lm_eval_results": {
        "adapters/lm_eval.py:_find_metric TypeError", "adapters/lm_eval.py:from_lm_eval_results TypeError",
        "adapters/lm_eval.py:from_lm_eval_results ValueError",
    },
    "adapters.promptfoo.from_promptfoo_results": {"adapters/promptfoo.py:from_promptfoo_results TypeError"},
    "adapters.samples.samples_from_lm_eval_jsonl": {
        "adapters/samples.py:samples_from_lm_eval_jsonl TypeError",
    },
    "adapters.samples.samples_from_promptfoo_results": {
        "adapters/samples.py:samples_from_promptfoo_results TypeError",
    },
    "agent_review.apply_time_evidence": {
        "agent_review.py:apply_time_evidence TypeError", "agent_review.py:apply_time_evidence ValueError",
    },
    "agent_review.emit_agent_review": {"dsse.py:sign_envelope AttributeError"},
    "agent_review.evaluate_time_policy": {"agent_review.py:evaluate_time_policy AttributeError"},
    "agent_review.findings_root": {"agent_review.py:findings_root TypeError"},
    "agent_review.resolve_receipt_chain": {"canonical.py:_folge_von TypeError"},
    "agent_review.validate_agent_review_predicate": {
        "agent_review.py:_validate_coverage TypeError", "agent_review.py:_validate_declaration TypeError",
    },
    "agent_review.validate_agent_review_v02_predicate": {
        "agent_review.py:validate_agent_review_predicate TypeError",
    },
    "anchors_chia.clvm_atom_hash": {"anchors_chia.py:_h TypeError"},
    "anchors_chia.leaf_node_hash": {"anchors_chia.py:_h TypeError"},
    "anchors_chia.merkle_root_from_layers": {
        "anchors_chia.py:_h TypeError", "anchors_chia.py:_hexatom ValueError",
        "anchors_chia.py:merkle_root_from_layers ValueError",
    },
    "anchors_chia_add.anchor_add": {"anchors_chia_add.py:anchor_add ValueError"},
    "anchors_chia_add.export_anchor": {"anchors_chia_add.py:export_anchor ValueError"},
    "anchors_ots.calendar_operators": {"anchors_ots.py:calendar_operators TypeError"},
    "anchors_rfc3161.create_rfc3161_anchor": {
        "anchors_rfc3161.py:create_rfc3161_anchor URLError",
        "anchors_rfc3161.py:create_rfc3161_anchor ValueError",
    },
    "anchors_rootcommit.expected_key_id": {"anchors_rootcommit.py:expected_key_id TypeError"},
    "budget.int_magnitude_ok": {"budget.py:int_magnitude_ok AttributeError"},
    "canonical.canonicalize_statement": {"canonical.py:_plain_for_jcs CanonicalizationError"},
    "canonical.statement_content_root": {"canonical.py:_plain_for_jcs CanonicalizationError"},
    "cap1.load_cap1_document": {
        "_strict_json.py:loads_strict JSONDecodeError", "cap1.py:load_cap1_document ValueError",
    },
    "checkpoint.cosign_checkpoint": {"checkpoint.py:cosign_checkpoint AttributeError"},
    "checkpoint.sign_checkpoint": {"checkpoint.py:sign_checkpoint AttributeError"},
    "decision.emit_decision_receipt": {"dsse.py:sign_envelope AttributeError"},
    "decision.resolve_evidence_ref": {"decision.py:resolve_evidence_ref TypeError"},
    "dsse.openssh_sha256_keyid": {"dsse.py:openssh_sha256_keyid ValueError"},
    "dsse.sign_envelope": {"dsse.py:sign_envelope AttributeError"},
    "emit.emit_bundle": {
        "canonical.py:_folge_von TypeError", "emit.py:emit_bundle AttributeError",
        "merkle.py:_leaf_hash TypeError",
    },
    "emit.load_signer": {"emit.py:load_signer FileNotFoundError"},
    "emit.save_signer": {"emit.py:save_signer AttributeError"},
    "evalcard.evaluation_card_hash": {"evalcard.py:evaluation_card_hash FileNotFoundError"},
    "evalclaim.build_eval_claim": {"evalclaim.py:build_eval_claim TypeError"},
    "evalclaim.claim_warnings": {"evalclaim.py:claim_warnings AttributeError"},
    "evalclaim.emit_eval_receipt": {
        "canonical.py:_folge_von TypeError", "evalclaim.py:issuer_fingerprint AttributeError",
        "merkle.py:_leaf_hash TypeError",
    },
    "evalclaim.eval_evidence_class": {"evalclaim.py:eval_evidence_class AttributeError"},
    "evalclaim.issuer_fingerprint": {"evalclaim.py:issuer_fingerprint AttributeError"},
    "evalclaim.load_claim_text": {"_strict_json.py:loads_strict JSONDecodeError"},
    "evidence_pack.build_evidence_pack": {
        "evidence_pack.py:build_evidence_pack TypeError", "evidence_pack.py:build_evidence_pack ValueError",
    },
    "experimental.enclave.issue_enclave_attestation": {
        "experimental/enclave.py:issue_enclave_attestation AttributeError",
    },
    "hashalg.compute_digest": {"hashalg.py:compute_digest TypeError"},
    "hashalg.compute_dual_hash": {"hashalg.py:compute_dual_hash TypeError"},
    "hf_evals.eval_results_yaml": {"hf_evals.py:eval_results_yaml TypeError"},
    "intoto.export_eval_result_dsse": {"dsse.py:sign_envelope AttributeError"},
    "intoto.export_eval_result_v02_dsse": {"dsse.py:sign_envelope AttributeError"},
    "intoto.export_intoto_dsse": {"dsse.py:sign_envelope AttributeError"},
    "intoto.export_svr_dsse": {"dsse.py:sign_envelope AttributeError"},
    "merkle.consistency_proof": {
        "merkle.py:_leaf_hash TypeError", "merkle.py:_subproof TypeError",
        "merkle.py:consistency_proof TypeError", "merkle.py:consistency_proof ValueError",
    },
    "merkle.inclusion_proof": {
        "merkle.py:_inclusion TypeError", "merkle.py:_leaf_hash TypeError",
        "merkle.py:inclusion_proof TypeError", "merkle.py:inclusion_proof ValueError",
    },
    "merkle.leaf_hash": {"merkle.py:_leaf_hash TypeError"},
    "merkle.merkle_tree_hash": {
        "merkle.py:_leaf_hash TypeError", "merkle.py:_merkle_tree_hash TypeError",
    },
    "merkle.root_from_inclusion": {
        "merkle.py:_node_hash TypeError", "merkle.py:root_from_inclusion TypeError",
        "merkle.py:root_from_inclusion ValueError",
    },
    "outcome.detect_outcome_sequence_gaps": {
        "<time limit> timeout", "outcome.py:detect_outcome_sequence_gaps TypeError",
    },
    "outcome.emit_outcome_receipt": {"dsse.py:sign_envelope AttributeError"},
    "outcome.resolve_receiver_ref": {"outcome.py:resolve_receiver_ref TypeError"},
    "persample.build_sample_tree": {"persample.py:build_sample_tree TypeError"},
    "persample.catch_probability": {
        "persample.py:catch_probability OverflowError", "persample.py:catch_probability TypeError",
    },
    "persample.sample_opening": {"persample.py:sample_opening TypeError"},
    "policy.explain_policy": {"policy.py:explain_policy AttributeError"},
    "policy.policy_expired": {"policy.py:policy_expired AttributeError"},
    "policy.policy_not_yet_valid": {"policy.py:policy_not_yet_valid AttributeError"},
    "policy.policy_warnings": {"policy.py:_attributes_to_nobody AttributeError"},
    "policy_profiles.profile_path": {
        "policy_profiles.py:_strip_prefix AttributeError", "policy_profiles.py:_strip_prefix TypeError",
    },
    "policy_profiles.resolve_policy_source": {
        "policy_profiles.py:_strip_prefix TypeError",
        "policy_profiles.py:resolve_policy_source OverflowError",
        "policy_profiles.py:resolve_policy_source TypeError",
    },
    "pqsig.sign_mldsa": {
        "pqsig.py:sign_mldsa AttributeError", "pqsig.py:sign_mldsa TypeError",
    },
    "prereg.prereg_hash": {"prereg.py:prereg_hash FileNotFoundError"},
    "relation.verify_relationship_edges": {"relation.py:_dfs TypeError"},
    "relation_statement.emit_relation_statement": {"dsse.py:sign_envelope AttributeError"},
    "renewal.anchor_proof_digest": {"renewal.py:anchor_proof_digest AttributeError"},
    "renewal.build_initial_sequence": {"renewal.py:_digests_once TypeError"},
    "renewal.last_ats": {"renewal.py:_newest TypeError"},
    "renewal.renew_hashtree": {
        "renewal.py:_cover_prior_and_data AttributeError", "renewal.py:_digests_once TypeError",
        "renewal.py:_require_prior_anchor AttributeError", "renewal.py:_sign_ats_content AttributeError",
    },
    "renewal.renew_timestamp": {
        "renewal.py:_require_prior_anchor AttributeError", "renewal.py:_sign_ats_content AttributeError",
    },
    "run_ledger.emit_run_ledger": {"dsse.py:sign_envelope AttributeError"},
    "run_ledger.link_runs": {"run_ledger.py:link_runs TypeError"},
    "sdjwt_issue.issue_sd_jwt": {
        "canonical.py:_plain_for_jcs ValueError", "sdjwt_issue.py:issue_sd_jwt AttributeError",
        "sdjwt_issue.py:issue_sd_jwt ValueError",
    },
    "sdjwt_issue.issuer_matches": {"sdjwt_issue.py:issuer_matches AttributeError"},
    "sdjwt_issue.present_with_key_binding": {
        "sdjwt_issue.py:present_with_key_binding AttributeError",
        "sdjwt_issue.py:present_with_key_binding ValueError",
    },
    "statuslist.issue_status_list_token": {"statuslist.py:issue_status_list_token AttributeError"},
    "subject_binding.nested_closure_violations": {
        "subject_binding.py:nested_closure_violations AttributeError",
        "subject_binding.py:nested_closure_violations TypeError",
    },
    "subject_binding.nested_type_violations": {
        "subject_binding.py:_has_type ValueError",
        "subject_binding.py:nested_type_violations AttributeError",
        "subject_binding.py:nested_type_violations TypeError",
    },
    # `tlogproof.tlog_proof_for_bundle` stood here with a raw TypeError. Closed in the fifth delta reading of deep gate E
    # for 7.0.0 (finding C700ED5-L1-01): the builder reads `leaf_index` and `inclusion_proof_b64` by the rules
    # `verify_bundle` reads them with, and every refusal is a `ProofBundleError`.
    "trust_pack.sign_trust_pack": {"trust_pack.py:sign_trust_pack AttributeError"},
    "verification_summary.emit_verification_summary": {"dsse.py:sign_envelope AttributeError"},
    "verifier_block.measure_build": {"verifier_block.py:measure_build TypeError"},
    "verifier_block.measure_vector_set": {"verifier_block.py:measure_vector_set TypeError"},
    "verifier_block.measure_verifier_block": {
        "verifier_block.py:measure_build TypeError", "verifier_block.py:measure_vector_set TypeError",
    },
    "verifier_block.sign_test_result_statement": {"dsse.py:sign_envelope AttributeError"},
}


# ── the tests ──────────────────────────────────────────────────────────────────────────────────────
def _assert_clean(rep: _Report) -> None:
    assert rep.calls > 0, f"{rep.qual}: no value was planted, so nothing was measured"
    if rep.absent == rep.calls and all(_absent_dependency(exc) for _m, exc in rep.baseline if exc is not None):
        pytest.skip(f"{rep.qual}: not measurable here, an optional dependency of it is not installed "
                    f"({rep.absent} of {rep.calls} calls)")
    for must_return, exc in rep.baseline:
        if must_return and exc is not None and not _absent_dependency(exc):
            raise AssertionError(f"{rep.qual}: a seed that returned when it was recorded now raises "
                                 f"{type(exc).__name__} ({_message(exc)!s:.200}); it no longer reaches "
                                 "the code behind the first check")
    assert not rep.escapes, (f"{rep.qual}: {len(rep.escapes)} of {rep.calls} calls escaped raw, "
                             f"first ones: {rep.escapes[:12]}")
    kurz = rep.qual.removeprefix("proofbundle.")
    neu = {f"{s} {e}" for s, e in rep.sibling} - _SIBLING_BRANCH.get(kurz, set())
    assert not neu, f"{rep.qual}: a class escape in a sibling-branch file that is not pinned: {sorted(neu)}"
    gesehen = {f"{s} {e}" for s, e in rep.gaps}
    neu = gesehen - _WRONG_TYPE_GAPS.get(kurz, set())
    assert not neu, (f"{rep.qual}: a raw raise outside the class that is not pinned: {sorted(neu)} "
                     "(a typed refusal is the fix; a pin is the last resort)")
    voll = all(must_return and exc is None for must_return, exc in rep.baseline)
    if voll:
        weg = {g for g in _WRONG_TYPE_GAPS.get(kurz, set())
               if g.split(":")[0] not in _SIBLING_BRANCH_FILES} - gesehen
        assert not weg, f"{rep.qual}: a pinned gap is gone; take it off the list: {sorted(weg)}"


@pytest.mark.parametrize("qual", _SEEDED)
def test_a_planted_value_leaves_the_function_typed(qual, _quiet_world):
    _assert_clean(_sweep(qual, _quiet_world))


def test_every_family_member_is_seeded():
    """The forcing function: every family member with a parameter has a seed or a named reason, and no
    seed or reason names a function that is not in the family."""
    mit_parametern = {q for q, fn in _FAMILY.items() if _takes_something(fn)}
    gedeckt = set(_RECORDED) | set(_HAND_SEEDS) | set(_NOT_SEEDED)
    assert sorted(mit_parametern - gedeckt) == [], "a public function without a seed or a reason"
    fort = {q for q in gedeckt - set(_FAMILY) if q.rsplit(".", 1)[0] not in _UNIMPORTABLE}
    assert sorted(fort) == [], "a seed or a reason for a function that is gone"
    assert not (set(_HAND_SEEDS) & set(_RECORDED)), "a function seeded twice"
    assert all(reason for reason in _NOT_SEEDED.values())


def test_the_family_is_derived_and_holds_every_surface_the_lens_named():
    """A derived family can shrink silently (a renamed module, an import that fails); the surfaces of
    the lens on d6d89763 must be in it, seeded, and the family must stay the size it was measured at."""
    assert len(_FAMILY) >= 300, len(_FAMILY)
    for qual in ("proofbundle.policy.evaluate_policy", "proofbundle.policy.evaluate_decision_policy",
                 "proofbundle.policy.lint_policy", "proofbundle.policy.explain_policy",
                 "proofbundle.relation.evaluate_relations_policy",
                 "proofbundle.agent_review.validate_statement_shape",
                 "proofbundle.agent_review.render_disclosure_line",
                 "proofbundle.agent_review.render_disclosure_block",
                 "proofbundle.trust_pack.verify_trust_pack",
                 "proofbundle.public_transparency.evaluate_public_transparency",
                 "proofbundle.sdjwt_vc.validate_vc_policy",
                 "proofbundle._statement_payload.load_statement_strict",
                 "proofbundle.dsse.sign_envelope", "proofbundle.verifier_block.build_verifier_block"):
        assert qual in _SEEDED, qual


def _raw_render(wert, quote=True, **_k):
    return repr(wert) if quote else str(wert)


def test_the_sweep_catches_a_planted_raw_renderer(monkeypatch, _quiet_world):
    """Plant and catch: with the bounded renderer of `policy` swapped for the raw one it replaced, the
    sweep of `explain_policy` reports class escapes. A sweep that stayed green here would be blind.
    (The case planted into `evaluate_policy` first. On main 570dd164 the sweep of it saw no escape with
    the raw renderer swapped in, measured on 2026-10-18, so the plant moved to `explain_policy`, whose
    messages render through `render_safe`.)"""
    from proofbundle import policy
    monkeypatch.setattr(policy, "render_safe", _raw_render)
    rep = _sweep("proofbundle.policy.explain_policy", _quiet_world)
    assert rep.escapes, "a raw renderer went unseen"
    with pytest.raises(AssertionError):
        _assert_clean(rep)


def test_the_sweep_catches_a_planted_raw_serializer(monkeypatch, _quiet_world):
    """Plant and catch for the serializer half: `json.dumps` of an AGT receipt payload without the
    mapping to AGTReceiptError is reported. Main 570dd164 serializes in `_kanonisch`."""
    from proofbundle.adapters import agt_receipt
    monkeypatch.setattr(agt_receipt, "_kanonisch",
                        lambda daten, was: json.dumps(daten, sort_keys=True).encode())
    rep = _sweep("proofbundle.adapters.agt_receipt.payload_hash", _quiet_world)
    assert any(e[1] in ("TypeError", "ValueError", "RecursionError") for e in rep.escapes), rep.escapes


def test_a_blind_sweep_is_not_a_pass(_quiet_world):
    """With nothing to plant the sweep makes no call, and that is a failure, not a green case."""
    rep = _sweep("proofbundle.policy.evaluate_policy", _quiet_world, values={}, keys={})
    assert rep.calls == 0
    with pytest.raises(AssertionError, match="nothing was measured"):
        _assert_clean(rep)


def test_the_planted_values_do_what_they_stand_for():
    """Each planted value breaks the naive rendering it stands for, so a green sweep means the code
    rendered it bounded, not that the value was harmless."""
    for label in ("10**5000", "-10**5000", "a tuple holding 10**5000"):
        with pytest.raises(ValueError, match="integer string conversion"):
            f"{_VALUES[label]()}"
    assert None not in _REFUSED_AT.values(), (
        f"no depth up to {_DEPTH_CAP} makes repr and json.dumps raise RecursionError here: {_REFUSED_AT}")
    assert _DEPTH_FLOOR <= _DEPTH < _DEPTH_CAP, (_DEPTH, _REFUSED_AT)
    tief = _VALUES[f"a list {_DEPTH} deep"]()
    assert tief is not _VALUES[f"a list {_DEPTH} deep"](), "every plant gets a list of its own"
    for render in (repr, json.dumps):
        with pytest.raises(RecursionError):
            render(tief)
    ebene, n = tief, 0
    while ebene:
        ebene, n = ebene[0], n + 1
    assert n == _DEPTH, (n, _DEPTH)
    _KETTE[_KETTE_GEPRUEFT // 2].append(0)       # a call that changes the shared chain ...
    assert _kette_intakt() is False
    assert _VALUES[f"a list {_DEPTH} deep"]()[0] is _KETTE[0] and _kette_intakt()   # ... gets it rebuilt
    for label in ("a set", "bytes"):
        with pytest.raises(TypeError, match="not JSON serializable"):
            json.dumps(_VALUES[label]())
    with pytest.raises(_Rendered):
        f"{_Hostile()!r}"


def test_a_builtin_documented_by_one_function_does_not_cover_its_module():
    """The counter-reading of 2026-10-22 (F-1): a module-wide entry for `trace_record` let a ValueError planted
    in `verify_trace_record`, whose body never raises, pass as typed. The entry names `jwk_thumbprint` alone."""
    assert _typed("proofbundle.adapters.trace_record.jwk_thumbprint", ValueError("x"))
    assert not _typed("proofbundle.adapters.trace_record.verify_trace_record", ValueError("x"))
    assert _typed("proofbundle.adapters._provenance.add_provenance", ValueError("x"))   # a module entry still holds
