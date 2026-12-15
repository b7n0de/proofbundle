#!/usr/bin/env python3
"""Offline conformance harness for proofbundle.

Reads ``conformance/manifest.json`` (a list of case directories), loads each
``case.json``, dispatches by ``kind``, runs the checks purely offline (no calendar,
no network — any Bitcoin block header a case needs is frozen inside its ``case.json``),
and compares the result to the case's ``expected`` block. Exit 0 iff every case matches
its expectation.

Design: a case declares what it proves AND what it does not. A cross-implementation
decision case that is canonicalization-correct but not schema-conformant is an
*expected* 12-finding result, recorded, not hidden — so a green run never overclaims.

Anchors: verifying a confirmed OpenTimestamps proof needs the ``opentimestamps`` package
(the ``[anchors]`` extra). Without it the anchor sub-check is SKIPPED and reported;
pass ``--require-anchors`` (CI does) to turn a missing optional dependency into a failure
so the anchor line can never be silently skipped in the authoritative run.

Executed scope: every result declares whether the case ran in FULL, ran PARTIALly, or did NOT RUN,
and the summary reports those three counts instead of a pass ratio. A skipped check is never
counted as a passed one — see the EXECUTED SCOPE block below for why that needed a field.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys

from proofbundle import canonicalize_statement, statement_content_root
from proofbundle.decision import validate_decision_predicate

# F1: the ONE common vocabulary + corpus-integrity comparator (siblings of this file).
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cross_format  # noqa: E402
from common_vocabulary import compare, expected_label, label_from_verify  # noqa: E402

try:
    from proofbundle.anchors_ots import verify_opentimestamps
    import opentimestamps  # noqa: F401
    _HAS_OTS = True
except Exception:   # pragma: no cover - exercised in the no-extra CI leg
    _HAS_OTS = False

ROOT = pathlib.Path(__file__).resolve().parent

# --- EXECUTED SCOPE ---------------------------------------------------------------------------
# A run must never count a check that did NOT RUN as one that passed. Until 2026-09-15 the only
# trace of a skip was a word inside the free-text `detail`, and the headline added everything up to
# "N/N cases pass". An external review measured exactly that on a base install: `122/122 cases pass`
# with four SKIPPED lines underneath — one case that never ran, three that ran without their anchor
# sub-check. So the executed scope is a FIELD, not a word in prose, and the headline carries it.
# Deliberately there is no "N/N pass" phrase left to quote: a bare pass ratio is what hid the skips.
FULL = "full"        # every sub-check of this case ran
PARTIAL = "partial"  # the case ran, at least one sub-check did not
NONE = "none"        # the case did not run at all

SKIP_ANCHOR = "anchor-subcheck"
SKIP_WHOLE = "whole-case"
SKIP_FULL_SCHEMA = "full-schema-validator"
_SKIP_REASON = {
    SKIP_ANCHOR: "anchor sub-check skipped (opentimestamps not installed)",
    SKIP_WHOLE: "case not run (needs the [anchors] extra)",
    SKIP_FULL_SCHEMA: "case schema checked by the structural floor only (install the [test] extra "
                      "for the full JSON Schema validator)",
}


def skips_forced_by_environment(case: dict, *, has_ots: bool) -> list[str]:
    """What CANNOT run here, derived from the case itself — independently of what the check reports.

    ZWEI LESER DERSELBEN QUELLE. Der Pruefer meldet, was er uebersprungen hat; diese Funktion leitet
    aus `case.json` und der Umgebung ab, was er ueberspringen MUSSTE.

    EHRLICHE REICHWEITE: dieser zweite Leser kennt NUR die opentimestamps-Klasse. Er faengt einen
    Pruefer, der einen erzwungenen Anker-Skip verschweigt; er faengt NICHT das Verschweigen einer
    anderen fehlenden optionalen Abhaengigkeit, denn er weiss von ihr nichts. Was fuer ALLE
    Abhaengigkeiten greift, ist der Widerspruchs-Boden in `run()`: ein nicht leeres `skipped` mit
    `scope=FULL` faellt, ohne dass irgendjemand die Bibliothek kennen muss.
    """
    if has_ots:
        return []
    forced: list[str] = []
    if case.get("kind") == "native_bundle" and case.get("requiresAnchorsExtra"):
        forced.append(SKIP_WHOLE)
    if case.get("kind") == "decision_crossimpl" and (case.get("expected") or {}).get("anchor"):
        forced.append(SKIP_ANCHOR)
    return forced


def _fail(case_id: str, msg: str) -> dict:
    return {"caseId": case_id, "ok": False, "detail": msg}


def _decision_recorded_at(receipt_path: pathlib.Path) -> str | None:
    """Nachtrag 49b: the receipt's own ``recordedAt`` (else ``decidedAt``) as a historical ``--verification-time``,
    so a decision case is evaluated AS OF an instant inside the receipt's validity window — the lineage/policy
    verdict the case tests is not masked by the fixture's fixed-date ``validity.expiresAt`` expiring against the
    drifting wall clock (CX-02 folds an expired expiresAt into the exit). Deterministic: the instant comes from the
    signed predicate, not the clock. Returns None when the receipt carries no usable timestamp or cannot be read,
    so the case then falls back to the wall clock exactly as before."""
    import base64  # noqa: PLC0415
    from datetime import datetime, timezone  # noqa: PLC0415
    try:
        env = json.loads(receipt_path.read_text(encoding="utf-8"))
        payload = env.get("payload") if isinstance(env, dict) else None
        if not isinstance(payload, str):
            return None
        predicate = json.loads(base64.b64decode(payload)).get("predicate")
        if not isinstance(predicate, dict):
            return None
        stamp = predicate.get("recordedAt") or predicate.get("decidedAt")
        if not isinstance(stamp, str):
            return None
        # Only a parseable PAST instant is usable (the CLI rejects a future --verification-time); otherwise the
        # wall-clock fallback keeps the prior behaviour rather than turning a reader error into a verdict.
        parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed >= datetime.now(timezone.utc):
            return None
        return stamp
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _content_root_hex(statement: dict) -> str:
    r = statement_content_root(statement)
    return r.hex() if isinstance(r, (bytes, bytearray)) else str(r)


def _check_native_bundle(case: dict, case_dir: pathlib.Path, *, require_anchors: bool = False) -> dict:
    """A native proofbundle bundle checked against the CLI verify exit-code contract
    (0 crypto OK · 1 verification failure · 2 malformed · 3 policy unmet). The exit code IS the
    conformance contract, so a case declares the exact code it must produce. Fail-closed floor:
    a native_bundle case MUST declare `exitCode`."""
    from proofbundle.cli import main as _cli_main  # noqa: PLC0415
    cid = case["caseId"]
    exp = case["expected"]
    if "exitCode" not in exp:
        return _fail(cid, "native_bundle case under-declares its expectations (fail-closed): missing exitCode")
    # A case whose intended rejection reason needs the [anchors] extra (e.g. a forged OpenTimestamps anchor
    # that must reach `needs_rp_trust`) MUST NOT false-pass on a base install, where the proof never parses
    # (no_lib) and the same exit 3 arises for an unrelated reason. Gate it like decision_crossimpl.
    if case.get("requiresAnchorsExtra") and not _HAS_OTS:
        if require_anchors:
            return _fail(cid, "case needs the [anchors] extra but opentimestamps is not installed")
        return {"caseId": cid, "ok": True, "scope": NONE, "skipped": [SKIP_WHOLE],
                "detail": "NOT RUN — needs the [anchors] extra (opentimestamps is not installed)"}
    inp = case.get("input", "bundle.json")
    try:
        bundle = (case_dir / inp).resolve()
    except (TypeError, ValueError, OSError) as e:
        # same class as _confined_file (Codex issue55 r2, P1): a name that is no usable path is this case's FAIL
        return _fail(cid, f"input {inp!r} is no usable path ({type(e).__name__})")
    # confine the fixture to the case directory: a case.json is a reviewed fixture, but an absolute or
    # traversal `input` must never let the harness verify a file outside its own case dir.
    if not str(bundle).startswith(str(case_dir.resolve()) + "/"):
        return _fail(cid, f"input {inp!r} escapes the case directory")
    if not bundle.is_file():
        return _fail(cid, f"fixture {pathlib.Path(inp).name} missing")
    import contextlib  # noqa: PLC0415
    import io  # noqa: PLC0415
    # optional extra verify args (e.g. ["--require-anchor"]) — a relying-party gate the case exercises.
    # Confined to a small allowlist so a case cannot make the harness read files or reach the network.
    extra = case.get("verifyArgs") or []
    _ALLOWED = {"--require-anchor", "--anchor-type", "--allow-pending", "--anchor-target",
                "--expected-root", "--expected-tree-size"}
    if not isinstance(extra, list) or any(
            not isinstance(a, str) or (a.startswith("--") and a not in _ALLOWED) for a in extra):
        return _fail(cid, f"verifyArgs must be a list drawn from {sorted(_ALLOWED)} (no file/network flags)")
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = _cli_main(["verify", str(bundle), *extra])
    if rc != exp["exitCode"]:
        return _fail(cid, f"verify exit {rc} != expected {exp['exitCode']}")
    if "rejected" in exp and bool(exp["rejected"]) != (rc != 0):
        return _fail(cid, f"rejected={exp['rejected']} but exit {rc}")
    verdict = {0: "verified", 1: "verification failed", 2: "malformed/rejected", 3: "policy unmet"}.get(rc, str(rc))
    return {"caseId": cid, "ok": True, "scope": FULL, "detail": f"verify exit {rc} ({verdict}) as expected"}


def _check_decision_crossimpl(case: dict, case_dir: pathlib.Path, *, require_anchors: bool) -> dict:
    cid = case["caseId"]
    exp = case["expected"]
    notes: list[str] = []
    skipped: list[str] = []

    # Required-expectations floor (fail-closed): every check below is gated on its key being
    # present in `expected`, so a case that DECLARES nothing would assert nothing and pass green.
    # A decision_crossimpl case MUST declare its bindings; an anchored case MUST declare its anchor.
    # This is what makes "a broken/under-declared fixture cannot pass" unconditional, not just true
    # for byte-tampering. Removing/weakening an expectation is caught here, not silently skipped.
    required = ["jcs_byte_identical", "content_roots_match_manifest", "decision_content_root",
                "evidence_content_root", "evidence_ref_binds_content_root",
                "decision_predicate_findings", "schema_conformant"]
    if (case_dir / "decision_receipt.jcs.ots").is_file():
        required.append("anchor")
    missing = [k for k in required if k not in exp]
    if missing:
        return _fail(cid, f"case under-declares its expectations (fail-closed): missing {missing}")

    # These are the DEFINING properties of a decision_crossimpl case, so they run UNCONDITIONALLY
    # (the `expected` values only supply the exact root/count/status to match). An `expected` value of
    # false or a dropped key can never silently disable them — the floor guarantees presence and the
    # checks below always execute, so the "ok" notes never claim a comparison that did not run.
    man = json.loads((case_dir / "MANIFEST.json").read_text())
    for name, stem, mkey, ekey in [
        ("decision", "decision_receipt", "decision_content_root_sha256", "decision_content_root"),
        ("evidence", "evidence_eval_result", "evidence_content_root_sha256", "evidence_content_root"),
    ]:
        statement = json.loads((case_dir / f"{stem}.json").read_text())
        canon = canonicalize_statement(statement)
        canon = canon.encode() if isinstance(canon, str) else canon
        jcs = (case_dir / f"{stem}.jcs").read_bytes()
        if canon != jcs:
            return _fail(cid, f"{name}: .jcs not byte-identical to canonical output")
        root = _content_root_hex(statement)
        if root != man.get(mkey):
            return _fail(cid, f"{name}: content root {root} != MANIFEST {man.get(mkey)}")
        if root != exp[ekey]:
            return _fail(cid, f"{name}: content root {root} != expected {exp[ekey]}")
        notes.append(f"{name} root {root[:12]}… ok")

    # evidenceRef binds the evidence content root (unconditional)
    dec = json.loads((case_dir / "decision_receipt.json").read_text())
    ev_root = _content_root_hex(json.loads((case_dir / "evidence_eval_result.json").read_text()))
    refs = dec.get("predicate", {}).get("evidenceRefs") or []
    bound = any(isinstance(r, dict) and r.get("digest", {}).get("sha256") == ev_root for r in refs)
    if not bound:
        return _fail(cid, "evidenceRefs[*].digest does not bind the evidence content root")

    # schema conformance (expected-fail is a real, recorded expectation; count is compared unconditionally)
    findings = validate_decision_predicate(dec["predicate"])
    if len(findings) != exp["decision_predicate_findings"]:
        return _fail(cid, f"validate_decision_predicate = {len(findings)} findings, "
                          f"expected {exp['decision_predicate_findings']}")
    if exp["schema_conformant"] is True and findings:
        return _fail(cid, f"expected schema-conformant but got {len(findings)} findings")
    if exp["schema_conformant"] is False and not findings:
        return _fail(cid, "expected non-conformant (findings) but predicate validates clean")
    notes.append(f"validator {len(findings)} findings (expected-fail)" if findings else "validator clean")

    # anchor — mandatory (floor) whenever the case ships a .jcs.ots; verified unconditionally so a
    # confirmed case cannot pass by simply not declaring its anchor.
    anchor = exp.get("anchor")
    if (case_dir / "decision_receipt.jcs.ots").is_file() and not anchor:
        return _fail(cid, "case ships a .jcs.ots but declares no anchor expectation (fail-closed)")
    if anchor:
        want = anchor.get("status")
        if not _HAS_OTS:
            if require_anchors:
                return _fail(cid, "anchor check required but opentimestamps ([anchors]) is not installed")
            notes.append(f"anchor {want}: SKIPPED (opentimestamps not installed)")
            skipped.append(SKIP_ANCHOR)
        else:
            jcs = (case_dir / "decision_receipt.jcs").read_bytes()
            root = hashlib.sha256(jcs).digest()
            # WP-A1: the Bitcoin block header is TRUST material and must come from the RELYING PARTY, not
            # the bundle's producer-controlled `frozen` block. A confirmed conformance case declares its
            # header under `rpTrust` (independently sourced — see the case's independent_source block); the
            # producer `frozen` is kept only as evidence. Passing it as rp_trust models a relying party who
            # independently obtained that header. A confirmed expectation with NO rpTrust is a case bug.
            rp_declared = anchor.get("rpTrust") or {}
            rp_trust = {"bitcoin_block_headers": rp_declared.get("bitcoinBlockHeaderMerkleRootsByHeight") or {}}
            frozen = anchor.get("frozen") or {}
            if want == "confirmed" and not rp_trust["bitcoin_block_headers"]:
                return _fail(cid, "case expects a confirmed anchor but declares no rpTrust header (WP-A1: "
                                  "frozen is not trust — a confirmed case must supply a relying-party header)")
            res = verify_opentimestamps((case_dir / "decision_receipt.jcs.ots").read_bytes(),
                                        root, frozen=frozen, rp_trust=rp_trust)
            if res["status"] != want:
                return _fail(cid, f"anchor status {res['status']!r} != expected {want!r} ({res['detail']})")
            if want == "confirmed" and not res.get("ok"):
                return _fail(cid, "anchor expected confirmed but verify did not return ok")
            # WP-A1 security counter-check: the SAME proof WITHOUT the relying-party header must NOT confirm
            if want == "confirmed":
                no_rp = verify_opentimestamps((case_dir / "decision_receipt.jcs.ots").read_bytes(),
                                              root, frozen=frozen)
                if no_rp.get("ok") or no_rp["status"] == "confirmed":
                    return _fail(cid, "anchor confirmed WITHOUT relying-party trust — frozen leaked as trust")
            notes.append(f"anchor {res['status']} (offline, relying-party header)")

    return {"caseId": cid, "ok": True,
            "scope": PARTIAL if skipped else FULL, "skipped": skipped,
            "detail": " · ".join(notes)}


def _confined_file(case_dir: pathlib.Path, name) -> "pathlib.Path | None":
    """A case file by name, confined to the case directory. None when it is missing, escapes the directory, or the
    name is no usable path at all (a NUL character, not a string, a resolution error): the handler then gives a
    per-case FAIL with its own reason instead of raising (Codex issue55 r2, P1)."""
    try:
        f = (case_dir / name).resolve()
        if not str(f).startswith(str(case_dir.resolve()) + "/") or not f.is_file():
            return None
    except (TypeError, ValueError, OSError):
        return None
    return f


def _read_text_or_none(f: pathlib.Path) -> "str | None":
    """The stripped UTF-8 text of a key file, or None when it cannot be read as UTF-8 text."""
    try:
        return f.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return None


def _check_relation(case: dict, case_dir: pathlib.Path, *, verb: str,
                    extra: "list[str] | None" = None) -> dict:
    """relation/v0.1 lineage vectors on the `decision` OR `outcome` verify path (WP-B mirrors the
    gate on both). Runs `<verb> verify` with the case's attached related receipts (optional
    per-target --related-pub for WP-A cross-issuer, optional --policy) and compares exit code +
    reported lineage state via the ONE common-vocabulary comparator. Fail-closed floor: exitCode is
    mandatory; every declared expectation is asserted. All referenced files are confined to the case
    directory (same rule as native_bundle)."""
    import base64  # noqa: PLC0415
    import contextlib  # noqa: PLC0415
    import io  # noqa: PLC0415
    from proofbundle.cli import main as _cli_main  # noqa: PLC0415
    cid = case["caseId"]
    exp = case["expected"]
    if "exitCode" not in exp:
        return _fail(cid, f"{verb}_relation case under-declares its expectations: missing exitCode")

    def _confined(name: str) -> pathlib.Path | None:
        return _confined_file(case_dir, name)

    receipt = _confined(case.get("input", "receipt.json"))
    pub_file = _confined(case.get("pub", "pub.b64"))
    if receipt is None or pub_file is None:
        return _fail(cid, "receipt/pub fixture missing or escapes the case directory")
    pub_b64 = _read_text_or_none(pub_file)
    if pub_b64 is None:
        return _fail(cid, "pub fixture cannot be read as UTF-8 text")
    try:
        base64.b64decode(pub_b64, validate=True)
    except Exception:
        return _fail(cid, "pub.b64 is not valid base64")
    argv = [verb, "verify", str(receipt), "--pub", pub_b64, "--json"]
    # Nachtrag 49b (CX-02/CX-05): evaluate a decision receipt AS OF an instant inside its own validity window
    # (its recordedAt), so the lineage/policy verdict this case tests is not masked by the fixture's fixed-date
    # expiresAt expiring against the drifting wall clock. Only `decision verify` accepts --verification-time.
    if verb == "decision":
        _vt = _decision_recorded_at(receipt)
        if _vt is not None:
            argv += ["--verification-time", _vt]
    related = case.get("related") or []
    for rel_name in related:
        rel = _confined(rel_name)
        if rel is None:
            return _fail(cid, f"related fixture {rel_name!r} missing or escapes the case directory")
        argv += ["--with-related", str(rel)]
    # WP-A: per-target issuer keys (position-paired with `related`) for cross-issuer chains. A raw b64
    # string, NOT a file — never confined (it is key material, not a path).
    related_pubs = case.get("relatedPubs")
    if related_pubs is not None:
        if not isinstance(related_pubs, list) or len(related_pubs) != len(related):
            return _fail(cid, "relatedPubs must be a list parallel to `related`")
        for rp in related_pubs:
            argv += ["--related-pub", str(rp)]
    if case.get("policy"):
        pol = _confined(case["policy"])
        if pol is None:
            return _fail(cid, "policy fixture missing or escapes the case directory")
        argv += ["--policy", str(pol)]
    argv += extra or []
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = _cli_main(argv)
    if rc != exp["exitCode"]:
        return _fail(cid, f"{verb} verify exit {rc} != expected {exp['exitCode']} "
                          f"(stderr: {err.getvalue()[:200]!r})")
    report = None
    try:
        report = json.loads(out.getvalue())
    except ValueError:
        report = None
    # F1/F3: derive the run's common-vocabulary label from the REAL verifier --json output and compare
    # it, in ONE vocabulary, against the case's declared expectation (the same comparator the
    # cross-format and Rust differential layers use — never a hand-entered field_result). This is the
    # structural closure of the F3 "circular comparator" finding: the decoy vector falls with this
    # independently-derived label and would not with a hand-copied one.
    ok_lbl, diffs = compare(expected_label(exp), label_from_verify(rc, report))
    if not ok_lbl:
        return _fail(cid, "; ".join(diffs))
    if "errorContains" in exp:
        blob = json.dumps(report or {}) + err.getvalue()
        if exp["errorContains"] not in blob:
            return _fail(cid, f"expected error marker {exp['errorContains']!r} not found in report/stderr")
    return {"caseId": cid, "ok": True, "scope": FULL, "detail": f"{verb} verify exit {rc}, lineage as declared"}


def _check_decision_relation(case: dict, case_dir: pathlib.Path, *, require_anchors: bool = False) -> dict:
    del require_anchors
    return _check_relation(case, case_dir, verb="decision")


def _check_outcome_relation(case: dict, case_dir: pathlib.Path, *, require_anchors: bool = False) -> dict:
    del require_anchors
    return _check_relation(case, case_dir, verb="outcome")


def _check_relation_statement(case: dict, case_dir: pathlib.Path, *, require_anchors: bool = False) -> dict:
    # 3.5.0 WP-A: the standalone relation-statement/v0.1 verify path. `relation-statement` is a single
    # CLI subcommand token, so the shared _check_relation harness drives it unchanged.
    del require_anchors
    return _check_relation(case, case_dir, verb="relation-statement")


#: outcome_binding: the inputs a relying party brings to `outcome verify`, by case key. Values only; the
#: two file inputs are confined to the case directory and the decision key is read from a file there.
#: Nothing else can reach the CLI, so a case cannot make the harness read other files or the network.
_BINDING_VALUES = {"aud": "--aud", "nonce": "--nonce", "decisionMakerId": "--decision-maker-id",
                   "executorId": "--executor-id", "verificationTime": "--verification-time"}
_BINDING_FILES = {"decision": "--decision", "effect": "--effect"}
_BINDING_KEYS = {"decisionPub": "--decision-pub"}


def _check_outcome_binding(case: dict, case_dir: pathlib.Path, *, require_anchors: bool = False) -> dict:
    """`outcome verify` with the relying party's own inputs (issue 55, joint acceptance vectors): the expected
    audience and nonce, the bound decision receipt under its key and expected maker, the expected executor,
    the effect bytes and the evaluation time. Runs through the same harness as outcome_relation, so the exit
    code, the common label and `errorContains` are judged the same way. Fail-closed floor: `binding` must name
    exactly the eight known keys, each with a non-empty string value, the files must lie in the case directory
    and the key file must hold a 32-byte Ed25519 public key in base64; anything else is a per-case FAIL, never
    an argument the CLI would read some other way. A binding with fewer keys would describe fewer bindings than
    the case claims (Codex issue55 r1, P1). A name that is no usable path (a NUL character) and a key file that is
    not UTF-8 text are per-case FAILs with their own reason too, not exceptions (Codex issue55 r2, P1)."""
    del require_anchors
    import base64  # noqa: PLC0415
    cid = case["caseId"]
    binding = case.get("binding")
    if not isinstance(binding, dict) or not binding:
        return _fail(cid, "outcome_binding case declares no binding object (fail-closed)")
    unknown = sorted(set(binding) - set(_BINDING_VALUES) - set(_BINDING_FILES) - set(_BINDING_KEYS))
    if unknown:
        return _fail(cid, f"unknown binding keys {unknown} (allowed: "
                          f"{sorted({**_BINDING_VALUES, **_BINDING_FILES, **_BINDING_KEYS})})")
    missing = sorted({*_BINDING_VALUES, *_BINDING_FILES, *_BINDING_KEYS} - set(binding))
    if missing:
        return _fail(cid, f"binding lacks keys {missing}; all eight are required (fail-closed)")
    if any(not isinstance(v, str) or not v for v in binding.values()):
        return _fail(cid, "every binding value must be a non-empty string")
    # `--flag=value` keeps a value that starts with "-" (a base64url nonce can) a value; as a separate argument
    # argparse read it as an option and ended the whole run instead of judging this case.
    extra: list[str] = []
    for key, flag in _BINDING_VALUES.items():
        if key in binding:
            extra.append(f"{flag}={binding[key]}")
    for key, flag in {**_BINDING_FILES, **_BINDING_KEYS}.items():
        if key not in binding:
            continue
        f = _confined_file(case_dir, binding[key])
        if f is None:
            return _fail(cid, f"binding {key} {binding[key]!r} missing, no usable path, or escapes the case directory")
        if key in _BINDING_KEYS:
            value = _read_text_or_none(f)
            if value is None:
                return _fail(cid, f"binding {key} cannot be read as UTF-8 text")
            try:
                raw = base64.b64decode(value, validate=True)
            except Exception:
                return _fail(cid, f"binding {key} is not valid base64")
            if len(raw) != 32:
                return _fail(cid, f"binding {key} is not a 32-byte Ed25519 public key (decodes to {len(raw)} bytes)")
            extra.append(f"{flag}={value}")
        else:
            extra.append(f"{flag}={f}")
    return _check_relation(case, case_dir, verb="outcome", extra=extra)


def _check_provenance_version_status(case: dict, case_dir: pathlib.Path, *,
                                     require_anchors: bool = False) -> dict:
    """A provenance block is checked against the reported-version status rule (v5.0.0).

    WHY THIS KIND EXISTS. A harness-reported version field used to be simply ABSENT when the
    harness reported none, so absence carried two meanings at once — "the harness reported
    nothing" and "nobody bound this field". For a verifier that ambiguity is the failure class
    the product exists against. v5.0.0 adds an explicit three-value status beside each such
    field; the corpus is the original authority for that rule, so the rule needs cases here and
    not only unit tests.

    The case declares `expected.issues`: the exact list of problem sentences the verifier must
    produce for that provenance block. An EMPTY list means the block is consistent. Declaring
    the exact list (rather than only a count) is deliberate — a case that merely asserted "some
    problem" would pass on the wrong problem.
    """
    cid = case.get("caseId", str(case_dir))
    exp = case.get("expected") or {}
    if "issues" not in exp:
        return _fail(cid, "provenance_version_status case under-declares its expectations "
                          "(fail-closed): missing `issues`")
    name = case.get("input") or "provenance.json"
    if pathlib.Path(name).is_absolute() or ".." in pathlib.PurePosixPath(name).parts:
        return _fail(cid, f"input {name!r} escapes the case directory")
    try:
        prov = json.loads((case_dir / name).read_text())
    except Exception as e:                                   # noqa: BLE001
        return _fail(cid, f"{name} unreadable ({type(e).__name__}: {e})")
    if not isinstance(prov, dict):
        return _fail(cid, f"{name} must contain a JSON object")
    sys.path.insert(0, str(ROOT.parent / "src"))
    from proofbundle.adapters._provenance import version_status_issues  # noqa: PLC0415
    got = sorted(version_status_issues(prov))
    want = sorted(str(x) for x in exp["issues"])
    if got != want:
        return _fail(cid, f"issues {got!r} != expected {want!r}")
    return {"caseId": cid, "ok": True, "scope": FULL,
            "detail": f"{len(got)} issue(s) as expected"}


def _check_envelope_profile_rule(case: dict, case_dir: pathlib.Path, *,
                                 require_anchors: bool = False) -> dict:
    """One rule of the receipt-envelope profile, checked through OUR OWN emit/verify path (5.1).

    WHY THIS KIND EXISTS. The profile (docs/RECEIPT_ENVELOPE_PROFILE.md) states in R6 that whoever
    claims it ships the executable counter-proofs. A profile whose rules are only prose is a
    statement of intent, and one whose vectors are checked by a purpose-built mock proves something
    about the mock. So each rule R1 to R5 gets one COUNTER-PROOF (the thing that must fail) and one
    POSITIVE CONTROL — without which a verifier that rejected everything would score perfectly.

    The case declares exactly ONE expectation axis. A case that declares none is a FAIL, not a skip:
    an under-declared case is the quiet way a corpus grows cases that cannot fail.
    """
    cid = case.get("caseId", str(case_dir))
    exp = case.get("expected") or {}
    sys.path.insert(0, str(ROOT.parent / "src"))
    from proofbundle.evalclaim import canonicalize, classify_eval_claim  # noqa: PLC0415

    # EXACTLY one axis, checked BEFORE any of them runs. Under-declaration was fail-closed from the
    # start; OVER-declaration was not, and that is the same hole seen from the other side: the
    # if-chain returns on the FIRST axis, so a case naming two had its second silently ignored and
    # went green on the first. Measured 2026-08-30: a case carrying a correct `contentRootHex` and a
    # nonsense `classification` passed. (Raised by the cross-read; confirmed at source before fixing.)
    _ACHSEN = ("contentRootHex", "nonConformantDiffers", "canonicalizeRefuses",
               "classification")
    genannt = [a for a in _ACHSEN if a in exp]
    if len(genannt) != 1:
        return _fail(cid, f"envelope_profile_rule case must declare EXACTLY ONE expectation axis "
                          f"(fail-closed), got {genannt or 'none'} — an under-declared case cannot "
                          f"fail, an over-declared one hides everything after the first")

    def _read(name):
        if pathlib.Path(name).is_absolute() or ".." in pathlib.PurePosixPath(name).parts:
            raise ValueError(f"input {name!r} escapes the case directory")
        return json.loads((case_dir / name).read_text())

    # R1 — one normative canonicalization.
    if "contentRootHex" in exp:
        got = hashlib.sha256(canonicalize(_read(case.get("input") or "object.json"))).hexdigest()
        if got != exp["contentRootHex"]:
            return _fail(cid, f"content root {got} != expected {exp['contentRootHex']}")
        return {"caseId": cid, "ok": True, "scope": FULL, "detail": "canonical content root reproduced"}

    if "nonConformantDiffers" in exp:
        obj = _read(case.get("input") or "object.json")
        konform = hashlib.sha256(canonicalize(obj)).hexdigest()
        legacy = hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=True,
                                           separators=(",", ":")).encode("utf-8")).hexdigest()
        differs = konform != legacy
        if differs is not bool(exp["nonConformantDiffers"]):
            return _fail(cid, f"divergence {differs} != expected {exp['nonConformantDiffers']} "
                              f"(conformant {konform[:16]}, legacy {legacy[:16]})")
        return {"caseId": cid, "ok": True, "scope": FULL,
                "detail": f"serializations differ as expected ({konform[:12]} vs {legacy[:12]})"}

    if "canonicalizeRefuses" in exp:
        from proofbundle.evalclaim import EvalClaimError  # noqa: PLC0415
        objs = _read(case.get("input") or "objects.json")
        if not isinstance(objs, list) or not objs:
            return _fail(cid, "canonicalizeRefuses case needs a non-empty list of objects")
        durchgelassen, hart = [], []
        for o in objs:
            try:
                canonicalize(o)
                durchgelassen.append(o)
            except EvalClaimError:
                pass                       # the principled refusal this axis is about
            except RecursionError:
                # A crash is ALSO a refusal to produce bytes, so it does not fake a pass. But it is
                # NOT the same thing as a typed rejection, and collapsing the two would hide a
                # robustness defect behind a green case. Measured: canonicalize lets RecursionError
                # escape on a deeply nested object. Counted as refused, reported separately.
                hart.append(type(o).__name__)
        refuses_all = not durchgelassen
        if refuses_all is not bool(exp["canonicalizeRefuses"]):
            return _fail(cid, f"refused_all={refuses_all} != expected {exp['canonicalizeRefuses']} "
                              f"(serialized instead of refusing: {durchgelassen!r})")
        zusatz = f", {len(hart)} of them by an UNTYPED crash (RecursionError), not a typed rejection" if hart else ""
        return {"caseId": cid, "ok": True, "scope": FULL,
                "detail": f"all {len(objs)} object(s) refused, as the counter-proof asserts{zusatz}"}

    # R2/R3/R4 — the three-outcome classification.
    if "classification" in exp:
        got, _claim = classify_eval_claim(_read(case.get("input") or "bundle.json"))
        if got != exp["classification"]:
            return _fail(cid, f"classification {got!r} != expected {exp['classification']!r}")
        return {"caseId": cid, "ok": True, "scope": FULL, "detail": f"classified {got}"}

    return _fail(cid, "envelope_profile_rule case under-declares its expectations (fail-closed): "
                      "none of contentRootHex / nonConformantDiffers / "
                      "canonicalizeRefuses / classification")



def _check_agent_review_predicate(case: dict, case_dir: pathlib.Path, *,
                                  require_anchors: bool = False) -> dict:
    """One rule of the agent-review predicate, checked through OUR OWN emit/verify path.

    WHY THIS KIND EXISTS. The predicate's whole claim is that a signature must not harden a weak
    self-report. That is a claim about what the code REFUSES, and a refusal is only real if some
    input actually hits it. So every rule brings a counter-proof (the thing that must fail) and the
    corpus carries positive controls — without which a verifier that rejected everything would score
    perfectly.

    Same fail-closed axis discipline as `_check_envelope_profile_rule`: EXACTLY one expectation axis,
    checked before any of them runs. Under-declaration is how a corpus grows cases that cannot fail;
    over-declaration is how the second axis gets silently ignored.

    Four classifications, and the difference between the last two is the point:
      valid    — emitted and verified
      invalid  — produced (or producible) but rejected by the verifier
      refused  — the producer would not build it at all (rejected at emit)
      (a case may reach `refused` from either the emit path or a digest helper that raises)
    """
    cid = case.get("caseId", str(case_dir))
    exp = case.get("expected") or {}
    sys.path.insert(0, str(ROOT.parent / "src"))
    from proofbundle import agent_review as ar  # noqa: PLC0415

    _ACHSEN = ("classification", "bodyCoreStable", "subjectExpectation",
               "currentReceipt", "chainIntegrity", "unverifiedSupersessionClaim",
               "versionStatus", "policyDecision")
    genannt = [a for a in _ACHSEN if a in exp]
    if len(genannt) != 1:
        return _fail(cid, f"agent_review_predicate case must declare EXACTLY ONE expectation axis "
                          f"(fail-closed), got {genannt or 'none'}")

    def _read(name):
        if pathlib.Path(name).is_absolute() or ".." in pathlib.PurePosixPath(name).parts:
            raise ValueError(f"input {name!r} escapes the case directory")
        return json.loads((case_dir / name).read_text())

    if "bodyCoreStable" in exp:
        bodies = _read(case.get("input") or "bodies.json")
        vorher = ar.body_core_digest(bodies["bodyBefore"])
        nachher = ar.body_core_digest(bodies["bodyAfter"])
        stable = vorher == nachher
        if stable is not bool(exp["bodyCoreStable"]):
            return _fail(cid, f"bodyCoreStable={stable} != expected {exp['bodyCoreStable']} "
                              f"({vorher[:12]} vs {nachher[:12]})")
        # DIE MELDUNG MUSS DAS GEMESSENE SAGEN, nicht den haeufigeren Fall. Die erste Fassung
        # schrieb immer "stable across re-render" — auch fuer die Gegenprobe, die INSTABILITAET
        # behauptet und bei der genau das der Befund ist. Ein Protokoll, aus dem der Leser das
        # Gegenteil des Gemessenen schliesst, ist schlimmer als keines.
        return {"caseId": cid, "ok": True, "scope": FULL,
                "detail": (f"body core digest stable across re-render ({vorher[:12]})" if stable
                           else f"body core digest MOVED, as this case asserts "
                                f"({vorher[:12]} -> {nachher[:12]})")}

    if "subjectExpectation" in exp:
        # Ob eine Erwartung von aussen gesetzt war, ist eine EIGENE Aussage — und dass ihre
        # Abwesenheit gemeldet wird, ist der Punkt: ohne sie prueft der Verifier nur die innere
        # Konsistenz, nicht die Bindung an das Objekt, das der Leser ansieht.
        doc = _read(case.get("input") or "envelope.json")
        key_hex = (case_dir.parent / "publickey.hex").read_text().strip()
        r = ar.verify_agent_review(doc, bytes.fromhex(key_hex))
        got = r.get("subject_expectation")
        if got != exp["subjectExpectation"]:
            return _fail(cid, f"subject_expectation {got!r} != expected {exp['subjectExpectation']!r}")
        if got == "not_supplied" and not any("expected_subject_digest" in w for w in r.get("warnings", [])):
            return _fail(cid, "absent expectation was not reported as a warning — a silent limit is "
                              "exactly what this case exists to prevent")
        return {"caseId": cid, "ok": True, "scope": FULL,
                "detail": f"subject expectation {got}, and the limit is stated"}

    if ("currentReceipt" in exp or "chainIntegrity" in exp
            or "unverifiedSupersessionClaim" in exp):
        # DIE SUPERSESSIONS-STRECKE (P0 Test 19). Die Gegenlese Runde 2 fuehrt Test 19 zweimal als
        # "WIDERLEGT als gefahrene Mutation": der Erstanwendungsbericht nannte ihn gefahren, und in
        # der vollstaendigen Fall-Liste existierte KEIN Supersessions-Fall.
        #
        # DER LAEUFER PRUEFT JEDEN UMSCHLAG SELBST, statt eine Liste gepruefter Digests aus dem Fall
        # zu uebernehmen. Das ist der ganze Punkt: `resolve_receipt_chain` ordnet nur nach dem, was
        # der Aufrufer kryptografisch geprueft HAT, und ein Fall, der sich diese Menge selbst
        # ausdenkt, wuerde die Abwehr des Uebernahmeangriffs nie beruehren. Ein fremd signierter
        # Umschlag faellt hier durch die Signaturpruefung und darf danach nichts mehr korrigieren.
        umschlaege, geprueft, kette = loese_kette(case, case_dir)
        if "currentReceipt" in exp:
            got = kette["current"]
            if got != exp["currentReceipt"]:
                return _fail(cid, f"current {got!r} != expected {exp['currentReceipt']!r} "
                                  f"(candidates {kette['current_candidates']}, "
                                  f"unverified claims {kette['unverified_supersession_claims']})")
            return {"caseId": cid, "ok": True, "scope": FULL,
                    "detail": (f"current receipt {str(got)[:12]}, "
                               f"{len(geprueft)}/{len(umschlaege)} envelope(s) verified")}
        if "unverifiedSupersessionClaim" in exp:
            # DIE UNTERSCHEIDENDE AUSSAGE. `current is None` allein wuerde hier NICHTS belegen:
            # dasselbe Ergebnis entstuende, wenn der Resolver Supersession gar nicht ansaehe. Erst
            # der GEMELDETE Anspruch zeigt, dass er ihn gesehen UND verworfen hat — ein abgewehrter
            # Uebernahmeversuch darf nicht aussehen wie ein leerer Eingang.
            gemeldet = kette["unverified_supersession_claims"]
            if exp["unverifiedSupersessionClaim"] not in gemeldet:
                return _fail(cid, f"der abgewehrte Anspruch wurde NICHT gemeldet: "
                                  f"{gemeldet!r} enthaelt nicht "
                                  f"{exp['unverifiedSupersessionClaim'][:12]!r}")
            if kette["corrected"]:
                return _fail(cid, f"ein ungepruefter Umschlag hat trotzdem korrigiert: "
                                  f"{kette['corrected_by']!r}")
            return {"caseId": cid, "ok": True, "scope": FULL,
                    "detail": (f"unverified supersession claim reported "
                               f"({exp['unverifiedSupersessionClaim'][:12]}), nothing corrected")}
        got_i = kette["integrity_ok"]
        if got_i is not bool(exp["chainIntegrity"]):
            return _fail(cid, f"integrity_ok={got_i} != expected {exp['chainIntegrity']} "
                              f"(missing {kette['missing_predecessors']}, "
                              f"unaddressable {kette['unaddressable']})")
        return {"caseId": cid, "ok": True, "scope": FULL,
                "detail": (f"chain integrity {got_i}, as this case asserts"
                           + (f" (missing predecessor {kette['missing_predecessors'][0][:12]})"
                              if kette["missing_predecessors"] else ""))}

    if "versionStatus" in exp:
        # A2, DIE WEICHE. Gemessen wird `verify_agent_review_any` — der eine Eintrittspunkt, der beide
        # Fassungen kennt. Ein Status ohne seinen Code ist eine halbe Auskunft, und eine Weiche, die
        # das v0.1-Urteil nachbessert, ist ein zweiter Verifizierer mit demselben Namen — beides
        # wird hier gegen dieselbe Eingabe gemessen, nicht angenommen.
        m = miss_versionsstatus(case, case_dir)
        want = exp["versionStatus"]
        if m["status"] != want:
            return _fail(cid, f"predicateVersionStatus {m['status']!r} != expected {want!r} "
                              f"(codes {m['codes']})")
        if want == "legacy":
            # Der Ausweis ist ein HINWEIS (advisory_codes), kein Grund: die Altfassung ist kein
            # Fehlschlag. Stuende er in reason_codes, waere das der Fund F7 der Linse 1.
            if "AGENT_REVIEW_LEGACY_V01" not in m["advisory"]:
                return _fail(cid, "legacy without the AGENT_REVIEW_LEGACY_V01 advisory code")
            if "AGENT_REVIEW_LEGACY_V01" in m["codes"]:
                return _fail(cid, "AGENT_REVIEW_LEGACY_V01 in reason_codes — a non-fatal note "
                                  "listed as a reason for rejection")
            if m["ok"] != m["ok_v01_direct"]:
                return _fail(cid, f"the dispatcher changed the v0.1 verdict: "
                                  f"ok {m['ok_v01_direct']} -> {m['ok']}")
        if want == "current" and "AGENT_REVIEW_LEGACY_V01" in m["codes"] + m["advisory"]:
            return _fail(cid, "a current receipt carries the legacy code")
        if want == "unknown" and (m["ok"] is not False
                                  or "AGENT_REVIEW_PREDICATE_TYPE_UNKNOWN" not in m["codes"]):
            return _fail(cid, f"an unknown version must be refused with "
                              f"AGENT_REVIEW_PREDICATE_TYPE_UNKNOWN, got ok={m['ok']} codes={m['codes']}")
        return {"caseId": cid, "ok": True, "scope": FULL,
                "detail": f"predicateVersionStatus {want}, codes {m['codes']}"}

    if "policyDecision" in exp:
        # A3, DIE POLICY. Der Fall NENNT, gegen welche Policy er gemessen wird (`params.policy`:
        # "default", "none" oder eine Datei im Fallverzeichnis). Eine Entscheidung ohne den Digest
        # der Policy, gegen die sie fiel, ist keine — und "nicht gefahren" muss als Code im Ergebnis
        # stehen, sonst sieht es aus wie "bestanden".
        m = miss_policy_entscheidung(case, case_dir)
        want = exp["policyDecision"]
        if m["decision"] != want:
            return _fail(cid, f"policy_decision {m['decision']!r} != expected {want!r} "
                              f"(codes {m['codes']})")
        if want is None:
            if "POLICY_NOT_EVALUATED" not in m["advisory"]:
                return _fail(cid, "no policy, but POLICY_NOT_EVALUATED is missing from advisory_codes")
            if "POLICY_NOT_EVALUATED" in m["codes"]:
                return _fail(cid, "POLICY_NOT_EVALUATED in reason_codes — an axis that was not run "
                                  "listed as a reason for rejection")
        else:
            if not str(m["policy_digest"] or "").startswith("sha256:"):
                return _fail(cid, f"a decision without the digest of its policy: {m['policy_digest']!r}")
            if want == "accept" and m["ok"] is not True:
                return _fail(cid, f"accept, but ok={m['ok']} (errors {m['errors'][:2]})")
            if want in ("reject", "insufficient_evidence") and m["ok"] is not False:
                return _fail(cid, f"{want}, but ok={m['ok']} — a negative policy answer must not verify")
        return {"caseId": cid, "ok": True, "scope": FULL,
                "detail": f"policy_decision {want}, policy {m['policy_name']!r} {str(m['policy_digest'])[:23]}"}

    want = exp["classification"]
    got = klassifiziere_agent_review(case, case_dir)
    if got != want:
        return _fail(cid, f"classification {got!r} != expected {want!r}")
    return {"caseId": cid, "ok": True, "scope": FULL, "detail": f"classified {got}"}


def loese_kette(case: dict, case_dir: pathlib.Path):
    """WIE der Korpus eine Receipt-Kette aufloest — die EINE Messung, oeffentlich rufbar.

    Herausgehoben aus demselben Grund wie `klassifiziere_agent_review`: derselbe Ausfuehrer
    existiert noch einmal in `tests/test_agent_review_conformance_runner.py`, und zwei Fassungen
    derselben Entscheidung sind zwei Wahrheiten — die ungerufene altert still. Sie gibt die
    MESSUNG zurueck, nie ein Urteil: die Erwartung gehoert zum Pruefer.

    Jeder Umschlag wird HIER kryptografisch geprueft, statt eine Liste gepruefter Digests aus dem
    Fall zu uebernehmen. Das ist der Kern: `resolve_receipt_chain` ordnet nur nach dem, was der
    Aufrufer wirklich geprueft hat, und ein Fall, der sich diese Menge selbst ausdenkt, beruehrt
    die Abwehr des Uebernahmeangriffs nie.
    """
    from proofbundle import agent_review as ar  # noqa: PLC0415

    name = case.get("input") or "chain.json"
    if "/" in name or name.startswith("."):
        raise ValueError(f"input {name!r} escapes the case directory")
    umschlaege = json.loads((case_dir / name).read_text())["envelopes"]
    schluessel = bytes.fromhex((case_dir.parent / "publickey.hex").read_text().strip())
    geprueft = set()
    for env in umschlaege:
        try:
            if ar.verify_agent_review(env, schluessel).get("crypto_ok") is True:
                geprueft.add(ar.receipt_digest(env))
        except ar.AgentReviewError:
            continue
    return umschlaege, geprueft, ar.resolve_receipt_chain(umschlaege, verified=geprueft)


def klassifiziere_agent_review(case: dict, case_dir: pathlib.Path) -> str:
    """WIE der Korpus einen Praedikat-Fall einstuft — die EINE Weiche, oeffentlich rufbar.

    WARUM SIE HERAUSGEHOBEN IST (01.09.2026). Diese Entscheidung existierte ZWEIMAL: hier und
    noch einmal in `tests/test_agent_review_conformance_runner.py::_urteil`. Als die Strecke in
    derselben Runde auf den Erzeuger umgestellt wurde (N06/P0.5), wanderte nur DIESE Fassung
    mit. Der Positiv-Kontroll-Fall `emit-verify-roundtrip` traegt ein rohes Dokument, keinen
    Umschlag — der Test warf ihn in den Verifier und meldete "payload must be a base64 string".
    Richtige Meldung, falscher Pfad. Zwei Fassungen derselben Entscheidung sind zwei Wahrheiten,
    und die ungerufene altert still.

    Sie gibt die KLASSIFIKATION zurueck, nicht PASS/FAIL. Das ist der Unterschied, an dem ein
    erster Zusammenfuehrungs-Versuch scheiterte: `_check_...` vergleicht bereits mit der
    Erwartung des Falls, und wer das als Messwert nimmt, dreht bei `invalid`-Faellen das
    Vorzeichen um (acht rote Tests, gemessen). Die Erwartung gehoert zum Pruefer, nicht zur
    Messung.
    """
    from proofbundle import agent_review as ar  # noqa: PLC0415

    def _read(nm: str):
        if "/" in nm or nm.startswith("."):
            raise ValueError(f"input {nm!r} escapes the case directory")
        return json.loads((case_dir / nm).read_text())

    params = case.get("params") or {}
    name = case.get("input") or "envelope.json"
    doc = _read(name)

    # A body case: the digest helper itself is the subject under test.
    if name == "body.json":
        try:
            ar.body_core_digest(doc["body"])
            got = "valid"
        except ar.AgentReviewError:
            got = "refused"
    # A bare predicate: the emit path is the subject — can this even be produced?
    #
    # DER ECHTE EINTRITTSPUNKT, seit 01.09.2026 (Gegenlese Runde 2, N06 / P0.5.4). Bis hierher rief
    # dieser Zweig `require_valid_agent_review_predicate` — den VALIDATOR, nicht den Erzeuger. Die
    # Docstring dieser Funktion sagte gleichzeitig „checked through OUR OWN emit/verify path" und
    # „rejected at emit". Die Flaeche lehrte damit etwas, das die Mechanik nicht tat, und ein
    # Mutant, der nur den Emitter umgeht (Statement von Hand bauen, Validierung ueberspringen),
    # waere von dieser Strecke nie gefangen worden.
    #
    # `emit_agent_review` ist ein ECHTER Obermenge-Pfad: es validiert mit demselben Pruefer UND
    # signiert. Ein `refused` bleibt also ein `refused`, und ein `valid` heisst ab jetzt zusaetzlich
    # „liess sich wirklich erzeugen und danach verifizieren" statt nur „bestand die Validierung".
    #
    # DER SCHLUESSEL IST DER DES KORPUS-GENERATORS (`_generator/build_vectors.py`, bytes(range(32))),
    # und seine oeffentliche Haelfte liegt als publickey.hex daneben. Ein zweiter Schluessel waere
    # eine zweite Wahrheit ueber dieselbe Groesse; ein zufaelliger machte den Lauf undeterministisch.
    # Er ist ein TESTSCHLUESSEL und darf nie etwas signieren, das ein Leser als Beleg nimmt.
    elif name == "predicate.json":
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: PLC0415
            Ed25519PrivateKey)
        _sk = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        # ERZEUGER UND PRUEFER TRAGEN DIESELBE FASSUNG, und sie steht ausdruecklich da.
        #
        # Seit 6.0.0 ist v0.2 die Vorgabe des Emitters. Der Verifizierer zwei Zeilen tiefer ist
        # `verify_agent_review`, also der v0.1-Pfad — ohne die Angabe hier waere das Paar
        # auseinandergelaufen und der Roundtrip haette `refused` gemeldet, obwohl weder der Fall
        # noch der Emitter defekt sind. Gemessen am 04.09.2026 an genau diesem Fall.
        #
        # DIESER KORPUS IST HEUTE v0.1. Kommen mit A5 die v0.2-Faelle dazu, muss die Wahl AUS DEM
        # FALL kommen und beide Zeilen zugleich umstellen — hier steht sie deshalb an EINER
        # Stelle, nicht zweimal.
        # DIE FASSUNG KOMMT AUS DEM FALL, nicht aus einem Vorgabewert (A5).
        #
        # Bis A5 stand hier fest `True`, mit dem Vermerk, dass die Wahl aus dem Fall kommen muss,
        # sobald v0.2-Faelle dazukommen. Jetzt kommen sie. Ein Fall OHNE Angabe bleibt v0.1 —
        # damit aendert sich fuer die siebzehn bestehenden Vektoren kein Byte, und ein neuer Fall
        # muss seine Fassung NENNEN statt sie zu erben.
        #
        # ERZEUGER UND PRUEFER TRAGEN DIESELBE FASSUNG. Das war schon vorher der Punkt; jetzt
        # haengen beide an derselben Variablen, und ein v0.2-Fall waehlt beide Seiten zugleich.
        _fassung = case.get("predicateVersion", "v0.1")
        if _fassung not in ("v0.1", "v0.2", "v0.3"):
            raise ValueError(f"{case.get('id')!r}: unknown predicateVersion {_fassung!r} — a case "
                             "names v0.1, v0.2 or v0.3, it does not inherit one")
        _legacy = _fassung == "v0.1"
        try:
            _env = ar.emit_agent_review(doc, _sk, legacy_v01=_legacy)
        except ar.AgentReviewError:
            got = "refused"
        else:
            # ROUNDTRIP: erzeugt UND wieder gelesen. Ein Emitter, dessen Ausgabe der eigene
            # Verifier nicht annimmt, ist kein bestandener Fall, auch wenn das Signieren gelang.
            # DIE STANDARD-POLICY GEHOERT ZUM v0.2-ROUNDTRIP (Folgefund aus A3).
            #
            # Seit A3 gibt es ohne benannte Policy kein `ok` — und dieser Laeufer verifizierte
            # ohne. Jeder v0.2-Fall wurde damit `invalid`, auch ein vollstaendig gueltiger:
            # gemessen 0 Validator-Fehler und trotzdem abgelehnt. Das ist kein Defekt von A3,
            # sondern ein Aufrufer, den der Vertragswechsel nicht erreicht hat.
            #
            # v0.1 bekommt KEINE Policy: sein Verifizierer kennt den Parameter nicht, und die
            # Altfassung soll sich nicht aendern.
            if _legacy:
                _r = ar.verify_agent_review(
                    _env, _sk.public_key().public_bytes_raw(),
                    expected_subject_digest=ar._subject_digest(doc))
            else:
                # v0.3 (6.1.0) carries the verifier block and has its own verifier; the v0.2
                # verifier would refuse every v0.3 receipt at the predicateType.
                _verifier = (ar.verify_agent_review_v03 if _fassung == "v0.3"
                             else ar.verify_agent_review_v02)
                _r = _verifier(
                    _env, _sk.public_key().public_bytes_raw(),
                    expected_subject_digest=ar._subject_digest(doc),
                    policy=ar.load_policy())
            got = "valid" if _r.get("ok") else "invalid"
    # A signed envelope: the verify path is the subject.
    else:
        key_hex = (case_dir.parent / "publickey.hex").read_text().strip()
        r = ar.verify_agent_review(doc, bytes.fromhex(key_hex),
                                   expected_subject_digest=params.get("expectedSubjectDigest"))
        got = "valid" if r.get("ok") else "invalid"

    return got


def _fall_datei(case_dir: pathlib.Path, name: str) -> pathlib.Path:
    """Eine Datei DES FALLS — nie eine ausserhalb. Dieselbe Regel wie `_read` in den Pruefern."""
    if "/" in name or name.startswith("."):
        raise ValueError(f"input {name!r} escapes the case directory")
    return case_dir / name


def miss_versionsstatus(case: dict, case_dir: pathlib.Path) -> dict:
    """WIE der Korpus die Weiche misst (A2) — die EINE Messung, oeffentlich rufbar.

    Gibt die MESSUNG zurueck, nie ein Urteil: Status, `ok`, Reason Codes, und fuer eine Altfassung
    zusaetzlich das `ok` des direkt gerufenen v0.1-Verifizierers, damit der Pruefer sehen kann, ob
    die Weiche das Urteil unveraendert durchreicht.
    """
    from proofbundle import agent_review as ar  # noqa: PLC0415

    params = case.get("params") or {}
    doc = json.loads(_fall_datei(case_dir, case.get("input") or "envelope.json").read_text())
    key = bytes.fromhex((case_dir.parent / "publickey.hex").read_text().strip())
    kw = {}
    if params.get("expectedSubjectDigest"):
        kw["expected_subject_digest"] = params["expectedSubjectDigest"]
    r = ar.verify_agent_review_any(doc, key, **kw)
    status = r.get("predicateVersionStatus")
    direkt = ar.verify_agent_review(doc, key, **kw) if status == "legacy" else None
    return {"status": status, "ok": r.get("ok"), "codes": list(r.get("reason_codes") or []),
            "advisory": list(r.get("advisory_codes") or []),
            "ok_v01_direct": (direkt or {}).get("ok")}


def miss_policy_entscheidung(case: dict, case_dir: pathlib.Path) -> dict:
    """WIE der Korpus die Policy-Achse misst (A3) — die EINE Messung, oeffentlich rufbar.

    Der Fall traegt ein v0.2-Predicate; es wird mit dem Korpus-Schluessel WIRKLICH ausgestellt und
    danach mit `verify_agent_review_v02(policy=...)` gelesen. `params.policy` nennt die Policy:
    "default" (die benannte Standard-Policy), "none" (keine), oder eine Datei im Fallverzeichnis.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: PLC0415
    from proofbundle import agent_review as ar  # noqa: PLC0415

    _fassung = case.get("predicateVersion")
    if _fassung not in ("v0.2", "v0.3"):
        raise ValueError("a policyDecision case is a v0.2 or v0.3 case and must say so (predicateVersion)")
    params = case.get("params") or {}
    doc = json.loads(_fall_datei(case_dir, case.get("input") or "predicate.json").read_text())
    sk = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    env = ar.emit_agent_review(doc, sk)
    wahl = params.get("policy", "default")
    if wahl == "none":
        policy = None
    elif wahl == "default":
        policy = ar.load_policy()
    else:
        policy = ar.load_policy(_fall_datei(case_dir, str(wahl)))
    _verifier = ar.verify_agent_review_v03 if _fassung == "v0.3" else ar.verify_agent_review_v02
    r = _verifier(env, sk.public_key().public_bytes_raw(),
                  expected_subject_digest=ar._subject_digest(doc), policy=policy)
    return {"decision": r.get("policy_decision"), "ok": r.get("ok"),
            "codes": list(r.get("reason_codes") or []),
            "advisory": list(r.get("advisory_codes") or []), "policy_name": r.get("policy_name"),
            "policy_digest": r.get("policy_digest"), "errors": list(r.get("errors") or [])}


def _check_cap1_document(case: dict, case_dir: pathlib.Path, *,
                         require_anchors: bool = False) -> dict:
    """One CAP-1 vector (draft-hillier-coverage-attestation-00), checked through proofbundle.cap1.

    ONE AXIS, and it is a SET. `expected.cap1Rules` names exactly the rules that must fire; `[]`
    means conformant. The comparison is exact in both directions: a counter-proof that fires the
    wrong rule, or an extra one, fails — "refused" alone would let a checker pass that rejects for
    any reason at all (draft section 7.1). Fail-closed on the declaration: a case without the axis
    asserts nothing and is a corpus bug, not a pass.
    """
    cid = case.get("caseId", str(case_dir))
    exp = case.get("expected") or {}
    if "cap1Rules" not in exp or not isinstance(exp["cap1Rules"], list):
        return _fail(cid, "cap1_document case must declare the cap1Rules axis (a list; [] = conformant)")
    if len(exp) != 1:
        return _fail(cid, f"cap1_document case must declare EXACTLY ONE expectation axis, got {sorted(exp)}")
    name = case.get("input") or "document.json"
    if pathlib.Path(name).is_absolute() or ".." in pathlib.PurePosixPath(name).parts:
        return _fail(cid, f"input {name!r} escapes the case directory")
    sys.path.insert(0, str(ROOT.parent / "src"))
    from proofbundle import cap1  # noqa: PLC0415
    from proofbundle.errors import ProofBundleError  # noqa: PLC0415
    try:
        doc = cap1.load_cap1_document((case_dir / name).read_bytes())
    except (ProofBundleError, ValueError) as e:
        return _fail(cid, f"document does not parse strictly: {e}")
    gefeuert = sorted({f["rule"] for f in cap1.check_cap1_document(doc)})
    erwartet = sorted(set(exp["cap1Rules"]))
    if gefeuert != erwartet:
        return _fail(cid, f"rules fired {gefeuert} != expected {erwartet}")
    # EXECUTED SCOPE, DECLARED (main #214 landed while this branch was open): a result that says ok
    # without saying what ran is counted as FAIL by the runner, fail-closed. This check has no
    # environment-dependent sub-check -- every rule R0-R8 runs on every document -- so its scope is
    # FULL and nothing is skipped. Measured on PR 209 after the merge of main: every cap1_document
    # case fell with "check returned ok without declaring its executed scope".
    return {"caseId": cid, "ok": True, "scope": FULL, "skipped": [],
            "detail": ("conformant, no rule fires" if not erwartet else f"refused by exactly {erwartet}")}


def _check_content_root_vector(case: dict, case_dir: pathlib.Path, *, require_anchors: bool = False) -> dict:
    """Phase 1 / R51: action-chain content-root vectors (`conformance/action_chain_content_roots/`).

    Language-neutral golden pins for the ONE statement content-root primitive (ADR 0002,
    `jcs-sha256-v1`): the pinned `.jcs` bytes must equal the canonical output, the pinned root must
    recompute on BOTH sides of the two-part rule (object/producer and exact-bytes/verifier), a
    cross-predicate reference must bind the referenced statement's root byte-for-byte, the declared
    algorithm binding must reject an algorithm-confusion payload and accept the NAMED legacy wire,
    and envelope signature blocks must never move the root. Four modes, each with a fail-closed
    required-expectations floor (an under-declared case FAILs, it never passes green by asserting
    nothing), and each refuses a statement or payload that is no full in-toto Statement. Vectors are golden pins generated by this implementation at the pinned commit; the Rust
    verifier recomputes the eight pinned roots among them in tools/pb_verify_rs/crosscheck.py, and the
    two binding vectors, which pin a verdict of the Python binding, are Python-only (recorded in the
    case attribution and the corpus README).

    EXECUTED SCOPE, DECLARED (the runner's rule since main #214): every mode runs each of its checks on
    every case, and none depends on the environment, so a passing result is FULL with nothing skipped.
    The form of 2026-08-24 returned ok without a scope; carried onto main on 2026-10-17, the runner
    failed all ten cases for that until each result declared it."""
    # The declared-algorithm binding gate lives in intoto (module-internal on purpose: it guards the
    # DSSE verify paths). The vector exercises it as data so a second implementation can map the same
    # payload/verdict pair onto its own binding check.
    from proofbundle.intoto import _content_root_binding  # noqa: PLC0415
    cid = case["caseId"]
    exp = case["expected"]
    mode = case.get("mode")

    def _confined(name: str) -> pathlib.Path | None:
        return _confined_file(case_dir, name)

    def _floor(keys: list[str]) -> list[str]:
        return [k for k in keys if k not in exp]

    if mode == "canonical":
        missing = _floor(["jcsFile", "contentRoot", "objectAndBytesAgree"])
        if missing:
            return _fail(cid, f"under-declared (fail-closed): missing {missing}")
        # Lens-3 finding (iteration 2): bool("false") is True — a JSON-string expectation must never
        # satisfy a boolean axis. The agreement of the two sides is DEFINITIONAL for this mode, so the
        # declaration must be literally true (the schema pins it as const:true; this is the
        # dependency-free floor for a run without jsonschema).
        if exp["objectAndBytesAgree"] is not True:
            return _fail(cid, "objectAndBytesAgree must be literally true (JSON boolean) — the "
                              "two-part-rule agreement is the defining property of this mode")
        inp = _confined(case.get("input", "statement.json"))
        jcs_f = _confined(exp["jcsFile"])
        if inp is None or jcs_f is None:
            return _fail(cid, "statement/jcs fixture missing or escapes the case directory")
        statement = json.loads(inp.read_text(encoding="utf-8"))
        # Lens-2 finding (iteration 2): a bare predicate passed green — this vector kind pins
        # STATEMENT roots, so the full-Statement shape guard is mandatory (ADR 0002 §2; the guard
        # exists in canonical.py for exactly this context-confusion class).
        canon = canonicalize_statement(statement, require_statement_shape=True)
        jcs = jcs_f.read_bytes()
        if canon != jcs:
            return _fail(cid, "canonical output is not byte-identical to the pinned .jcs")
        root_obj = _content_root_hex(statement)
        root_bytes = statement_content_root(jcs).hex()
        if root_obj != exp["contentRoot"]:
            return _fail(cid, f"object-path root {root_obj} != pinned {exp['contentRoot']}")
        if root_bytes != exp["contentRoot"]:
            return _fail(cid, f"bytes-path root {root_bytes} != pinned {exp['contentRoot']}")
        return {"caseId": cid, "ok": True, "scope": FULL, "skipped": [], "detail": f"root {root_obj[:12]}… on both sides of the two-part rule"}

    if mode == "pair_reference":
        missing = _floor(["decisionRoot", "evidenceRoot", "evidenceRefBindsRoot",
                          "decisionJcsFile", "evidenceJcsFile"])
        if missing:
            return _fail(cid, f"under-declared (fail-closed): missing {missing}")
        dec_f = _confined(case.get("input", "decision.json"))
        ev_f = _confined("evidence.json")
        dj = _confined(exp["decisionJcsFile"])
        ej = _confined(exp["evidenceJcsFile"])
        if None in (dec_f, ev_f, dj, ej):
            return _fail(cid, "pair fixtures missing or escape the case directory")
        # Lens-2 finding (iteration 2): the binding is the DEFINING property of this mode — the older
        # sibling handler (_check_decision_crossimpl) asserts it unconditionally, and this one made it
        # expectation-switchable (a probe case declaring evidenceRefBindsRoot:false passed green with a
        # detail line CLAIMING a binding). The declaration must be literally true, and the measured
        # binding is an unconditional floor. Lens-3: literal-True also closes the bool("false") trap.
        if exp["evidenceRefBindsRoot"] is not True:
            return _fail(cid, "evidenceRefBindsRoot must be literally true (JSON boolean) — the "
                              "cross-predicate binding is the defining property of this mode")
        dec = json.loads(dec_f.read_text(encoding="utf-8"))
        ev = json.loads(ev_f.read_text(encoding="utf-8"))
        if (canonicalize_statement(dec, require_statement_shape=True) != dj.read_bytes()
                or canonicalize_statement(ev, require_statement_shape=True) != ej.read_bytes()):
            return _fail(cid, "pinned .jcs bytes do not match canonical output")
        dec_root = _content_root_hex(dec)
        ev_root = _content_root_hex(ev)
        if dec_root != exp["decisionRoot"] or ev_root != exp["evidenceRoot"]:
            return _fail(cid, f"roots {dec_root[:12]}…/{ev_root[:12]}… != pinned")
        refs = dec.get("predicate", {}).get("evidenceRefs") or []
        bound = any(isinstance(r, dict) and r.get("digest", {}).get("sha256") == ev_root for r in refs)
        if not bound:
            return _fail(cid, "evidenceRefs[*].digest does not bind the evidence content root "
                              "(unconditional floor — a non-binding pair is not a valid vector)")
        return {"caseId": cid, "ok": True, "scope": FULL, "skipped": [], "detail": f"decision {dec_root[:12]}… binds evidence {ev_root[:12]}…"}

    if mode == "binding":
        missing = _floor(["bindingOk", "alg"])
        if missing:
            return _fail(cid, f"under-declared (fail-closed): missing {missing}")
        pay_f = _confined(case.get("input", "payload.bytes"))
        if pay_f is None:
            return _fail(cid, "payload fixture missing or escapes the case directory")
        # Lens-3 finding (iteration 2): bool("false") is True — bindingOk must be a real JSON boolean.
        # This mode legitimately pins BOTH verdicts (a rejected confusion payload AND an accepted
        # legacy payload), so True and False are both valid declarations — but nothing else is.
        if not isinstance(exp["bindingOk"], bool):
            return _fail(cid, f"bindingOk must be a JSON boolean, got {type(exp['bindingOk']).__name__}")
        payload = pay_f.read_bytes()
        statement = json.loads(payload.decode("utf-8"))
        # This mode pins a verdict over a STATEMENT payload, so the full-Statement shape guard of the
        # other modes holds here too: `{}` with bindingOk true under the legacy algorithm passed green
        # with scope FULL (Codex 4305349124, measured on 96564b19).
        from proofbundle.errors import ProofBundleError  # noqa: PLC0415
        try:
            canonicalize_statement(statement, require_statement_shape=True)
        except (ProofBundleError, ValueError) as exc:
            return _fail(cid, f"the payload is no in-toto Statement: {exc}")
        ok, alg, detail = _content_root_binding(statement, payload)
        if ok is not exp["bindingOk"]:
            return _fail(cid, f"binding ok={ok} != expected {exp['bindingOk']} ({detail})")
        if alg != exp["alg"]:
            return _fail(cid, f"declared alg {alg!r} != expected {exp['alg']!r}")
        return {"caseId": cid, "ok": True, "scope": FULL, "skipped": [], "detail": f"binding {ok} under declared alg {alg}"}

    if mode == "envelope_invariance":
        missing = _floor(["contentRoot", "secondEnvelope"])
        if missing:
            return _fail(cid, f"under-declared (fail-closed): missing {missing}")
        import base64  # noqa: PLC0415
        env_a_f = _confined(case.get("input", "envelope_a.json"))
        env_b_f = _confined(exp["secondEnvelope"])
        if env_a_f is None or env_b_f is None:
            return _fail(cid, "envelope fixtures missing or escape the case directory")
        pay_a = base64.standard_b64decode(json.loads(env_a_f.read_text())["payload"])
        pay_b = base64.standard_b64decode(json.loads(env_b_f.read_text())["payload"])
        if pay_a != pay_b:
            return _fail(cid, "the two envelopes do not carry the same payload bytes")
        # The same guard for the payload both envelopes carry, read strictly: two envelopes holding
        # the same arbitrary bytes under different signature blocks passed green with the SHA-256 of
        # those bytes as the pin (Codex 4305349124).
        from proofbundle._strict_json import loads_strict  # noqa: PLC0415
        from proofbundle.errors import ProofBundleError  # noqa: PLC0415
        try:
            canonicalize_statement(loads_strict(pay_a), require_statement_shape=True)
        except (ProofBundleError, ValueError) as exc:
            return _fail(cid, f"the envelope payload is no in-toto Statement: {exc}")
        sig_a = json.loads(env_a_f.read_text()).get("signatures")
        sig_b = json.loads(env_b_f.read_text()).get("signatures")
        if sig_a == sig_b:
            return _fail(cid, "vector degenerate: both envelopes carry identical signature blocks")
        root = statement_content_root(pay_a).hex()
        if root != exp["contentRoot"]:
            return _fail(cid, f"root {root} != pinned {exp['contentRoot']}")
        return {"caseId": cid, "ok": True, "scope": FULL, "skipped": [], "detail": f"root {root[:12]}… invariant across differing signature blocks"}

    return _fail(cid, f"unknown content_root_vector mode {mode!r} (fail-closed)")


_DISPATCH = {"decision_crossimpl": _check_decision_crossimpl, "native_bundle": _check_native_bundle,
             "decision_relation": _check_decision_relation, "outcome_relation": _check_outcome_relation,
             "relation_statement": _check_relation_statement,
             "outcome_binding": _check_outcome_binding,
             "provenance_version_status": _check_provenance_version_status,
             "envelope_profile_rule": _check_envelope_profile_rule,
             "agent_review_predicate": _check_agent_review_predicate,
             "cap1_document": _check_cap1_document,
             "content_root_vector": _check_content_root_vector}


def schreibe_test_result_statement(results: list, ziel: pathlib.Path) -> dict:
    """The run as a SEPARATE, joinable object: an in-toto test-result statement (P19, 6.1.0).

    Subject: the digest of the build that ran the corpus, measured by `proofbundle.verifier_block`
    from the package's own files. Configuration: the vector set, digest over manifest AND every
    case file. Result: the corpus rule, a skipped check is never a passed one -- any failure is
    FAILED, any case that ran partially or not at all makes the run WARNED, PASSED only when every
    case ran in full. A receipt cites this statement by its canonical digest, and a relying party
    joins the two by equality of digests, without trusting the issuer for the join.

    Written UNSIGNED. Signing is the producer's step (`verifier_block.sign_test_result_statement`
    with the key that signs the receipt); a runner that signed with a key of its own would be one
    more identity nobody can look up.
    """
    from proofbundle import __version__, verifier_block  # noqa: PLC0415
    build = verifier_block.measure_build()
    vs = verifier_block.measure_vector_set(ROOT)
    stmt = verifier_block.build_test_result_statement(build=build, vector_set=vs, results=results,
                                                      version=__version__)
    ziel.parent.mkdir(parents=True, exist_ok=True)
    ziel.write_text(json.dumps(stmt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return stmt


def _schreibe_fehlstatement(eintraege: list, ziel: pathlib.Path, grund: str) -> None:
    """A FAILED statement for a run that ended before its cases -- one place for every early exit,
    so no exit can be the one without a statement again."""
    try:
        schreibe_test_result_statement(eintraege, ziel)
        print(f"[conformance] test-result statement -> {ziel} (result FAILED, {grund})")
    except Exception as e:  # noqa: BLE001
        print(f"[conformance] test-result statement NOT written: {type(e).__name__}: {e}")


def run(*, require_anchors: bool = False, require_full_schema: bool = False,
        test_result_out: "pathlib.Path | None" = None) -> int:
    manifest = json.loads((ROOT / "manifest.json").read_text())
    cases = manifest.get("cases", [])
    # F1 corpus-integrity precondition (schema-valid + cross-format-consistent) before any case
    # executes: a malformed/under-declared or self-contradictory corpus is a whole-corpus FAIL,
    # not something a green per-case run should mask.
    cf_ok, cf_problems = cross_format.run()
    if require_full_schema and not cross_format.has_full_schema_check():
        # THE PRECONDITION NEEDS THE SAME SWITCH THE CASES HAVE. Without it, the very same corpus is
        # accepted or rejected depending on whether `jsonschema` happens to be importable, and the
        # accepting branch still counts every case as fully checked — the reduced scope was disclosed
        # but never enforceable. Measured by the bypass lens, 2026-09-16: a caseId of "" violates the
        # schema's minLength and is caught with jsonschema (rc 1) and waved through without it (rc 0,
        # "94 fully checked"). `--require-anchors` closes exactly this shape one level down; this is
        # its counterpart one level up, and the authoritative CI leg sets both.
        print(f"[conformance] corpus integrity NOT FULLY CHECKED and --require-full-schema was "
              f"given: {cross_format.schema_check_name()}")
        if test_result_out is not None:
            # WRITTEN WHATEVER THE OUTCOME holds here too (Codex round one on PR 224, P2,
            # measured: rc 1 and no file). "the required validator is unavailable" and "no
            # evidence was produced" must stay two different observations.
            _schreibe_fehlstatement(
                [{"caseId": f"corpus-integrity: full JSON Schema validator unavailable "
                            f"({cross_format.schema_check_name()})"[:200], "ok": False, "scope": NONE}],
                pathlib.Path(test_result_out), "required validator unavailable")
        return 1
    if not cf_ok:
        print(f"[conformance] corpus integrity FAIL ({len(cf_problems)} problem(s)) "
              f"[schema checked by: {cross_format.schema_check_name()}]:")
        for pr in cf_problems:
            print("  -", pr)
        if test_result_out is not None:
            # THE MOST SEVERE FAILURE CLASS MUST NOT BE THE ONE WITHOUT A STATEMENT (lens C,
            # 2026-09-18, P1): a corpus that fails its integrity precondition ran no case, and the
            # first draft returned here before the statement was written -- "no statement" and
            # "the corpus is broken" were the same observation. The statement now says it: one
            # FAILED entry per problem, no case passed, no case warned.
            _schreibe_fehlstatement(
                [{"caseId": f"corpus-integrity: {pr}"[:200], "ok": False, "scope": NONE}
                 for pr in cf_problems] or [{"caseId": "corpus-integrity", "ok": False, "scope": NONE}],
                pathlib.Path(test_result_out), "corpus integrity")
        return 1
    results: list[dict] = []
    for rel in cases:
        # EVERYTHING per-case is inside the try: a missing case dir, a malformed case.json, a case.json
        # with no `kind`, or an exception inside the handler is a per-case FAIL — never a run-aborting
        # crash that masks every later case's status. (The manifest-level parse above is a whole-corpus
        # precondition; a corrupt manifest failing loudly is correct.)
        case_dir = ROOT / rel
        try:
            case = json.loads((case_dir / "case.json").read_text())
            if "kind" not in case:
                results.append(_fail(rel, "case.json has no 'kind'"))
                continue
            handler = _DISPATCH.get(case["kind"])
            if handler is None:
                results.append(_fail(case.get("caseId", rel), f"unknown kind {case['kind']!r}"))
                continue
            r = handler(case, case_dir, require_anchors=require_anchors)
            if r.get("ok"):
                cid = r.get("caseId", rel)
                if r.get("scope") not in (FULL, PARTIAL, NONE):
                    # Fail-closed floor on the HARNESS itself (not on the corpus): an ok result that
                    # does not declare its executed scope would be counted as fully checked — the
                    # exact fold this field exists to prevent.
                    r = _fail(cid, "check returned ok without declaring its executed scope "
                                   "(fail-closed): a check that may have skipped work must say so")
                elif bool(r.get("skipped")) is not (r.get("scope") != FULL):
                    # scope und skipped binden EINANDER, in BEIDE Richtungen: genau FULL heisst
                    # "nichts uebersprungen", und PARTIAL wie NONE heissen "etwas uebersprungen, und
                    # zwar dieses hier". Der Fang braucht KEINE Kenntnis der fehlenden Bibliothek und
                    # schliesst die Klasse deshalb fuer JEDE optionale Abhaengigkeit, nicht nur fuer
                    # opentimestamps — die Ableitung unten kann das nicht, sie kennt nur OTS.
                    #
                    # Zwei Linsen fanden die Asymmetrie am 16.09.2026 unabhaengig voneinander: die
                    # fremde Modellfamilie ("schuetzt nur vor Luegen ueber OTS") und die
                    # Arithmetik-Linse ("scope=FULL neben ehrlich gefuelltem skipped kommt durch").
                    # Die erste Fassung dieses Riegels band nur EINE Richtung und fiel prompt ueber
                    # den ganz uebersprungenen Fall, der NONE mit Skips traegt — gemessen, nicht
                    # ueberlegt.
                    r = _fail(cid, f"scope={r.get('scope')!r} and skipped="
                                   f"{sorted(r.get('skipped') or [])} disagree: only {FULL!r} means "
                                   f"nothing was skipped, and anything else must name what was")
                else:
                    forced = set(skips_forced_by_environment(case, has_ots=_HAS_OTS))
                    undeclared = sorted(forced - set(r.get("skipped") or ()))
                    if undeclared:
                        r = _fail(cid, f"this environment cannot run {undeclared}, but the check "
                                       f"reported {sorted(r.get('skipped') or []) or 'no skip'} — a "
                                       f"check that did not run must never be counted as one that did")
            results.append(r)
        except Exception as e:
            results.append(_fail(rel, f"{type(e).__name__}: {e}"))

    if not cross_format.has_full_schema_check():
        # A RUN ON THE REDUCED FLOOR IS NOT A FULL RUN, CASE BY CASE (Codex round one on PR 224,
        # P1, measured: with `jsonschema` absent and without --require-full-schema every case kept
        # `scope: full`, and the statement recorded PASSED for a run whose full schema validation
        # never happened). The note below said so in prose; the results said the opposite in the
        # field the statement is built from. A check that ran in a smaller form is a partial
        # check, so every case that ran in full is downgraded here, with the reason named, and
        # the headline, the per-case list and the statement all say WARNED for the same reason.
        for r in results:
            if r["ok"] and r.get("scope") == FULL:
                r["scope"] = PARTIAL
                r["skipped"] = list(r.get("skipped") or ()) + [SKIP_FULL_SCHEMA]
    ok = all(r["ok"] for r in results)
    gezaehlt = {k: sum(1 for r in results if r["ok"] and r.get("scope") == k)
                for k in (FULL, PARTIAL, NONE)}
    failed = sum(1 for r in results if not r["ok"])
    # THE FOUR NUMBERS MUST ACCOUNT FOR EVERY CASE. If a future scope value is added and only
    # registered in one of the two places that read it, the case falls out of the headline while
    # still showing in the per-case list — an aggregate and a detail view disagreeing about the
    # same run. Say so instead of letting it vanish.
    ungezaehlt = len(results) - (gezaehlt[FULL] + gezaehlt[PARTIAL] + gezaehlt[NONE] + failed)
    # The headline reports the executed scope, never a bare pass ratio. "N/N cases pass" was true and
    # misleading at the same time: it counted a case that never ran, and three that ran without their
    # anchor sub-check, as passes. A reader quoting this line now cannot lose the skips.
    print(f"[conformance] {len(results)} cases · {gezaehlt[FULL]} fully checked · "
          f"{gezaehlt[PARTIAL]} partially checked · {gezaehlt[NONE]} not run · {failed} failed"
          f"{f' · {ungezaehlt} UNACCOUNTED' if ungezaehlt else ''}"
          f"{' (anchors required)' if require_anchors else ''}")
    _LABEL = {FULL: "PASS", PARTIAL: "PARTIAL", NONE: "NOT RUN"}
    for r in results:
        label = "FAIL" if not r["ok"] else _LABEL.get(r.get("scope"), "?")
        print(f"  {label:<7}  {r['caseId']}: {r['detail']}")
    offen = [(r["caseId"], list(r.get("skipped") or ())) for r in results
             if r["ok"] and r.get("skipped")]
    if offen:
        # EINE Zeile je FALL, nicht je Eintrag: ein Fall mit zwei uebersprungenen Teilpruefungen
        # stand sonst zweimal in dieser Liste, waehrend die Kopfzeile ihn einmal zaehlte. Aggregat
        # und Detail muessen dieselbe Menge beschreiben, sonst ist eine der beiden Zahlen falsch.
        pruefungen = sum(len(g) for _, g in offen)
        print(f"  {pruefungen} check(s) in {len(offen)} case(s) did NOT run in this environment:")
        for cid, gruende in offen:
            print(f"    - {cid}: " + "; ".join(_SKIP_REASON.get(g, g) for g in gruende))
        print("    to execute them: pip install -e '.[anchors]' && "
              "python conformance/run_conformance.py --require-anchors")
    if not cross_format.has_full_schema_check():
        # The F1 precondition above still ran, but on the reduced floor. Same rule as the skips:
        # a check that ran in a smaller form must say so where its result is read.
        print(f"  note: case schemas were checked by the {cross_format.schema_check_name()} — "
              "install the [test] extra for the full validator")
    if test_result_out is not None:
        # WRITTEN WHATEVER THE OUTCOME. A statement that only exists for green runs would make
        # "no statement" and "the run failed" the same observation.
        try:
            stmt = schreibe_test_result_statement(results, pathlib.Path(test_result_out))
        except Exception as e:  # noqa: BLE001 -- the run's verdict stands; the statement is reported
            print(f"[conformance] test-result statement NOT written: {type(e).__name__}: {e}")
            return 1
        from proofbundle import verifier_block  # noqa: PLC0415
        print(f"[conformance] test-result statement -> {test_result_out} "
              f"(result {stmt['predicate']['result']}, subject {stmt['subject'][0]['digest']['sha256'][:12]}…, "
              f"statementDigest {verifier_block.statement_digest(stmt)[:12]}…)")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="proofbundle offline conformance harness")
    p.add_argument("--require-anchors", action="store_true",
                   help="fail (do not skip) if opentimestamps is unavailable for an anchor case")
    p.add_argument("--require-full-schema", action="store_true",
                   help="fail (do not fall back to the structural floor) if the full JSON Schema "
                        "validator did not judge the corpus")
    p.add_argument("--test-result-out", type=pathlib.Path, default=None,
                   help="write the run as an unsigned in-toto test-result statement (subject: the "
                        "measured build digest; configuration: the vector set) to this path")
    args = p.parse_args(argv)
    return run(require_anchors=args.require_anchors,
               require_full_schema=args.require_full_schema,
               test_result_out=args.test_result_out)


if __name__ == "__main__":
    sys.exit(main())
