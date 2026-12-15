#!/usr/bin/env python3
"""Generate the joint acceptance vectors over one synthetic obligation (issue 55), deterministically.

What the four cases show, over ONE decision, ONE outcome and ONE acceptance statement:

* joint-acceptance-a-outcome-bound: the outcome for delivery attempt A verifies under the executor key,
  bound to the decision receipt (decisionRef is its content root, requestedActionDigest its
  parametersDigest, two keys, two identities, the time window), to the effect bytes (the report), to the
  audience and to the nonce the relying party assigned to attempt A. Exit 0. No acceptance is given to
  this check, and it still exits 0: a missing acceptance is a condition of the relying party, not a
  failure of outcome verification.
* joint-acceptance-a-statement-amends-verified: the acceptance, a relation-statement/v0.1 under the
  service key with one `amends` edge over the content root of that outcome, verifies with the outcome
  attached under the executor key, the service key pinned for `amends`, resolution required and the
  target pinned to that outcome. Exit 0, lineage VERIFIED. `amends` stands in for an acceptance in this
  test; the closed vocabulary has no relation that means accepted.
* joint-acceptance-a-under-b-outcome-nonce-mismatch: the same valid outcome A, presented to a relying
  party that assigned attempt B (nonce challenge-attempt-B). Everything else is unchanged. Exit 2, the
  nonce binding fails.
* joint-acceptance-a-under-b-statement-unchanged: the acceptance over A, checked as above, still
  verifies (exit 0, VERIFIED). It binds outcome A and says nothing about the attempt; only
  validity.nonce of the outcome does, and that is the check that refuses A under B.

Inputs. The agreement (227 bytes) and the report (66 bytes) are the exact bytes of the synthetic,
nonfinancial specimen PG-OBL-001-NF, published in issue 55, and the relying-party policy (171 bytes) is
the one shipped with it; they are embedded below and checked against their published SHA-256 before
anything is written. They are data, never executed. The mapping follows the proposal in the issue: the
agreement is an inputSnapshot entry `agreement-revision-r1` (digest.sha256, application/json) of the
decision receipt, and the outcome carries the relying party's audience and nonce in validity. Two parts
of the native chain were left to this vector and are our proposal here, stated so they can be argued
with: the action encoding (parametersDigest = requestedActionDigest = SHA-256 of the RFC 8785 bytes of
{"next_action", "obligation_id"} from the agreement) and the effect (effectDigest = SHA-256 of the report
bytes). The policy digest stands in policyBoundary.policyDigest of the decision. Comparing the agreement
bytes, the policy digest and the delivery attempt id with the expected context stays with the relying
party; none of the calls in these cases does it.

Keys. Three Ed25519 TEST keys, derived from fixed public seeds (SHA-256 of a role label), so a rerun
writes byte-identical files. They are throwaway test keys and must never sign anything else: anyone can
derive them from this file.

Times. Fixed instants on 2026-12-14; the bound decision is evaluated AS OF 09:10:00Z
(--verification-time), so the cases do not expire with the wall clock.

Rerun: python conformance/relation/generate_joint_acceptance_vectors.py [OUT_DIR] (rewrites the four case
folders with the same bytes; OUT_DIR defaults to this folder, and tests write to a scratch folder and compare
bytes). Never hand-edit the generated files.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import stat
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "src"))
sys.path.insert(0, str(HERE))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from generate_vectors import V02, content_root_hex, edge, pub_of, subject_hex  # noqa: E402
from proofbundle import canonical  # noqa: E402
from proofbundle.decision import emit_decision_receipt  # noqa: E402
from proofbundle.outcome import emit_outcome_receipt  # noqa: E402
from proofbundle.relation_statement import emit_relation_statement  # noqa: E402

# --- the specimen, byte for byte (ASCII, compact JSON, no trailing newline) -------------------------
AGREEMENT = (b'{"acceptor":"reviewer-test","deliverable":"synthetic software test report",'
             b'"minimum_passed":3,"next_action":"archive-local-report","obligation_id":"obl-001",'
             b'"recipient":"relying-party-test","revision":"r1","suite":"demo-suite"}')
REPORT = b'{"failed":0,"passed":3,"suite":"demo-suite","tests":["a","b","c"]}'
POLICY = (b'{"financial_authority":false,"policy_id":"nonfinancial-review-001","requires_acceptance":true,'
          b'"requires_global_completeness":false,"reservation_scope":"obligation+action"}')
PUBLISHED = {
    "agreement": (AGREEMENT, 227, "03a331737fdbc6b540910bd4af64fa063ba1b64caf8a23df0b4005b5a078f81f"),
    "report": (REPORT, 66, "1a6ca38f85141292da7bcc9e30dff82cdd2ed1de1740d83134fa84487aab23b6"),
    "policy": (POLICY, 171, "d0fbd736591795b9f83861f1f4d8bc82ac04867f9c4e4dcc90ae4ed99b89e18e"),
}

AUDIENCE = "relying-party-test"
NONCE_A, NONCE_B = "challenge-attempt-A", "challenge-attempt-B"
MAKER_ID = "https://example.org/joint-acceptance/decision-maker-test"
EXECUTOR_ID = "https://example.org/joint-acceptance/executor-test"
VERIFICATION_TIME = "2026-12-14T09:10:00Z"

ATTRIBUTION = ("PayGod (hamadalmunyif), synthetic nonfinancial specimen PG-OBL-001-NF and the proposed "
               "mapping, b7n0de/proofbundle issue 55; b7n0de joint vector "
               "(conformance/relation/generate_joint_acceptance_vectors.py, 2026-12-14)")
TEST_KEYS = ("deterministic Ed25519 TEST keys derived from fixed public seeds in "
             "conformance/relation/generate_joint_acceptance_vectors.py — never use them for anything else")
SPEC_REFS = ["docs/predicates/relation.md", "docs/predicates/action-outcome.md"]


#: The three TEST seeds, written out so that the shipped generator loads no key from anywhere: each is the
#: SHA-256 of b"proofbundle joint-acceptance vector, issue 55, TEST KEY, role: " + the role label, and a test
#: recomputes them. A seed computed at run time would read to the sdist check as key material from outside
#: (tests/test_sdist_ohne_signierwerkzeug.py); written out, it is what it is, a public throwaway test value.
_SEED_DECISION_MAKER = (b"\x7f\xec\x1a\x04\x28\xa9\x04\x50\x62\xc3\xa3\xd7\x01\x53\x05\xa3"
                        b"\xbf\xaa\xe7\x09\x66\xd8\x36\xe2\x79\x04\xef\xe8\x37\x6b\x56\x3b")
_SEED_EXECUTOR = (b"\x66\x2c\x4f\xb9\x4c\x82\xe4\x3d\xaf\x8c\x05\xbb\xfa\x00\xa0\x35"
                  b"\x31\x19\x81\xad\x3a\xd0\x36\xc8\x33\x47\xb2\xe2\xe8\x08\x9a\x04")
_SEED_ACCEPTANCE_SERVICE = (b"\xf5\x28\xdb\x4a\x1e\x3d\xef\x63\x99\x6a\x2b\x1e\x23\xcf\xd2\x06"
                            b"\x7a\x74\xc1\xcd\x0f\x65\xa1\xcf\xbf\x90\xc0\xb6\xc4\x1c\xe9\x13")
_TEST_SEEDS = {"decision maker": _SEED_DECISION_MAKER, "executor": _SEED_EXECUTOR,
               "acceptance service": _SEED_ACCEPTANCE_SERVICE}


def test_key(role: str) -> Ed25519PrivateKey:
    if role == "decision maker":
        return Ed25519PrivateKey.from_private_bytes(_SEED_DECISION_MAKER)
    if role == "executor":
        return Ed25519PrivateKey.from_private_bytes(_SEED_EXECUTOR)
    if role == "acceptance service":
        return Ed25519PrivateKey.from_private_bytes(_SEED_ACCEPTANCE_SERVICE)
    raise ValueError(f"no test key for role {role!r}")


def check_specimen() -> None:
    for name, (data, length, digest) in PUBLISHED.items():
        if len(data) != length or hashlib.sha256(data).hexdigest() != digest:
            sys.exit(f"HALT: the {name} bytes are not the published ones ({len(data)} bytes, "
                     f"{hashlib.sha256(data).hexdigest()})")


def jcs(obj) -> bytes:
    out = canonical.canonicalize_statement(obj)
    return out if isinstance(out, bytes) else out.encode()


def _bytes_of(fname: str, obj) -> bytes:
    if isinstance(obj, bytes):
        return obj
    if isinstance(obj, str):
        return obj.encode("utf-8")
    indent = 2 if fname == "case.json" else 1
    return (json.dumps(obj, indent=indent, ensure_ascii=False) + "\n").encode("utf-8")


#: A case folder is opened relative to OUT_DIR and never through a link, so a link planted in OUT_DIR cannot
#: redirect a write outside it (Codex issue55 r1, P1).
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
#: A file's bytes go into a NEW file under a fresh name that must not exist yet, never through a link; it is renamed
#: into place only when complete (Codex issue55 r2, P1).
_NEW_FILE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW


def _require_private(fd: int, what: str, *, private_staging: bool = False) -> os.stat_result:
    """The precondition the write boundary rests on (Codex issue55 r3, P1, the owner's choice A): the directory open as
    FD belongs to the user running the generator and no other user may write it. A staging directory must also be
    closed to others entirely (mode 0700), so nobody else can even reach a file while it is being written. Otherwise
    HALT before anything is written."""
    st = os.fstat(fd)
    if st.st_uid != os.geteuid():
        sys.exit(f"HALT: {what} does not belong to the user running the generator; nothing written")
    if (st.st_mode & 0o077) if private_staging else _others_may_write(st):
        sys.exit(f"HALT: {what} is open to other users (mode {stat.S_IMODE(st.st_mode):o}); nothing written")
    return st


def _others_may_write(st: os.stat_result) -> bool:
    """True if a user other than the owner may write the directory: write for others, or write for a group that is
    not the owner's own private group (same id as the owner's primary group, same name as the owner, no listed
    members). A umask of 002 with user private groups, the default on many Linux systems, stays allowed."""
    if st.st_mode & 0o002:
        return True
    if not st.st_mode & 0o020:
        return False
    try:
        import grp  # noqa: PLC0415
        import pwd  # noqa: PLC0415
        g, own = grp.getgrgid(st.st_gid), pwd.getpwuid(os.geteuid())
    except (ImportError, KeyError):
        return True
    return not (st.st_gid == own.pw_gid and g.gr_name == own.pw_name and not g.gr_mem)


def _replace_file(d_fd: int, stage_fd: int, label: str, fname: str, data: bytes, still_in_place) -> None:
    """Put DATA under FNAME in the case folder open as D_FD, without ever opening an existing file for writing.

    An existing FNAME must be one regular file with one hard link, else HALT (the documented rule). The bytes go into
    a file created exclusively in the private staging directory STAGE_FD. Before the bytes and again before the
    rename, that file must have exactly one link, and STILL_IN_PLACE() must confirm that the case folder is still the
    entry it was opened as in OUT_DIR; else HALT, the file is removed from the staging directory and nothing reaches
    the case folder. Then it is renamed into the case folder. So a hard link added to the old file keeps the old
    bytes, a link put in place of FNAME is replaced as a name, and no other user can link or move what is being
    written, because the staging directory, OUT_DIR and the case folder are closed to them."""
    try:
        st = os.lstat(fname, dir_fd=d_fd)
    except FileNotFoundError:
        st = None
    if st is not None and (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1):
        what = "a symbolic link" if stat.S_ISLNK(st.st_mode) else f"{st.st_nlink} links"
        sys.exit(f"HALT: {label}/{fname} is not a single regular file ({what}); not written")
    tmp = f"{fname}.new"
    try:
        fd = os.open(tmp, _NEW_FILE_FLAGS, 0o600, dir_fd=stage_fd)
    except OSError as e:
        sys.exit(f"HALT: {label}/{fname} cannot be created as a new file ({e.strerror}); not written")
    try:
        with os.fdopen(fd, "wb") as fh:
            if os.fstat(fh.fileno()).st_nlink != 1:
                raise RuntimeError(f"HALT: the new file for {label}/{fname} got a second name before its bytes; nothing written")
            fh.write(data)
            fh.flush()
            os.fchmod(fh.fileno(), 0o644)
            if os.fstat(fh.fileno()).st_nlink != 1:
                raise RuntimeError(f"HALT: the new file for {label}/{fname} got a second name; not put in place")
        if not still_in_place():
            raise RuntimeError(f"HALT: the case folder {label} is no longer the folder it was opened as in OUT_DIR; not written")
        os.replace(tmp, fname, src_dir_fd=stage_fd, dst_dir_fd=d_fd)
    except BaseException as e:
        try:
            os.unlink(tmp, dir_fd=stage_fd)
        except OSError:
            pass
        if isinstance(e, RuntimeError):
            sys.exit(str(e))
        if isinstance(e, OSError):
            sys.exit(f"HALT: {label}/{fname} was not replaced ({e.strerror}); the old file is as it was")
        raise


def write_folder(name: str, files: dict, out: pathlib.Path) -> None:
    """Write one case folder under OUT_DIR through directory descriptors, never through a link.

    Precondition, enforced: OUT_DIR and the case folder belong to the user running the generator and no other user may
    write them, else HALT before anything is written. Under that precondition no other user can create, rename or
    replace an entry in them. The folder is opened relative to OUT_DIR with O_NOFOLLOW; each file is written in a
    private staging directory (mode 0700) inside OUT_DIR and renamed into the case folder by _replace_file, which
    halts if the new file got a second name or the case folder was moved. A file outside OUT_DIR is never opened for
    writing.

    Not covered, stated: the same user and root can change anything they like between any two steps; a process with
    their rights is trusted. Whoever can write OUT_DIR can also replace or read the results once they are there."""
    try:
        out_fd = os.open(out, _DIR_FLAGS)
    except OSError as e:
        sys.exit(f"HALT: OUT_DIR {out} is not a plain directory ({e.strerror}); nothing written")
    try:
        _require_private(out_fd, f"OUT_DIR {out}")
        try:
            os.mkdir(name, 0o755, dir_fd=out_fd)
        except FileExistsError:
            pass
        try:
            d_fd = os.open(name, _DIR_FLAGS, dir_fd=out_fd)
        except OSError as e:
            sys.exit(f"HALT: {name} in OUT_DIR is not a plain directory ({e.strerror}); nothing written into it")
        stage = f".{name}.{os.getpid()}.staging"
        try:
            d_st = _require_private(d_fd, f"{name} in OUT_DIR")

            def still_in_place() -> bool:
                try:
                    now = os.lstat(name, dir_fd=out_fd)
                except OSError:
                    return False
                return stat.S_ISDIR(now.st_mode) and (now.st_dev, now.st_ino) == (d_st.st_dev, d_st.st_ino)
            try:
                os.mkdir(stage, 0o700, dir_fd=out_fd)
            except OSError as e:
                sys.exit(f"HALT: staging directory {stage} cannot be created in OUT_DIR ({e.strerror}); nothing written")
            stage_fd = os.open(stage, _DIR_FLAGS, dir_fd=out_fd)
            try:
                _require_private(stage_fd, f"staging directory {stage}", private_staging=True)
                for fname, obj in files.items():
                    _replace_file(d_fd, stage_fd, name, fname, _bytes_of(fname, obj), still_in_place)
            finally:
                os.close(stage_fd)
                try:
                    os.rmdir(stage, dir_fd=out_fd)
                except OSError:
                    pass
        finally:
            os.close(d_fd)
    finally:
        os.close(out_fd)
    print("wrote", name)


def case(case_id: str, kind: str, expected: dict, rationale: str, **extra) -> dict:
    c = {"caseId": case_id, "kind": kind, "input": "receipt.json", "pub": "pub.b64", "expected": expected,
         "attribution": ATTRIBUTION, "specRefs": SPEC_REFS, "rationale": rationale, "testKeys": TEST_KEYS}
    c.update(extra)
    return c


def build(*, decision_overrides: dict | None = None, outcome_overrides: dict | None = None) -> dict:
    """The signed objects of the vector, deterministically. Without overrides these are exactly the bytes
    main() writes. Tests pass overrides to get validly signed counter-examples under the same test keys
    (another decision, another requested action digest, another decisionRef), so each binding can be
    falsified on its own with every other input still matching."""
    maker, executor, service = test_key("decision maker"), test_key("executor"), test_key("acceptance service")
    agreement_digest = hashlib.sha256(AGREEMENT).hexdigest()
    action = jcs({"next_action": "archive-local-report", "obligation_id": "obl-001"})
    action_digest = hashlib.sha256(action).hexdigest()

    decision_predicate = {
        "schemaVersion": "0.1.0",
        "decisionId": "urn:uuid:5a1e5a1e-0001-4001-8001-000000000055",
        "decisionType": "preActionAuthorization",
        "decidedAt": "2026-12-14T09:00:00Z",
        "recordedAt": "2026-12-14T09:00:01Z",
        "decisionMaker": {"id": MAKER_ID},
        "agent": {"id": "agent://example/joint-acceptance/archiver-test"},
        "principal": {"id": "workload://example/joint-acceptance/obligation-obl-001"},
        "proposedAction": {"actionType": "tool.call",
                           "target": {"name": "archive-local-report"},
                           "parametersDigest": {"sha256": action_digest}},
        "inputSnapshot": [{"name": "agreement-revision-r1", "digest": {"sha256": agreement_digest},
                           "mediaType": "application/json"}],
        "policyBoundary": {"policyEngine": "test", "policyId": "nonfinancial-review-001",
                           "policyDigest": {"sha256": hashlib.sha256(POLICY).hexdigest()},
                           "decisionPath": "test.joint_acceptance.allow"},
        "evidenceRefs": [],
        "decision": {"verdict": "ALLOW", "reasonCodes": ["policy.satisfied"],
                     "humanReadableSummary": "Synthetic test: archive the local report of obligation obl-001.",
                     "obligations": [], "allowedScope": ["obligation:obl-001"]},
        "notChecked": [{"field": "serviceAcceptance", "reason": "outOfScope",
                        "impact": "Acceptance is a separate statement the relying party requires."}],
        "decisionChangeConditions": [],
        "privacy": {"rawInputsIncluded": False},
        "validity": {"audience": [AUDIENCE], "nonce": "decision-obl-001-r1",
                     "expiresAt": "2026-12-15T09:00:00Z"},
    }
    decision_predicate.update(decision_overrides or {})
    decision = emit_decision_receipt(decision_predicate, maker, strict=True)

    outcome_predicate = {
        "schemaVersion": "0.1.0",
        "outcomeId": "urn:uuid:5a1e5a1e-0002-4002-8002-00000000000a",
        "decisionRef": {"sha256": content_root_hex(decision)},
        "executor": {"id": EXECUTOR_ID},
        "requestedActionDigest": {"sha256": action_digest},
        "effectDigest": {"sha256": hashlib.sha256(REPORT).hexdigest()},
        "status": "executed",
        "performedAt": "2026-12-14T09:05:00Z",
        "recordedAt": "2026-12-14T09:05:01Z",
        "policyPurpose": "outcome",
        "validity": {"audience": [AUDIENCE], "nonce": NONCE_A},
    }
    outcome_predicate.update(outcome_overrides or {})
    outcome = emit_outcome_receipt(outcome_predicate, executor, strict=True)
    outcome_root = content_root_hex(outcome)

    acceptance_predicate = {
        "schemaVersion": "0.1.0",
        "statementId": "urn:uuid:5a1e5a1e-0003-4003-8003-00000000000a",
        "relationships": [edge(outcome_root, relation="amends",
                               targetSubjectDigest={"digestAlgorithm": "jcs-sha256-v1",
                                                    "digest": subject_hex(outcome)})],
    }
    acceptance = emit_relation_statement(acceptance_predicate, service)

    executor_pub, service_pub, maker_pub = pub_of(executor), pub_of(service), pub_of(maker)
    acceptance_policy = {"schema": V02, "policy_id": "joint-acceptance-attempt",
                         "relations": {"relation_signer": {"amends": {"mode": "pinned", "keys": [service_pub]}},
                                       "require_relation_resolution": ["amends"],
                                       "require_relation_target": {"amends": [outcome_root]}}}
    return {"decision": decision, "outcome": outcome, "acceptance": acceptance, "acceptance_policy": acceptance_policy,
            "executor_pub": executor_pub, "service_pub": service_pub, "maker_pub": maker_pub,
            "action_digest": action_digest, "outcome_root": outcome_root}


def main(out: pathlib.Path = HERE) -> None:
    check_specimen()
    v = build()
    decision, outcome, acceptance, acceptance_policy = v["decision"], v["outcome"], v["acceptance"], v["acceptance_policy"]
    executor_pub, service_pub, maker_pub = v["executor_pub"], v["service_pub"], v["maker_pub"]

    def outcome_files() -> dict:
        return {"receipt.json": outcome, "pub.b64": executor_pub, "decision.json": decision,
                "decision_pub.b64": maker_pub, "artifact.json": REPORT, "agreement.json": AGREEMENT}

    def binding(nonce: str) -> dict:
        return {"aud": AUDIENCE, "nonce": nonce, "decision": "decision.json", "decisionPub": "decision_pub.b64",
                "decisionMakerId": MAKER_ID, "executorId": EXECUTOR_ID, "effect": "artifact.json",
                "verificationTime": VERIFICATION_TIME}

    write_folder("joint-acceptance-a-outcome-bound", {**outcome_files(), "case.json": case(
        "joint-acceptance-a-outcome-bound", "outcome_binding", {"exitCode": 0},
        "Delivery attempt A, matched: the outcome verifies under the executor key, bound to the decision "
        "receipt (content root, parametersDigest, two keys, two identities, decidedAt <= performedAt < "
        "expiresAt), to the report bytes as its effect, and to the audience and nonce the relying party "
        "assigned to attempt A. No acceptance is given and the check still exits 0: a missing acceptance is a "
        "relying-party condition, not an outcome-verification failure. agreement.json is the agreement whose "
        "digest the decision's inputSnapshot entry agreement-revision-r1 carries; comparing those bytes is "
        "left to the relying party.",
        binding=binding(NONCE_A))}, out)

    write_folder("joint-acceptance-a-under-b-outcome-nonce-mismatch", {**outcome_files(), "case.json": case(
        "joint-acceptance-a-under-b-outcome-nonce-mismatch", "outcome_binding",
        {"exitCode": 2, "errorContains": "nonce mismatch"},
        "Valid outcome A presented under the independently assigned attempt B: the same receipt, decision, "
        "keys, effect and audience as joint-acceptance-a-outcome-bound, only the relying party's nonce is "
        "challenge-attempt-B. The nonce binding fails, exit 2. The signature, the decision binding and the "
        "effect still hold; the refusal comes from validity.nonce alone.",
        binding=binding(NONCE_B))}, out)

    statement_files = {"receipt.json": acceptance, "pub.b64": service_pub, "related_o.json": outcome,
                       "policy.json": acceptance_policy}
    write_folder("joint-acceptance-a-statement-amends-verified", {**statement_files, "case.json": case(
        "joint-acceptance-a-statement-amends-verified", "relation_statement",
        {"exitCode": 0, "lineage": "VERIFIED"},
        "The acceptance for attempt A: a relation statement under the pinned service key with one amends "
        "edge over the content root of outcome A, with outcome A attached under the executor key, "
        "require_relation_resolution for amends and require_relation_target pinned to outcome A. Exit 0, "
        "lineage VERIFIED. amends stands in for an acceptance in this test; none of the seven relations "
        "means accepted. The first relation-statement vector whose target is an action outcome.",
        related=["related_o.json"], relatedPubs=[executor_pub], policy="policy.json")}, out)

    write_folder("joint-acceptance-a-under-b-statement-unchanged", {**statement_files, "case.json": case(
        "joint-acceptance-a-under-b-statement-unchanged", "relation_statement",
        {"exitCode": 0, "lineage": "VERIFIED"},
        "The second half of A under B: the acceptance over outcome A, checked exactly as in "
        "joint-acceptance-a-statement-amends-verified, still verifies (exit 0, VERIFIED). It binds outcome A "
        "and carries nothing about the delivery attempt. What refuses A under attempt B is the outcome's "
        "validity.nonce (joint-acceptance-a-under-b-outcome-nonce-mismatch), so a relying party has to run "
        "both checks.",
        related=["related_o.json"], relatedPubs=[executor_pub], policy="policy.json")}, out)
    print("done")


if __name__ == "__main__":
    main(pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE)
