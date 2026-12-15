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

Rerun: python conformance/relation/generate_joint_acceptance_vectors.py OUT_DIR. OUT_DIR must not exist yet: the
generator creates it and writes the four case folders into it, with the same bytes on every run. Copying them into
conformance/relation is a step of the user; tests write to a new scratch folder and compare the bytes with the committed
ones. Never hand-edit the generated files.
"""
from __future__ import annotations

import errno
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


#: A folder is opened relative to its parent and never through a link (Codex issue55 r1, P1).
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
#: A file is created new under a name that must not exist yet, never through a link (Codex issue55 r2, P1).
_NEW_FILE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
#: Extended attributes that carry an access control list on Linux (POSIX, NFSv4, richacl). A folder with one may be open
#: to another user whatever its mode bits say (Codex issue55 r4, P1).
_ACL_XATTRS = frozenset({"system.posix_acl_access", "system.posix_acl_default", "system.nfs4_acl", "system.richacl"})


def _require_no_acl(fd: int, what: str) -> None:
    """HALT unless the folder open as FD carries no ACL. Where the platform offers no way to list extended attributes
    (os.listxattr, Linux), the generator cannot tell and stops."""
    listxattr = getattr(os, "listxattr", None)
    if listxattr is None:
        sys.exit(f"HALT: {what} cannot be checked for an ACL on this platform; nothing is written into it")
    try:
        names = set(listxattr(fd))
    except OSError as e:
        if e.errno in (errno.ENOTSUP, errno.EOPNOTSUPP):
            return  # a file system without extended attributes holds no ACL either
        sys.exit(f"HALT: the ACL of {what} cannot be read ({e.strerror}); nothing is written into it")
    found = sorted(names & _ACL_XATTRS)
    if found:
        sys.exit(f"HALT: {what} carries an ACL ({', '.join(found)}); nothing is written into it")


def _require_stable_parent(pfd: int, what: str) -> None:
    """Codex issue55 r5, P1: between creating a new folder and opening it, whoever may rename entries in its parent could
    put another folder in its place. HALT before anything is created unless no other user can: the parent belongs to the
    user running the generator or to root, and it either carries the sticky bit (then only the owner of an entry, the owner
    of the parent and root may rename that entry) or no other user may write it (no write bit for group or others, no ACL).
    This narrows the owner's choice A, which left the parent unchecked; it is named in the docstring, CHANGELOG and PR."""
    st = os.fstat(pfd)
    if st.st_uid not in (os.geteuid(), 0):
        sys.exit(f"HALT: the parent of {what} belongs to another user, who could put another folder in its place; nothing written")
    if st.st_mode & stat.S_ISVTX:
        return
    if st.st_mode & 0o022:
        sys.exit(f"HALT: the parent of {what} may be written by another user (mode {stat.S_IMODE(st.st_mode):o}, no sticky "
                 "bit), who could put another folder in its place; nothing written")
    _require_no_acl(pfd, f"the parent of {what}")


def _make_private_dir(name: str, dir_fd: int, what: str) -> tuple:
    """Create the folder NAME relative to DIR_FD, which must not exist yet, with mode 0700, open it without following a
    link and check, before anything changes it, that it belongs to the user running the generator, has exactly mode 0700,
    carries no ACL and is empty. Returns (descriptor, stat). Otherwise HALT before anything is written into it; the new
    folder may then remain, empty. The mode is never set afterwards: a umask that takes bits from 0700 stops the run."""
    try:
        os.mkdir(name, 0o700, dir_fd=dir_fd)
    except FileExistsError:
        sys.exit(f"HALT: {what} already exists; the generator writes only into a new folder it creates itself")
    except OSError as e:
        sys.exit(f"HALT: {what} cannot be created ({e.strerror})")
    try:
        fd = os.open(name, _DIR_FLAGS, dir_fd=dir_fd)
    except OSError as e:
        sys.exit(f"HALT: {what} cannot be opened as a plain directory ({e.strerror}); nothing is written into it")
    try:
        st = os.fstat(fd)
        if st.st_uid != os.geteuid():
            sys.exit(f"HALT: {what} does not belong to the user running the generator; nothing is written into it")
        if stat.S_IMODE(st.st_mode) != 0o700:
            sys.exit(f"HALT: {what} has mode {stat.S_IMODE(st.st_mode):o}, not 700; nothing is written into it")
        _require_no_acl(fd, what)
        if os.listdir(fd):
            sys.exit(f"HALT: {what} is not empty; nothing is written into it")
    except OSError as e:
        os.close(fd)
        sys.exit(f"HALT: {what} cannot be checked ({e.strerror}); nothing is written into it")
    except BaseException:
        os.close(fd)
        raise
    return fd, st


def _still_names(path: pathlib.Path, st: os.stat_result) -> bool:
    """True if PATH names, without following a link, the folder whose stat is ST."""
    try:
        now = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(now.st_mode) and (now.st_dev, now.st_ino) == (st.st_dev, st.st_ino)


def _scope(done: list, partial: tuple | None, folders: dict) -> str:
    """Which case folders a stop leaves behind: written completely, written in part (with the files written) and not written."""
    teil = partial if partial and partial[1] else None
    if not done and not teil:
        return "no case folder was written"
    rest = [n for n in folders if n not in done and not (teil and n == teil[0])]
    out = [f"written before the stop: {', '.join(done) or 'none'}"]
    if teil:
        out.append(f"partly written: {teil[0]} ({', '.join(teil[1])})")
    out.append(f"not written: {', '.join(rest) or 'none'}")
    return "; ".join(out)


def write_all(out: pathlib.Path, folders: dict) -> None:
    """Write FOLDERS ({case folder: {file name: bytes}}) into OUT_DIR, a NEW folder the generator creates itself.

    The boundary (the owner's choice A after Codex issue55 r4, narrowed after r5): OUT_DIR must not exist yet. Before it is
    created, its parent must be safe from other users (_require_stable_parent: it belongs to the user or root and has the
    sticky bit or no write for others), so no other user can put another folder in its place between creating and
    opening it. The generator creates OUT_DIR and each case folder with mode 0700, checks before the first byte that each
    belongs to the user running it, has exactly that mode, carries no ACL and is empty, and halts otherwise, also on a
    platform where it cannot check for an ACL. Every file is created new through directory descriptors, never through a
    link. So no other user can create, rename, replace, link or read an entry in OUT_DIR.

    Right after creating OUT_DIR and at the final check after the last file, the generator checks that the path OUT_DIR
    names the folder it writes. If OUT_DIR no longer names it at the final check, the generator reports that the path has
    changed; a move undone before that check is not seen. A stop names the case folders written completely, in part and
    not at all. Not covered, stated: the same user and root can change anything they like between any two steps."""
    name = out.name
    if name in ("", ".", ".."):
        sys.exit(f"HALT: OUT_DIR {out} does not name a new folder")
    try:
        pfd = os.open(out.parent, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as e:
        sys.exit(f"HALT: the parent of OUT_DIR {out} cannot be opened ({e.strerror}); nothing written")
    try:
        _require_stable_parent(pfd, f"OUT_DIR {out}")
        out_fd, out_st = _make_private_dir(name, pfd, f"OUT_DIR {out}")
    finally:
        os.close(pfd)
    done, partial = [], None
    try:
        if not _still_names(out, out_st):
            sys.exit(f"HALT: the path {out} no longer names the folder the generator created; nothing written")
        for cname, files in folders.items():
            partial = (cname, [])
            try:
                d_fd, _ = _make_private_dir(cname, out_fd, f"{cname} in OUT_DIR")
            except SystemExit as e:
                sys.exit(f"{e.code}; {_scope(done, partial, folders)}")
            try:
                for fname, data in files.items():
                    fd = os.open(fname, _NEW_FILE_FLAGS, 0o644, dir_fd=d_fd)
                    partial[1].append(fname)
                    with os.fdopen(fd, "wb") as fh:
                        fh.write(data)
            except OSError as e:
                sys.exit(f"HALT: {cname}/{fname} could not be written ({e.strerror}); {_scope(done, partial, folders)}")
            finally:
                os.close(d_fd)
            done.append(cname)
            partial = None
            print("wrote", cname)
        if not _still_names(out, out_st):
            sys.exit(f"HALT: the path {out} no longer names the folder the generator wrote, at the final check; the "
                     f"{len(done)} case folders are in that folder, not at {out}")
    finally:
        os.close(out_fd)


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


def main(out: pathlib.Path) -> None:
    check_specimen()
    v = build()
    folders: dict = {}

    def write_folder(name: str, files: dict, _out) -> None:
        # every case is built first; write_all then writes them all, so a computation error leaves no folder behind
        folders[name] = {fname: _bytes_of(fname, obj) for fname, obj in files.items()}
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
    write_all(out, folders)
    print("done")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: generate_joint_acceptance_vectors.py OUT_DIR  (a new folder; the generator creates it)", file=sys.stderr)
        sys.exit(2)
    main(pathlib.Path(sys.argv[1]))
