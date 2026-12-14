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
party; no native check below does it.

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
import pathlib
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


def test_key(role: str) -> Ed25519PrivateKey:
    seed = hashlib.sha256(b"proofbundle joint-acceptance vector, issue 55, TEST KEY, role: "
                          + role.encode("ascii")).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def check_specimen() -> None:
    for name, (data, length, digest) in PUBLISHED.items():
        if len(data) != length or hashlib.sha256(data).hexdigest() != digest:
            sys.exit(f"HALT: the {name} bytes are not the published ones ({len(data)} bytes, "
                     f"{hashlib.sha256(data).hexdigest()})")


def jcs(obj) -> bytes:
    out = canonical.canonicalize_statement(obj)
    return out if isinstance(out, bytes) else out.encode()


def write_folder(name: str, files: dict, out: pathlib.Path) -> None:
    d = out / name
    d.mkdir(exist_ok=True)
    for fname, obj in files.items():
        if isinstance(obj, bytes):
            (d / fname).write_bytes(obj)
        elif isinstance(obj, str):
            (d / fname).write_text(obj, encoding="utf-8")
        elif fname == "case.json":
            (d / fname).write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        else:
            (d / fname).write_text(json.dumps(obj, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print("wrote", name)


def case(case_id: str, kind: str, expected: dict, rationale: str, **extra) -> dict:
    c = {"caseId": case_id, "kind": kind, "input": "receipt.json", "pub": "pub.b64", "expected": expected,
         "attribution": ATTRIBUTION, "specRefs": SPEC_REFS, "rationale": rationale, "testKeys": TEST_KEYS}
    c.update(extra)
    return c


def main(out: pathlib.Path = HERE) -> None:
    check_specimen()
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
