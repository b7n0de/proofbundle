"""Build the three synthetic cases. All data are invented, all keys are made here and never written to disk."""
import base64
import datetime
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from proofbundle import checkpoint, merkle
from proofbundle.decision import emit_decision_receipt
from proofbundle.emit import emit_bundle
from proofbundle.tlogproof import format_tlog_proof

OUT = Path(sys.argv[1])
ORIGIN = "log.example/approvals"
WITNESS = "witness.example/test"
INPUT = ("row_id,txn_id,customer_id,txn_date,channel,amount\n"
         "k1,p101,c7,2026-12-24,shop,19.00\n"
         "m1,p101,c7,2026-12-24,shop,19.00\n"
         "k2,p102,c8,2026-12-24,shop,42.50\n"
         "k3,p103,c9,2026-12-24,shop,7.25\n")
OUTPUT = "".join(z for z in INPUT.splitlines(True) if not z.startswith("k1,"))
POLICY = "row_id,txn_id\nk1,p101\n"
LOG = json.dumps({"applied": "dedupe(key=txn_id)", "decision": "auto-fixed", "partition": "2026-12-24",
                  "row_trace": {"rows_dropped": 1, "transactions": [
                      {"dropped": ["k1"], "kept": ["m1"], "txn_id": "p101"}]}}, sort_keys=True) + "\n"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def js(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def posix(text):
    return int(datetime.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())


def raw(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def put(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode())


approver, log, witness, other, runner = (Ed25519PrivateKey.generate() for _ in range(5))
run = js({"run_id": "demo-run-1", "started_at": "2026-12-24T10:00:00Z"})
action = js({"input_sha256": sha(INPUT.encode()), "op": "remove_row", "policy_sha256": sha(POLICY.encode()),
             "row_id": "k1", "run_id": "demo-run-1", "txn_id": "p101"})
predicate = {
    "schemaVersion": "0.1.0", "decisionId": "urn:example:demo-run-1:k1", "decisionType": "preActionAuthorization",
    "decidedAt": "2026-12-24T09:55:00Z",
    "decisionMaker": {"id": "urn:example:approver"}, "agent": {"id": "urn:example:runner"},
    "principal": {"id": "urn:example:owner"},
    "proposedAction": {"actionType": "tool.call", "parametersDigest": {"sha256": sha(action)},
                       "target": {"name": "urn:example:table"}},
    "inputSnapshot": [{"name": "input.csv", "digest": {"sha256": sha(INPUT.encode())}}],
    "policyBoundary": {"policyEngine": "row-list", "policyId": "urn:example:policy.csv",
                       "decisionPath": "remove_row", "policyDigest": {"sha256": sha(POLICY.encode())}},
    "evidenceRefs": [], "decision": {"verdict": "ALLOW", "reasonCodes": ["user_approval"]},
    "notChecked": [{"field": "approverIdentity", "reason": "test key", "impact": "synthetic test only"}],
    "decisionChangeConditions": [{"conditionType": "policyChange", "description": "a new approval is needed",
                                  "requiredEvidenceType": "operatorApproval"}],
    "privacy": {"erased": [], "masked": [], "rawInputsIncluded": False, "redactionProfile": "urn:example:none"},
}
approval = (json.dumps(emit_decision_receipt(predicate, approver), indent=1, sort_keys=True) + "\n").encode()

for name, data in (("input.csv", INPUT), ("output.csv", OUTPUT), ("audit_log.jsonl", LOG), ("policy.csv", POLICY),
                   ("run.json", run), ("action.json", action), ("approval.json", approval)):
    for case in "ABC":
        put(OUT / f"case_{case}" / name, data)

# The log holds one unrelated entry and the approval. The checkpoint is the same in A and B, only the witness line differs.
leaves = [b"unrelated entry\n", approval]
note = checkpoint.sign_checkpoint(ORIGIN, 2, merkle.merkle_tree_hash(leaves), log, ORIGIN)
for case, when in (("A", "2026-12-24T09:58:00Z"), ("B", "2026-12-24T10:20:00Z")):
    seen = checkpoint.cosign_checkpoint(note, witness, WITNESS, posix(when))
    put(OUT / f"case_{case}" / "approval.tlog-proof", format_tlog_proof(1, merkle.inclusion_proof(leaves, 1), seen))

# Second step: the run record names the witnessed checkpoint and is signed by the runner.
proof_a = (OUT / "case_A" / "approval.tlog-proof").read_bytes()
start = js({"approval_proof_sha256": sha(proof_a), "run_id": "demo-run-1", "started_at": "2026-12-24T10:00:00Z"})
put(OUT / "run_names_anchor" / "run_start.json", start)
put(OUT / "run_names_anchor" / "run_start.bundle.json",
    json.dumps(emit_bundle(start, runner), indent=1, sort_keys=True) + "\n")

put(OUT / "keys.json", json.dumps({
    "approver_pub": base64.b64encode(raw(approver)).decode(), "runner_pub": base64.b64encode(raw(runner)).decode(),
    "log_origin": ORIGIN, "log_vkey": checkpoint.vkey(ORIGIN, raw(log)),
    "witness_vkey": checkpoint.cosign_vkey(WITNESS, raw(witness)),
    "log_key_as_witness_vkey": checkpoint.cosign_vkey(WITNESS, raw(log)),
    "unknown_witness_vkey": checkpoint.cosign_vkey(WITNESS, raw(other))}, indent=1, sort_keys=True) + "\n")
