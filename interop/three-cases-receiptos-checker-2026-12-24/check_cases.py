"""Check cases A, B and C with proofbundle 7.0.0. Run: python check_cases.py [folder]

Four questions per case, answered one by one:
  signature   does the approval verify under the approver's key, and is it about this action?
  policy      are the input, the policy and the action the ones the approval names?
  removal     is exactly the approved row gone, and does the audit log say the same?
  prior       did a witness cosign a log that holds the approval before the run started?
"open" means that the files do not answer the question. It is not a "no".
"""
import base64
import csv
import datetime
import hashlib
import json
import sys
from pathlib import Path

from proofbundle.bundle import verify_bundle
from proofbundle.decision import verify_decision_receipt
from proofbundle.tlogproof import verify_tlog_proof


def sha(data):
    return hashlib.sha256(data).hexdigest()


def clock(posix):
    return datetime.datetime.fromtimestamp(posix, datetime.timezone.utc).strftime("%H:%M:%SZ")


def started(folder):
    text = json.loads((folder / "run.json").read_bytes())["started_at"]
    return int(datetime.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())


def rows(path):
    return list(csv.DictReader(path.read_text(encoding="utf-8").splitlines()))


def signature(folder, keys):
    result = verify_decision_receipt(json.loads((folder / "approval.json").read_bytes()),
                                     base64.b64decode(keys["approver_pub"]), strict=True,
                                     action_bytes=(folder / "action.json").read_bytes())
    return "valid" if result["ok"] is True and result["action_bytes_ok"] is True else "not valid"


def policy(folder):
    payload = json.loads(base64.b64decode(json.loads((folder / "approval.json").read_bytes())["payload"]))
    named = payload["predicate"]
    action = json.loads((folder / "action.json").read_bytes())
    rule, data = sha((folder / "policy.csv").read_bytes()), sha((folder / "input.csv").read_bytes())
    same = (named["policyBoundary"]["policyDigest"]["sha256"] == rule == action["policy_sha256"]
            and named["inputSnapshot"][0]["digest"]["sha256"] == data == action["input_sha256"])
    return "match" if same else "mismatch"


def removal(folder):
    before, after = rows(folder / "input.csv"), rows(folder / "output.csv")
    gone = [r for r in before if r not in after]
    extra = [r for r in after if r not in before]
    action = json.loads((folder / "action.json").read_bytes())
    allowed = {(r["row_id"], r["txn_id"]) for r in rows(folder / "policy.csv")}
    logged = [(row, t["txn_id"]) for line in (folder / "audit_log.jsonl").read_text().splitlines()
              for t in json.loads(line)["row_trace"]["transactions"] for row in t["dropped"]]
    pairs = [(r["row_id"], r["txn_id"]) for r in gone]
    fine = (not extra and len(before) - len(after) == len(gone) and pairs == logged
            and pairs == [(action["row_id"], action["txn_id"])] and set(pairs) <= allowed)
    return "as approved" if fine else "differs"


def prior(folder, keys):
    path = folder / "approval.tlog-proof"
    if not path.exists():
        return "open", "no independent evidence supplied"
    result = verify_tlog_proof(path.read_text(encoding="utf-8"), (folder / "approval.json").read_bytes(),
                               keys["log_vkey"], [keys["witness_vkey"]], threshold=1,
                               expected_origin=keys["log_origin"])
    if result["ok"] is not True:
        return "open", "the evidence supplied does not verify"
    seen = next(iter(result["witnesses"].values()))["timestamp"]
    if not seen:
        return "open", "the witness states no time"
    begin = started(folder)
    if seen < begin:
        return "before", f"witness {clock(seen)}, run {clock(begin)}"
    return "after", f"witness {clock(seen)}, run {clock(begin)}; an earlier approval is neither shown nor ruled out"


def run_names_anchor(root, keys, proof):
    """Does the runner's signed start record name this very proof? Then the record is younger than the proof.

    It does not show on its own when the run began.
    """
    folder = root / "run_names_anchor"
    bundle = json.loads((folder / "run_start.bundle.json").read_bytes())
    payload = (folder / "run_start.json").read_bytes()
    if (verify_bundle(bundle).ok is not True or base64.b64decode(bundle["payload_b64"]) != payload
            or bundle["signature"]["public_key_b64"] != keys["runner_pub"]):
        return "record not valid"
    return "named" if json.loads(payload)["approval_proof_sha256"] == sha(proof.read_bytes()) else "not named"


def report(root):
    keys = json.loads((root / "keys.json").read_bytes())
    table = {}
    for case in "ABC":
        folder = root / f"case_{case}"
        answer, why = prior(folder, keys)
        table[case] = {"signature": signature(folder, keys), "policy": policy(folder),
                       "removal": removal(folder), "prior": answer, "why": why}
    return table, {c: run_names_anchor(root, keys, root / f"case_{c}" / "approval.tlog-proof") for c in "AB"}


if __name__ == "__main__":
    where = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent
    cases, named = report(where)
    print(f"{'case':5}{'signature':11}{'policy':10}{'removal':13}{'prior approval':16}reason")
    for name, line in cases.items():
        print(f"{name:5}{line['signature']:11}{line['policy']:10}{line['removal']:13}{line['prior']:16}{line['why']}")
    print("run start record names the proof of A:", named["A"], "| of B:", named["B"])
    expected = json.loads((where / "expected.json").read_bytes()) if (where / "expected.json").exists() else None
    if expected is not None:
        same = {c: {k: v for k, v in line.items() if k != "why"} for c, line in cases.items()} == expected
        print("as expected" if same else "NOT as expected")
        sys.exit(0 if same else 1)
