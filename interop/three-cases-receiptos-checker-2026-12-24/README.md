# Three cases: was the removal approved before the run?

This folder holds three synthetic cases for one question that a valid signature leaves open: did the approval exist before the run it allows? It also holds the report of an independent check of the cases, made with ReceiptOS Checker.

All data are invented. All keys are test keys made by `build_cases.py` for one build, and their private parts were never written to disk. They are not for real use.

## The cases

In the story behind the cases, A was approved before the run, B was approved afterwards with an earlier time written into it, and C is the same approval without a witness.

In every case the input, the output, the audit log, the policy and the signed approval are the same bytes. The approval says 09:55 in all three, and the run says 10:00. Only the witness evidence differs.

| Case | Approval signature | Policy | Removal of `k1` | Prior approval |
|---|---|---|---|---|
| A | valid | match | as approved | before: the witness cosigned the log with the approval in it at 09:58 |
| B | valid | match | as approved | after: the witness cosigned it at 10:20 |
| C | valid | match | as approved | open: no independent evidence |

## The anchor

1. The approver signs an approval that names the SHA-256 digests of the input, the policy and the action.
2. The approval becomes an entry in an append-only log. The log signs a checkpoint.
3. A witness, run by neither side, cosigns that checkpoint before the run. The cosignature carries the time.
4. The reader checks the approval, the inclusion proof and the cosignature with pinned keys, and compares the time with the start of the run.

`run_names_anchor/` goes one step further. The runner signs a start record that names the proof file from case A. That record can only have been written after the proof existed.

## Where the evidence is

- **Run time.** `case_A/run.json`, `case_B/run.json` and `case_C/run.json` hold the start of the run as the runner states it, 10:00:00Z. `run_names_anchor/run_start.json` is a start record that the runner signed (`run_start.bundle.json`, key `runner_pub` in `keys.json`). It names the SHA-256 of `case_A/approval.tlog-proof`.
- **Witness checkpoints.** `case_A/approval.tlog-proof` and `case_B/approval.tlog-proof` hold the inclusion proof of the approval, the checkpoint the log signed and the witness cosignature with its time: 09:58:00Z in A, 10:20:00Z in B. Case C has no such file. All keys are in `keys.json`.

## Recompute it

```sh
python -m pip install "proofbundle>=7.0.0"
python check_cases.py
```

`check_cases.py` answers four questions per case: signature, policy, removal and prior approval. When `expected.json` contains a non-null JSON value, the script compares it with the three cases, prints `as expected` and exits with 0 if they match; otherwise it prints `NOT as expected` and exits with 1. If the file is absent or contains `null`, it does not make the comparison.

The log proof can also be checked on the command line. The values stand in `keys.json`.

```sh
proofbundle verify-proof case_A/approval.tlog-proof --payload-file case_A/approval.json \
  --log-vkey "<log_vkey>" --expected-origin log.example/approvals \
  --witness-vkey "<witness_vkey>" --threshold 1 --json
```

proofbundle checks the cosignature and reports its time. The comparison with the start of the run is done by `check_cases.py`. `keys.json` also holds two keys that a checker must not accept as the witness: `log_key_as_witness_vkey`, the log's own key under the witness name, and `unknown_witness_vkey`, a key that signed nothing here.

Questions your checker can answer:

- Does the approval verify, and does it name this input, this policy and this action?
- Is exactly the approved row gone, and does the audit log say the same?
- Does it keep the permission (who approved) apart from the time (when a witness saw the approval)?
- What does it report for B, where the witness time is after the run, and for C, where there is no witness evidence?

If your checker reads these cases, we would like to hear what it reports, for B and C above all. An issue in this repository is the way to tell us.

## An independent check

`independent/ReceiptOS-Three-Cases-EN.pdf` is the work of Pavlo Tvardovskyi, creator of ReceiptOS Checker (https://github.com/pipavlo82/receiptos-checker). It lies here unchanged and with his permission, and it is not under the licence of this folder. Its SHA-256 is d14b75606db63f23e0223cd7b31256cf69f7c2e39bc7b94a688374906e2122cf.

The report states what was checked:

- ReceiptOS Checker 0.3.0, with its profile for deletions and schema 1.0, compared `input.csv` with `output.csv`, used `policy.csv` for permission and checked `audit_log.jsonl` against the change. For A, B and C it reports the deletion in scope, the audit trace matching the CSV files and no unauthorized ID. In each case `k1` was dropped from p101 and `m1` kept, and a separate full-row check found no other edits. The three reports were byte-identical. The checker read neither timestamp.
- The report states that the approval verifies with the approver's test key, that its digests match `input.csv`, `policy.csv` and `action.json`, and that in A and B the approval is included in the same signed checkpoint and the witness signature verifies. Next to these checks it names proofbundle 7.0.0. The witness time against the stated start: 09:58 in A, 2 minutes before, "Supported if the test timestamps are trusted"; 10:20 in B, 20 minutes after, "Open. The approval could have existed earlier"; none in C, "Open. No witness proof was supplied".
- All 30 SHA-256 values of the archive it was given matched. That archive, with the SHA-256 579ced4da0b8482914caf8688349cee96405cba667ed35f17118bc58d26a229d, held the 29 files of this folder other than this README, `LICENSE`, `MANIFEST.sha256` and the report, byte for byte, together with an earlier README and its sum list.

Its stated scope: one machine simulated all roles and clocks, each case was checked separately, and the test keys and timestamps cannot establish who approved the change or when the run took place.

## What this does not show

- **The witness is simulated.** One machine made all keys and set all times. A real test needs a witness that neither side runs.
- **Open is not a no.** In C the files do not answer the question.
- **B is not proof of a late approval.** The witness time is after the run. An earlier approval that nobody lodged stays possible.
- **The start time of the run is the runner's own word.** The signed start record names the proof from A, so it is younger than that proof. It does not show on its own when the run began.
- **Who may approve is a separate question.** The keys here stand for roles, not for people.

## Measured with

`check_cases.py` printed `as expected` with proofbundle 7.0.1 from PyPI under Python 3.11.15, with proofbundle 7.0.0 from PyPI under Python 3.10.12, and with the source of this repository at f5dcafa0 under Python 3.10.12. The `verify-proof` command above, run with 7.0.1, verified the proofs of A and B, with the witness times 1798106280 and 1798107600 (09:58:00Z and 10:20:00Z), and reported `"ok": false` for the proof of A with `log_key_as_witness_vkey` as the witness key.

## Files and licence

Check the files with `sha256sum -c MANIFEST.sha256`. The cases, the scripts and this README are under the MIT licence in `LICENSE`. The report under `independent/` is not; see above. `tests/test_interop_three_cases_receiptos_checker.py` runs `check_cases.py` against the source of this repository and plants changes that must turn exactly the answers they touch.

Assisted by little helpers.
