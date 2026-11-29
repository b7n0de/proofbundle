# Residual risk, release 6.7.0

This file records findings for the 6.7.0 release and their stated status. It does not claim that the release is free of defects. Earlier findings and their recorded status remain documented in [the residual-risk record of 6.6.1](RESTRISIKO_661.md) and the records before it in this folder.

Each line names where it comes from, a file and its lines in the tree of this release.

## The record of 6.6.1 in this release

The findings that stay open after 6.6.1 are listed in [the 6.6.1 record](RESTRISIKO_661.md), and this record does not measure them again. Each keeps the state that record gives it until a measurement on the tree of a later release changes it. The residual-risk records moved from the repository root to this folder with pull request 561; their text is unchanged by the move.

### What the 6.6.1 record names for 6.7.0

By the owner's choice of 2026-11-21 the first finding of the reading of tree size and consistency is closed first in 6.7.0 (RESTRISIKO_661.md line 34): CONSISTENCY is PASS only for a consistency proof verified on that call (CHANGELOG.md line 19).

Three items that owner choices place in 6.7.0 are not part of this tree: that `proofbundle scitt match` reads the algorithm of the protected header (RESTRISIKO_661.md line 51, the owner's choice of 2026-11-21), the two caller flags that put a property into a signed SVR (line 55, the owner's choice of 2026-11-22), and the four surfaces at which an integer that cannot be written raises where a result is promised, as one property over every surface that returns a result (line 61, the owner's choice of 2026-11-22). Measured from v6.6.1 to this tree: `src/proofbundle/scitt_statement_id.py`, `src/proofbundle/persample.py`, `src/proofbundle/evalclaim.py`, `src/proofbundle/policy.py` and `src/proofbundle/evidence_pack.py` are unchanged, and no changed line of `src/proofbundle/intoto.py` names `prereg_verified` or `anchor_verified`. `src/proofbundle/public_transparency.py` changes for the entry of CHANGELOG.md line 19, and since then a policy with a witness-quorum threshold past the integer budget is refused (src/proofbundle/public_transparency.py lines 287 to 294); whether a threshold of 10**700 still raises under the limit 640 is not measured here.

The other items that record names for 6.7.0 are not closed in this release, and its CHANGELOG section names no change for them: the three open points of the readings of the `cnf` fix (RESTRISIKO_661.md line 26), four findings of the reading of tree size and consistency (lines 37 to 40), the SD-JWT issuer with ES256 in the Rust verifier (line 50; tools/pb_verify_rs/src/main.rs line 1106 still accepts only `EdDSA`) and the ten findings of the readings of the release candidate at bcdb8146 (lines 74 to 83). Of the files they name, `src/proofbundle/cli.py`, `src/proofbundle/intoto.py`, `src/proofbundle/trust_pack.py` and `tools/pb_verify_rs/src/main.rs` change in this release for other entries of CHANGELOG.md, and the others are unchanged since v6.6.1; the items are not measured again here. The CHANGELOG section names no change either for the items the 6.6.0 record assigns to the first cycle after its tag (RESTRISIKO_660.md lines 43, 57, 70 and 82).

### Corrections to the wording of the 6.6.1 record

A comparison of the 6.6.1 record with the protocols of its probes on 2026-11-22, at f170c168, the head 6.6.1 landed from, found five sentences whose wording says more or other than the protocols show. None of them concerns a behaviour. By the owner's choice of 2026-11-22 they are corrected here, and the tree of 6.6.1 keeps them as they are. The line numbers are those of [the 6.6.1 record](RESTRISIKO_661.md) in this tree; the lines of `src/proofbundle/trust_pack.py` are those of the tree of 6.6.1.

- Line 76 says that an SVR written with the exporter's own clock verified at both heads. The control passed `time_created="2026-11-20T09:00:00Z"` itself, and no probe called `export_svr_dsse` without `time_created`. Measured is a passed time with `Z`; that the exporter's own clock writes the same form is read, not measured.
- Line 81 names, for 257 root keyIds, only the form in which one of them is no key id. The form with 257 known key ids was measured in the same readings, with exit 2 and the budget text of the Rust verifier, at v6.6.0 as well (the second finding of the section "Two findings of the second re-reading of 6.6.1" below).
- Line 81 names `src/proofbundle/trust_pack.py` lines 160 to 165 for the rules Python reads before the root role. Those lines carry two of the five measured forms, an unknown top-level field and a missing required field; `expires`, the version chain and the key of 31 bytes are read between lines 166 and 313.
- Line 81 says "version 2 without `prevVersionDigest`". Measured was version 2 with `prevVersionDigest` set to null: the member is present, and the text of Python reads "requires a non-null prevVersionDigest".
- Line 61 speaks of four modules and four files. The four surfaces lie in five files, `persample.py`, `evalclaim.py`, `policy.py`, `evidence_pack.py` and `public_transparency.py`, and `git diff --stat v6.6.0 034c7fba` over all five printed nothing: the statement holds, the count does not.

## Open after this release

### Releases through 6.6.1 report CONSISTENCY as PASS on a statement of the caller

Under `requireConsistencyProof`, 6.7.0 reports CONSISTENCY as PASS only for a consistency proof verified on that call, an RFC 6962 consistency path or a CCF consistency receipt (CHANGELOG.md line 19). Releases through 6.6.1 reported PASS when the caller passed `consistency_confirmed=True` or a confirmed `ConsistencyVerificationResult`, with no proof checked on that path. The module stays EXPERIMENTAL and is not wired into a verify path (same line). A security advisory for this change is not part of this tree.

### Releases through 6.6.1 authenticate only the newest ArchiveTimeStamp

With a `stamp_policy`, 6.7.0 authenticates every ArchiveTimeStamp of a sequence under the key windows and hash horizons of the policy (CHANGELOG.md line 21). Without a policy, `verify_sequence` still authenticates the newest stamp alone, and the result says so in `renewal:older_stamps_unchecked` (line 31). No command-line path reaches `verify_sequence`, so none takes the policy (line 21).

### An envelope the DSSE verify commands cannot decode ends with exit 2

`decision verify`, `outcome verify`, `relation-statement verify`, `intoto --verify` and `svr --verify` end an envelope refused before any signature check with exit 2, where releases through 6.6.1 ended it with exit 1 (CHANGELOG.md lines 42 and 44). A caller that read exit 1 as a failed signature reads exit 2 for these envelopes now. A signature that was checked and does not verify stays exit 1.

### The receipt format of draft -04 is in the package, in no release scope

`show-eval` and `emit-eval` reach the format of draft-gruszka-signed-evaluation-receipts-04 only behind `--format eval-receipt-v1`, and the format is EXPERIMENTAL and in no release scope (CHANGELOG.md line 26; docs/release_scope/6.7.0.md lines 41 to 50). The format is not released before a reader in Rust meets every vector of the draft in verdict and step (`scripts/rust_parity_registry.json`, entry `proofbundle.signed_eval_receipt.verify_signed_eval_receipt`, status PENDING). There is no Rust reader of the format in this tree.

### Three items are known and not in this release

- No option of `cli.py` binds `evidenceRefs` to the evidence bytes on the command line (docs/release_scope/6.7.0.md line 84).
- Regression tests for fifteen findings of an earlier review and its 58 counter-cases are not measured for this release; a search of `tests/` found none, and a search alone does not show that all are missing (line 85).
- Conformance to the test package of draft-gruszka-audit-decision-receipts-11 is not part of this release: `decision.py` and `outcome.py` carry the identifiers of revision -10 (line 86).

### Two findings of the second re-reading of 6.6.1

A second re-reading of the documents of 6.6.1 ran on 2026-11-22 at f170c168, the head 6.6.1 landed from, with 034c7fba as a control. By the owner's choice of 2026-11-22, a finding below the line that it made against a sentence of 6.6.1 goes into this record and not into a further commit of 6.6.1. The sentences stand in the tree of 6.6.1 as they were. Both findings are P3 by the reader and by the builder.

- The 6.6.1 entry of CHANGELOG.md on `treeSizeExpectation.actualSource` (line 65) names `checkpoint` for a policy `merkle.trusted_checkpoints` entry that names the root and the tree size of the bundle. Measured at f170c168 with `--verification-time` two days back and a `validUntil` one day back: exit 0, `historical_policy_status: PASS` and `actualSource: stated`; the control without both gave `checkpoint`. SPEC.md line 518 says "at the current time", and the CHANGELOG entry does not.
- Row PR551 of docs/release_scope/6.6.1.md (line 33) says that `pb_verify_rs verify-trust-pack-threshold` gives exit 2 with the first error of Python. For a pack with a root threshold of 0 and 257 root keyIds that are all known key ids, Python reports `roles.root: keyIds has 257 entries (> budget.witnesses=256)` and Rust `verification budget exceeded: witnesses = 257 > limit 256`, each with exit 2. RESTRISIKO_661.md line 81 names only the form in which one of the 257 is no key id.

The same re-reading noted, without a script, that the sentence of RESTRISIKO_661.md line 59 on every bundle with such an integer would not hold for a bundle whose audit path has more than 256 steps. It is read, not measured.

### main may fail the plugin pin case from the tag until the pin commit

Expected from the rule the test states, not measured. `tests/test_plugin_pin_is_the_newest_release.py` accepts pins to the preceding release only while the clone holds no tag of the version of the tree (lines 16 to 22). The plugins pin 6.6.1 in the tree of this release (plugins/proofbundle/server/proofbundle_mcp.py line 3 and plugins/proofbundle-guard/hooks/proofbundle_gate.py line 23070, landed with pull request 558). Once the tag v6.7.0 stands, the same window as in RESTRISIKO_661.md line 93 opens until the commit that moves the pins, a pull request of its own after 6.7.0 is on PyPI. Register entry `PIN-CASE-RED-FROM-TAG-UNTIL-PIN-COMMIT-04`.

### Repository tools

- The `pypi` environment admits only tags `v*` and has no required reviewer, so no further approval stands between the push of the tag and the upload: the tag push is the release decision (RELEASE.md lines 116 to 120).
- The release workflows pin the build frontend and the build backend through `.github/build-constraints.txt`; the file is unchanged since 6.6.1 (`git diff --stat v6.6.1 746c68db -- .github/build-constraints.txt` printed nothing).

### Not measured at this snapshot

This record was written before the release candidate existed. The following are not measured in this tree, and their results are not recorded here:

- the canonical mutation run over the full operator list of `scripts/mutation_check.py` at the release candidate;
- the adversarial deep-gate run on the release candidate;
- the budget axis on the reference machine (`audit_artifacts/360/budget_axis_latest.json`);
- the 24-hour fuzz soak, which runs in parallel to the release and is named as a residual risk until its result is recorded;
- an external audit, which has not taken place.

A gap in the mutation run or a red binding check stops the tag. The pre-tag audit runs on the release candidate when its signed receipt is produced (audit_artifacts/670/README.md), which is after this record.

## What 6.7.0 does not claim

The negative list of docs/NON_CLAIMS.md stands for this release with one item more than for 6.6.1: a trusted timestamp does not show from when a revocation takes effect (lines 35 to 39, added by pull request 567). A receipt does not prove the semantic truth of a result, fairness, safety, generalization, the right threshold or metric, or that a model or dataset is what its name suggests (lines 22 to 39). It does not replace an audit, in-toto, SLSA or a transparency log (lines 43 to 47). A verified decision receipt is not an authorization token and does not prove that a decision was correct or that an action happened (lines 58 to 69). A verified enclave Attestation Result does not prove that the enclave is genuine (lines 131 to 134).

## What this file does not say

It does not say that the findings above are the only open ones. A finding that is not listed here is not shown to be absent.
