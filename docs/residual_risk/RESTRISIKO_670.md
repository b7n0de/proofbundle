# Residual risk, release 6.7.0

This file records findings for the 6.7.0 release and their stated status. It does not claim that the release is free of defects. Earlier findings and their recorded status remain documented in [the residual-risk record of 6.6.1](RESTRISIKO_661.md) and the records before it in this folder.

Each line names where it comes from, a file and its lines in the tree of this release.

## The record of 6.6.1 in this release

The findings that stay open after 6.6.1 are listed in [the 6.6.1 record](RESTRISIKO_661.md), and this record does not measure them again. Each keeps the state that record gives it until a measurement on the tree of a later release changes it. The residual-risk records moved from the repository root to this folder with pull request 561; their text is unchanged by the move.

## Open after this release

### Releases through 6.6.1 report CONSISTENCY as PASS on a statement of the caller

Under `requireConsistencyProof`, 6.7.0 reports CONSISTENCY as PASS only for a consistency proof verified on that call, an RFC 6962 consistency path or a CCF consistency receipt (CHANGELOG.md line 19). Releases through 6.6.1 reported PASS when the caller passed `consistency_confirmed=True` or a confirmed `ConsistencyVerificationResult`, with no proof checked on that path. The module stays EXPERIMENTAL and is not wired into a verify path (same line). A security advisory for this change is not part of this tree.

### Releases through 6.6.1 authenticate only the newest ArchiveTimeStamp

With a `stamp_policy`, 6.7.0 authenticates every ArchiveTimeStamp of a sequence under the key windows and hash horizons of the policy (CHANGELOG.md line 21). Without a policy, `verify_sequence` still authenticates the newest stamp alone, and the result says so in `renewal:older_stamps_unchecked` (line 31). No command-line path reaches `verify_sequence`, so none takes the policy (line 21).

### An envelope the DSSE verify commands cannot decode ends with exit 2

`decision verify`, `outcome verify`, `relation-statement verify`, `intoto --verify` and `svr --verify` end an envelope refused before any signature check with exit 2, where releases through 6.6.1 ended it with exit 1 (CHANGELOG.md lines 56 and 58). A caller that read exit 1 as a failed signature reads exit 2 for these envelopes now. A signature that was checked and does not verify stays exit 1.

### The receipt format of draft -04 is in the package, in no release scope

`show-eval` and `emit-eval` reach the format of draft-gruszka-signed-evaluation-receipts-04 only behind `--format eval-receipt-v1`, and the format is EXPERIMENTAL and in no release scope (CHANGELOG.md line 26; docs/release_scope/6.7.0.md lines 41 to 50). The format is not released before a reader in Rust meets every vector of the draft in verdict and step (`scripts/rust_parity_registry.json`, entry `proofbundle.signed_eval_receipt.verify_signed_eval_receipt`, status PENDING). There is no Rust reader of the format in this tree.

### Three items are known and not in this release

- No option of `cli.py` binds `evidenceRefs` to the evidence bytes on the command line (docs/release_scope/6.7.0.md line 84).
- Regression tests for fifteen findings of an earlier review and its 58 counter-cases are not measured for this release; a search of `tests/` found none, and a search alone does not show that all are missing (line 85).
- Conformance to the test package of draft-gruszka-audit-decision-receipts-11 is not part of this release: `decision.py` and `outcome.py` carry the identifiers of revision -10 (line 86).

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
