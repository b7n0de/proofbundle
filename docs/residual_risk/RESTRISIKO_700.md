# Residual risk, release 7.0.0

This file records findings for the 7.0.0 release, prepared as 6.7.0, and their stated status. It does not claim that the release is free of defects. Earlier findings and their recorded status remain documented in [the residual-risk record of 6.6.1](RESTRISIKO_661.md) and the records before it, in this folder and, for 6.0.0 and 6.1.0, in the repository root.

Each line names where it comes from, a file and its lines in the tree of this release; an entry of CHANGELOG.md is named by its title, the words in bold that open the entry, quoted in curly quotation marks, and a title does not move when entries are added above it; code is named by the name of its function.

## The record of 6.6.1 in this release

The findings that stay open after 6.6.1 are listed in [the 6.6.1 record](RESTRISIKO_661.md), and this record does not measure them again. Each keeps the state that record gives it until a measurement on the tree of a later release changes it. The residual-risk records moved from the repository root to this folder with pull request 561, except RESTRISIKO_600.md and RESTRISIKO_610.md, which stand in the root; the text of the moved records is unchanged by the move.

### What the 6.6.1 record names for 6.7.0, now 7.0.0

By the owner's choice of 2026-11-21 the first finding of the reading of tree size and consistency is closed first in this release, planned as 6.7.0 (RESTRISIKO_661.md line 34): CONSISTENCY is PASS only for a consistency proof verified on that call (CHANGELOG.md, entry “CONSISTENCY is PASS only for a consistency proof verified on that call (issue 557)”).

The three items that owner choices place in 6.7.0, now 7.0.0, are closed in this release, each by a pull request of its own. `proofbundle scitt match` checks a signature only under a protected header that names Ed25519 (RESTRISIKO_661.md line 51, the owner's choice of 2026-11-21; pull request 575, CHANGELOG.md entry “`scitt match` checks a signature only under a protected header that names Ed25519”). The two caller flags that put a property into a signed SVR are refused, and the package checks both properties itself (RESTRISIKO_661.md line 55, the owner's choice of 2026-11-22; pull request 574, CHANGELOG.md entries “An SVR property about the preregistration or the anchors is checked by the package (owner item 3 of the release plan)” and “Breaking for a caller that passed `prereg_verified=True` or `anchor_verified=True` to `svr_properties` or `export_svr_dsse`”). An integer that cannot be written in decimal no longer escapes a surface that promises a result, as one property over every surface that returns one (RESTRISIKO_661.md line 61, the owner's choice of 2026-11-22; pull request 573, CHANGELOG.md entry “An integer that cannot be written in decimal no longer escapes a surface that promises a result”): it holds the four surfaces of that record, the witness-quorum threshold of `public_transparency.evaluate_public_transparency` among them, and one more that the property found, the producer `sdjwt_issue.present_with_key_binding`, and the docstring of `budget.render_safe` now says what it writes for such an integer (RESTRISIKO_661.md line 68 names the sentence). The findings register of this release carries the third of these items as a closed entry at P2, the higher of the stages its readers gave, Register entry `UNWRITABLE-INTEGER-ESCAPES-A-RESULT-SURFACE-01`. It carries the first two as closed entries at P2 each, the stage a reading of the release pull request gave on 2026-11-30, as no earlier source states one, both below the line that reserves P0 and P1 for the shipped verifier (RESTRISIKO_661.md line 72): Register entry `SCITT-MATCH-SIGNATURE-CHECKED-UNDER-ANY-HEADER-ALG-01` and Register entry `SVR-CALLER-FLAGS-SIGNED-AS-CHECKED-PROPERTIES-01`.

The other items that record names for 6.7.0, now 7.0.0, are not closed in this release, and its CHANGELOG section names no change for them: the three open points of the readings of the `cnf` fix (RESTRISIKO_661.md line 26), four findings of the reading of tree size and consistency (lines 37 to 40), the SD-JWT issuer with ES256 in the Rust verifier (line 50; `verify_sdjwt_issuer` in tools/pb_verify_rs/src/main.rs still accepts only `EdDSA`) and the ten findings of the readings of the release candidate at bcdb8146 (lines 74 to 83). Of the files they name, `src/proofbundle/cli.py`, `src/proofbundle/evalclaim.py`, `src/proofbundle/intoto.py`, `src/proofbundle/policy.py`, `src/proofbundle/trust_pack.py`, `tools/pb_verify_rs/src/main.rs`, SPEC.md and CROSS_IMPLEMENTATION_REPORT.md change in this release for other entries of CHANGELOG.md, and the others are unchanged since v6.6.1 (`git diff --quiet v6.6.1` over twenty files they name); the items are not measured again here. The CHANGELOG section names no change either for the items the 6.6.0 record assigns to the first cycle after its tag (RESTRISIKO_660.md lines 43, 57, 70, 78 and 82).

### Corrections to the wording of the 6.6.1 record

A comparison of the 6.6.1 record with the protocols of its probes on 2026-11-22, at f170c168, the head 6.6.1 landed from, found five sentences whose wording says more or other than the protocols show. None of them concerns a behaviour. By the owner's choice of 2026-11-22 they are corrected here, and the tree of 6.6.1 keeps them as they are. The line numbers are those of [the 6.6.1 record](RESTRISIKO_661.md) in this tree; the lines of `src/proofbundle/trust_pack.py` are those of the tree of 6.6.1.

- Line 76 says that an SVR written with the exporter's own clock verified at both heads. The control passed `time_created="2026-11-20T09:00:00Z"` itself, and no probe called `export_svr_dsse` without `time_created`. Measured is a passed time with `Z`; that the exporter's own clock writes the same form is read, not measured.
- Line 81 names, for 257 root keyIds, only the form in which one of them is no key id. The form with 257 known key ids was measured in the same readings, with exit 2 and the budget text of the Rust verifier, at v6.6.0 as well (the second finding of the section "Two findings of the second re-reading of 6.6.1" below).
- Line 81 names `src/proofbundle/trust_pack.py` lines 160 to 165 for the rules Python reads before the root role. Those lines carry two of the five measured forms, an unknown top-level field and a missing required field; `expires`, the version chain and the key of 31 bytes are read between lines 166 and 313.
- Line 81 says "version 2 without `prevVersionDigest`". Measured was version 2 with `prevVersionDigest` set to null: the member is present, and the text of Python reads "requires a non-null prevVersionDigest".
- Line 61 speaks of four modules and four files. The four surfaces lie in five files, `persample.py`, `evalclaim.py`, `policy.py`, `evidence_pack.py` and `public_transparency.py`, and `git diff --stat v6.6.0 034c7fba` over all five printed nothing: the statement holds, the count does not.

## Open after this release

### Releases through 6.6.1 report CONSISTENCY as PASS on a statement of the caller

Under `requireConsistencyProof`, 7.0.0 reports CONSISTENCY as PASS only for a consistency proof verified on that call, an RFC 6962 consistency path or a CCF consistency receipt (CHANGELOG.md, entry “CONSISTENCY is PASS only for a consistency proof verified on that call (issue 557)”). Releases through 6.6.1 reported PASS when the caller passed `consistency_confirmed=True` or a confirmed `ConsistencyVerificationResult`, with no proof checked on that path. The module stays EXPERIMENTAL and is not wired into a verify path (same entry). A security advisory for this change is not part of this tree.

### Releases through 6.6.1 authenticate only the newest ArchiveTimeStamp

With a `stamp_policy`, 7.0.0 authenticates every ArchiveTimeStamp of a sequence under the key windows and hash horizons of the policy (CHANGELOG.md, entry “`renewal.verify_sequence` can judge every ArchiveTimeStamp of a sequence, not only the newest”). Under the same policy the hash algorithm of the data digests must be named and be before its horizon at V, because the sequence never re-hashes the data (same entry). Without a policy, `verify_sequence` still authenticates the newest stamp alone, and the result says so in `renewal:older_stamps_unchecked` (entry “`verify_sequence` without a stamp policy says what it did not check”). No command-line path reaches `verify_sequence`, so none takes the policy (the first of these entries).

### An envelope the DSSE verify commands cannot decode ends with exit 2

`decision verify`, `outcome verify`, `relation-statement verify`, `intoto --verify` and `svr --verify` end an envelope refused before any signature check with exit 2, where releases through 6.6.1 ended it with exit 1 (CHANGELOG.md, entries “`decision verify`, `outcome verify` and `relation-statement verify` end an envelope they cannot decode with exit 2, not as a crypto failure” and “`intoto --verify` and `svr --verify` end an envelope they cannot decode with exit 2 as well”). A caller that read exit 1 as a failed signature reads exit 2 for these envelopes now. A signature that was checked and does not verify stays exit 1.

### A caller that passes True for an SVR property gets an error

`svr_properties` and `export_svr_dsse` refuse `prereg_verified=True` and `anchor_verified=True` with a `BundleFormatError` that names the argument replacing them (CHANGELOG.md, entry “Breaking for a caller that passed `prereg_verified=True` or `anchor_verified=True` to `svr_properties` or `export_svr_dsse`”). A caller that passed either flag to a release through 6.6.1 and got a signed SVR gets this error from 7.0.0 on. False, the default, is accepted as before, and no module, CLI path or plugin of this repository passed either flag (same entry).

### The Rust dependency audit carries two exceptions with a review date

`tools/pb_verify_rs/.cargo/audit.toml` lists RUSTSEC-2026-0620 (curve25519-dalek) with a review by 2026-12-29 and RUSTSEC-2023-0071 (rsa) with a review by 2026-12-27 (lines 7 to 45). Neither is fixed in this release. For RUSTSEC-2026-0620 the upgrade needs ed25519-dalek 3, a major version change, and the `rust-parity` job checks on every run that the reason for the exception still holds, among them that the backend the advisory names is not built and that the review date has not passed (CHANGELOG.md, entry “The Rust dependency audit lists RUSTSEC-2026-0620 and checks why it does not apply”). The proof harness `formal/z381_pruefentscheidung` carries the same two advisories with the same review dates in its own `formal/z381_pruefentscheidung/.cargo/audit.toml` (lines 15 to 49), and the `decision-proof` workflow checks the same premise for it and audits its dependencies (CHANGELOG.md, entry “The proof harness `formal/z381_pruefentscheidung` is audited like the verifier it builds”).

### The receipt format of draft -04 is in the package, in no release scope

`show-eval` and `emit-eval` reach the format of draft-gruszka-signed-evaluation-receipts-04 only behind `--format eval-receipt-v1`, and the format is EXPERIMENTAL and in no release scope (CHANGELOG.md, entry “`proofbundle show-eval --format eval-receipt-v1` verifies a Signed Evaluation Receipt of draft-gruszka-signed-evaluation-receipts-04 (EXPERIMENTAL, in no release scope)”; docs/release_scope/7.0.0.md lines 49 to 58). The format is not released before a reader in Rust meets every vector of the draft in verdict and step (`scripts/rust_parity_registry.json`, entry `proofbundle.signed_eval_receipt.verify_signed_eval_receipt`, status PENDING). There is no Rust reader of the format in this tree.

### Three items are known and not in this release

- No option of `cli.py` binds `evidenceRefs` to the evidence bytes on the command line (docs/release_scope/7.0.0.md line 94).
- Regression tests for fifteen findings of an earlier review and its 58 counter-cases are not measured for this release; a search of `tests/` found none, and a search alone does not show that all are missing (docs/release_scope/7.0.0.md line 95).
- Conformance to the test package of draft-gruszka-audit-decision-receipts-11 is not part of this release: `decision.py` and `outcome.py` carry the identifiers of revision -10 (docs/release_scope/7.0.0.md line 96).

### Two findings of the second re-reading of 6.6.1

A second re-reading of the documents of 6.6.1 ran on 2026-11-22 at f170c168, the head 6.6.1 landed from, with 034c7fba as a control. By the owner's choice of 2026-11-22, a finding below the line that it made against a sentence of 6.6.1 goes into this record and not into a further commit of 6.6.1. The sentences stand in the tree of 6.6.1 as they were. Both findings are P3 by the reader and by the builder.

- The 6.6.1 entry of CHANGELOG.md on `treeSizeExpectation.actualSource` (entry “`verify --json` says whether the tree size it reports is bound”) names `checkpoint` for a policy `merkle.trusted_checkpoints` entry that names the root and the tree size of the bundle. Measured at f170c168 with `--verification-time` two days back and a `validUntil` one day back: exit 0, `historical_policy_status: PASS` and `actualSource: stated`; the control without both gave `checkpoint`. SPEC.md line 518 says "at the current time", and the CHANGELOG entry does not.
- Row PR551 of docs/release_scope/6.6.1.md (line 33) says that `pb_verify_rs verify-trust-pack-threshold` gives exit 2 with the first error of Python. For a pack with a root threshold of 0 and 257 root keyIds that are all known key ids, Python reports `roles.root: keyIds has 257 entries (> budget.witnesses=256)` and Rust `verification budget exceeded: witnesses = 257 > limit 256`, each with exit 2. RESTRISIKO_661.md line 81 names only the form in which one of the 257 is no key id.

The same re-reading noted, without a script, that the sentence of RESTRISIKO_661.md line 59 on every bundle with such an integer would not hold for a bundle whose audit path has more than 256 steps. It is read, not measured.

### main may fail the plugin pin case from the tag until the pin commit

Expected from the rule the test states, not measured. `tests/test_plugin_pin_is_the_newest_release.py` accepts pins to the preceding release only while the clone holds no tag of the version of the tree (lines 16 to 22). The plugins pin 6.6.1 in the tree of this release (plugins/proofbundle/server/proofbundle_mcp.py line 3 and plugins/proofbundle-guard/hooks/proofbundle_gate.py line 23070, landed with pull request 558). Once the tag v7.0.0 stands, the same window as in RESTRISIKO_661.md line 93 opens until the commit that moves the pins, a pull request of its own after 7.0.0 is on PyPI. Register entry `PIN-CASE-RED-FROM-TAG-UNTIL-PIN-COMMIT-04`.

### Repository tools

- The `pypi` environment admits only tags `v*` and has no required reviewer, so no further approval stands between the push of the tag and the upload: the tag push is the release decision (RELEASE.md lines 116 to 120).
- The release workflows pin the build frontend and the build backend through `.github/build-constraints.txt`; the file is unchanged since 6.6.1 (`git diff --stat v6.6.1 4ed2c97a -- .github/build-constraints.txt` printed nothing).

### Not measured at this snapshot

This record was written before the release candidate existed. The following are not measured in this tree, and their results are not recorded here:

- the canonical mutation run over the full operator list of `scripts/mutation_check.py` at the release candidate;
- the adversarial deep-gate run on the release candidate;
- the budget axis on the reference machine (`audit_artifacts/360/budget_axis_latest.json`); a counter-check without gate value ran in a cloud session at 0b2db1a25a00f44047bf4094dda09996eb920f9b under a build-host mark, so it is no reference measurement, and recorded 0 axes passed, 12 skipped and none broken, each skip for the case on cost at the limit, with a largest memory peak of 20926468 of 33554432 bytes;
- the 24-hour fuzz soak, which runs in parallel to the release and is named as a residual risk until its result is recorded;
- an external audit, which has not taken place.

A gap in the mutation run or a red binding check stops the tag. The pre-tag audit runs on the release candidate when its signed receipt is produced (audit_artifacts/700/README.md), which is after this record.

## Named limits of 7.0.0

By the owner's choice of 2026-12-06, 7.0.0 ships with the open limits named below; N12 and N13 are included for context although the findings register carries both as closed. A finding at P0 or P1 would stop the release, and none is open. Each row gives the id the finding carries, its stage, what it means in plain words, and where it is recorded. The findings register of this release (`audit_artifacts/findings_register_361.json`, version 7.0.0) carries the first nineteen as open and N12 and N13 as closed, each at the stage given here; `scripts/findings_register.py` reported 0 open P0/P1 over its 55 entries at the head of the last fixes of this release.

| Id | Stage | In plain words | Recorded in |
|---|---|---|---|
| N14 | P2 | A build host could in principle still reach a signing key: the receipt signer in the tree is defused, not removed, until a separate signing principal exists. | RESTRISIKO_600.md line 151 |
| N15 | P2 | The source archive (sdist) has the same content on every build but is not byte for byte the same, because each build writes the clock time into the archive. | RESTRISIKO_600.md line 152 |
| N17 | P2 | The Rust parity gate skips a source file it cannot read instead of failing, so it could pass over fewer files than it should; on the measured candidate every file was read. | RESTRISIKO_600.md line 181 |
| N18 | P2 | An install without the test extras runs one test red instead of skipping it, while the package description promises clean skips. | RESTRISIKO_600.md line 182 |
| N19 | P3 | The mutation gate sees only the tests that unittest finds, so its results cover part of the test suite. | RESTRISIKO_600.md line 182 |
| N20 | P3 | One mutation operator removes a memory limit, and its run was stopped before a result; it counts neither as caught nor as missed. | RESTRISIKO_600.md line 182 |
| N21 | P3 | A release check turns red on 2027-09-07 by design, when the anchor key expires, unless the key is rotated before. | RESTRISIKO_600.md line 206 |
| SHIPPED-TOOL-VERDICT-NOT-RE-RUN-01 | P3 | The package description says that several versions of mypy and ruff pass; only the number of files is checked again, not the result of each tool. | RESTRISIKO_610.md line 148 |
| ZAHL-IM-TEXT-STATT-PLATZHALTER-VERALTET-STILL-01 | P3 | A number written into a text goes stale when a later commit changes what it counts; only two such numbers are recomputed by a test. | RESTRISIKO_600.md line 336 |
| R640-B10-1 | P3 | Started without `python -I`, a startup file of a uv environment can run code before the third-party receipt verifier; with the documented command it did not. | RESTRISIKO_640.md line 17 |
| BUILD-PATH-TEST-READS-WORKFLOW-TEXT-01 | P3 | The test that every build path pins its build backend reads the text of the workflows and recognizes only some build commands. | RESTRISIKO_640.md line 22 |
| LOCAL-BUILD-COMMANDS-WITHOUT-PIN-01 | P3 | The local commands that check two builds for equality do not pin the build tools, so their result alone does not speak for the release candidate. | RESTRISIKO_640.md line 23 |
| EXPIRED-RECEIPT-OUTSIDE-POLICY-EXITS-3-01 | P3 | An expired receipt that also fails the policy ends with the policy's exit code 3, so exit 3 does not mean that the receipt is fresh. | RESTRISIKO_650.md line 19 |
| RUST-SDJWT-ISSUER-ES256-REFUSED-01 | P3 | The Rust verifier refuses an SD-JWT issuer signature with ES256 that the Python verifier accepts. | RESTRISIKO_661.md line 50 |
| RUST-TRUST-PACK-PQ-ROOT-NOT-COUNTED-01 | P3 | The Rust verifier does not count a post-quantum root key of a Trust Pack, which the Python verifier counts. | RESTRISIKO_661.md line 44 |
| KBJWT-DISCLOSURE-HASHED-BEFORE-LENGTH-BOUND-01 | P2 | While it looks for a key-binding disclosure, the verifier can hash an overlong presented segment before it bounds its length; this costs work and gives no wrong result. | RESTRISIKO_661.md line 26 |
| KB-CHECK-DETAIL-NAMES-A-BOUND-KEY-WHERE-NONE-IS-READ-01 | P2 | The message of a failed key-binding check can name a bound holder key where none is read; the result of the check is right. | RESTRISIKO_661.md line 26 |
| KB-POLICY-TEST-DOCSTRING-SAYS-NO-CNF-IS-READ-01 | P3 | A sentence in a test describes the key-binding rule as it was before a fix; the test itself checks what the code does now. | RESTRISIKO_661.md line 26 |
| PIN-CASE-RED-FROM-TAG-UNTIL-PIN-COMMIT-04 | P3 | Once the tag v7.0.0 exists, one repository test fails until a later pull request moves the plugins' pins to 7.0.0. | this record, line 72 |
| C700E-FX-01 | P2 | For a value of a caller's own type with the wrong form of a predicate, the command line ends with exit 1 instead of 2; whether 2 is owed is a question of the contract, left as it is. The stage follows from its kind, a wrong exit code, and was not set by a measurement. | the adversarial review of this release, before its fixes; no other file of this tree |
| TLOG-PROOF-STEP-OF-ANY-LENGTH-01 | P3 | The Python and the Rust verifier both accept a step of a tlog-proof inclusion path of any length, while building such a proof asks for 32 bytes. | the adversarial review of this release, preregistration of its seventh delta run, section 8; no other file of this tree |
| TLOG-PROOF-INDEX-TO-2-64-01 | P3 | The index of a tlog-proof may go up to 2^64−1 here and up to 2^63−1 in the reference implementation; the specification names no bound. | the adversarial review of this release, preregistration of its seventh delta run, section 8; no other file of this tree |
| FIXES-AFTER-THE-LAST-REVIEW-NOT-RE-READ-01 | P3 | The last fixes of this release, to the part of CommonMark the release page is held to, to the paragraphs on what `render_safe` and the reading take as an atom and to the guard of sentences on character classes, were read once more by one reader and not again by the adversarial review; what that reading left open stands in the two rows below. | `scripts/render_release.py`, `src/proofbundle/budget.py`, `src/proofbundle/canonical.py` and their tests; the title of one entry of CHANGELOG.md (entry “The conformance corpus holds the class of a DSSE envelope refused before any signature check, so the differential between Python and Rust sees a disagreement there”) and the same sentence in `release_notes/release-source.json` were reworded for the rule of the page |
| WALK-GUARD-TELLS-EXITS-BY-NAMES-01 | P2 | The test that holds the paragraph on `render_safe` to the exits of the reading that answer atom compares names collected from selected enclosing conditions; it does not capture every return or the complete condition of each such exit, so a change to them can escape it. | tests/test_the_walk_names_the_lists_of_the_reading_c700ed14.py, `_atomausgaenge` |
| SPACE-NAMES-WITHOUT-ALIASES-01 | P2 | The guard of sentences on character classes takes the names of white space from `unicodedata.name`, which gives U+0085 no name and knows no alias; a sentence is not recognized solely because it names a white space character by an alias such as NEXT LINE or NEL. | tests/test_the_page_rule_names_the_digits_and_capitals_each_form_reads_c700e9.py, `LEERZEICHEN_NAMEN` |
| RELEASE-PAGE-ORACLE-IS-MARKDOWN-IT-01 | P3 | The rule for the release page is compared with markdown-it, not with the renderer GitHub runs, and with GitHub's links without angle brackets only where linkify-it-py is installed. | tests/test_the_page_part_is_written_positively_c700ed14.py, docstring, paragraph LIMITS |
| N13 | P2 | A test of the review gate's waiting rule was recorded as depending on state outside the tree; whether it still does is not measured. Its review gate lives outside this repository. The findings register carries N13 as closed. | RESTRISIKO_600.md line 150 |
| N12 | P2 | The fixed time window of the pre-sweep that N12 names is gone since 2026-09-10, when the deadline began to grow with the number of tests replayed; the family of findings whose verdict depends on the load of the machine stays open. Both live outside this repository. The findings register carries N12 as closed; the family is not one of its entries. | RESTRISIKO_600.md line 149 |
| RELEASE-DRAFT-ASSETS-NOT-RE-COMPARED-01 | P3 | The release workflow compares the built wheel and sdist with the owner-signed candidate pair before any upload and records the digests it attests, but it does not compare those digests again right before it attaches the files to the draft release; the job that uploads to PyPI compares them again. The stage is the builder's; no reader staged it. | `.github/workflows/release.yml` lines 287 to 290, 304 to 343 and 436 to 453, against lines 482 to 517 |

The items that the 6.6.1 record and the 6.6.0 record place in this release and that it does not close (line 17 above), and the two findings of the second re-reading of 6.6.1 above (lines 65 and 66), stay open with the stage their record gives them. The three open points of RESTRISIKO_661.md line 26 and the finding of its line 50 stand in the table above under their register ids; the others follow, one row each. They are not measured again here: each row says what its record found, in the tree of that record's release, and its id names the record and the line. Items of earlier records that are neither open entries of the findings register nor placed in this release by their record keep the state their record gives them unless a later measurement changes it, and are not listed here; N12 and N13 above, closed in the register, are the exception.

| Id | Stage | In plain words | Recorded in |
|---|---|---|---|
| R661-37 | P3 | A policy pins a Merkle root by its bytes alone, without a tree size; read, not measured with a probe. | RESTRISIKO_661.md line 37 |
| R661-38 | P3 | The Merkle accumulator can restore an older state its key signed and cannot tell two diverging histories apart; continuity is left to the caller. | RESTRISIKO_661.md line 38 |
| R661-39 | P3 | An RFC 9162 consistency proof does not fix its second tree size, so it can verify under another second size; this matters where the sizes do not come from a signed source. | RESTRISIKO_661.md line 39 |
| R661-40 | P3 | The Rust command for SCITT consistency receipts takes no tree sizes and ends at best with `confirmed_without_tree_sizes`, a verdict that names the gap. | RESTRISIKO_661.md line 40 |
| R661-74 | P2 | `show-eval` and the Rust verifier refuse a bundle under a weak own key without naming the reason, where `proofbundle verify` names it; no such key was accepted. | RESTRISIKO_661.md line 74 |
| R661-75 | P2 | An SVR time written with a lower-case `t` or `z` verifies, and the exporter can write one; whether in-toto admits these forms was not read. | RESTRISIKO_661.md line 75 |
| R661-76 | P2 | An SVR that 6.6.0 wrote for a caller's time with a numeric offset, measured with `+01:00`, no longer verifies. | RESTRISIKO_661.md line 76 |
| R661-77 | P3 | For a signed note of the bundle's tree size under another root, `verify --json` labels the size `stated` through a policy and `checkpoint` through `--trusted-checkpoint`. | RESTRISIKO_661.md line 77 |
| R661-78 | P2 | Run on its own, the step that resolves the audit output imports the receipt library from the checkout without comparing it with the commit; in `release.yml` a comparison runs before it. | RESTRISIKO_661.md line 78 |
| R661-79 | P3 | The tag-date check reads the last tagger and object line of a tag object, where git reads the first; measured on the function, not on the command line or the workflow. | RESTRISIKO_661.md line 79 |
| R661-80 | P2 | The readiness digest and the tag-date check call git with the environment they inherit, so `GIT_DIR` and `GIT_WORK_TREE` can point them at another repository; measured on the functions only. | RESTRISIKO_661.md line 80 |
| R661-81 | P3 | For some refused Trust Packs the Rust verifier exits 2 with another error than the first one Python reports; it accepted no pack that Python refuses. | RESTRISIKO_661.md line 81 |
| R661-82 | P3 | A docstring still calls the SVR time an RFC 3339 time with an offset, while the function refuses a numeric offset. | RESTRISIKO_661.md line 82 |
| R661-83 | P3 | A comment in `release.yml` calls one job the only one with `contents: write`; a second job holds it too. | RESTRISIKO_661.md line 83 |
| R660-43 | none in its record | `pb_verify_rs verify-dsse` reads the envelope and the first key and leaves every further word unread, so with a valid envelope and key it exits 0 even when a second key or another option follows. A review also named `verify-trust-pack-threshold` and two SCITT commands as the same form from their source; those commands were not measured for it. Its record gives no stage; `pb_verify_rs` is not part of the wheel, for which that record reserves P0 and P1 (line 63). | RESTRISIKO_660.md line 43 |
| R660-59 | P2 | The SD-JWT producer signs a key-binding presentation with an empty `aud` or `nonce`, which its own verifier then refuses. | RESTRISIKO_660.md line 59 |
| R660-60 | P2 | For an unknown JWS header member of 300 characters, `verify_trace_record` reports a path of 307 characters, past the bound of 257 its other reported paths keep; the token is refused, and whether the bound applies to this path is read two ways. | RESTRISIKO_660.md line 60 |
| R660-61 | P2 | `measure_vector_set` measures the files of a directory that a named case links to, although the manifest does not name that directory. | RESTRISIKO_660.md line 61 |
| R660-70 | P3 | `outcome verify` without a decision and without an expected decision reference ends with exit 0 and a closing sentence that claims a binding to a decision it did not check. | RESTRISIKO_660.md line 70 |
| R660-78 | P2 | The core layer gate does not see the descriptor forms of file operations, such as `os.fchmod`, `os.fsync` and `os.close`. | RESTRISIKO_660.md line 78 |
| R660-86 | P2 | `hf_evals.receipt_token` packs a token that `verify_receipt_token` refuses at its decompression cap. | RESTRISIKO_660.md line 86 |
| R660-87 | P2 | The renewal producers build a sequence of more than 2,000 data digests, which `verify_sequence` refuses for budget. | RESTRISIKO_660.md line 87 |
| R660-88 | P3 | `cosign_checkpoint` appends a 513th signature line, which `verify_checkpoint` refuses. | RESTRISIKO_660.md line 88 |
| R660-89 | P3 | The SD-JWT producer signs an `aud` or a `nonce` that is a list or a number, which its own verifier refuses. | RESTRISIKO_660.md line 89 |
| R660-90 | P3 | The producer refuses a body with a 2,500-digit integer for its budget, where the verifier would refuse it for its form; only the reason differs. | RESTRISIKO_660.md line 90 |
| R660-91 | P3 | The status-list and enclave issuers sign an `iat` of 2^53 that their verifiers refuse for its form; the change was made on purpose and recorded against the wording of the targets. | RESTRISIKO_660.md line 91 |
| R660-92 | P3 | `sign_envelope` signs an envelope whose keyid is so long that its file form exceeds the reader's input limit; reached only through the library. | RESTRISIKO_660.md line 92 |
| R660-93 | P3 | `save_signer` writes 57 bytes for an Ed448 key, which `load_signer` refuses, while its docstring promises a 32-byte Ed25519 seed; reached only through the library. | RESTRISIKO_660.md line 93 |
| R660-97 | P2 | When `--payload-file` names the file that `--new-key` writes, `proofbundle emit` writes the key first and signs the fresh private seed as the payload, and `verify` passes; `--key K --payload-file K` signs the key's own seed in the same way. | RESTRISIKO_660.md line 97 |
| R660-98 | P3 | `--new-key K --out K` writes the bundle over the key it has just written, although SECURITY.md says a key is not replaced by accident. | RESTRISIKO_660.md line 98 |
| R660-99 | P3 | The refusal of an existing `--new-key` path prints the path without the control-character filter, so a path with line breaks can write a line that reads as success; the exit code is 2. | RESTRISIKO_660.md line 99 |
| R660-103 | P2 | `pb_verify_rs verify-relation` does not apply the predicate checks of a primary decision receipt and exits 0 where `decision verify` exits 2, for a missing required member, a foreign predicate type or an expired receipt. | RESTRISIKO_660.md line 103 |
| R660-107 | P2 | `measure_vector_set` neither refuses nor measures an unnamed case directory reached through a directory link, so the digest is that of the corpus without it. | RESTRISIKO_660.md line 107 |
| R660-108 | P2 | `measure_build` leaves `__pycache__` out of its closed-set check, so a forged `.pyc` can run in place of the source while the measurement stays the same. | RESTRISIKO_660.md line 108 |
| R660-109 | P3 | docs/VERIFIER_BLOCK.md says that an unlisted case directory is not part of the corpus, while `measure_vector_set` refuses one that carries `case.json`. | RESTRISIKO_660.md line 109 |
| R660-110 | P3 | `receipt_json` raises `RecursionError` for a deeply nested receipt on CPython 3.10 and 3.11, and both callers end with a traceback and exit 1, not with an accept. | RESTRISIKO_660.md line 110 |
| R700-65 | P3 | The 6.6.1 CHANGELOG entry on `actualSource` says that a matching policy checkpoint gives `checkpoint`, without the condition SPEC.md names, at the current time. In a measurement with the verification time two days back and the checkpoint expiry one day back, the field read `stated`. | this record, line 65 |
| R700-66 | P3 | A row of the 6.6.1 release scope says that the Rust Trust Pack threshold check exits 2 with the first error of Python; for 257 known root key ids the two report different texts, each with exit 2. | this record, line 66 |

## What 7.0.0 does not claim

The negative list of docs/NON_CLAIMS.md stands for this release with one item more than for 6.6.1: a trusted timestamp does not show from when a revocation takes effect (lines 35 to 39, added by pull request 567). A receipt does not prove the semantic truth of a result, fairness, safety, generalization, the right threshold or metric, or that a model or dataset is what its name suggests (lines 22 to 39). It does not replace an audit, in-toto, SLSA or a transparency log (lines 43 to 47). A verified decision receipt is not an authorization token and does not prove that a decision was correct or that an action happened (lines 58 to 69). A verified enclave Attestation Result does not prove that the enclave is genuine (lines 131 to 134).

## What this file does not say

It does not say that the findings above are the only open ones. A finding that is not listed here is not shown to be absent.
