# Residual risk, release 7.0.1

This file records the findings that stay open after the 7.0.1 release and the limits of the changes it carries. 7.0.1 is a security release that follows 7.0.0. It does not claim that the release is free of defects. Earlier findings and their recorded status remain documented in [the residual-risk record of 7.0.0](RESTRISIKO_700.md) and the records before it; this record does not measure them again.

Where a finding names a source in the tree of this release, it names the file by its location; an entry of CHANGELOG.md is named by its title, the words in bold that open the entry, quoted in curly quotation marks. A source may lie outside this tree: the release plan of 7.0.0, the message of the tag v7.0.0 or the preparation of this release. Not every finding names a source.

## What this release closes

The Ed25519 check of the package refuses a key that is not of order L and a signature with S at or above L, in the bare primitive, where a key is pinned, in the independent Rust verifier and in the six standalone verifiers of the repository (CHANGELOG.md, entry “`signature.verify_ed25519` refuses the small-order class”). Every release tag from 0.1.0 to 7.0.0 is affected, the three beta tags of 2.0.0 included. Only the latest released minor version of the current major line receives fixes (SECURITY.md), so no release of an older line gets this fix. Register entry `ED25519-SMALL-ORDER-CLASS-ACCEPTED-01` in the producer of the findings register (`scripts/gen_findings_register.py`) records the finding as closed by this release; the register signed for 7.0.1 that carries it is pending at this snapshot (audit_artifacts/701/README.md).

## Named exceptions of 7.0.1

By the owner's choice A on card OA-666ef3becb (2026-12-18), and for exception (iv) on card OA-e0533f133d (2026-12-19), recorded in RELEASE.md under “Named exceptions for 7.0.1 only”:

| Id | Stage | In plain words | Recorded in |
|---|---|---|---|
| MUTATION-CANONICAL-RUN-NOT-RUN-FOR-7.0.1-01 | P2 | Exception (ii): the canonical mutation run over the whole operator list does not run for this release. In its place a run covers the operators of the Ed25519 profile and every operator whose target the change touches, against the candidate; at this snapshot that run is pending. The run over all operators is the first item of the next cycle. | RELEASE.md, exception (ii) |
| SIGNING-ORDER-AS-IN-7.0.0-01 | P3 | Exception (iii): the pre-tag receipt and the readiness evidence of the short soak and the Rust differential are measured on the candidate with unsigned bodies and signed in one act afterwards, as for 7.0.0. | RELEASE.md, exception (iii) |
| CANDIDATE-LOCAL-UNTIL-RELEASE-GO-01 | P3 | Exception (i): the candidate of this security release exists only in a local branch until the owner's release GO; every other stash entry and local branch is checked as RELEASE.md asks. | RELEASE.md, exception (i) |
| AUDIT-REPORT-AFTER-THE-GATE-01 | P3 | Exception (iv): the commit after the gated candidate adds the report of the deep-gate run under `audit_artifacts/701/` and nothing else; the verdict of the run holds for that commit only when `git diff --name-only` between the two commits lists Markdown files directly under `audit_artifacts/701/` and no other path. | RELEASE.md, exception (iv) |

## Named limits of 7.0.1

A finding at P0 or P1 under the release standard (one that changes a verdict, an exit code, a bound or a security property) would stop the release. Where an independent reviewer gave a finding a higher stage under its own scale, the column says so.

| Id | Stage | In plain words | Recorded in |
|---|---|---|---|
| ED25519-PIN-TEST-SENTENCE-01 | P3 (reviewer: P1) | The behavioural check of `tests/test_vendored_ed25519_profile.py` runs each of the six standalone files statement by statement in one namespace, going on after a statement that raises, and compares, on a finite corpus partly drawn at random, seven constants and the answers of four functions with the source; a side effect that leaves those values alone, or a change for an input outside the corpus, is not seen by that check, and its text now says so (an earlier sentence claimed any behaviour on the corpus). Since the review of the candidate the syntactic pin beside it refuses a store into a vendored function after its definition and any use of one other than a call, so such a change in those forms is seen there; a change made through the module object or the import system is not read. | the test named |
| ED25519-RUST-TEST-NAMES-ATTACHED-TARGET-01 | P2 (reviewer: P1) | Two test names in the test module of `tools/pb_verify_rs/src/main.rs` name the refusal of an attached DSSE target; both tests call only the key helper `ed25519_schluessel`, not the path that checks an attached target. The names are corrected in 7.0.2. | the two tests named |
| ED25519-PIN-TEST-NAME-NINE-FORMS-01 | P2 (reviewer: P1) | The name of a case of `tests/test_vendored_ed25519_profile.py` speaks of nine changes of a vendored function after its definition; two of the nine forms are only uses of the function as a value. The name is corrected in 7.0.2. | the test named |
| ED25519-PIN-TEST-DOCSTRING-EIGHT-FORMS-01 | P2 (reviewer: P1) | The docstring of the eight behavioural cases of `tests/test_vendored_ed25519_profile.py` says that each case rebinds or rewrites a vendored name; two of them bind a name the region reads (`functools`, `int`), and one of those can show as a missing name rather than as a changed value. The docstring is corrected in 7.0.2. | the test named |
| ED25519-FIXTURE-SWEEP-CLAIMS-01 | P3 (reviewer: P1) | The property sweep that found test keys outside the profile is a tool of the release preparation and not part of the repository. Its report claimed more than the tool showed in several sentences, and some name rules of the tool could hide a key from its first tier. A loosened copy of the sweep found two more fixtures of the class, which this release replaces, and no further one. | the release preparation |
| ED25519-FIXTURE-SWEEP-NAME-RULES-01 | P2 | A test key under a name that no rule of the sweep reads, or built at run time, is not found by the sweep. The full test suite is the evidence for those places. | the release preparation |
| PLUGIN-GATE-SELFTEST-IDENTITY-KEY-01 | P2 | The self-test of the plugin gate writes a throwaway trust policy with the identity point as the allowed issuer (`plugins/proofbundle/server/proofbundle_mcp.py` and its copy in the guard plugin). The policy loader refuses that key; by its own comment the self-test does not load the policy. The plugins are released on their own, and the change belongs to a plugin release. | the two files named |
| GO-ANSWER-ORIGIN-SELF-DECLARED-01 | P2 | The origin of the owner's answer in the card stream is self-declared; the GO writer separates channels but proves no authenticity. Authenticity rests on the publisher's own act at the Mac. | the release tooling of the maintainers |
| MUTATION-FULL-RUN-RESTORED-IN-7.0.1-01 | P2 | Moved to the next cycle: the full mutation run over all operators, split into parts below the job limit of GitHub. | plan of 7.0.0, carried |
| MUTATION-EVALUATION-TRUSTS-RUNNER-LOGS-01 | P2 | Moved to the next cycle: the mutation evaluation of 7.0.0 read GitHub Actions job logs. | plan of 7.0.0, carried |
| MUTATION-RESULTS-AS-ARTIFACT-WITH-SHA256-01 | P2 | Moved to the next cycle: each mutation shard writes its results as an artifact with its sha256. | plan of 7.0.0, carried |
| MUTATION-CANONICAL-RUN-FIRST-IN-7.0.1-01 | P2 | Moved to the next cycle by the exception above. | plan of 7.0.0, carried |
| SIGNING-SYNC-NOT-LOCKED-DURING-ACT-01 | P2 | Unchanged: the sync into the signing folder is not locked during the signing act. | plan of 7.0.0, carried |
| SIGNING-REMOVAL-RACE-NEEDS-CONCURRENT-WRITER-01 | P2 | Unchanged: a concurrent writer with the owner's rights could swap the signature file between a comparison and its removal. | plan of 7.0.0, carried |
| F1A-NUMBERS-NOT-IN-THE-7.0.0-NOTES-01 | P3 | The two numbers of the budget measurement of 7.0.0 were not in its notes; the notes of 7.0.1 are to state the two numbers of its reference measurement; they are rendered after the commit they describe. | plan of 7.0.0, carried |
| AUDIT-661-SOURCE-NOT-MEASURED-01 | P2 | Unchanged: whether the pre-tag audit of 6.6.1 tested the candidate's source is not measured. | plan of 7.0.0, carried |
| SIGNING-PROBE-NOT-EVALUABLE-SKIPS-CLEANUP-CHECK-01 | P2 | Unchanged: the dry run of the signing path does not check the cleanup in its not-evaluable branch. | plan of 7.0.0, carried |
| TRUTH-TEST-VACUITY-GUARD-DEPENDS-ON-TIMING-01 | P3 | Moved to the next cycle: the vacuity guard of one plugin test relies on the timing of an index write. | plan of 7.0.0, carried |
| C82-COMPLETENESS-AGAINST-OWN-DECLARATION-01 | P2 | Moved to the next cycle: gate C8.2 measures the completeness of the Rust differential against the count the report itself declares. | release plan of 7.0.0, carried |
| CLEANROOM-TESTS-READ-UNSHIPPED-CHANGELOG-01 | P2 | Moved to the next cycle: two tests of the hermetic cleanroom read CHANGELOG.md, which the sdist does not ship. | release plan of 7.0.0 and the message of the tag v7.0.0, carried |
| SOAK-24H-RUNS-BESIDE-THE-RELEASE-01 | P2 | The 24-hour soak C6.3 runs beside the release from the candidate and does not hold the tag; its result is recorded in the record of the next release. | the release standard |

## What this file does not say

It does not say that the findings above are the only open ones. A finding that is not listed here is not shown to be absent.
