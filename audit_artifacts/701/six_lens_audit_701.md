# Six-lens audit of the 7.0.1 release candidate

Gate result: `PARTIAL_GATE_NO_WITHSTANDS` at commit `5e8869fe8413a3d180220b2b68944846c01673a3`, SHA-256 of the result `a80c3d5d2a279b26d7d3fc6168359bc1f7b902d294d6f71bd85671657303d6a3`. Not measured: the signature of the audit runner (`DEEP-GATE-WITHOUT-RUNNER-SIGNATURE-01`, exception (v) in RELEASE.md).

This is not a full pass. It is the sixth and last run. It found no finding at P0 and none at P1 that is new in this release, and one part of it is missing: the signature of a separate account that would confirm the record of the run. This page states what ran in the six runs, what did not run, and what follows from that.

Apart from these runs, twelve earlier findings at P1 were measured the same in 7.0.0 and in this candidate; they stay open in 7.0.1 by an exception that the owner granted by name on 2026-12-24, and their details are published together with their fixes. Separate readings of the published 7.0.0 in December 2026 reported more: 29 findings at P1 that are not among the twelve were reproduced here in 7.0.0 and at the examined commit. 7.0.1 does not close them. Where two readers named different stages, the higher one counts. For one of the 29 that is P0: seven readings rated it P1, and one that had been given a broader definition of P0 rated it P0. The owner decides on them by name before anything is signed, and without that acceptance the release stays blocked. Their details are published together with their fixes, which are planned for the next release.

## The five runs before

| Run | Examined commit | Verdict | What followed |
|---|---|---|---|
| 1 | `ad76d23e6d406d4abe09648f7548332c778b9788` | `FIX_FIRST` | the findings were closed |
| 2 | `2a781670`, not part of the published history | `FIX_FIRST` | the candidate was changed |
| 3 | `f2a138979f95d4753fdd3cb30113e02117256e62` | `BLOCKED` | the run was repeated with corrected limits |
| 4 | the same commit | `FIX_FIRST` | the findings were closed |
| 5 | `db3069f0dd0aa329276b87527b81be9aee7b0316` | `FIX_FIRST` | the finding at P1 was closed, sentences were corrected |

**The first run** ended on 2026-12-23: one finding at P2 and one at P3 confirmed, one at P3 left undecided, one at P1 refuted. The commit after it closes the three: the trust-policy loader now judges `sd_jwt.issuer_key_pin` and the key of a `checkpointSigner` with the trust-anchor rule (P2), a sentence on the cost of the rule says what a repeated call costs (P3), and the findings register names a contradictory status with its id (P3). One neighbour of the P2 stays as a named limit, `VERIFY-BUNDLE-ISSUER-PIN-REASON-01`.

**The second run** ended on 2026-12-24. The owner chose on that day to change the candidate in response and to have another run examine the result. Only the four reviewers of the model family claude ran. The three reviewers of other model families stopped at our outbound filter, and the jury did not complete its votes. The verdict of that run rests on a finding that its reviewer showed with a program in a closed environment.

**The third run** ended on 2026-12-24. Two of its seven reviewers, those of the model families deepseek and qwen, gave no answer, and one finding lacks its third vote; the cause was the limit we had set for the length of an answer. No finding at P0 or P1 was confirmed or left undecided, and one finding at P2 was refuted by all three jurors.

**The fourth run** examined the same commit and ended on 2026-12-24. It confirmed three findings at P1, all present in 7.0.0, and eight at P2 or P3, left one at P3 undecided and refuted three, one of them at P1. For three of its findings the third vote is missing. The three at P1 were: a timestamp counted without a chain to a root of the relying party, a pinned certificate was not held to the rule of a pinned key, and the findings register took an id with an invisible character as another finding. The candidate closes them and the others; the [CHANGELOG](../../CHANGELOG.md) names each change.

**The fifth run** ended on 2026-12-24. It confirmed one finding at P1, also present in 7.0.0: a certificate the timestamp library cannot read ended the program with a traceback instead of a failed anchor. It also confirmed eight at P2 and four at P3, left one at P2 undecided and refuted two. The reviewer of the model family deepseek did not run: both of its requests came back empty at the limit of 64,000 tokens. Two findings lack the vote of the juror of the same model for the same reason. The candidate closes the finding at P1 and its neighbours at every place that hands a certificate or a token to such a library. Three findings on sentences are closed in the texts they name: `run 5, L1-I1-04` in SPEC section 4b, `run 5, L2-I1-02` in the CHANGELOG, `run 5, L2-I1-05` in THREAT_MODEL.md. The others stay open and are listed below.

## What the sixth run examined

| | |
|---|---|
| Commit | `5e8869fe8413a3d180220b2b68944846c01673a3` |
| First examined in this run | the change since the head of the fifth run |
| Compared with | `f9db1a77018e25c20e3d85118deb1ccdd32d8946`, the main branch before this release |
| Tree digest | `054d216883755331f0d1480ac4f4b2de6a7169bba86871adb3c88383998db251` |
| Plan of the run | fixed before the first reviewer started, SHA-256 `75612271176e90a73cf3c32ab5dbbf2df7610e18be350f27bdd665407db5f022` |
| Result written | 2026-12-25T01:47:42Z |

The commit that adds this page is the direct child of the examined commit. It changes files under `audit_artifacts/701/` and nothing else, so no code differs between the examined commit and this one (exception (iv) in [RELEASE.md](../../RELEASE.md)).

The full test suite ran before this audit run at `57882e5b5132529e3a2990f5c16447b72e88ea6f`, which differs from the examined commit in 20 files: 31857 tests passed, 1 failed, 173 were skipped with a reason. The failed test is `tests/test_plugin_review_fix18_r2_no_regular_file.py::test_CONTROL_an_empty_or_multi_line_info_refs_is_read_as_before[empty]`. It gives a program half a second to answer, and the machine was overloaded at that time; test and program are the same as in 7.0.0 except for the pinned version of proofbundle. The whole part of the suite that holds it was repeated once at the same tree, by a rule written down before the repetition: 982 tests passed and none failed. Four of the 20 files are program code. In `src/proofbundle/signature.py` the examined commit corrects one type annotation and adds the import it needs; the compiled code of every function in that file is the same under Python 3.10, 3.11 and 3.12. In `decision.py`, `outcome.py` and `trust_pack.py` behaviour changes: the automation verdict now also judges the approval, the bound decision and the Trust Pack at the present time, and the full suite named above says nothing about that change. So 470 test files ran at the examined commit: those that name one of the three functions, their commands or a field of the verdict, those for the scripts and tools that call them, those that read one of the changed files, the source text or the type annotations, and those that list the tree or build the package. 15573 tests passed, none failed, 139 were skipped. They were chosen by a search in the source text, which does not prove that no other test reaches these functions. One more file, `tests/test_c12_1_nicht_anwendbar_vor_dem_tag.py`, ran without a failure at `74ad792b6c98c085f3c95d1e68daf68dce8d7363`, an earlier commit, and not at the examined one. The full suite runs again at the commit that adds this page, before anything is signed; that run is not part of this report.

## What ran

Seven reviewers worked without seeing each other's answers. Each one had to try to refute the release and to support a finding with a program that shows it. The reviewer of the change since the fifth run was not the one who made it. The order of L1 ran twice, on two trees: one is the examined tree, the other carries a defect planted on purpose. The reviewers were not told which.

| Reviewer | Subject | Model family | Model |
|---|---|---|---|
| L1 | the Ed25519 profile against RFC 8032 and the project's own specification | claude | first copy: `claude-opus-5-6` (120 messages); second copy: `claude-opus-5-6` (79 messages) |
| L2 | every caller of the profile and the public surfaces that reach it | claude | `claude-opus-5-6` (318 messages) |
| L3 | the loaders and the pinned keys | deepseek | `deepseek/deepseek-v4-pro` (one request) |
| L4 | malformed input on the new paths, and the rule that a verifier does not raise | qwen | `TEE/qwen3.6-35b-a3b` (one request) |
| L5 | the release gate and the signed findings register | claude | `claude-opus-5-6` (251 messages) |
| L6 | the package and the supply chain | google | `google/gemini-3.1-pro-preview` (one request) |
| L7 | the change since the head of the fifth run | claude | `claude-opus-5-6` (64 messages), `claude-opus-5-5` (133 messages) |

The jurors:

| Juror | Model family | Model |
|---|---|---|
| J1 | claude | `claude-opus-5-6` (41 messages) |
| J2 | claude | `claude-opus-5-6` (51 messages) |
| J3 | deepseek | `deepseek/deepseek-v4-pro` |

Before the reviewers, a deterministic check replayed those recorded classes of earlier findings that can be replayed automatically, and a reviewer had to catch the planted defect. Both passed. The machine was loaded at that time, so the first check says nothing about running times.

The plan names the model family of the claude reviewers, not a version. By the owner's decision of 2026-12-24 every claude reviewer and juror runs on `claude-opus-5-6` and may be moved to `claude-opus-5-5` by the service; an answer from any third model does not count. The version changed during the work of L7; the table gives the messages of each version. Our register of model versions that passed a suitability test holds neither of the two; this departs from our own procedure.

The reviewer L3 and the juror of the same model ran without the model's thinking phase, because that phase had used up the whole limit in the fifth run. The plan states this change. L3 may therefore have read less deeply than the other reviewers.

## A rule the owner added before this run

On 2026-12-24, before this run started, the owner chose a rule for old findings: a finding at P1 counts as P2 when the published 7.0.0 shows the same defect and each of the three jurors answers that it lets no false record through. The conditions stand in exception (v) of [RELEASE.md](../../RELEASE.md). In this run the rule applied to `L2-I1-02`; each keeps its original stage beside its name, and each is to be fixed in the next release.

## Candidate findings

The reviewers reported 13 candidate findings. Three jurors looked at each one, at least one of them from a model family other than claude. A candidate counts as confirmed when at least two of the three reproduce it. Where reviewer and jurors named different stages, the higher one counts. None at P0 was confirmed or left undecided. One at P1 was confirmed or left undecided and counts as P2 by the rule in exception (v) of RELEASE.md: `L2-I1-02`.

### L1-I1-01

Stage P2, confirmed by all three jurors. The CHANGELOG says that the policy loader asks the trust-anchor rule for the key of a `checkpointSigner`. A verifier key with the type byte 0x04 and a refused key of 32 bytes loads without a reason, and the text does not name this exception. No signature verifies under such an entry, so no receipt passes because of it.

### L1-I1-02

Stage P3, confirmed by all three jurors. Two comments in `dsse.py` say that no Ed25519 arithmetic runs for a key the check refuses. For a key of mixed order and for a key that is no point, one verification of the library runs first. The verdict stays False.

### L1-I1-03

Stage P3, confirmed by all three jurors. A docstring in `signature.py` says that no path of the package checks an Ed25519 signature by another route. The signature on a certificate from an Ed25519 authority is checked by the certificate library directly. The library refused the two changed signatures that were tried.

### L2-I1-01

Stage P2, confirmed by all three jurors. One rule of the timestamp check sets no limit on the work one input can cause. The verdict stays right. The published 7.0.0 does not have this cost, so it is new in this release. It is the same place as `run 5, L2-I1-01` and `run 5, L5-I1-01`, and its details are published together with the fix.

### L2-I1-02

Stage: P1, counted as P2 by the rule in exception (v) of RELEASE.md: the published 7.0.0 shows the same defect, and each of the three jurors answered that the finding lets no false record through.

Confirmed by all three jurors. Two named the stage P1 and one P2. One public function that promises a verdict can end with an error of a library instead. No verdict is given then, and the details are published together with the fix.

### L2-I1-03

Stage P3, confirmed by all three jurors. The residual-risk record of this release names a CHANGELOG entry by a title that differs from the real one: it says "the timestamp library", the entry says "a library". What the record says about the behaviour is right.

### L4-I1-01

Refuted by all three jurors. The claim was that three signature functions can raise on malformed input. The program of the reviewer put an error into the library by hand and names no input that causes one, and even so it did not show the claim.

### L5-I1-01

Stage P2, confirmed by all three jurors. It is the same defect as `L2-I1-01`, found by another reviewer.

### L5-I1-02

Stage P2, confirmed by all three jurors. `docs/ANCHORS.md` says that a `--trusted-tsa-root` file is refused as a whole when it holds a certificate that is unreadable or has a refused key. The command reads the first certificate of a PEM file and drops the others without a word. A dropped certificate gains no trust, and a second good root in the file is dropped as well.

### L5-I1-03

Confirmed by all three jurors. Two named the stage P3 and one P2. `scripts/check_version_and_changelog.py` reports that three files agree on the version also when two of them name none. In this release all three name 7.0.1. The test `tests/test_version_single_source.py` is written to refuse a missing version; that was read, not run.

### L5-I1-04

Stage P3, confirmed by all three jurors. It is the same wrong title as `L2-I1-03`.

### L5-I1-05

Stage P3, confirmed by all three jurors. `docs/release_scope/7.0.1.md` does not name the change of `safeForAutomation`, although it changes a public answer. The CHANGELOG and the release notes name it.

### L7-I1-01

Stage P3, left undecided. No juror could check it, because its program needs two built Rust programs that the closed environment does not hold. It says that the Rust verifier now refuses a PS256 signature with an extra leading octet under an RSA key whose modulus has 8j+1 bits, that earlier versions accepted it, and that no release text names the change and no test holds it. It is the same point as `run 5, L7-I1-02`.

One vote is only as good as what the juror saw. For these votes our outbound filter had withheld a line from the juror, so they count as not measured: `L7-I1-01 J3`.

## Notes on this run

- **The separate readings.** No reviewer and no juror knew the findings of the readings named at the top, so this result says nothing about them.
- **Withheld lines.** Two lines in the material of `L5-I1-03` were withheld from the juror of the other model family. We looked at both; they stand word for word in the published 7.0.0, and the vote counts.
- **File names seen by a juror.** J2 listed a folder and saw file names of the jury in it, one of them the material of another juror for `L5-I1-03`. The juror states that it read no content of those files.
- **A stopped search.** The reviewer L7 began a search over the whole disk. That is not part of the review, and it was stopped.

## The timestamp defect of 7.0.0, measured again

The fourth run had found that 7.0.0 counts a timestamp without a chain to a root of the relying party. Separate readings of the published 7.0.0 found the same defect without knowing of that run, and rated it P0. Their programs and some of our own ran against 7.0.0 and against the examined commit:

| Surface | Forged timestamp in 7.0.0 | At the examined commit |
|---|---|---|
| the anchor check in Python | counted | refused |
| `proofbundle verify` | exit 0 | exit 3 |
| `verify_decision_receipt` | counted | refused |
| `verify_sequence` | counted | refused |
| `export_svr_dsse` with the roots of the relying party | counted, and signed into the export | refused |

Genuine timestamps still count at the examined commit on each of these surfaces, and so does a token of a public timestamp authority in the anchor check. The table covers the forgeries that were tried, not every conceivable one.

## Findings that stay open

They do not stop the release, by the owner's decision of 2026-12-23. Each one is also listed in [the audit record](README.md).

These findings of the sixth run were confirmed or left undecided:

| Id | Stage | Outcome |
|---|---|---|
| `L1-I1-01` | P2 | confirmed |
| `L1-I1-02` | P3 | confirmed |
| `L1-I1-03` | P3 | confirmed |
| `L2-I1-01` | P2 | confirmed |
| `L2-I1-02` | P1, counted as P2 | confirmed |
| `L2-I1-03` | P3 | confirmed |
| `L5-I1-01` | P2 | confirmed |
| `L5-I1-02` | P2 | confirmed |
| `L5-I1-03` | P2 | confirmed |
| `L5-I1-04` | P3 | confirmed |
| `L5-I1-05` | P3 | confirmed |
| `L7-I1-01` | P3 | left undecided |

The findings of the fifth run that stay open:

| Id | Stage | Outcome | Subject |
|---|---|---|---|
| `run 5, L1-I1-01` | P2 | confirmed | An Ed25519 log key with the type byte 0x01 whose key is not 32 bytes long loads as the `checkpointSigner` of `merkle.trusted_checkpoints` without a reason. |
| `run 5, L1-I1-02` | P3 | confirmed | `dsse` says in two places that `verify_ed25519_pinned` answers False before any Ed25519 arithmetic; for a key of mixed order it computes first, as SPEC section 4b says. |
| `run 5, L2-I1-01` | P2 | confirmed | One rule of the timestamp check sets no limit on the work one input can cause; details are published together with the fix. |
| `run 5, L2-I1-03` | P3 | confirmed | `dsse` says in two places that `verify_ed25519_pinned` answers False before any Ed25519 arithmetic; for a key of mixed order it computes first, as SPEC section 4b says. |
| `run 5, L2-I1-04` | P3 | confirmed | An unknown member inside the `signature` block of the findings register is passed over without a reason, so a finding written there would not be counted. |
| `run 5, L2-I1-06` | P2 | confirmed | An Ed25519 log key with the type byte 0x01 whose key is not 32 bytes long loads as the `checkpointSigner` of `merkle.trusted_checkpoints` without a reason. |
| `run 5, L5-I1-01` | P2 | confirmed | One rule of the timestamp check sets no limit on the work one input can cause; details are published together with the fix. |
| `run 5, L5-I1-03` | P2 | confirmed | An Ed25519 log key with the type byte 0x01 whose key is not 32 bytes long loads as the `checkpointSigner` of `merkle.trusted_checkpoints` without a reason. |
| `run 5, L5-I1-04` | P2 | confirmed | An unknown member inside the `signature` block of the findings register is passed over without a reason, so a finding written there would not be counted. |
| `run 5, L7-I1-02` | P2 | left undecided | The Rust verifier now refuses a PS256 or PS384 signature with an extra leading octet under an RSA key whose modulus has 8j+1 bits, as Python does; the versions before accepted it. No release text names this change and no test vector holds it. |

The findings of the third run that stay open. One more, `run 3, L2-I1-01`, was a sentence of the residual-risk record and is corrected there:

| Id | Stage | Outcome | Subject |
|---|---|---|---|
| `run 3, L1-I1-01` | P3 | confirmed | The residual-risk record (`PLUGIN-GATE-SELFTEST-IDENTITY-KEY-01`) calls the 32 zero bytes in the throwaway policy of the plugin's gate the identity point; they are the point with y = 0, of order 4. |
| `run 3, L1-I1-02` | P2 | confirmed | The text on the cost of `ed25519_trust_anchor_weakness` says that every key seen for the first time costs one scalar multiplication; only a key that decodes to a point does. |
| `run 3, L2-I1-02` | P3 | confirmed | `dsse` says in two places that `verify_ed25519_pinned` answers False before any Ed25519 arithmetic; for a key of mixed order it computes first, as SPEC section 4b says. |
| `run 3, L5-I1-01` | P3 | confirmed | The rule on `checkpointSigner` in `merkle.trusted_checkpoints` applies only to a value of 33 bytes with the type byte 0x01; other forms load without a reason and are refused at use. |
| `run 3, L7-I1-01` | P2 | confirmed by two votes, the third is missing | One sentence in the documentation of a module claims more than the code holds; details are published together with the fix. |

The findings of the second run at P2 or P3 that stay open:

| Id | Stage | Outcome | Subject |
|---|---|---|---|
| `run 2, L1-I1-01` | P2 | left undecided | An Ed25519 log key with the type byte 0x01 whose key is not 32 bytes long loads as the `checkpointSigner` of `merkle.trusted_checkpoints` without a reason. The evaluation reason then reads like tampering. |
| `run 2, L1-I1-02` | P3 | left undecided | An `sd_jwt.issuer_key_pin` with the prefix `es256:` gets no check at load; a pin that is no point of P-256 is loaded and can then grant trust to nothing. |
| `run 2, L2-I1-01` | P3 | left undecided | The same `es256:` pin, seen from its callers: no error at load, where the Ed25519 pin of the same field gets one. |
| `run 2, L2-I1-02` | P3 | left undecided | Two refusals of the loader name the field `public_key_b64`, which the two policy fields they are about do not carry. |
| `run 2, L5-I1-01` | P3 | left undecided | `findings_register.verify_and_count` raises on a register that is present but unreadable, and calls a register that is no regular file absent. |
| `run 2, L5-I1-02` | P3 | left undecided | The reason given for a failing register can differ from run to run, because the list of anomalies follows the order of a set; the verdict itself does not change. |
| `run 2, L5-I1-03` | P3 | left undecided | A comment in `scripts/findings_register.py` says that its command line measures the same trust basis as the release gate; it does not apply key expiry, which RESTRISIKO_620 declares as a limit. |

Several rows describe the same place, because different reviewers found it in different runs.

## What did not run

- **The signature of the audit runner.** The audit runner is a separate account that derives every part of a run from files in the examined tree. This repository does not carry those files, so the runner cannot confirm this run. The owner has to accept this gap by name before anything is signed; without that acceptance the release stays blocked.
- **The full mutation run** over all 144 operators. A run over 33 operators at `89652b13` replaced it, before the fixes after the first run; it does not measure them (exception (ii) in [RELEASE.md](../../RELEASE.md)).
- **The 24-hour soak.** It is informative and does not hold the release.
- **Some lines for the reviewers from other model families.** Our outbound filter withholds lines that look like a secret, false alarms among them. In the material of those three reviewers and their juror such a line stands as `[omitted by the outbound filter]`; they did not examine it.
- **A run on macOS.**
- **The verifier in Rust as a whole.** The reviewers looked at its Ed25519 paths and at what the new versions of its libraries change, not at every other path.

## What this means

The run says that, under this plan and against these subjects, none of its attempts to refute the release succeeded at P0, and none at P1 that is new in this release. It does not cover the earlier findings named at the top. It does not say that the release is free of defects, and it is not an independent audit certificate. The checksums, the build provenance and the signed pre-tag receipt can be checked without relying on this page, see [Verifying a published release](../../RELEASE.md#verifying-a-published-release-anyone).

The findings that stay open are listed above and in [the 7.0.1 residual-risk record](../../docs/residual_risk/RESTRISIKO_701.md).
