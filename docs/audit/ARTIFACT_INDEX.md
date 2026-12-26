# Audit artifact index

This index maps every folder and every loose file under `audit_artifacts/`, and every file under `docs/audit/`, to a version and a purpose. It says for each whether it is historical release evidence, a record the release gate still reads, or a historical development record. Counts are measured at main `d7d3db49` (2026-12-12).

## How to read this index

Three classes, and no other:

| Class | Meaning | Where it lives |
|---|---|---|
| Release evidence (historical) | The audit record of one tagged version: pre-tag receipt, run records, register views, README. One folder per version. | `audit_artifacts/<token>/`, `<token>` is the version without its dots |
| Gate record (current) | A file whose exact path the release gate, a script or a test names: the signed findings register (re-signed for each release), the class ledger, the two trust anchors, three readiness measurements (re-measured for a release candidate). | `audit_artifacts/` top level and three files in `audit_artifacts/360/` |
| Development record (historical) | Working notes and dossiers of a development cycle that closed: baselines, worklogs, review evidence, thread snapshots. Not evidence for a release gate. | `audit_artifacts/development_history/`, `docs/audit/history/`, and two records at the top of `audit_artifacts/` that other files cite by path and that therefore stay (see the table of loose records) |

Current evidence is the gate records plus the newest release folder. The newest release folder is derived, not typed: `scripts/claims_hygiene_check.py` takes the highest numeric folder as the current release surface, and `scripts/render_site_data.py` links the folder of the version being rendered. Today that is `audit_artifacts/700/`.

## Release evidence: `audit_artifacts/<token>/`

17 folders, 220 files. A folder holds the record of the tag named in its row. The README of a folder from 6.3.0 on describes the preparation snapshot of its release, as its first paragraph says; the receipt in the same folder is the signed record.

| Path | Version | Tag, date | What it holds | Class |
|---|---|---|---|---|
| `audit_artifacts/360/` | 3.6.0 | `v3.6.0`, 2026-07-17 | 4 files. `pre_tag_adversarial_audit_360.md` is the internal six-lens audit record of 3.6.0. `fuzz_soak_latest.json`, `rust_differential_matrix.json` and `budget_axis_latest.json` are readiness measurements whose exact paths scripts read, write or leave out of the candidate digest (see the section on why the folders stay); the soak and the matrix name version 7.0.0, the budget measurement was taken on 2026-12-10. | release evidence (one file) and gate record (three files) |
| `audit_artifacts/370/` | 3.7.0 | `v3.7.0`, 2026-07-23 | 1 file: the internal six-lens audit record of the 3.7.0 candidate. | release evidence |
| `audit_artifacts/380/` | 3.8.0 | `v3.8.0`, 2026-08-17 | 12 files: `00_INDEX.md`, two pre-registrations, the falsification record, the deep-gate run record, six `FINDING_*.md` and one measurement of the gate. Its own index says that nothing in the folder attests a completed run. | release evidence |
| `audit_artifacts/400/` | 4.0.0 | `v4.0.0`, 2026-08-18 | 2 files: the deep-gate run record and the pre-registration of its targets. | release evidence |
| `audit_artifacts/500/` | 5.0.0 | `v5.0.0`, 2026-08-27 | 8 files: run records for iterations 1 to 8 (three files), four pre-registrations, `pre_tag_receipt_v5.0.0.json`. | release evidence |
| `audit_artifacts/510/` | 5.1.0 | `v5.1.0`, 2026-09-02 | 7 files: README, `PRE_TAG_AUDIT_510.md`, `pre_tag_receipt_v5.1.0.json`, and `superseded/` (a README and the three files of the first signing attempt of 2026-09-01, kept as history). | release evidence |
| `audit_artifacts/600/` | 6.0.0 | `v6.0.0`, 2026-09-11 | 152 files: README, receipt, `REVIEW_codex_8626618.md` (an external defect-class review) and, added from 2026-09-13, after the tag, the v2 findings register (145 records) with `register_evidence/` (145 files) and `views/` (3 files). | release evidence |
| `audit_artifacts/610/` | 6.1.0 | `v6.1.0`, 2026-09-22 | 11 files: README, receipt, the v2 register of the 610 cut (5 records) with `register_evidence/` (5 files) and `views/` (3 files). | release evidence |
| `audit_artifacts/620/` | 6.2.0 | `v6.2.0`, 2026-10-09 | 4 files: README, receipt, `audit_output_v6.2.0.txt`, `receipt_audit_order.md`. | release evidence |
| `audit_artifacts/621/` | 6.2.1 | `v6.2.1`, 2026-10-11 | 2 files: README, receipt. | release evidence |
| `audit_artifacts/630/` | 6.3.0 | `v6.3.0`, 2026-10-14 | 2 files: README, receipt. | release evidence |
| `audit_artifacts/631/` | 6.3.1 | `v6.3.1`, 2026-10-22 | 2 files: README, receipt. | release evidence |
| `audit_artifacts/640/` | 6.4.0 | `v6.4.0`, 2026-10-28 | 2 files: README, receipt. | release evidence |
| `audit_artifacts/650/` | 6.5.0 | `v6.5.0`, 2026-11-08 | 2 files: README, receipt. | release evidence |
| `audit_artifacts/660/` | 6.6.0 | `v6.6.0`, 2026-11-16 | 3 files: README, receipt, `audit_output_v6.6.0.txt`. | release evidence |
| `audit_artifacts/661/` | 6.6.1 | `v6.6.1`, 2026-11-25 | 3 files: README, receipt, `pre_tag_audit_output_v6.6.1.txt`. | release evidence |
| `audit_artifacts/700/` | 7.0.0 | `v7.0.0`, 2026-12-11 | 3 files: README, receipt, `pre_tag_audit_output_v7.0.0.txt`. The newest folder, so the current release surface. | release evidence |

Tags from `v3.6.0` on are 21; four of them have no folder: `v3.6.1`, `v3.6.2`, `v3.6.3` and `v5.1.0.post1`.

## Loose records in `audit_artifacts/`

14 files before this change: eight development records moved, six stay. The README of the folder is new.

| Path | Version, era | Purpose | Class | State |
|---|---|---|---|---|
| `audit_artifacts/README.md` | 7.0.0 | Points a reader of the folder to this index. | not a record: a pointer | new |
| `audit_artifacts/findings_register_361.json` | signed for 7.0.0, 55 entries | The signed findings register the release gate counts. Rewritten and re-signed for each release; its name keeps the 3.6.1 it was first signed for. | gate record | stays: read by exact path by gate scripts and tests |
| `audit_artifacts/klassen_ledger.md` | from 2026-09-05 | The ledger of defect classes closed in this repository, one entry per class. | gate record | stays: named by tests and by `src/proofbundle/checkpoint.py` |
| `audit_artifacts/pre_tag_trusted_pubkeys.txt` | from 5.0.0 | Trust anchor: the public keys that may sign a pre-tag receipt. Read from the committed tree. | gate record | stays: read by exact path by the receipt tools |
| `audit_artifacts/readiness_trusted_pubkeys.txt` | from the 6.0.0 cycle, 2026-09-05 | Trust anchor: the public keys that may sign readiness evidence. Read from the committed tree. | gate record | stays: read by exact path by the readiness tools |
| `audit_artifacts/crossimpl_fixture_gap_20260711.md` | 3.0.0 line, 2026-07-11 | No-Overclaim record on the decision-receipt fixture of a second implementation: canonicalization holds, schema conformance does not. The 3.0.0 changelog entry names it. | development record | stays: `conformance/decision/crossimpl/confirmed-anchor-lifecycle/case.json` names it |
| `audit_artifacts/rust_relation_differential_matrix.json` | built for 3.5.0, 2026-07-16 | Older Python and Rust differential matrix over 39 relation vectors. The 3.6.0 changelog entry names it. The current matrix is `audit_artifacts/360/rust_differential_matrix.json`. | development record | stays: `RESTRISIKO_600.md` names it, and that file is bound by digest |
| `audit_artifacts/development_history/cross_lens_reviews.md` | 2.0.0 line, 2026-07-09 | Cross-lens review notes for work packages B1 to B3. | development record | moved |
| `audit_artifacts/development_history/live_state_20260711.md` | 2.1.0, 2026-07-11 | Live state of repository, GitHub, CI and PyPI at the start of the standard-track work. | development record | moved |
| `audit_artifacts/development_history/phase_a_ergebnis.md` | before 2.1.0, 2026-07-09 | Result of phase A: CI hygiene and release pipeline; the snapshot of an upstream thread is named in it as the next step. | development record | moved |
| `audit_artifacts/development_history/release_notes_draft.md` | 2.0.0, 2026-07-09 | Draft of the 2.0.0 release notes. | development record | moved |
| `audit_artifacts/development_history/test_report.md` | 2.0.0 line, 2026-07-09 | Phase B test report. | development record | moved |
| `audit_artifacts/development_history/thread_565_snapshot.md` | 2.0.0 to 2.1.0, 2026-07-09 and 2026-07-10 | Snapshot of the upstream issue in-toto/attestation#565 and of the linked issue proofbundle#7. | development record | moved |
| `audit_artifacts/development_history/w2_conformance_review_20260711.md` | between 2.1.0 and 3.0.0, 2026-07-11 | Adversarial review evidence for the W2 conformance corpus. | development record | moved |
| `audit_artifacts/development_history/worklog.md` | 2.0.0 line, 2026-07-09 | Phase B worklog. | development record | moved |

## `docs/audit/`

`docs/audit/` holds this index and, under `history/`, the nine files of the 3.1.3 to 3.2.0 audit round, all development records. The audit documents that are not history stand one level up: `docs/AUDIT_SCOPE.md`, `docs/AUDIT_READINESS.md`, `docs/PRE_TAG_AUDIT.md` and `docs/readiness_pack/`.

| Path | Version, era | Purpose | Class | State |
|---|---|---|---|---|
| `docs/audit/ARTIFACT_INDEX.md` | 7.0.0 | This index. | not a record: the map of the three classes | new |
| `docs/audit/history/AUDIT_SCOPE.md` | 3.2.0 era | Earlier draft of the external audit scope. Its own banner names `docs/AUDIT_SCOPE.md` as the maintained successor. | development record | moved |
| `docs/audit/history/BASELINE_3_1_2.md` | 3.1.2, 2026-07-13 | Baseline before the 3.1.1 audit round, target 3.1.3. | development record | moved |
| `docs/audit/history/BASELINE_3_1_3.md` | 3.1.3, 2026-07-14 | Re-verified baseline of 3.1.3 before the 3.2.0 work. | development record | moved |
| `docs/audit/history/IMPLEMENTATION_REPORT.md` | 3.2.0, in progress, 2026-07-14 | Implementation report of the 3.2.0 receipt-chain items. | development record | moved |
| `docs/audit/history/IMPLEMENTATION_REPORT_3_1_3.md` | 3.1.3, 2026-07-13 | Implementation report of the P0 remediation of the 3.1.1 audit round. | development record | moved |
| `docs/audit/history/MIGRATION_3_1_3_TO_3_2.md` | 3.2.0, 2026-07-14 | Migration note from 3.1.3 to 3.2.0. | development record | moved |
| `docs/audit/history/SECURITY_FINDINGS_CLOSED.md` | 3.2.0, 2026-07-14 | Findings closed by the 3.2.0 release review. | development record | moved |
| `docs/audit/history/THREAT_MODEL_DELTA.md` | 3.2.0, 2026-07-14 | Threat model delta of 3.2.0. | development record | moved |
| `docs/audit/history/WEBSITE_SSOT_REPORT.md` | 3.1.3, 2026-07-14 | Report on the website single source of truth and its drift gate. | development record | moved |

## Moved into the history folders

A history folder holds only files that were moved there from the folder above it, each with `git mv`, so `git log --follow` keeps the history. The 17 files of the change that introduced the folders:

| Old path | New path |
|---|---|
| `audit_artifacts/cross_lens_reviews.md` | `audit_artifacts/development_history/cross_lens_reviews.md` |
| `audit_artifacts/live_state_20260711.md` | `audit_artifacts/development_history/live_state_20260711.md` |
| `audit_artifacts/phase_a_ergebnis.md` | `audit_artifacts/development_history/phase_a_ergebnis.md` |
| `audit_artifacts/release_notes_draft.md` | `audit_artifacts/development_history/release_notes_draft.md` |
| `audit_artifacts/test_report.md` | `audit_artifacts/development_history/test_report.md` |
| `audit_artifacts/thread_565_snapshot.md` | `audit_artifacts/development_history/thread_565_snapshot.md` |
| `audit_artifacts/w2_conformance_review_20260711.md` | `audit_artifacts/development_history/w2_conformance_review_20260711.md` |
| `audit_artifacts/worklog.md` | `audit_artifacts/development_history/worklog.md` |
| `docs/audit/AUDIT_SCOPE.md` | `docs/audit/history/AUDIT_SCOPE.md` |
| `docs/audit/BASELINE_3_1_2.md` | `docs/audit/history/BASELINE_3_1_2.md` |
| `docs/audit/BASELINE_3_1_3.md` | `docs/audit/history/BASELINE_3_1_3.md` |
| `docs/audit/IMPLEMENTATION_REPORT.md` | `docs/audit/history/IMPLEMENTATION_REPORT.md` |
| `docs/audit/IMPLEMENTATION_REPORT_3_1_3.md` | `docs/audit/history/IMPLEMENTATION_REPORT_3_1_3.md` |
| `docs/audit/MIGRATION_3_1_3_TO_3_2.md` | `docs/audit/history/MIGRATION_3_1_3_TO_3_2.md` |
| `docs/audit/SECURITY_FINDINGS_CLOSED.md` | `docs/audit/history/SECURITY_FINDINGS_CLOSED.md` |
| `docs/audit/THREAT_MODEL_DELTA.md` | `docs/audit/history/THREAT_MODEL_DELTA.md` |
| `docs/audit/WEBSITE_SSOT_REPORT.md` | `docs/audit/history/WEBSITE_SSOT_REPORT.md` |

Two references follow the move: `docs/adr/0001-decision-receipt-separate-predicate.md` and `docs/predicates/decision-receipt.md` name `thread_565_snapshot.md`. One relative link inside the moved `AUDIT_SCOPE.md` gained one level. The change adds three files: this index, `audit_artifacts/README.md` and the test named at the end.

## Why the release folders stay where they are

A folder name under `audit_artifacts/` is a contract of the release gate, not a label. Measured at `d7d3db49`:

- `scripts/pre_tag_receipt.py` writes a receipt to `audit_artifacts/<token>/`; `scripts/pre_tag_audit_gate.py` and `scripts/verify_pre_tag_receipt.py` read a version's records only from that folder.
- `scripts/pre_tag_receipt_lib.py` leaves two things out of the tree digest, both only for the version the tree itself declares in `pyproject.toml`. One is the receipt, under one of its two exact names, `audit_artifacts/<token>/pre_tag_receipt_v<version>.json` or `pre_tag_receipt_<version>.json`, as a regular blob of mode 100644; a receipt of another version, under another name, at another mode or in another folder stays in the digest. The other is the audit output `audit_artifacts/<token>/pre_tag_audit_output_v<version>.txt`, and only when it is a regular blob of mode 100644 and a receipt beside it passes all of these: it has the receipt schema, names the same version, names the digest of the output, carries a signature by a key of this tree's trust anchor, and attests the digest that results without the output. When the signature check cannot run, the digest is refused, not computed. The library reads `audit_artifacts/pre_tag_trusted_pubkeys.txt` from the committed tree.
- `scripts/sign_readiness_artifact.py` names three evidence files under `audit_artifacts/360/` (`MUTABLE_EVIDENCE_RELS`) whose paths its candidate digest leaves out, beside receipts. `scripts/audit_candidate_matrix.py` reads two of them, `fuzz_soak_latest.json` and `rust_differential_matrix.json`, and the register and the anchors by path. `scripts/budget_axis_measurement.py` writes the third, `budget_axis_latest.json`, there by default, and the READMEs of 6.3.1, 6.5.0, 6.6.0 and 6.6.1 link it.
- `scripts/render_site_data.py` writes the site-data field `audit_state` as the stage token (`700`) and `audit_link` as `audit_artifacts/<stage>/`, and builds the proof log from `audit_artifacts/*/pre_tag_receipt_*.json`.
- `scripts/check_version_and_changelog.py` checks that the README links `audit_artifacts/NNN/README.md` and `audit_artifacts/NNN/pre_tag_receipt_vX.Y.Z.json` name the folder of the release; `scripts/gen_findings_register.py` and `scripts/findings_register.py` write and read paths under `600/`, `610/` and `findings_register_361.json`.
- `.github/workflows/ci.yml` reads `audit_artifacts/360/rust_differential_matrix.json`; `.gitattributes` and `MANIFEST.in` name `audit_artifacts/` paths.
- Outside `audit_artifacts/`, 72 files name a numeric folder, on 257 lines: 34 tests, 17 documents, 12 scripts and 9 other files. Inside it, the READMEs link one another and the register by relative path, and the READMEs of `600/` and `610/` name the digest of their register carrier. `RESTRISIKO_600.md` is bound by digest in `610/README.md` and in the v2 register of `600/`, so a path it names cannot be corrected.

Moving the 17 folders is therefore a change to the release gate, with its own review and a decision of the maintainer. This change does not make it. If it is ever made, the gate has to read both layouts, because the verifier of an old tag looks for the old path.

## Keeping the index true

`tests/test_audit_artifact_index_covers_the_tree.py` derives the entries from the tree: every folder of `audit_artifacts/` as one entry, every file of `audit_artifacts/development_history/`, and every file of `docs/audit/` at any depth, dotfiles included. It fails when an entry has no row here, when a path named anywhere in this file, in a table (a header included), a heading or a sentence, with backticks or without, does not exist or is written with a `./` or `../` prefix, when a first cell does not name exactly one path, when a path is named in two rows, when a file of a history folder has no row in the table of moves or the row gives another old path, and when a name that stands in a history folder stands above it again. A new loose file needs a row here. It does not check that a row says the true thing about its file.
