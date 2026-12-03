# Audit artefacts for 7.0.0

## Purpose and status

This page identifies the audit records for 7.0.0 and explains their limits. It describes the preparation snapshot of the branch `chore/prepare-6.7.0`, not a completed audit of the final release tree. The final pre-tag audit and its signed receipt are pending at this snapshot. Records for release 6.6.1 remain in [the 6.6.1 audit directory](../661/).

## Records

The [findings register](../findings_register_361.json) is maintained separately from this directory. Its canonical body is signed for version `7.0.0`. The signed findings-register check reads that register, rather than the counts displayed on this page.

The signed register reports 55 register entries for version `7.0.0`, with 36 closed, 19 open and no open P0 or P1 entries under the maintainer's classifications. Against 6.6.1 it adds four entries, `PIN-CASE-RED-FROM-TAG-UNTIL-PIN-COMMIT-04`, `SCITT-MATCH-SIGNATURE-CHECKED-UNDER-ANY-HEADER-ALG-01`, `SVR-CALLER-FLAGS-SIGNED-AS-CHECKED-PROPERTIES-01` and `UNWRITABLE-INTEGER-ESCAPES-A-RESULT-SURFACE-01`, removes none and changes the content of five: `PIN-CASE-RED-FROM-TAG-UNTIL-PIN-COMMIT-03`, whose window closed with pull request 558, and four whose note now says they are not changed in 7.0.0, `KB-CHECK-DETAIL-NAMES-A-BOUND-KEY-WHERE-NONE-IS-READ-01`, `KB-POLICY-TEST-DOCSTRING-SAYS-NO-CNF-IS-READ-01`, `KBJWT-DISCLOSURE-HASHED-BEFORE-LENGTH-BOUND-01` and `RUST-SDJWT-ISSUER-ES256-REFUSED-01`. These totals count register entries only. R620-ABA-1 (RESTRISIKO_620.md lines 1579 to 1592) is a P1 by the line of 2026-09-27 that stays open by the owner's choice of 2026-10-01 and is not a register entry, so the statement above does not cover it.

The pre-tag receipt is to be produced from a fresh checkout of the final release-preparation head with `scripts/pre_tag_receipt.py`, version `7.0.0` and `--out audit_artifacts/700/pre_tag_receipt_v7.0.0.json`. The configured audit command runs while the receipt context is produced. Its command and exit status are recorded before signing. Since 7.0.0 the audit output the receipt names is a tracked file beside it, `audit_artifacts/700/pre_tag_audit_output_v7.0.0.txt`, and the release stops before the build when that file is missing or carries other bytes ([RELEASE.md](../../RELEASE.md)). This directory holds no other file named like a receipt.

## Recorded findings

[The 7.0.0 residual-risk record](../../docs/residual_risk/RESTRISIKO_700.md) lists the findings that stay open after this release and the limits of the changes it carries. A target release is not a completed fix.

| Record | Status in this preparation snapshot |
|---|---|
| Final pre-tag audit and signed receipt, with the tracked audit output | Pending |
| Mutation run | Pending: the canonical run over the full operator list of `scripts/mutation_check.py` at the release candidate |
| Reference measurement of the budget cost axis | Pending: measured on the reference machine at the head of the release-preparation pull request |
| Short soak at the release candidate (C6.2) and Rust differential (C8.2), signed and bound to the candidate | Pending |
| Full 24-hour soak (C6.3) | Informative; it runs beside the release from the release candidate and does not withhold readiness |
| Findings register signed for 7.0.0 | Recorded; its canonical body is signed for version `7.0.0` |
| Paths named twice at the final release head | The final-tree check must be recorded before the pre-tag receipt is produced; its completion is not established by this page. |

## Verification and limits

For the published release, follow [the verification instructions](../../RELEASE.md#verifying-a-published-release-anyone) from a clone at the source commit identified by the build attestation. Check the receipt's signature, version, tree binding and recorded audit result. This page does not establish those facts by itself.

The signed receipt records the configured audit command and its exit status for the release tree covered by the receipt. Verification uses a key published in the same repository. The receipt is not an independent audit certificate and does not prove that the release is free of defects.
