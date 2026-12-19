# Audit artefacts for 7.0.1

## Purpose and status

This page identifies the audit records for 7.0.1 and explains their limits. It describes the preparation snapshot of the branch `chore/prepare-7.0.1`, not a completed audit of the final release tree. The six-lens pre-tag audit, the final pre-tag audit and its signed receipt are pending at this snapshot. Records for release 7.0.0 remain in [the 7.0.0 audit directory](../700/).

## Records

The [findings register](../findings_register_361.json) is maintained separately from this directory. Its canonical body is signed for version `7.0.0`. The signed findings-register check reads that register, rather than the counts displayed on this page.

This preparation snapshot does not yet carry a findings register signed for `7.0.1`. The register is brought up to date for 7.0.1, its open P0 and P1 entries are counted under the maintainer's classifications, and its canonical body is signed for `7.0.1` before the release; until then this page states no counts.

The pre-tag receipt is to be produced from a fresh checkout of the final release-preparation head with `scripts/pre_tag_receipt.py`, version `7.0.1` and `--out audit_artifacts/701/pre_tag_receipt_v7.0.1.json`. The configured audit command runs while the receipt context is produced. Its command and exit status are recorded before signing. The audit output the receipt names is a tracked file beside it, `audit_artifacts/701/pre_tag_audit_output_v7.0.1.txt`, and the release stops before the build when that file is missing or carries other bytes ([RELEASE.md](../../RELEASE.md)). This directory holds no other file named like a receipt.

## Recorded findings

[The 7.0.1 residual-risk record](../../docs/residual_risk/RESTRISIKO_701.md) lists the findings that stay open after this release and the limits of the changes it carries. A target release is not a completed fix.

| Record | Status in this preparation snapshot |
|---|---|
| Six-lens pre-tag audit of the release candidate, recorded in this directory | Pending |
| Final pre-tag audit and signed receipt, with the tracked audit output | Pending |
| Mutation run | Pending: by the named exception (ii) for 7.0.1 in RELEASE.md, the operators of the Ed25519 profile and every operator whose target the change of 7.0.1 touches, at the release candidate |
| Reference measurement of the budget cost axis | Measured on the reference machine on 2026-12-19 using the code at d4107960a708; the release notes, rendered after the commit they describe, are to state its numbers. Its record is not in this tree at this snapshot. |
| Short soak at the release candidate (C6.2) and Rust differential (C8.2), signed and bound to the candidate | Pending |
| Full 24-hour soak (C6.3) | Informative; it runs beside the release from the release candidate and does not withhold readiness |
| Findings register signed for 7.0.1 | Pending |
| Paths named twice at the final release head | The final-tree check must be recorded before the pre-tag receipt is produced; its completion is not established by this page. |

## Verification and limits

For the published release, follow [the verification instructions](../../RELEASE.md#verifying-a-published-release-anyone) from a clone at the source commit identified by the build attestation. Check the receipt's signature, version, tree binding and recorded audit result. This page does not establish those facts by itself.

The signed receipt records the configured audit command and its exit status for the release tree covered by the receipt. Verification uses a key published in the same repository. The receipt is not an independent audit certificate and does not prove that the release is free of defects.
