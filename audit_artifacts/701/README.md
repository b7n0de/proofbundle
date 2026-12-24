# Audit artefacts for 7.0.1

## Purpose and status

This page identifies the audit records for 7.0.1 and explains their limits. It describes the preparation snapshot of the branch `chore/prepare-7.0.1`, not a completed audit of the final release tree. The six-lens pre-tag audit, the final pre-tag audit and its signed receipt are pending at this snapshot. Records for release 7.0.0 remain in [the 7.0.0 audit directory](../700/).

## Records

The [findings register](../findings_register_361.json) is maintained separately from this directory. Its canonical body is signed for version `7.0.1`. The signed findings-register check reads that register, rather than the counts displayed on this page.

The signed register reports 56 register entries for version `7.0.1`, with 37 closed, 19 open and no open P0 or P1 entries under the maintainer's classifications. Against 7.0.0 it adds one entry, `ED25519-SMALL-ORDER-CLASS-ACCEPTED-01`, and removes or changes none.

The pre-tag receipt is to be produced from a fresh checkout of the final release-preparation head with `scripts/pre_tag_receipt.py`, version `7.0.1` and `--out audit_artifacts/701/pre_tag_receipt_v7.0.1.json`. The configured audit command runs while the receipt context is produced. Its command and exit status are recorded before signing. The audit output the receipt names is a tracked file beside it, `audit_artifacts/701/pre_tag_audit_output_v7.0.1.txt`, and the release stops before the build when that file is missing or carries other bytes ([RELEASE.md](../../RELEASE.md)). This directory holds no other file named like a receipt.

## Recorded findings

[The 7.0.1 residual-risk record](../../docs/residual_risk/RESTRISIKO_701.md) lists the findings that stay open after this release and the limits of the changes it carries. A target release is not a completed fix.

| Record | Status in this preparation snapshot |
|---|---|
| Six-lens pre-tag audit of the release candidate, recorded in this directory | The first run, at ad76d23e6d406d4abe09648f7548332c778b9788, ended on 2026-12-23 with one finding at P2 and one at P3 confirmed, one at P3 left undecided and one refuted; the three are closed, and one neighbour stays as a named limit (`VERIFY-BUNDLE-ISSUER-PIN-REASON-01`). The fourth run, at f2a138979f95d4753fdd3cb30113e02117256e62, ended on 2026-12-24 with `FIX_FIRST`: three findings at P1 and eight at P2 or P3 confirmed; they are closed. The fifth run, at db3069f0dd0aa329276b87527b81be9aee7b0316, ended on 2026-12-24 with `FIX_FIRST` as well: one finding at P1, eight at P2 and four at P3 confirmed, one at P2 left undecided and two refuted, and one of its seven lenses did not run, because both of its requests came back empty. This candidate closes the finding at P1 and corrects the sentences of the release texts the other findings name; their code stays as it is, and the report lists them. The run over this candidate is pending, and its report also tells the second and the third run |
| Final pre-tag audit and signed receipt, with the tracked audit output | Pending |
| Mutation run | Run by the named exception (ii) for 7.0.1 in RELEASE.md, over the operators of the Ed25519 profile and every operator whose target the change of 7.0.1 touched before the first audit: 33 operators at the code of 89652b13, finished on 2026-12-23, each killed. The run does not measure the later commits that close the findings of the first, the fourth and the fifth audit run. One of the 33, the trust-anchor rule dropped from `verify_ed25519_pinned`, is listed in `scripts/mutation_check.py` as an equivalent survivor and was killed all the same, by a test that reads the source text, so the tool reports that one result as unexpected. The record of the run is not in this repository. |
| Reference measurement of the budget cost axis | Measured on the reference machine on 2026-12-19 using the code at 6043141d4793; its record is [budget_axis_latest.json](../360/budget_axis_latest.json), and the release notes state its numbers. |
| Short soak at the release candidate (C6.2) and Rust differential (C8.2), signed and bound to the candidate | Pending |
| Full 24-hour soak (C6.3) | Informative; it runs beside the release from the release candidate and does not withhold readiness |
| Findings register signed for 7.0.1 | Recorded; its canonical body is signed for version `7.0.1` |
| Paths named twice at the final release head | The final-tree check must be recorded before the pre-tag receipt is produced; its completion is not established by this page. |

## Verification and limits

For the published release, follow [the verification instructions](../../RELEASE.md#verifying-a-published-release-anyone) from a clone at the source commit identified by the build attestation. Check the receipt's signature, version, tree binding and recorded audit result. This page does not establish those facts by itself.

The signed receipt records the configured audit command and its exit status for the release tree covered by the receipt. Verification uses a key published in the same repository. The receipt is not an independent audit certificate and does not prove that the release is free of defects.
