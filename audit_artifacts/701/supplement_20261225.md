# Supplement to the 7.0.1 audit report, 2026-12-25

After this report was closed, comparisons with other programs and further readings named 21 additional findings that at least one reader rates P1.
For each of them, the tested input gives the same output in 7.0.0 and in 7.0.1.
They are not counted in this report, and no jury has judged them.
The plan is to fix these findings in 8.0.0 if the fixes are ready by its acceptance deadline, and to publish the details with the fixes.

## One finding that you can act on now

One of the twelve earlier findings that this report names as open in 7.0.1 is described below; the owner decided that 7.0.1 would be released even if this finding were rated P0.
In tests using `verify_sd_jwt` in proofbundle 7.0.0 and 7.0.1, a credential with an `exp` in the past, one with an `nbf` in the future, and one with a non-numeric `exp` each passed the signature and structure checks; the results did not indicate whether the validity period had been checked.
Use this check only for credentials from issuers that guarantee that `exp` and `nbf`, when used, are always present in the signed payload and cannot be selectively disclosed. After verifying the credential, read those claims from the signed payload. Reject it if either claim is present and is not a number. Also reject it if `exp` is present and the current time, in seconds since the Unix epoch, is at or after `exp`, or if `nbf` is present and the current time is before `nbf`.
