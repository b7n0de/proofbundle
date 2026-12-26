# Checks of Section 6 and cases that exercise them

This is Table 3 of draft-gruszka-scitt-statement-identification-08. It lists checks of Section 6 of the draft with cases that exercise them, and names those without a case. It gives cases for a check as a whole, not for each condition within it. In the table, 'this section' is Section 6 of the draft.

## Reference (ref_usable)

| Check | Cases |
|---|---|
| one well-formed CBOR data item | C24 |
| valid under RFC 8949 Section 5.3.1 | C25 (UTF-8); two equal map keys could only stand in a reference that another check of the reference refuses as well |
| nothing after the data item | C16 |
| an array of exactly three elements | C26 |
| alg is an integer | C27 |
| alg names one of the eight hash functions | none: an alg outside this set cannot equal -16, -43 or -44, the algorithms of the implemented named schemes used by these cases; C10 already exercises algorithm mismatch |
| scheme is a text string | C28 |
| digest is a byte string | C29 |
| digest has the output length of the hash function | C13 (31 bytes), C71 (33 bytes) |
| alg equals that of the named scheme | C10 |
| scheme equals that of the named scheme | C14 |
| the deterministic encoding is not required | C51 |

## Candidate (is_scitt)

| Check | Cases |
|---|---|
| one well-formed CBOR data item | C52 |
| nothing after the data item | C30 |
| bare or with tag 18 | C9 (bare), C31 (tag 17) |
| an array of exactly four elements | C17 |
| protected header is a byte string | C32 |
| protected header is empty or encodes one map | C33 (empty), C66 (an empty map), C34 (an array), C35 (two data items) |
| unprotected header is a map | C36 |
| payload is a byte string or nil | C8 and C23 (nil), C37 (a text string) |
| signature is a byte string | C38 |
| text strings are valid UTF-8, in either header | C39 (unprotected), C40 (protected) |
| no two map keys are equal under RFC 8949 Section 5.6.1 | C41 (1 and 1), C42 (1 and 1.0), C43 (1 and true), C44 (0.0 and -0.0), C45, C46 and C76 (NaN), C47 (arrays), C53 (maps), C54 (tags); C68 (in a map inside a header value), C69 (in the protected header) |
| the content of a tag is not checked for that tag | C48 |
| data items inside a tag are checked like any other | C74 (invalid UTF-8 inside tag 1), C75 (two equal keys in a map inside tag 1) |
| header labels and header parameter semantics are not validated | C42 (a label 1.0), C43 (a label true), C45 (two NaN labels) |
| the deterministic encoding is not required | C12, C57 to C61 |

## Signature (sig_valid)

| Check | Cases |
|---|---|
| a signature that is not 64 bytes gives False | C21 (63 bytes), C65 (65 bytes); C63 and C64, where there is no ToBeSigned |
| no ToBeSigned gives None for a signature of 64 bytes | C8, C22 |
| a stated key that is not supplied gives None for a signature of 64 bytes | C73 |
| rule 1 for R | C18, whose R rule 2 refuses as well, and its variant, which leaves out rule 2, so that only rule 1 refuses R; under all four rules no case can separate the two rules for R, because rule 2 holds for no R that rule 1 refuses: such an R decodes to no point, or to one only when y is reduced modulo p or the sign bit is disregarded for x = 0, and none of these points has order L |
| rule 1 for A | none: rule 2 holds for no A that rule 1 refuses: such an A decodes to no point, or to one only when y is reduced modulo p or the sign bit is disregarded for x = 0, and none of these points has order L |
| rule 2 for R | C19 (neutral element); C11 (mixed order), where the cofactorless equation fails as well |
| rule 2 for A | C70 (mixed order) |
| rule 3 | C20 |
| rule 4, the cofactorless equation | C6; C7 and C8 in their variants |
| an empty map in the protected header enters ToBeSigned as the empty byte string | C66, on sig_valid: its match is NO_MATCH under either byte string |
| sig_valid reads neither the alg nor the crit parameter of the protected header | C33 and C66 (no alg); no case has another alg or a crit in its protected header |
| a batch result does not replace the four rules | none: each case checks one signature |

## Match (match)

| Check | Cases |
|---|---|
| the digest of ToBeSigned is compared with the reference | C1 to C5, C7; C50 (SHA-512), C62 (SHA-384) |
| a missing input of the comparison gives INDETERMINATE | C8, C22, C63, C64; no case leaves out the reference or the candidate |
| an unusable reference gives INDETERMINATE | C10, C13, C14, C16, C24 to C29, C71 |
| a candidate that is not a statement | C17 (usable reference), C49 (unusable reference) |
| a supplied detached payload takes the place of nil | the variant of C8; C23 and its variant |
| a supplied detached payload is not used when the payload is embedded | the variant of C1; C67 (empty payload) |

## Result

| Check | Cases |
|---|---|
| a named scheme the verifier does not implement gives UNSUPPORTED | C15 (scheme), C72 (alg) |
| a named scheme that is not supplied gives no axes and a report of the missing scheme | none: every case names a scheme |
| an input beyond the bounds of a verifier gives None on the axes that need it and match INDETERMINATE | none: the bounds are those of a verifier, and every input of these cases lies within the size and depth stated at the end of this section |
| an empty check set is INDETERMINATE, not a match | none: under a scheme the verifier implements, ref_usable and is_scitt are computed for every supplied input within the bounds of the verifier, and only a reference and a candidate that each exceed them or are not supplied leave no axis evaluated; no input of these cases exceeds them, and every case supplies both |
| a result states the profile under which its sig_valid was computed | none: a case gives the expected axes, not the form of a report |

Assisted by little helpers.
