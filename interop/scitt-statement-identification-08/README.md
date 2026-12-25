# Cases of draft-gruszka-scitt-statement-identification-08

This folder holds the 76 illustrative cases of draft-gruszka-scitt-statement-identification-08, C1 to C76, as files a checker can read, and check_cases.py, which recomputes the result of Section 6 for each case with the Python standard library and compares it with the result the draft gives. The draft is at https://datatracker.ietf.org/doc/draft-gruszka-scitt-statement-identification/. Nothing here adds a rule to the draft.

Cases C1 to C62 have the same inputs and expected results as in revision -07 of the draft, apart from the new variant of C18. Cases C63 to C76 are new in -08. COVERAGE.md is Table 3 of the draft: checks of Section 6 with cases that exercise them, and those without a case.

Section 11 of the draft names this folder and gives the SHA-256 of check_cases.py, so that file stays as it is. A later revision of the draft gets a folder of its own.

## Where the bytes come from

Appendix A of the draft gives every input, in full or as a stated change to a base statement of Appendix A.1, and gives the length and the SHA-256 of every candidate. The candidate of each file here has exactly that length and SHA-256. This folder holds no copy of the draft and no script that builds the files from its text. The folder of revision -04, interop/scitt-statement-identification-04, has such a script for its 54 cases.

## Case files

Each file cases/<id>.json has the members id, draft, source, requirement, what_it_shows (from Table 2), derivation (the words of Appendix A.3 for the case, without its bytes), inputs and expected, and for C1, C7, C8, C11, C18, C19, C20, C23 and C70 variants. Every byte string is an object with base64, sha256 and length.

inputs holds candidate, reference, scheme, external_aad, detached_payload and stated_key.

- scheme is the named scheme of Section 6. It is alg -16 and name "ToBeSigned" except in C10 and C50 (alg -44), C62 (alg -43), C72 (alg -17) and C15 (alg -16 and name "WholeBytes", a scheme the draft does not define).
- external_aad is the empty byte string except in C7, which gives its bytes, and in C22 and C64, where it is null: it is not supplied.
- detached_payload is null except in C23 and C67, where it is the payload of statement 01.
- stated_key is the issuer key of Appendix A.2 by its 32-byte public key, except in C70, which states another key, and in C73, where public_key is null: no key is supplied.
- list, in C55 and C56 only, says in words which list of Section 7 the case reads. check_cases.py reads no list. The member stated_not_measured of these two files gives the decision the draft states against the list.

expected holds ref_usable, match, is_scitt and sig_valid; a sig_valid of null means not evaluated. In C15 and C72, expected is the string "UNSUPPORTED" in place of the axes, because check_cases.py does not implement the scheme named there. A variant is a further result Appendix A.3 states in words: it changes external_aad or detached_payload, or, in C11, C18, C19, C20 and C70, the rules sig_valid is computed under, and gives only the axes the draft states for it. A variant with a rule left out describes a verifier that does not claim the profile sid-ed25519-strict; it is not a result under it.

base_statements.json holds statements 01, 02 and 03 and the reference of Appendix A.1. test_keys.json holds the seed and the kid of the two keys of Appendix A.2 and the public key that belongs to each: PURE TEST KEYS given as fixed seeds. They MUST NOT be used for any real statement.

## Running the check

python3 check_cases.py prints one result block per case and variant and exits with 0 only if every check matches. A block with axes states profile=sid-ed25519-strict, or, for a variant with a rule left out, that it is outside the profile, which rule is left out and, for rule 2, which equation was used. A block with UNSUPPORTED states that no axes are computed. With --cases DIR it reads the case files of another folder. It compares only the axes that expected names, and it ignores a member it does not know in the case, in inputs and in a variant, so a case file that leaves out an axis or misspells variants is not reported; an unknown member in expected, scheme, stated_key, change or a byte string gives a block without a result. A variants or change that is null, false, 0 or empty is read as none; any other value of variants or change of another type than here gives a block without a result for that file, counted as a mismatch, and the other files are still checked. It compares an axis with the == of Python, so an expected ref_usable, is_scitt or sig_valid given as a number equal to 1 or 0 matches true or false. An external_aad or a detached payload given as null is not supplied, and where it is needed, match is INDETERMINATE. Measured with Python 3.10.12 on Linux: 88 of 88 checks match, 76 cases and 12 variants.

The checker reads Section 6 as its docstring states. Its bounds are its own: 1 MiB for the reference, the candidate, external_aad and a detached payload used in place of a nil payload, and 200 levels of nesting when it reads CBOR. Where it reaches a bound, the axes that need the input are not evaluated, match is INDETERMINATE, the result names the bound and says MISMATCH, and the run exits with 1. No case reaches a bound: no input is longer than 450 bytes or nests deeper than seven levels, counted as Section 6 states.

## Adding a use case

Open a pull request that adds a folder of its own next to this one, with its own case files, its own expected results and a README that says what the case shows and where its bytes come from. A case that fits the four axes of Section 6 under the ToBeSigned scheme can use the form above and is checked with python3 check_cases.py --cases <folder>/cases, the folder that holds its case files and no other JSON file.

## Files and licence

Check the files with sha256sum -c MANIFEST.sha256. Every file is under the licence in LICENSE. The byte strings and keys of the case files come from Appendix A of the draft, whose author, the copyright holder named in LICENSE, grants them under LICENSE in addition to the licences the IETF Trust grants for the draft.

Assisted by little helpers.
