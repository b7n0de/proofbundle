# A second reader of the 14 cases, by Toshikatsu Oga (The HORIZONs Co., Ltd.)

This folder holds the code and the results of an independent reader of the 14 cases of
draft-gruszka-scitt-statement-identification-03, written by Toshikatsu Oga (The HORIZONs Co., Ltd.) and sent to the
author of the draft on 12 November 2026. Those six files are kept byte for byte as they were received. Their SHA-256 are
listed in MANIFEST.sha256 of the parent folder. They are under the MIT licence in LICENSE of this folder, with its
copyright line, and not under the LICENSE of the parent folder.

## How the reader was written

As its author describes it, the reader was written from the text of -03 only
(SHA-256 9176957ab9f3a4f4daca9dde67b3bcbb812417697f20e813c3ef3102c85bd95c), with the README of the parent folder for
the file format. Its author did not read or run check_cases.py or tools/build_cases.py of the parent folder. It uses
the Python standard library only, with its own CBOR reader and its own Ed25519 arithmetic from RFC 8032.

## Its two limits

- 19 of 19 agree with the case files: 14 cases and 5 variants, on every axis each one states. This is a result on the
  published cases and says nothing beyond them.
- The reader was blind to the code of this repository, not to the expected axes: Table 2 and the measured lines of
  Appendix A.3 are in the text it was written from.

## The files

- sid_axes.py, run_sid.py, compare_sid.py, mutants_sid.py: the reader and its scripts, as received.
- verdicts.json: the axes of the reader, computed with every expected member removed and frozen before they were
  compared. Its SHA-256 is c59d24f985579c82ad887cde9a96dd5c50be9ce3c03e6028238846b456b592d8, the value its author gave.
- mutants_01.jsonl: the axes of the reader for 988 single-byte mutants of statement 01, as its author describes it.

run_sid.py holds, as hex, the secret key of TEST 1 of RFC 8032 Section 7.1, for a self-test of its Ed25519
arithmetic. It is the test key published in the RFC, not a secret. A secret scanner may still report it.

## Two known limits of its CBOR reader

Its author agreed to this note and confirmed both limits on 15 November 2026, each with the smallest case. The six
files above are unchanged. The automated review on pull request 520 found both places in sid_axes.py:

- Line 81 joins the chunks of an indefinite-length text string before line 88 checks UTF-8, so the reader accepts
  7f61c361bcff: two chunks, 61 c3 and 61 bc, each invalid alone, that together encode U+00FC. RFC 8949 Section 3.2.3
  makes such a string invalid, because the bytes of one code point cannot be spread between chunks.
- Line 149 gives every NaN map key the same comparison value, so the reader rejects a2f97e0000f97e0100, a map with two
  half-precision NaN keys whose significands differ, as a duplicate key. Under RFC 8949 Section 5.6.1 the two keys are
  distinct, so the map is valid.

Neither path is taken by the 14 cases or by the 988 mutants, so the results for them above do not depend on these
limits.

## The same reader on the 54 cases of -04

On 25 December 2026 its author ran the reader, unchanged, on the cases of interop/scitt-statement-identification-04 at
commit 1e9be69b of this repository. The author states that the expected results were taken out of the case files before
the reader answered. It agrees on 60 of 63 checks: 54 cases and 9 variants. The counts and the three reasons, as its
author wrote them to the author of the draft:

> C1 to C14 with their 5 variants: 19 of 19, the same answers as in November.
> C15 to C54 with their 4 variants: 41 of 44.
>
> The three that differ are all on our side:
>
> - C45, two NaN keys with different significands. This is the second of the two limits you found in November. Our
>   reader calls the map invalid, and your case is right.
> - C15, the scheme that is not implemented. Our reader was written from -03 and does not know that answer. It gives
>   axes where it should say UNSUPPORTED.
> - C20 with rule 3 left out. Our reader has no way to leave out that rule, so it refuses the signature. C20 itself
>   agrees.

These counts are the ones its author sent. They have not been repeated in this repository.

## The corrected copy

sid_axes_v2.py and run_sid_04.py were received on 25 December 2026 and are kept byte for byte as they were received,
under the same LICENSE and copyright line as the six files. Their SHA-256 are in the same MANIFEST.sha256. The note of
their author:

> "sid_axes_v2.py is a corrected copy of sid_axes.py. Its author changed it on 25 December 2026, after he had seen the
> expected results of C1 to C54. It is not another independent reading of the draft. That it agrees on 63 of 63 shows
> only that the differences were faults or gaps of the reader."

Its code differs from sid_axes.py in four points: the two limits above, the answer UNSUPPORTED for a named scheme that
is not implemented (C15), and a way to leave out rule 3 (the variant of C20).

run_sid_04.py runs either reader on the cases of -04 and counts the checks that agree. It writes the answers of the
reader to the file named as its third argument.

Assisted by little helpers.
