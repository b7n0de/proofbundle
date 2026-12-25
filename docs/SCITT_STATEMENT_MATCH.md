# `proofbundle scitt match` (EXPERIMENTAL)

Status: EXPERIMENTAL since 6.6.0. The command line and the result may change without deprecation. No verify path of
this package reaches it, and its result is a statement about bytes, not a trust decision.

`scitt match` reads a reference and a candidate Signed Statement and reports, for one identification scheme you name,
the axes of Section 6 of draft-gruszka-scitt-statement-identification-03. With it you can recompute the 14 cases of
that draft yourself, from the files in `interop/scitt-statement-identification-03/cases`.

```
proofbundle scitt match CANDIDATE --reference REFERENCE --scheme ToBeSigned --alg -16 \
    --external-aad AAD [--detached-payload PAYLOAD] [--pub B64] [--json]
```

`CANDIDATE` is a COSE_Sign1, bare or with tag 18, and `REFERENCE` the CBOR array `[alg, scheme, digest]`, both as
binary CBOR files. `AAD` and `PAYLOAD` are files of raw bytes; a file of 0 bytes is a supplied empty value.

## Schemes

You name the scheme and its hash function. The reference never chooses them, and there is no fallback to another
scheme: under `ToBeSigned` a reference that names `WholeBytes` is not usable (case C14).

- **ToBeSigned**, Section 5.1 of the draft: the digest of the deterministic encoding of
  `["Signature1", body_protected, external_aad, payload]`. `body_protected` is the protected header byte string as
  received. A nil payload is replaced by `--detached-payload`; an embedded payload is used even when a detached one is
  given (case C1). Without `--external-aad`, or with a nil payload and no `--detached-payload`, there is no ToBeSigned
  and the match is INDETERMINATE, never a success.
- **WholeBytes**, named by case C14 of the draft and defined by this command as a local experimental scheme: the digest
  of the candidate bytes exactly as given, tag and signature included, nothing removed or re-encoded. It needs neither
  `--external-aad` nor a detached payload. A candidate that fails the read check below is no statement under this
  scheme either.

`--alg` takes a COSE algorithm number of a hash function with a fixed output length (RFC 9054): -16 SHA-256, -43
SHA-384, -44 SHA-512, -17 SHA-512/256, -15 SHA-256/64, -18 SHAKE128, -45 SHAKE256 and -14 SHA-1.

## Result

| field | meaning |
|---|---|
| `ref_usable` | the reference is one array `[alg, scheme, digest]`, alg an integer naming one of the hash functions above, scheme a text string, digest a byte string of that function's output length, and its alg and scheme equal the ones you named |
| `match` | MATCH or NO_MATCH when the comparison is made, INDETERMINATE when the reference is not usable or a needed input is not supplied |
| `is_scitt` | the candidate passes the read check below and carries tag 18; a structural check, not conformance to the SCITT envelope profile |
| `sig_valid` | always `null`, with `sig_valid_reason`: see Signature below |
| `signature` | Ed25519 over the ToBeSigned under `--pub`, as proofbundle checks it, decided in this order once the candidate passes the read check: `null` without `--pub`; `false` with the reason, with or without a ToBeSigned, when the protected header names no algorithm or one that is not Ed25519, when it carries crit (label 2) that is not a non-empty array of labels this reader processes, when the two headers break a rule of RFC 9052 (a key that is no label, crit in the unprotected header, a label in both headers, asked in this order), or when a header value is one the statement rules of `scitt_ccf` refuse, in that order (see Signature below); `false` for a signature that is not 64 bytes, with or without a ToBeSigned; `null` for a 64-byte signature when there is no ToBeSigned; otherwise the result of the Ed25519 check, which also refuses a malformed, non-canonical or small-order key |
| `digest` | the digest of the scheme's bytes, hex, or `null` |
| `reasons` | why an axis is what it is |

**The read check** of Section 6: an array of exactly four elements, a protected header byte string that is empty or
encodes one map, an unprotected header map, a payload byte string or nil, and a signature byte string; the candidate
and its protected header each one valid CBOR data item under RFC 8949 Section 5.3.1. Heads that are not the shortest,
indefinite lengths and tags are accepted, as the section says; duplicate map keys and text that is not valid UTF-8 are
not. A candidate that fails it gives `is_scitt` false and NO_MATCH under a usable reference, INDETERMINATE under one
that is not.

## Exit codes

- `0` MATCH, and nothing else: a MATCH may come with a signature that does not verify or without tag 18 (cases C6,
  C9 and C11).
- `1` NO_MATCH.
- `2` an input or option that cannot be read, or no verdict (below).
- `3` INDETERMINATE.

## No verdict

The candidate and the reference are read by proofbundle's strict CBOR reader (`_strict_cbor`). It does not represent
some valid input: a map key that is an array, a map, a tag or a NaN, and two keys that are distinct data items but one
Python dict key, such as 1 and true, 0 and false, or 0 and 0.0 (RFC 8949 Section 5.6.1 keeps them apart). It also stops
at its budget: 8 MiB of input, 64 levels of nesting (a chunk of an indefinite string counts one level below its
string), and 200,000 array elements, map pairs and string chunks. For such input the command gives no verdict and
exits 2. It does not report a candidate it could not read as "not a statement". The checker of the interop folder reads
deeper (200 levels) and up to 1 MiB, and it represents those keys.

## Signature

Section 6 defines `sig_valid` by four rules, and rule 2 asks that A and R have order L. proofbundle checks Ed25519
through `cryptography` under the profile of SPEC.md section 4a, which refuses a key that is not of order L (a point of
small order and a mixed-order key) and a non-canonical encoding of the key or of R, and refuses a malformed,
non-canonical or small-order key under section 4b. It does not ask that R have order L. This command does not report
`sig_valid`; `signature` carries the result under that profile. On the 14 cases of the draft and their variants,
`signature` equals the draft's `sig_valid`. Two kinds of input differed before the fix of the small-order class (the
library alone verified them), and `tests/test_scitt_match_reader.py` keeps both: a signature whose R is the neutral
point, and a key of mixed order, each with a signature its key holder made. Under Section 6 both are `false`. `signature`
is `false` for the key of mixed order now, and still `true` for the R at the neutral point.

`--pub` is an Ed25519 key, so a signature is checked only when label 1 (alg) of the protected header names Ed25519:
-19 (RFC 9864), or -8 (EdDSA, RFC 9053), which under an Ed25519 key is Ed25519. A protected header that names another
algorithm, such as -7 (ES256) or -35 (ES384), or names none, gives `signature` false with the reason, even when the
bytes are an Ed25519 signature under `--pub`. The unprotected header is not authenticated and names no algorithm for
this; it is read for the rules of the two headers and of the header values below. Only an integer key 1 is label 1, and
only an integer value names an algorithm. All 14 cases of the draft name -19.

A signature is checked only under headers that pass three more steps, each of which gives `signature` false with the
reason when it refuses, in this order after the algorithm:

- **crit.** A protected header that carries crit (label 2) passes only when crit is a non-empty array whose every label
  is a label of the protected header that this reader processes, and it processes alg (label 1) alone (RFC 9052 section
  3.1, as `scitt_ccf` reads it).
- **The two headers.** Asked in this order: every key of both headers is a label, an integer or a text string; crit
  stands in the protected header alone; and no label stands in both headers, which RFC 9052 section 3 says an
  application SHOULD verify and this reader refuses. The reason is that of the first rule broken.
- **The header values.** Every header value of either header passes the statement rules of `scitt_ccf`, read from
  `scitt_ccf` itself: a kid is a byte string, a content type an unsigned integer or a text string, and the other values
  those rules type. IV (label 5) and Partial IV (label 6) are checked by neither reader yet.

The CHANGELOG entry of 7.0.0 on `scitt match` and the docstring of `proofbundle.scitt_statement_id` describe each step
and what `scitt_ccf` refuses beyond its statement rules (twelfth delta reading of deep gate E for 7.0.0, finding
C700ED12-L2-01: the row above named the algorithm and the length alone, and this section said the unprotected header is
not read).

## What a match is not

A MATCH says that the digest of the scheme's bytes equals the reference. It is not a signature check, not a judgement
on the issuer, and not evidence of registration with a Transparency Service (Section 7 of the draft).
