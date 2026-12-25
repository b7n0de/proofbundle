# RFC 9942 receipt position: ten test vectors and an oracle

Ten Receipts of Inclusion for RFC9162_SHA256 (vds 1) in the form of RFC 9942 Section 5.2.1, signed
with ES384 over a detached root. They are synthetic, built for this folder, and their expected
results come from `oracle.py`, not from proofbundle.

## What they show

1. **The signature covers the root.** In a signed inclusion proof the payload is the Merkle Tree
   root. tree-size and leaf-index stand in the inclusion proof under label 396 / -1 of the
   unprotected header, and the signature does not cover them.
2. **One path, several (tree-size, leaf-index) pairs.** A receipt whose tree-size or leaf-index was
   changed afterwards still verifies when its path gives the signed root for the new pair. For leaf
   5 of a tree of 7 the path also gives the root as (8, 5), (11, 9) and (12, 9). For leaf 0 of a
   tree of 255 every tree-size from 129 to 256 does.
3. **Repeated entries, more than one leaf-index at the same tree-size.** When the log holds the same
   entry more than once, the receipt for one copy can verify under the leaf-index of another, at
   the true tree-size and against a signed checkpoint for that size and root. A checkpoint fixes the
   size; it does not fix the position of an entry that occurs more than once.

| case | tree | change to the unprotected header | verifies (RFC 9942 5.2.1) | path verifies at the true size |
|---|---|---|---|---|
| A1_honest_7_5 | 7 leaves, entry at 5 | none | yes | yes |
| A2_size_8 | same | tree-size 7 to 8 | yes | yes |
| A3_size_6 | same | tree-size 7 to 6 | no, the path is too long for 6 | yes |
| A4_size_255_to_256 | 255 leaves, entry at 0 | tree-size 255 to 256 | yes | yes |
| B1_equal_siblings_index_2_to_3 | 8 leaves, 2 and 3 equal | leaf-index 2 to 3 | yes | yes |
| B1k_control_distinct_index_2_to_3 | 8 leaves, 2 and 3 differ | leaf-index 2 to 3 | no | no |
| B2_equal_subtree_index_0_to_2 | 4 leaves, 0 and 1 equal 2 and 3 | leaf-index 0 to 2 | yes | yes |
| B3_distant_copy_index_1_to_5 | 8 leaves, 1 and 5 equal | leaf-index 1 to 5 | no | no |
| B3b_distant_copy_honest_5 | same | none, the honest receipt for leaf 5 | yes | yes |
| B4_size_and_index_7_4_to_8_5 | 7 leaves, 4 and 5 equal | tree-size 7 to 8 and leaf-index 4 to 5 | yes | yes |

B3 and B3b together: the same bytes have two valid positions, each with a path of its own, and the
path of one does not verify at the other. `correction` in each `case.json` is A for the cases on
tree-size and B for the cases on repeated entries.

## How the expected results come about

`oracle.py` uses the Python standard library only and shares no code with proofbundle. It reads each
`receipt.cbor` with a small CBOR reader of its own and takes tree-size, leaf-index and the
inclusion path from the unprotected header. It recomputes the root by recursion over the tree shape
of RFC 9162 Section 2.1.1, where proofbundle follows the bit loop of Section 2.1.3.2: a tree of n > 1
leaves splits at the largest power of two below n, and a path fits a (tree-size, leaf-index) pair
only if its length equals the depth of that leaf in that shape. The signed root is the Merkle Tree
Hash of `tree_entries_hex` in `case.json`.

The oracle does not verify the ES384 signature. The test verifies it with the cryptography package
over the signed root of every receipt, so a recomputed root equal to the signed root is one the
signature covers. The fields of `expected.json`, which each `case.json` repeats under `expected`:

| field | rule |
|---|---|
| `rfc9942_5_2_1_receipt_verifies` | the path, applied to `entry.bin` at the claimed tree-size and leaf-index, gives the signed root |
| `claimed_tree_size`, `claimed_leaf_index` | read from the receipt |
| `true_tree_size` | the number of tree entries |
| `true_leaf_index` | the leaf the receipt was issued for; an edited receipt no longer says, so `case.json` records it and the oracle checks that this leaf holds the entry and has the receipt's path |
| `with_signed_checkpoint_of_true_size` | the same path at the claimed leaf-index and the true tree-size gives the signed root |
| `accepted_pairs_size_index` | every (tree-size, leaf-index) with tree-size from 1 to 2n + 1 under which the path gives the signed root |
| `pb_cli_verify_exit` | 0 if the receipt verifies, else 1 |
| `pb_cli_verify_with_checkpoint_exit` | 0 if the receipt verifies and the claimed tree-size is the true one, else 1 |
| `pb_cli_verify_proof_exit` | 0 if the path at the claimed leaf-index verifies at the true size, else 1 |
| `pb_scitt_ccf_status` | `outside_profile`: the reader of the CCF receipt profile reads another vds |

The `pb_` fields name the paths of proofbundle the test runs: `merkle.verify_inclusion`,
`proofbundle verify` on a bundle with the claimed values and the signed root, the same with
`--trusted-checkpoint` for the true size, `proofbundle verify-proof` on a tlog-proof with the claimed
leaf-index and that checkpoint, and `proofbundle.scitt_ccf`. The checkpoint key is generated for the
run and never written.

## What they are not

- No forged signature. Only tree-size and leaf-index in the unprotected header were changed; every
  signature verifies over the signed root under `keys/receipt_service_es384_public.pem`. The folder
  holds the public key; it does not contain the private key.
- Not a profile for another verifiable data structure, a Merkle Mountain Range profile included.
  Every receipt carries vds 1.
- Not a defect of proofbundle. Its paths give the expected results (see `RUN_RECORD.md`). What the
  vectors show is a property of the format: the signature covers the root, not tree-size and not
  leaf-index. A verifier that needs the size takes it from a source it trusts for the same root,
  such as a signed checkpoint.
- Not data of a real log. The entries are short synthetic strings.

## Layout

- `vectors/<case>/receipt.cbor` the receipt, `entry.bin` the entry it is checked against,
  `case.json` the tree entries, the signed root, the change made and the expected results
- `keys/receipt_service_es384_public.pem` the public key of the receipts
- `oracle.py`, `expected.json` the oracle and what it computes
- `RUN_RECORD.md` one run of the paths of proofbundle against these vectors

## Running

```
python interop/rfc9942_receipt_position/oracle.py --check
python -m pytest tests/test_interop_rfc9942_receipt_position.py
```

The first command needs nothing beyond Python. The test needs the package and its test
dependencies; the `proofbundle.scitt_ccf` case also needs the `[scitt]` extra and is skipped
without it. The test pins the SHA-256 of every file here except the two Markdown texts, and
`.gitattributes` at the root of the repository unsets `text` for this folder, so no checkout
rewrites the line ends of the pinned bytes.
