# Run record: RFC 9942 receipt position

One run of the paths of proofbundle that `tests/test_interop_rfc9942_receipt_position.py` drives, over the ten vectors of this folder, against `expected.json`.

- library under test: `src/proofbundle` at commit `11ea02488e5d19d8fd2844348be17988d594687c`, unchanged from that commit; this folder and the test were not yet committed
- proofbundle 7.0.0, imported from the `src/` of that checkout
- Python 3.10.12 (CPython), cryptography 49.0.0, cbor2 6.1.5
- platform: Linux-6.8.0-138-generic-x86_64-with-glibc2.35
- time of run (UTC): 2026-12-21T01:22:48Z
- oracle.py sha256 `0ffa1bdc170acb28a1bb717f4f11b79f64a85d1c03e6da8f7c0b255312df15bb`, expected.json sha256 `80a54fbe4b893267a118cfcff4f891f6fcf9f138b8fc0cf31fb733c3969687ff`
- checkpoint key: Ed25519, generated for this run and never written

Result: 60 of 60 values equal `expected.json`.

| case | RFC 9942 5.2.1 with the cryptography package | merkle.verify_inclusion | proofbundle verify | proofbundle verify --trusted-checkpoint | proofbundle verify-proof | proofbundle.scitt_ccf |
|---|---|---|---|---|---|---|
| A1_honest_7_5 | true | true | 0 | 0 | 0 | "outside_profile" |
| A2_size_8 | true | true | 0 | 1 | 0 | "outside_profile" |
| A3_size_6 | false | false | 1 | 1 | 0 | "outside_profile" |
| A4_size_255_to_256 | true | true | 0 | 1 | 0 | "outside_profile" |
| B1_equal_siblings_index_2_to_3 | true | true | 0 | 0 | 0 | "outside_profile" |
| B1k_control_distinct_index_2_to_3 | false | false | 1 | 1 | 1 | "outside_profile" |
| B2_equal_subtree_index_0_to_2 | true | true | 0 | 0 | 0 | "outside_profile" |
| B3_distant_copy_index_1_to_5 | false | false | 1 | 1 | 1 | "outside_profile" |
| B3b_distant_copy_honest_5 | true | true | 0 | 0 | 0 | "outside_profile" |
| B4_size_and_index_7_4_to_8_5 | true | true | 0 | 1 | 0 | "outside_profile" |

The first two columns are true or false for whether the receipt verifies; the three `proofbundle` commands give their exit code; `proofbundle.scitt_ccf` gives the status of the receipt. The column `RFC 9942 5.2.1 with the cryptography package` applies the path to `entry.bin`, takes the root it gives and checks the ES384 signature over that root.
