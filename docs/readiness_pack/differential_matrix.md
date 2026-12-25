# Differential matrix — Python <-> Rust, all normative relation paths

The reproducible artifact `audit_artifacts/360/rust_differential_matrix.json` is the Vector x {Python,
Rust} result matrix for the relation/v0.1 and relation-statement/v0.1 conformance vectors. Each row is
one vector verified by BOTH the Python CLI and the independent Rust verifier; `agree_python_rust`
asserts they land on the SAME common-vocabulary label (exit class + lineage), and
`rust_reproduces_expectation` asserts the Rust verifier reproduces the vector's declared expectation.

This is differential AGREEMENT on these vectors, NOT a correctness proof of either implementation (that
distinction is the honesty point, stated in the artifact itself).

## Regenerate

```
export PYTHONPATH=src
( cd tools/pb_verify_rs && cargo build )
python3 tools/pb_verify_rs/crosscheck.py --matrix audit_artifacts/360/rust_differential_matrix.json
```

The artifact carries an environment freeze (cargo / rustc / python versions) so a re-run on another box
is comparable, and it states its own scope: `total_relation_vectors` is the number of vectors in the
recorded run, `version` and `produced_at` say for which release and when it was recorded, and
`all_agree` says whether Python == Rust on every row. The artifact is recorded again for a release, so
this page gives its figures only with the release they belong to: the run recorded for 3.6.0 held 40
vectors, the run recorded for 7.0.1 holds 84.

The Rust binary reproduces a measured subset of the conformance corpus, not all of it, and the named
`make conformance-crossimpl` gate re-runs the cross-check on every invocation. For 3.6.0 this page called
the whole 54-case corpus of that era reproduced, the form `CROSS_IMPLEMENTATION_REPORT.md` rejected on
2026-09-08; at v3.7.0 the gate reproduced 56 of the 57 cases that existed then, a ratio over that corpus
and not over a later one. Measured again over the corpus of the day: on 2026-10-18 over 145 cases, 69
reproduced and 76 named by kind; on 2026-10-26 over 148 cases, 71 and 77, as rust_parity_scope.md
records; on 2026-11-23 over 149 cases, 72 and 77; on 2026-11-25 over 188 cases, 111 and 77; on
2026-12-20 over 194 cases, 111 and 83; on 2026-12-25 over 196 cases, 113 and 83.

## Scope of coverage

The core primitives (content-root, DSSE verify, dup-key reject, RFC 6962 Merkle, Trust-Pack Ed25519
threshold) and the full relation surface are covered. The deliberately-PENDING surfaces are declared in
`rust_parity_scope.md` (No-Fake: no fake 100%).
