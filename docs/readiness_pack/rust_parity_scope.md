# Rust second-verifier scope — what is differentially covered, what is deliberately PENDING (No-Fake)

The independent Rust verifier (`tools/pb_verify_rs`) is a differential HONESTY instrument, not a
completeness mandate. It covers the core verifier primitives and the relation surface end to end; the
rest of the ~4000-line Python security surface is honestly PENDING, declared here so "Rust parity" is
never read as a fake 100%.

Regenerate the live numbers with:

```
export PYTHONPATH=src
python3 scripts/rust_parity_gate.py --markdown        # the full per-surface table, live
python3 tools/pb_verify_rs/crosscheck.py --matrix audit_artifacts/360/rust_differential_matrix.json
```

## Covered differentially (Python == Rust on positive AND negative vectors)

- Content root (RFC 8785 / JCS-SHA-256) of a signed statement
- DSSE / Ed25519 signature verify over the exact PAE bytes (authentic + tampered)
- Strict JSON parse (duplicate-key rejection, parser-differential)
- RFC 6962 Merkle tree head
- Trust-Pack root-of-trust THRESHOLD (Ed25519 leg): threshold-met and threshold-NOT-met
- The full relation/v0.1 and relation-statement/v0.1 surface: 45 conformance vectors (`find conformance/relation -name case.json | wc -l`, measured 2026-09-20: 38 without and 7 with `statement` in the path; the line said 40 and nothing re-derived it), positive and
  negative (decoy-parent, subject-mismatch, signer, lineage tiers), Python == Rust on exit-class +
  lineage on every one

At v3.7.0 the conformance corpus held 57 cases and the `make conformance-crossimpl` gate reproduced 56 of them independently by the Rust binary. **That figure is bound to that corpus, not to this one.** The corpus held 135 cases on 2026-09-25, and the Rust build the previous wording said this needed has now been run: `cd tools/pb_verify_rs && cargo build --release` followed by `PYTHONPATH=src python tools/pb_verify_rs/crosscheck.py`, on this tree, first on 2026-09-20 over 130 cases and again on 2026-09-25 over 135.

MEASURED 2026-10-18 on a corpus of 145 cases: **69 of 145** are reproduced independently, 45 of them relation vectors compared differentially on exit class and lineage. The gate names the remainder itself rather than folding it into the ratio — 76 cases are NOT RUN DIFFERENTIALLY, by kind: `agent_review_predicate` (35), `cap1_document` (15), `envelope_profile_rule` (14), `provenance_version_status` (10), `content_root_vector` (2). Of the ten content-root vectors added on 2026-10-18, the eight that pin a root run through the Rust `content-root` subcommand and the two binding vectors, which pin a verdict of the Python binding, are named; the five envelope-profile vectors added after 2026-09-20 are a kind this differential names. Run it and it prints that block before the verdict.

MEASURED 2026-10-26 on a corpus of 148 cases, after three successor cases were added under CONFORMANCE.md rules 5 and 6: **71 of 148** are reproduced independently, 45 of them relation vectors compared differentially on exit class and lineage; 77 cases are NOT RUN DIFFERENTIALLY, by kind: `agent_review_predicate` (35), `cap1_document` (15), `envelope_profile_rule` (14), `provenance_version_status` (11), `content_root_vector` (2). The two content-root successors pin a root and run through the Rust `content-root` subcommand; the provenance successor is of a kind this differential names. MEASURED 2026-11-23 on a corpus of 149 cases, after one `native_bundle` case was added for the holder binding (`bundle/sd-jwt-cnf-not-readable-without-key-binding`): **72 of 149** are reproduced independently, 45 of them relation vectors compared differentially on exit class and lineage; 77 cases are NOT RUN DIFFERENTIALLY, by the same kinds and counts as on 2026-10-26. The new case runs through the Rust `verify-bundle` subcommand, and both verifiers refuse it; the Rust build measured is the one of the tree before the holder-binding fix, which changes nothing under `tools/`.

MEASURED 2026-11-25 on a corpus of 188 cases, after 39 cases of a DSSE envelope refused before any signature check were added under `conformance/dsse_envelope_refused/`: **111 of 188** are reproduced independently, 84 of them relation-path vectors compared differentially on exit class and lineage (the 45 relation vectors and the 39 new cases, which run through `verify-relation` and `verify-relation-statement`); 77 cases are NOT RUN DIFFERENTIALLY, by the same kinds and counts as on 2026-10-26.

MEASURED 2026-12-20 on a corpus of 194 cases, after six `provenance_version_status` cases were added under `conformance/provenance/`: **111 of 194** are reproduced independently, 84 of them relation-path vectors compared differentially on exit class and lineage; 83 cases are NOT RUN DIFFERENTIALLY, by kind: `agent_review_predicate` (35), `cap1_document` (15), `envelope_profile_rule` (14), `provenance_version_status` (17), `content_root_vector` (2). The six new cases are of a kind this differential names.

MEASURED 2026-12-25 on a corpus of 196 cases, after two canonical `content_root_vector` cases were added under `conformance/action_chain_content_roots/`: **113 of 196** are reproduced independently, 84 of them relation-path vectors compared differentially on exit class and lineage; 83 cases are NOT RUN DIFFERENTIALLY, by the same kinds and counts as on 2026-12-20. The two new cases pin a root and run through the Rust `content-root` subcommand.

So the honest statement is neither the old "the whole corpus" nor "not measured": **42 per cent of the corpus is not differentially reproduced, 83 of 196, and every one of those cases is accounted for by kind with a reason.** (On 2026-12-20 it said 43 per cent, 83 of 194, before the two content-root vectors were added. On 2026-11-25 it said 41 per cent, 77 of 188, before the six provenance cases were added. On 2026-11-23 it said 52 per cent, 77 of 149, before the 39 envelope cases ran in the differential. Earlier on 2026-10-18 it said 55 per cent, 84 of 145, before the content-root vectors ran in the differential; 84 of 145 is 58 per cent, so the percentage it gave was wrong. Until 2026-09-25 this said 47 per cent over 130 cases. 47 was the reproduced share; the share not reproduced was 69 of 130, 53 per cent. A percentage and its complement read the same in a sentence and are not the same claim.) The largest single item, `cap1_document`, is not a missing Rust side — `tools/cap1_unabhaengige_umsetzung/rs/` exists and carries the same nine rules — but a Rust side that is not wired to this differential.

The sentence above used to read "The whole conformance corpus ... is reproduced independently by the Rust binary". `CROSS_IMPLEMENTATION_REPORT.md` rejected exactly that form on 2026-09-08 — a count true of a smaller, older corpus placed next to the word *whole* reads as coverage of the current one. This file kept the rejected form for twelve more days because the fix there never swept its neighbours.

## Deliberately PENDING (honestly not Rust-covered, never silently accepted)

The registry (`scripts/rust_parity_registry.json`) records each PENDING surface with a reason. The
large majority of the Python verify surface is PENDING by design; the notable ones a reviewer will ask
about:

- Full SD-JWT / SD-JWT-VC verify (only the issuer-signature + eval-root-graft slice is Rust-covered,
  inside verify-bundle)
- ES256 / ECDSA-P256 issuer-signature primitive
- Status-list snapshot verify, tlog-proof inclusion verify
- Verification-summary DSSE structure validation (the content-root primitive IS shared/covered)
- Trust-Pack: mldsa65 / hybrid root keys, not_expired, version-monotone / prevVersionDigest chaining,
  two-stage rotation authorization, full predicate-shape validation (PARTIAL: the Ed25519 threshold
  leg is covered)

## Why this is honest and not a gap to "fix"

The Rust leg's job is to catch a Python-side parser-differential or canonicalization bug on the CORE
primitives every receipt type funnels through, and on the full relation ladder. Porting the entire
surface to Rust is a completeness goal for a later release, not an audit-candidate blocker; the
`rust_parity_gate.py --strict` integrity check fails only on a FALSE claim (a COVERED entry whose
evidence does not exist), never on an honestly-declared PENDING.
