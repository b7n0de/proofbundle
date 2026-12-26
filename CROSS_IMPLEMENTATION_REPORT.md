# Cross-Implementation Report (3.2.0 O8)

**Where an independent Rust verifier agrees with the Python one, and what it does not cover yet.** This page is for reviewers who want a second implementation as a check. The Rust verifier is read-only and experimental and reproduces a measured part of the conformance corpus, and the current state comes from `scripts/rust_parity_gate.py`. Agreement between the two does not show that any recorded claim is true.

**Machine-checked as of Finding 11 (2026-07-15):** this file is prose, and prose drifts — it did, in
practice, before this note existed (a new Python `verify_*` surface can ship with nobody remembering to
update the tables below). The **live, re-checked-every-run source of truth is
`scripts/rust_parity_gate.py`** (`python scripts/rust_parity_gate.py [--json|--markdown] [--strict]`):
it AST-scans every `src/proofbundle/*.py` for a module-level `verify_*` function (ground truth,
rediscovered fresh each run — nothing hand-copied), looks each one up in the declarative
`scripts/rust_parity_registry.json`, and cross-checks every COVERED/PARTIAL claim against the ACTUAL
`main.rs` match arms, the built binary's self-declared `coverage-report`, and a literal call site in
`crosscheck.py` — a stale claim is caught (`STALE_COVERED_CLAIM`), not trusted. Wired as an advisory CI
job (`.github/workflows/ci.yml` → `rust-parity`, never blocking, matching this repo's `branch-base`
precedent). This report's tables below are a human-readable snapshot of that same registry; read the
gate's `--markdown` output (or `tests/test_rust_parity_gate.py::TestMainCLI::
test_real_repo_registry_is_honest_strict_mode_exits_0`) for the current, guaranteed-in-sync numbers.

An independent, read-only **second verifier** written in Rust (`tools/pb_verify_rs`) that agrees
with the Python implementation on the core verifier properties. It shares **no** canonicalization
or parser code with Python: it uses the Rust `serde_jcs` crate for RFC 8785 (a different
implementation than Python's `rfc8785` package), `ed25519-dalek` for Ed25519 (RFC 8032), `sha2`
for SHA-256, and a hand-rolled strict-JSON deserializer for duplicate-key rejection. No network I/O.

## How to reproduce

```bash
cd tools/pb_verify_rs && cargo build          # builds the independent Rust verifier
cd ../.. && python tools/pb_verify_rs/crosscheck.py   # drives it against Python-produced fixtures
# exit 0 iff every property below AGREES between the two implementations

python scripts/rust_parity_gate.py --strict   # honesty gate: is every COVERED/PARTIAL claim still real?
python scripts/rust_parity_gate.py --markdown # regenerate a table equivalent to the ones below
```

## Covered — cross-implementation AGREEMENT proven

Each is checked by `crosscheck.py` against fixtures the Python implementation produces at run time;
a green run means the Rust verifier computed the SAME value / reached the SAME verdict independently.

| Property | Standard | Rust checks | Agreement |
|---|---|---|---|
| `jcs-sha256-v1` content root of a signed statement | RFC 8785 (JCS) + SHA-256 | `content-root` | byte-identical hex vs Python |
| DSSE / Ed25519 signature over the exact PAE bytes | DSSE + RFC 8032 | `verify-dsse` | Rust verifies a Python-signed envelope → OK |
| flipped payload byte (negative vector) | — | `verify-dsse` | Rust → FAIL (exit 1) |
| duplicate JSON key (parser-differential defense, C1) | — | `strict-parse` | Rust → REJECT (exit 1), independent of Python's `_strict_json` |
| RFC 6962 Merkle tree head | RFC 6962 | `merkle-root` | byte-identical hex vs Python |
| native bundle verify exit-code contract (sig + inclusion + root/tree-size) | RFC 6962 / 9162 | `verify-bundle` | same exit code (0/1/2) as the Python CLI, incl. relying-party `--expected-root` / `--expected-tree-size` |
| trust-pack/v0.1 root-of-trust THRESHOLD (Ed25519 leg only, Finding 11) | proofbundle `trust_pack.py` (TUF-inspired) | `verify-trust-pack-threshold` | same `root_threshold_met` boolean as Python's `verify_trust_pack`, on both a threshold-met and a threshold-NOT-met envelope; DISTINCT-key-material dedup (aliasing defense) reproduced independently; the validator's alias rule (no key part, classical or post-quantum, in two keys of the pack, in any role) reproduced over every key, refused as malformed with Python's error text, in which a key id with a character above Latin-1 can be written differently (`tests/test_rust_trust_pack_key_part_alias_parity.py`). **PARTIAL**, not COVERED — see Pending below for what this slice does NOT check |
| primary payload of a relation surface is its own RFC 8785 serialization, and a relation statement carries `schemaVersion` 0.1.x and a non-empty `statementId` (deep gate 6.6.0 at c3472f6f, L6 Z11) | RFC 8785 + proofbundle `relation_statement.py` | `verify-relation`, `verify-relation-statement` | same exit code as the Python CLI on a canonical control and on each mutant (block 4j) |

The PAE byte rule (`DSSEv1 SP LEN(type) SP type SP LEN(body) SP body`) and the RFC 6962 node rule
(`SHA256(0x01 ‖ left ‖ right)`) are implemented from the specs in Rust, not ported from the Python
source.

### Reproduces the actual conformance corpus

`crosscheck.py` also runs the Rust verifier against the pinned `conformance/` corpus and reproduces
these cases independently (§7 "Zweitverifier reproduziert den Conformance-Corpus"):

- `decision/crossimpl/canonicalization-root-binding` and `.../confirmed-anchor-lifecycle`: the Rust
  content root of `decision_receipt.json` equals the corpus-pinned `decision_content_root`, and the
  committed `.jcs` bytes hash to that same root (byte-identical RFC 8785 canonicalization).
- `bundle/{valid-minimal, tampered-payload, corrupted-signature, coherent-rewrap-fails-expected-root,
  tree-size-expectation-mismatch, coherent-rewrap-verifies-no-policy, duplicate-json-key}`: the Rust
  `verify-bundle` produces the same exit code (0/1/2) as the Python CLI for each, using the case's own
  `verifyArgs` (`--expected-root` / `--expected-tree-size`).

- `bundle/{sd-jwt-unsigned-unauthenticated, sd-jwt-signed-but-unbound, sd-jwt-forged-issuer-identity}`:
  the SD-JWT issuer-authenticity slice reproduces exit 1 — no issuer key → unauthenticated, a forged
  issuer Ed25519 signature → reject, and a holder-bound (`cnf`) credential fail-closes (its KB-JWT is
  not yet verified, so it is refused rather than passed). `valid-minimal` (a `cnf`-free, issuer-signed
  SD-JWT) stays exit 0.

- `bundle/n1-eval-sdjwt-graft-non-eval`: the eval-root-graft check — an SD-JWT carrying the always-open
  `receipt.root_b64` eval commitment must bind to a proofbundle eval-claim payload (its
  passed/threshold/comparator/suite/issuer match the signed payload AND its `receipt.root_b64` equals
  the bundle merkle root). Grafted onto a non-eval payload it does not bind → reject (exit 1), matching
  `bundle.py`'s `check_binds_bundle` + `_sd_jwt_carries_eval_root_commitment`.

- `bundle/forged-anchor-own-frozen`: the WP-A1 anchor-trust decision — a bundle's own `frozen` Bitcoin
  block header is producer-controlled and is NEVER trusted, so under `--require-anchor` (with no
  relying-party block header, which the offline corpus never supplies) the anchor requirement is unmet →
  exit 3 (policy). This faithfully reproduces the SECURITY decision (reject own-frozen); the Rust verifier
  does not yet parse the OTS binary proof or verify a real Bitcoin block header — that depth is only needed
  to CONFIRM a genuine relying-party-supplied anchor, which no corpus case exercises (`--bitcoin-header` is
  not an allowed conformance verifyArg).

**A MEASURED SUBSET of the corpus is reproduced independently, not all of it** (`crosscheck.py`, exit 0 — 14/14 on the recorded 3.2.0-era run this report documents). **Re-measured 2026-09-08 by running the tool: 57 of the 107 corpus cases that existed then**, 42 of them relation vectors compared differentially (Python == Rust on exit class and lineage); the remainder is declared Python-only in the scope section below. The sentence here previously read "All corpus cases are reproduced" and then "56/56 as of v3.7.0" — two claims that were each true of a smaller, older corpus and together read as full coverage of the current one. A lens of the closing round found it; the number now carries the command that produces it and the date it was taken. **The corpus holds 196 cases today** (`python -c "import json;print(len(json.load(open('conformance/manifest.json'))['cases']))"`, measured 2026-12-25), so the 2026-09-08 figure is a ratio over a smaller corpus and NOT a current coverage claim. The reproduction count against today's corpus was measured on 2026-12-25 with a release build of `tools/pb_verify_rs` (`crosscheck.py`, exit 0): 113 of 196, with the other 83 named by kind in the tool's own output; the two cases added that day under `conformance/action_chain_content_roots/` are canonical content-root vectors, which run through the Rust `content-root` subcommand; on 2026-12-20 the count was 111 of 194 with 83 named, after six `provenance_version_status` cases were added under `conformance/provenance/`, a kind the differential names; on 2026-11-25 the count was 111 of 188 with 77 named, after 39 cases were added under `conformance/dsse_envelope_refused/`, DSSE envelopes refused before any signature check that all run differentially; on 2026-11-23 the count was 72 of 149 with the same 77 named; on 2026-10-26 it was 71 of 148 with 77 named, before one holder-binding vector was added; `docs/readiness_pack/rust_parity_scope.md` records the measurement of 2026-10-18, 69 of 145 with 76 named. Of the fourteen content-root vectors, the twelve that pin a root run through the Rust `content-root` subcommand, and the two binding vectors are named; the two pinning vectors added on 2026-12-25 are `content-root-numbers-exponent` and `content-root-unicode-control-escape`; the two pinning vectors added on 2026-10-26 are successors of `content-root-cross-predicate-ref` and `content-root-envelope-invariance`, and the third case added that day is a `provenance_version_status` successor, a kind the differential names. This sentence said until then that the count had not been re-measured, although that file already carried a measurement of 2026-09-20. The corpus size is now derived by `tests/test_shipped_comment_numbers.py`, so this sentence cannot drift again in silence — which is the same remedy, applied one level up from the number that was corrected here. Research note:
a SOTA review (2026) confirms OpenTimestamps-over-Bitcoin as the strongest trust-minimized long-term
*archival* anchor (permissionless, offline-verifiable, no trusted third party) — correctly used here as
an OPTIONAL layer, not the primary trust — with Sigsum / RFC 3161 / transparency logs as lower-latency
*connected* alternatives.

## Command-line forms that answer differently on purpose (contract)

`pb_verify_rs verify-bundle`, `verify-relation` and `verify-relation-statement` read their words with argparse's
rules (Z381). Two forms stay different from the Python CLI by decision, and each is a contract, not a gap:

- **R1.** A help word in a verify command (`-h` or `--help`, also after the path)
  makes the Python CLI print its help and exit 0 without verifying anything, while `pb_verify_rs` exits 2, so an
  exit 0 after a help word is never a verdict.
- **R2.** An option that only the Python CLI carries out (`--json` and `--policy` on `verify-bundle`, `--strict`
  on `verify-relation`, among others) is refused by `pb_verify_rs` with exit 2 while the Python CLI gives its
  verdict, because the Rust verifier refuses an option it does not read instead of dropping it, the rule of 6.3.1
  P2-1.

These readings follow CPython 3.13 (Unicode 15.1). Measured with argparse and `type=int`, as the CLI declares
`--expected-tree-size`, under CPython 3.10.12, 3.11.15, 3.12.15, 3.13.16 and 3.14.8: 3.12 reads the measured digits
as 3.13 does. Under 3.10 and 3.11 a digit that Unicode added later, such as a Kawi digit, is a usage error (exit 2)
for the Python CLI and a number for `pb_verify_rs`; under 3.14 a digit of Unicode 16.0, such as a Garay digit, is a
number for the Python CLI and a usage error (exit 2) for `pb_verify_rs`. The earlier relation form, the key as a word
after the path without `--pub`, is still read by `pb_verify_rs` and refused by the Python CLI with exit 2. It is a
residual of Z381 named in `docs/release_scope/6.4.0.md`, not a contract.

**R3, a difference to be closed, not a contract.** Since 6.6.0 every parser of the Python CLI is built with
`allow_abbrev=False`, so an abbreviated long option such as `--expected-r` for `--expected-root` or `--allow-p` for
`--allow-pending` exits 2. `pb_verify_rs` still reads such an abbreviation as argparse with `allow_abbrev=True` does
(`tools/pb_verify_rs/src/main.rs`, Z381), and `tools/pb_verify_rs/tests/py_grammatik.rs` still records the earlier
Python reading as its expectation. The Rust verifier follows as an item of its own, and R3 is removed with it.

**R4, a difference to be closed, not a contract.** Since 6.6.0 the Python CLI counts an attached `--with-related`
receipt as verified only when its predicate also passes the structure check of its own type, the check its standalone
verifier applies (`decision verify`, `outcome verify` and `relation-statement verify`). `pb_verify_rs` judges an
attachment by its signature under its key, its strict and canonical payload, its in-toto `_type` and a predicate that
is an object when one is present, and it counts an attachment of all three types without a predicate or with
`predicate: null` as verified. It does not run the predicate schema of a decision, outcome or relation-statement receipt
(the registry marks that surface PARTIAL). A correctly signed attachment whose predicate fails only that structure
check, or that carries none, therefore makes `verify-relation` and `verify-relation-statement` answer as if it had
verified, where Python exits 2. The rule of B22,
that an attachment which did not verify fails the requested lineage check also where no edge names it, holds in both
since 6.6.0, and `tools/pb_verify_rs/crosscheck.py` holds it at all three surfaces. The Rust verifier follows for the
structure check as an item of its own, and R4 is removed with it.

## Pending — NOT yet covered by the Rust verifier (honest scope)

The full O8 `Mindestumfang` from the 3.2.0 implementation prompt grows from this core. The following
are declared as **not yet reproduced** by the second implementation and remain Python-only for now:

- `decision-receipt/v0.1` full predicate validation (schema + hand-validator parity)
- `action-outcome/v0.1`, `run-ledger/v0.1`, `verification-summary/v0.1` predicate validation
- Trust Pack: `mldsa65` / `hybrid-ed25519-mldsa65` root keys (the Ed25519 leg is now PARTIAL, see
  above), `not_expired`, `version_monotone` / `prevVersionDigest` chaining, two-stage rotation
  authorization, full predicate-shape validation. Of that validation, two rules hold in Rust over
  every key: the trust-anchor rule for an Ed25519 key and the alias rule (no key part in two keys).
  The alias rule was missing until 6.6.1: measured on 18 November 2026 with one Ed25519 root key at
  threshold 1, a pack whose two other keys share a key part was refused by Python and met its
  threshold here (`OK`, exit 0).
- SD-JWT / SD-JWT VC holder key binding and issuer-signature verify
- Checkpoint signature + witness-quorum trust, atomic root/tree-size trust
- External anchors (OpenTimestamps / RFC 3161) offline resolution
- ~30 further `verify_*` surfaces (RFC 9162 consistency proofs, in-toto/eee/hf-eval attestations,
  post-quantum ML-DSA/SLH-DSA, chia-datalayer/markovian/rfc3161/ots anchors, status lists,
  pre-registration, sample-opening, key-binding, tlog-proof) — see
  `scripts/rust_parity_registry.json` / `python scripts/rust_parity_gate.py --markdown` for the
  complete, individually-noted, machine-checked list

These are the next slices; each will graduate the same way — an independent Rust check plus a
`crosscheck.py` assertion of agreement, registered as COVERED/PARTIAL in
`scripts/rust_parity_registry.json` — and `scripts/rust_parity_gate.py`'s own cross-checks (against
`main.rs`, the built binary, and `crosscheck.py`) hold that claim honest going forward, not just at the
moment it was written.

## External readers of the decision-receipt test vectors

Readers written by other people from the text of draft-gruszka-audit-decision-receipts, run against its test package. Each entry reports the scope described by the reader. A reader listed here agreeing with the expected results does not show that the draft is correct or that any receipt is true.

### sebbi.pro reader (Justin Dobson), 14 December 2026

- **Reader:** `sebbi_adr_reader.py`, SHA-256 `d2437d5512cc6413b5811cb0ffbb6093f64161d6cfa61b34a2dd59d7433206e2`.
  - Written from Sections 3.2, 3.4, 3.8, 3.10 and 4 of revision -13.
  - It does not import, run or read the package's verifier or `run_vectors.py`, and the expected results were read only after the run.
- **Package:** `draft-gruszka-audit-decision-receipts-13-test-vectors.tar.gz`, 433,293 bytes, SHA-256 `bafec66f7d357a8d317e2bea30795598fade438c6b88a839c002a7aac200a8df`. Every file of `MANIFEST.sha256` checked.
- **Results:** `results-gruszka-13.txt`, SHA-256 `a76d943ab955262e51f508bb5d0af86d310aae3f4d6a4597bd53cc6656cbdf1c`.

| Vector | Reader | Expected | |
|---|---|---|---|
| V3-decision with V3-good | PASS | pass | AGREE |
| V3-bad | FAIL at 3.4 step 4, decisionRef names the content root of the V1 decision | fail at step 4 of 3.4 | AGREE |
| F10 | decision receipt passes, then REFUSED under Section 4 item 1 | refused under item 1 after a pass | AGREE |

- **Own controls:** F10 against the empty consumption state c0.json passes. V3-good with one character of the outcome signature changed fails at step 3.
- **Scope reported by the reader:**
  - The Case 1 checks cover the approval digest, approver equal to principal.id, actionDigest equal to parametersDigest, and approvedAt <= T < validUntil.
  - The approver signatures of Section 3.11 are not implemented.
- **Publication status:** Permission to share this entry has been obtained. The reader and the results are not part of this repository's tests.

## No-Overclaim

Cross-implementation agreement attests that two independent implementations compute the same
canonical bytes, content roots, Merkle heads and signature verdicts. It does not attest that the
underlying claims are true, nor does it substitute for the independent security review (O9). The
Rust verifier is read-only and EXPERIMENTAL.
