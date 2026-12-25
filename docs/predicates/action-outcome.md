# Action Outcome predicate `action-outcome/v0.1`

Status: EXPERIMENTAL in proofbundle 3.2.0 (vendored `action-outcome/v0.1` under the b7n0de namespace; API and
wire format may change without deprecation). It closes the eval → decision → **outcome** chain: an eval says
what was measured, a decision says what was permitted, an outcome says what was actually *done* about it.

Schema: [`schemas/action-outcome-v0.1.schema.json`](../../schemas/action-outcome-v0.1.schema.json) (docs-only;
the reference implementation is the hand-rolled fail-closed validator in `src/proofbundle/outcome.py`; this page,
not the code and not the JSON Schema, is normative (SPEC.md §7l), and the schema never gates a verdict).

## 1. Purpose

An Action Outcome is a signed, offline-verifiable record that a specific **executor** (a tool boundary, a
mediator, a deploy runner) carried out — or refused — the action a specific Decision Receipt permitted, over a
digest-bound requested action, with the actual effect digest-bound, at a specific time.

It answers: *who executed, which decision authorized it, what action was requested, what actually happened
(executed / refused / failed), what the effect digest was, and what was explicitly not proven.* It is an
in-toto Statement (DSSE, Ed25519) whose subject is by default DERIVED from the predicate content (SHA-256 over
its RFC-8785 canonical bytes), verified against the exact signed bytes.

## 2. Non-goals (what an Action Outcome does NOT prove)

- It does **not** prove the action was correct, safe, authorized-in-fact, or that the decision it cites was
  sound. It binds the outcome to a decision; whether that decision was right is the decision-receipt's concern.
- `status = executed` with only a self-asserted effect is **not** proof of execution. `execution_proven` is
  True only when the status is `executed` AND an `effectDigest` or `actualActionDigest` is present; a bare
  `executed` with no such digest returns `execution_proven = False` and a verify warning (No-Fake). For a
  non-`executed` status it is `None` (not applicable).
- It carries **no** chain-of-thought, no raw secrets, no tool credentials.

The boundary mirrors decision-receipt and eval-result: a new signed claim type widens the attestation surface,
so its verify path and non-claims are explicit.

## 3. Information architecture

One-directional, **content-root** coupling (same rule as decision-receipt §3):

```
decision-receipt statement  (verdict + boundary; own detached anchors)
        ^
        | decisionRef.sha256 = content root of the decision statement
        | (outcome references the decision, never the reverse)
        |
action-outcome statement  (executor + status + effect + notProven; own detached anchors)
```

`decisionRef.sha256` is the **content root** of the referenced Decision Receipt — SHA-256 over its exact
RFC-8785 canonical Statement bytes, never a re-canonicalized recomputation and never the bare predicate hash.
`verify_outcome_receipt(..., expected_decision_ref=...)` fails closed when the embedded `decisionRef` does not
equal the caller's expected content root (`decision_bound`). The required `requestedActionDigest` pins the exact
proposed action; `effectDigest` / `actualActionDigest` pin the observed effect. Neither predicate semantically
mixes into the other.

## 4. Fields (predicate)

| field | required | meaning |
|---|---|---|
| `schemaVersion` | yes | `0.1.0` |
| `outcomeId` | yes | stable id of this outcome record |
| `decisionRef.sha256` | yes | content root of the authorizing Decision Receipt |
| `executor.id` | yes | who executed (checked to differ from the decision maker — role separation — when a `decision_maker_id` is supplied to verify) |
| `requestedActionDigest.sha256` | yes | digest of the action that was requested |
| `status` | yes | `executed` / `refused` / `failed` / `partial` |
| `performedAt` | yes | RFC-3339 UTC (`…Z`), fail-closed on non-Z / malformed |
| `effectDigest.sha256` | for `execution_proven` | digest of the observed effect; `actualActionDigest` satisfies the same proof |
| `actualActionDigest` / `responseDigest` | optional | further digest-bound evidence of what was actually done / returned |
| `policyPurpose` | optional | when present MUST be `outcome` (the reference verifier wires it to the outcome verdict) |
| `receiverRefs[]` | optional | Finding 16, additive: third-party receiver/observer corroboration, digest-bound exactly like a decision-receipt `evidenceRefs[]` entry (`relation` + sha256 `digest`; optional `receiverId` / `receiverKeyId` / `artifactDigest`) |
| `sequence.{runId,seq}` | optional | Finding 16, additive: a monotone counter an executor MAY opt into so `detect_outcome_sequence_gaps` can spot a suppressed outcome later in the same run |

Validation is fail-closed: unknown field, missing required, bad enum, non-RFC3339-Z timestamp, malformed digest
(not 64 lowercase hex), or `policyPurpose != outcome` → `validate_outcome_predicate` rejects.
The predicate is closed: besides the rows of the table and `relationships` (`docs/predicates/relation.md`)
it knows exactly four optional members, `recordedAt` (an RFC 3339 `Z` time), `traceContext` (an object whose
only member, `traceparent`, is a string), `limitations` (an array of strings) and `validity` (an object whose
only members, `audience`, an array, and `nonce`, a string, are both optional); any other member is an unknown
field. `executor` carries `id` and an optional string `keyId` and nothing else, and every digest object of the
predicate carries `sha256` alone.

## 5. Verify path (`verify_outcome_receipt`)

In order, fail-closed — a later check never rescues an earlier failure, and every trust field is `None` when
the crypto step fails:

1. **crypto_ok** — DSSE signature over the exact PAE bytes with the expected Ed25519 key. On failure every
   downstream trust field is `None` (no partial trust).
2. **predicate_type_ok** — vendored `action-outcome/v0.1`, the exact string
   `https://b7n0de.com/proofbundle/predicates/action-outcome/v0.1`.
3. **hash_binding** — `rfc8785(statement)` equals the transmitted body bytes (no re-canonicalization drift).
4. **decision_bound** — embedded `decisionRef.sha256` equals `expected_decision_ref` (when supplied).
5. **role_separation_ok** — `decision_maker_id != executor.id` (an executor may not authorize its own action),
   checked **when `decision_maker_id` is supplied** to verify (like `decision_bound`); not supplied → not
   enforced (`role_separation_ok` stays `None`).
6. **execution_proven** — `status == executed` AND an effect/actual digest is present. Self-asserted
   (`executed` without an effect digest) → `False` + warning.
7. **audience / nonce** — fail-closed when the caller pins them and the statement does not match.
8. **executor_role_trusted** (additive, verify-layer hardening) — when the caller supplies `trust_pack` (the
   PREDICATE of an ALREADY-authenticated Trust Pack, verified separately via `trust_pack.verify_trust_pack`),
   the executor's `keyId` MUST be a non-revoked member of the pack's `outcomeExecutors` role
   (`outcome.executor_trusted_by_role`) — fail-closed when supplied, `None` (not evaluated) when omitted.
   Role membership alone is NOT trust (N45, security-fix 6.2.0): `verify_outcome_receipt` reports
   `executor_role_trusted=True` only when the pack is ALSO bound to a relying-party anchor that is
   CONTENT-BOUND to exactly this predicate (the authentication cannot be passed in as a mere state — the
   outcome holds only the predicate and verifies no signature over it). Supply exactly ONE of three
   content-bound anchors: **A** `trust_pack_expected_genesis_digest == sha256(JCS(predicate))`; **B**
   `trust_pack_envelope` + `trust_pack_expected_root_keys` (a bare `trust_pack_expected_root_keys` alone is
   NOT accepted); or **C** `trust_pack_pinned=True` + `trust_pack_pinned_digest == sha256(JCS(predicate))` (a
   bare `trust_pack_pinned=True` alone is NOT accepted). Without a matching anchor `executor_role_trusted` is
   `False` and the outcome's aggregate is blocked with `TRUST_PACK_NOT_ANCHORED` (see `trust-pack.md` §5 and
   `outcome.verify_outcome_receipt`'s docstring for the exact parameters). The check binds `executor.keyId`.
   It binds `executor.id` only where the pack's entry for that key names `executorIds` (6.6.0,
   `trust-pack.md` §3): `executor.id` MUST then be one of them, otherwise `executor_id_bound` is False,
   `executor_role_trusted` is False and the outcome is blocked with `EXECUTOR_ID_NOT_ATTESTED`. A key entry
   without `executorIds` binds no identifier: `executor_id_bound` stays `None`, the warning
   `EXECUTOR_ID_NOT_BOUND` says that `executor.id` is the signer's own statement, and the verdict is unchanged
   (§7).

Read the aggregate verdict, never an individual field alone. `status = refused` / `failed` are first-class,
honest outcomes (a refusal is a valid, signable outcome — not an error to hide).

`verify_outcome_receipt` also computes an additive `result["automation"]` (uniform automation-safety verdict,
`automation_verdict.automation_summary`) and `result["evidence_levels"]` (`assurance.EvidenceLevel`
classification of the execution-proof digest, optionally strengthened to `CONTENT_RESOLVED` via an
`evidence_resolver` callable), both added in 3.2.3; see the 3.2.3 section of `CHANGELOG.md`. Neither changes
any field listed above. The automation verdict speaks about the present, `ok` about the instant asked. Since 7.0.1 a decision
that binds at that instant and has expired by now adds `BOUND_DECISION_EXPIRED`, and a supplied, non-empty trust pack that has expired by
now adds `TRUST_PACK_EXPIRED` (`TRUST_PACK_EXPIRY_UNREADABLE` where its `expires` cannot be read).

**Finding 16 additions (self-fixable part, additive, NOT wired into the aggregate `ok`):**
`result["receiver_bound"]` mirrors `evidence_bound` (digest-shape only, over `receiverRefs[]`);
`result["evidence_levels"]["receiverRefs"]` classifies the STRONGEST `receiverRefs[]` entry via
`assurance.classify_receiver_corroboration`, which is capped at `EvidenceLevel.CONTENT_RESOLVED`:
`EvidenceLevel.INDEPENDENTLY_ATTESTED` is NOT reachable (N47) — a caller `receiver_attestation_resolver` answer
cannot confer independent attestation, because the library does not itself verify the referenced receiver
statement (it neither fetches the statement for the `receiverRefs[]` digest nor checks a signature under the
resolver-returned key); see `assurance.INDEPENDENTLY_ATTESTED_NOT_VERIFIED`;
`result["receiver_role_trusted"]` checks the Trust Pack's `outcomeReceivers` role but, unlike
`executor_role_trusted`, is at most `None` or `False` in 6.2.0 — NEVER `True` from a resolver answer (N47),
because the library does not itself verify the referenced receiver statement; `receiver_key_bound` is likewise at
most `None`/`False`. The verified receiver path (statement + digest + signature) comes after the tag. It is
deliberately advisory, not wired into the aggregate `ok` (`receiverRefs` is optional supplementary evidence — see
§7 for the honest limit this does NOT close).

## 6. Subject binding

By default the subject digest is DERIVED (`derive_subject_digest` = SHA-256 over the RFC-8785 canonical
predicate). `classify_subject` re-derives and compares → `DERIVED` (matches) vs `EXTERNAL_ATTESTED` (an
override / tamper / malformed subject, fail-closed `matches = False`). See
[`subject_binding.py`](../../src/proofbundle/subject_binding.py) (3.2.0 O6).

## 7. Open (honest, not yet built)

- `executor.id` is bound to the signing key only as far as a Trust Pack names it.
  `verify_outcome_receipt(..., trust_pack=...)` checks `executor.keyId` against the pack's `outcomeExecutors`
  role and binds that key id to the signing key (§5.8). Since 6.6.0 a key entry may carry `executorIds`; an
  anchored executor key then attests only those identifiers, and an outcome under another `executor.id` is not
  trusted. A key entry without `executorIds` binds no identifier: an anchored executor key can then sign an
  outcome under any `executor.id` it writes, each such outcome reports `executor_role_trusted` True with the
  warning `EXECUTOR_ID_NOT_BOUND`, and role separation holds only against a signer that keeps to its own name.
  Even a named identifier is a permission the pack grants to the key, not proof that the signer is that
  executor or observed its effect: an outcome signer may be an observer (draft-gruszka-audit-decision-receipts,
  section 3.1). `expected_executor_id` (`--executor-id`) compares `executor.id` with the identifier the relying
  party expects, and `decision_maker_id` with the decision maker's (§5.5), both as statements the relying party
  makes. A LIVE registry / DID anchor that DISCOVERS and fetches the right Trust Pack for a given executor
  automatically is further future work.
- The outcome checks of draft-gruszka-audit-decision-receipts that need an input run only when the relying party
  supplies it: the expected `executor.id` (section 3.4 step 5, `expected_executor_id`, `--executor-id`), the
  effect bytes (step 6, `effect_bytes`, `--effect`) and the bound decision receipt with its key and the expected
  `decisionMaker.id` (steps 4, 5 and 7, `decision_envelope`, `decision_public_key`, `decision_maker_id`,
  `--decision`, `--decision-pub`, `--decision-maker-id`). The bound decision is checked at the evaluation time
  (`now`, `--verification-time`), and without one at the wall clock. The executed case (`case="executed"`,
  `--case executed`) requires the expected `executor.id` and the bound decision with its key and the expected
  `decisionMaker.id`; the effect bytes stay optional in it. Without these inputs a pass is not a pass of the
  draft's procedure; see `docs/NON_CLAIMS.md`.
- ~~Third-party corroboration of an outcome (the "overwhelmingly executor-self-attested" gap, Finding 16)~~
  — SELF-FIXABLE PART CLOSED: `receiverRefs[]` (digest-bound, mirrors `evidenceRefs[]`) +
  `assurance.classify_receiver_corroboration` (capped at `CONTENT_RESOLVED`; `INDEPENDENTLY_ATTESTED` is NOT
  reachable from a resolver answer, N47 — the library does not itself verify the referenced receiver statement) +
  the `outcomeReceivers` Trust Pack role
  (`outcome.receiver_trusted_by_role`) give proofbundle the CAPABILITY to carry the digest-bound reference to a
  genuine receiver/observer corroboration once one exists; VERIFYING that referenced statement (fetching it,
  checking it hashes to the digest, checking its signature under the receiver key) is NOT done in 6.2.0 and comes
  after the tag — until then `receiver_role_trusted` is never positive from a resolver answer. **INHERENT LIMIT, NOT closable from inside this repo:**
  proofbundle cannot itself make a downstream/receiving system SIGN an acknowledgement — whether a receiver
  produces one is ecosystem adoption outside this repo's control (SOTA: Notarized Agents arXiv:2606.04193,
  Proof of Execution arXiv:2607.05397). Until a receiver actually signs, `receiverRefs` stays empty and the
  outcome remains exactly as self-attested as before — this addition changes NOTHING about a receipt that
  does not use it.
- A tool-log profile that turns `execution_proven` itself from a self-asserted effect digest into a
  third-party signed tool log (`outcomeRef` style, mirroring decision-receipt §2) remains open — `receiverRefs`
  is a SEPARATE, additive corroboration channel, not a repurposing of `effectDigest`/`actualActionDigest`.
  `assurance.EvidenceLevel` (§5) gives this profile, when built, a natural target level
  (`RECEIPT_CRYPTO_VERIFIED`, same-party-signed) — the ladder exists, the tool-log profile that would
  populate it does not.
- Gap detection (`detect_outcome_sequence_gaps`, Finding 16, additive) for a suppressed failed/refused
  outcome works ONLY when the executor opts into the `sequence.{runId,seq}` field — an executor that omits
  it (the unchanged default) leaves no trace to detect from the outcome layer alone. This is the honestly
  documented "detectable IF instrumented" boundary, not a general suppression detector.
- `EvidenceLevel.EFFECT_OBSERVED` (a real-world effect-observation channel, not merely a receipt about the
  effect) is structurally unreachable — even a genuinely independent, cryptographically verified
  `receiverRefs` corroboration (Finding 16's self-fixable part, above) is still a RECEIPT about the effect,
  never a live observation of the real-world effect itself; see `assurance.EFFECT_OBSERVED_NOT_IMPLEMENTED`.
