# Where trust anchors come from

proofbundle verifies offline, so it never *fetches* a key or a root — every trust anchor is an
input the relying party supplies out of band, or an in-band value the relying party must pin. This
table is the whole trust surface. If you do not control where an anchor comes from, that layer
proves nothing to you.

| Anchor | Where it lives | Who must supply / pin it | If you don't |
|---|---|---|---|
| **Bundle issuer key** (`signature.public_key_b64`) | IN-BAND in the bundle — self-asserting | The relying party MUST pin the expected key out of band (e.g. a known lab key). The receipt only proves "signed by *this* key"; it cannot tell you the key is *the right one*. | You've verified an internally-consistent signature by an unknown party — attribution to nobody. |
| **SD-JWT issuer key** (`sd_jwt_vc.issuer_public_key_b64`) | IN-BAND optional; the real anchor is your expectation | Supply/pin the expected issuer key. Since rev 2026-07-11 (WP-C2) **any** `sd_jwt_vc` with no issuer key is refused (fail-closed, reason `unsigned`) — not only `cnf`-bound ones. The verifying key is bound to the disclosed `issuer` (WP-C1, reason `issuer-key-mismatch`), and for an eval-claim bundle the disclosures + receipt root are bound to the bundle (reason `unbound`). | The SD-JWT's disclosures are unauthenticated → refused. Still pin the expected key out of band: a valid self-signature under an *unknown* key names nobody you trust. |
| **Holder key** (`cnf.jwk`, RFC 7800) | IN-BAND inside the issuer-signed SD-JWT | Nothing extra — it is authenticated by the (pinned) issuer signature; the KB-JWT proves possession. Only an OKP/Ed25519 `cnf.jwk` is read; any other `cnf` that is present fails closed in a bundle, in `verify_key_binding` and in `verify_sdjwt_vc` with key binding required (6.6.1); `verify_sdjwt_vc` with `requireKeyBinding` set to false checks no binding. | n/a (bound transitively to the issuer key). |
| **Log key** (`verify_tlog_proof(log_vkey=…)`, checkpoint vkey) | OUT-OF-BAND | Supply the log's C2SP vkey and, optionally, the origin — `expected_origin` in the library, `verify-proof --expected-origin` on the command line (since 3.8.0). The comparison is exact: a prefix, a different case or a trailing slash is a mismatch. | A validly-signed checkpoint from an *unexpected* log would be accepted — pass the origin. |
| **Witness keys** (cosignatures) | OUT-OF-BAND | Supply the witness vkeys + a k-of-n `threshold`. Quorum is deduped by **key material**, not name. | No split-view resistance; witness count means nothing. |
| **External time anchor** — TSA root / Bitcoin block header (`anchors[]`, WP-A1) | OUT-OF-BAND | Supply the TSA root (`--trusted-tsa-root` / policy `anchors.trusted_tsa_roots`) and/or the Bitcoin block header (`--bitcoin-header` / policy `anchors.bitcoin_block_headers`) from your own node. The anchor's `frozen` block is producer-controlled EVIDENCE, never trust. | A required time anchor is `needs_rp_trust` → `--require-anchor` unmet (exit 3); you can never be backdated by a producer's self-frozen root/header. |
| **Status-list issuer key** (`verify_status_snapshot(issuer_pubkey=…)`) | OUT-OF-BAND | Supply it, and it **SHOULD be a distinct anchor from the receipt issuer** — a self-issued status list carries no independent revocation assurance. | An issuer can sign its own "still valid" state; freshness without `exp`/`ttl` is reported as `None`, not judged. |
| **Samples root** (`claim.samples.root_b64`) | IN-BAND, **signed** | Nothing extra — it is covered by the bundle signature; the verifier re-checks `samples.n == n`. Audit challenges use a **fresh nonce you choose** (or a public beacon). | A self-challenge (no nonce) is grindable by re-salting — use a fresh nonce for real audits. |
| **TEE Verifier key** (`verify_enclave_attestation(verifier_pubkey=…)`, v2.0 preview) | OUT-OF-BAND | Supply the RATS Verifier's key; you also implicitly trust that its appraisal of the raw TEE evidence is sound. | An enclave attestation is only as good as the Verifier you trust; proofbundle checks its signature + receipt binding, not the raw hardware quote. |
| **Pre-registration protocol** (`prereg_sha256`) | Hash IN-BAND signed; the protocol FILE is out of band | You must obtain the protocol file to check it hashes to the committed value. | You have a commitment to a plan you can't see — ask for the file. |
| **Trust Pack root of trust** (`trust-pack`/v0.1) | A genesis pack self-authenticates IN-BAND from its own declared root keys | OUT-OF-BAND: pin the genesis **content-root digest** (`verify_trust_pack(expected_genesis_digest=…)` — the `sha256(JCS(predicate))` a successor carries as `prevVersionDigest`), or the **root-key set** (`expected_root_keys=…`), or verify a **rotation** against a pinned predecessor (`prev_root_keys` + `prev_root_threshold`). The result field `pinned` names which, if any, held. | An unpinned pack is `ok=True` (form, threshold, expiry, chain — self-authentication only) but `pinned=None` and `automation.safeForAutomation=False`; every derived role trust (`outcome` executor/receiver) stays not-established. A genesis pack proves nothing *to you* until you pin it — you'd be trusting a root of trust you never chose (security-fix 6.2.0). |

Rule of thumb: **in-band, self-asserting anchors (the bundle/SD-JWT issuer key, the samples root)
prove internal consistency; out-of-band anchors (log, witness, status keys, the protocol file) are
where *your* trust decision actually lives.** The signature binds who claimed what; pinning the
right keys is what makes "who" mean someone you trust.

**A pinned key is never a low-order or non-canonical Ed25519 key** (SPEC §4b). Under a low-order key a
signature made with no private key verifies: for every message under the identity point, after a few
tries under the other points of small order, and no one holds a private key for it. A non-canonical
spelling (y ≥ p) is refused because a trusted key has exactly one encoding; two of the nineteen, y = p
and y = p + 1, also spell points of small order. So every Ed25519
anchor in the table, the bundle issuer key included since 6.6.1, refuses it before any signature is checked, and so do trust-pack
keys, renewal time-authority keys, the classical leg of a hybrid signature and an AGT authorizer key: a
vkey carrying it is malformed, and any other surface simply verifies nothing under it. A key that passes
has one encoding, which is what makes "deduped by key material" for witnesses and trust-pack roots a
count of distinct points. Distinct points are not distinct parties: one party can hold several keys, so
which keys belong to independent parties stays a question for your roster. The mixed-order variants of a
key (the key plus a point of small order) are no further keys: the pin refuses a key that is not of
order L, with the reason `mixed-order`, and the signature check refuses it as well (SPEC.md sections 4a
and 4b). Since 7.0.1 the pin also refuses 32 bytes that decode to no point of the curve, with the reason
`non-point`; such a key verifies nothing either.

## Making the pinning machine-readable — a trust policy (v0.1)

The table above is the trust surface; a **trust policy** is where a relying party writes that pinning
down as a file `verify` can enforce, instead of remembering to pass the right flags by hand. Without
a policy, `verify` makes NO trust decision and says so (`POLICY: NOT_EVALUATED`); with one
(`verify receipt.json --policy trust_policy.json`) the policy is evaluated OVER the crypto result and
its outcome is a separate `POLICY:` line, a separate `policy_ok` JSON field, and exit code **3** on
failure — distinct from a crypto failure (exit 1), so "crypto fine but not the signer/level I trust"
is never conflated with "crypto broken".

The policy format (`schema: proofbundle/trust-policy/v0.1`, `schemas/trust_policy_v0_1.schema.json`)
is snake_case, versioned, **fail-closed** (an unknown field is a parse error — a typo cannot silently
weaken a policy) and **offline** (trust comes only from the file; no key is ever fetched). A worked
example is `examples/trust_policy_strict.json`. What it can pin today, mapping onto the anchors above:

| Policy field | Pins | Maps to anchor |
|---|---|---|
| `allowed_issuers[].public_key_b64` + `signature.require_expected_signer` | the bundle issuer key — matched by **public key** (kid is a display hint only) | Bundle issuer key |
| `signature.allowed_algs` | the signature algorithm (e.g. `ed25519`) | Bundle issuer key |
| `allowed_schema_versions` | the bundle `schema` version | — |
| `merkle.required_hash_alg` | the Merkle hashing algorithm (anti-alg-confusion) | Samples/Merkle |
| `merkle.require_authenticated_root` | the stated root MUST be authenticated (matches `--expected-root` or a `trusted_roots` entry); closes the coherent one-leaf rewrap (ADR 0004) | Samples/Merkle |
| `merkle.trusted_roots` | base64 Merkle roots the relying party trusts out of band; a stated root among them counts as authenticated | Samples/Merkle |
| `sd_jwt.expected_aud` / `require_nonce` / `require_key_binding_when_cnf_present` / `expected_vct` | RFC 9901 audience / replay / holder binding on the KB-JWT, and the issuer-signed `vct` | Holder key **and a TRUSTED SD-JWT issuer** (`sd_jwt.issuer_key_pin`, or the SD-JWT bound to the signed payload) |
| `sd_jwt.issuer_key_pin` | the SD-JWT issuer verifying key, pinned by the relying party independently of the bundle (algorithm-prefixed, e.g. `ed25519:<b64>`). Since 6.6.1 a rule of its own: where the bundle carries an SD-JWT, a verifying key other than the pin fails the policy (`policy:sd_jwt_issuer_pinned`) | SD-JWT issuer key |
| `sd_jwt.max_iat_age_seconds` | freshness of the signed eval-claim timestamp (judged at verify time) | (replay) |
| `assurance.minimum_level` / `reject_self_attested_without_prereg` | the issuer's signed assurance level and the weakest self-attested-without-pre-registration case | Pre-registration protocol |

**Inspecting a policy (`policy explain` / `policy lint`, TP1):** `proofbundle policy explain
<policy>` lists the effective pins a policy makes (what a green `POLICY: OK` will actually mean);
`proofbundle policy lint <policy>` fails (exit 1) on a policy that pins NOTHING — such a policy
would produce a vacuous `POLICY: OK` with zero checks evaluated. `--strict` additionally fails a
policy that pins no signer. In `verify` itself, a PASSING policy that pins no signer prints
`POLICY: OK (WARNING: attributes to nobody)` and carries the machine-readable `policy_warnings[]`
— the exit code stays 0 (a warning, not a failure), but the attribution gap is never silent.

**Honest boundaries (v0.1):**

- The `status` section (`reject_self_issued`, `allowed_status_authorities`) is accepted so a policy
  can declare its revocation intent, but `verify --policy` has **no status snapshot input** in v0.1 —
  a policy that ENABLES a status requirement fails closed with a clear reason rather than silently
  passing. Evaluate revocation separately with `verify_status_snapshot` until a later phase wires a
  snapshot input.
- Every `sd_jwt` rule that trusts a value from the SD-JWT or its KB-JWT — `expected_aud`, `require_nonce`,
  `require_key_binding_when_cnf_present` and `expected_vct` — is evaluated only when the SD-JWT **issuer** is
  trusted: either `sd_jwt.issuer_key_pin` matches the verifying key, or the SD-JWT is bound to the signed
  payload (an eval receipt committed to this bundle's root). The verifying key (`sd_jwt_vc.issuer_public_key_b64`)
  lives outside the bundle's signed payload, so a KB-JWT under an untrusted self-signed SD-JWT carries an
  attacker-chosen audience, nonce and holder binding; without a pin or binding these rules fail closed (the
  Nachtrag 32 Critical fix for `expected_vct`, generalised to the whole class). Set `sd_jwt.issuer_key_pin`
  whenever you rely on a KB-JWT presentation that is not an eval receipt bound to the bundle. One of these rules has a branch that reads no issuer trust: `require_key_binding_when_cnf_present` passes with `no cnf holder key bound; KB not required` for an SD-JWT in which it finds no `cnf` holder key and that carries no KB-JWT, whoever signed it. There it is the pin itself that refuses a foreign issuer, as a rule of its own since 6.6.1; in 6.6.0 a policy of the pin and that rule passed for such a credential (earlier releases were not measured).
- The SAME issuer-trust gate now also governs the DIRECT paths (Nachtrag 38, Z309 / PR 311 P1): the
  `key_binding_ok` / `audience_ok` / `nonce_ok` fields and the exit code of `verify` (and `verify_bundle` with
  `expected_aud` / `expected_nonce` or `sd_jwt_issuer_key_pin`), not just the policy rules. A KB-JWT verdict —
  holder binding, audience, nonce — is reported positive only when the SD-JWT is bound to the signed payload or
  its issuer key matches a pin supplied out of band (`sd_jwt.issuer_key_pin` in a `--policy`, or the
  `verify_bundle` `sd_jwt_issuer_key_pin` argument). Without an anchor the KB-JWT presentation fails closed
  (`sd-jwt-issuer-trust`, exit non-zero) — a self-signed SD-JWT can no longer read `--aud`/`--nonce` as bound.
  **Breaking:** `verify --aud`/`--nonce` on a self-signed presentation now exits non-zero; supply the pin
  (a `--policy` with `sd_jwt.issuer_key_pin`) or present an eval receipt bound to the bundle.
- `sd_jwt.require_nonce` enforces that a nonce is present in a **verified** Key Binding JWT under a trusted
  issuer (an unauthenticated or untrusted-issuer nonce is refused, fail-closed). It does NOT by itself bind the
  nonce *value* to your transaction — that is a challenge you supply with `--nonce`, exactly as
  `sd_jwt.expected_aud` / `--aud` bind the audience. Use `--nonce` for real challenge-response.
- If `--aud` and the policy's `sd_jwt.expected_aud` are both set and differ, that is an ambiguity, not
  a silent override: `verify` exits 2.
- There is **no key-rotation or root-of-trust delegation in the trust *policy*** (no TUF-like signed
  root/targets roles with `expires`, see `INTEROP.md`). `allowed_issuers[]` is a static pinned list;
  rotating a signer means re-distributing the policy file. A trust policy pins keys; it does not manage
  their lifecycle. (The separate `trust-pack`/v0.1 predicate IS the TUF-inspired root of trust — a role
  set authenticated by a threshold of its own declared root KEYS, with `expires` and a two-stage rotation
  chain — but it is trusted only once the relying party pins it to an anchor, see the **Trust Pack root of
  trust** row above; a genesis pack confers no trust on its own.)
