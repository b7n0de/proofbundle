# External time anchors (`proofbundle.anchors`)

Status: **EXPERIMENTAL**, the `[anchors]` extra. API and wire format may change. This layer is optional:
the base install pulls only `cryptography`, and a receipt with no anchors verifies exactly as before.

A receipt's own Ed25519 signature and RFC 6962 Merkle structure prove *who signed these exact bytes* and
*that nothing changed*. What they cannot prove on their own is *when* — a self-emitted timestamp is
producer-clock testimony. An **anchor** adds external evidence of time, from a party the producer does
not control.

## Three targets, never mixed

| target | claim | why |
|---|---|---|
| `preRegistration` | the commitment existed **before** the run | backdating protection (the point raised in in-toto/attestation#565) |
| `receipt` | the receipt existed **at or before** time T | publication proof |
| `statement` | this in-toto Statement's content existed **at or before** time T | the content root of a DSSE Statement (used by decision receipts); kept **detached** — an anchor cannot live inside the signed bytes whose hash it commits (proofbundle#7 consensus, 2026-07-10) |

An anchor bounds the time from above, as `proofbundle.anchors` states it: its target existed at or before the time the
proof carries, and nothing in the anchor says how long before.

> **Note — `statement` is NOT a valid target inside a `proofbundle/v0.1` bundle's own `anchors[]`.** The
> bundle schema's `target` enum is `receipt` | `preRegistration` only (`schemas/proofbundle_v0_1.schema.json`;
> SPEC §7i lists `statement` as RESERVED there). The `statement` target applies exclusively to **decision
> receipts**, supplied as DETACHED evidence via `decision verify --anchors <file>` — never in a bundle's
> `anchors[]`. A bundle carrying `target: "statement"` is rejected as malformed (exit 2). The schema example
> and targets below therefore describe the anchor **layer**; a v0.1 bundle may only use `receipt` / `preRegistration`.

An anchor's `canonicalRoot` is the canonical root of its **own** target — for `receipt` the RFC 8785
(JCS) sha256 of the receipt bundle **excluding its own `anchors` field** (the anchors are detached
evidence; an anchor cannot attest a root that already contains itself, so a verifier recomputing the
receipt root MUST strip `anchors`), **with every ES256 signature in `sd_jwt_vc.compact` in its low-`s`
spelling** (see below), for `preRegistration` the sha256 of the raw protocol bytes (the
receipt's `prereg_sha256`), for `statement` the sha256 of the exact DSSE payload bytes (the
`statement_content_root`). A `preRegistration` anchor can therefore never validate a `receipt` or
`statement` target, and vice versa: the roots differ, and a mismatch is a FAIL.

**The receipt root, step by step** (finding D1, 2026-09-26). An ES256 signature verifies both as
`(r, s)` and as `(r, n − s)`, where `n` is the order of the P-256 group
(`0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551`), and the verifier accepts
both (SPEC §6). So that one receipt has one root, the root is computed over one spelling:

1. Take the receipt bundle and drop its `anchors` field.
2. If it carries `sd_jwt_vc.compact`, split the compact on `~`. The candidate slots are the first
   part (the issuer JWT) and, when the last part contains exactly two dots, the last part (the Key
   Binding JWT). A slot is folded when all of the following hold, and only then:
   - it has exactly three dot-separated segments;
   - its header segment is strict base64url: the URL-safe alphabet only, no `=` padding, and pad
     bits zero (RFC 4648 §5 and §3.5);
   - the header decodes to a JSON object as proofbundle's strict JSON reader reads it
     (`_strict_json.loads_strict`, the reader verification uses). That reader is Python's `json`
     module over the decoded bytes, with a duplicate key or a lone surrogate in a string refused and
     with the limits of the default verification budget: 200,000 keys and items and nesting depth 64
     (a value counts one level below the container that holds it, so 64 nested arrays pass only when
     the innermost one is empty). An integer literal outside ±(2^53 − 1), the I-JSON range (RFC 7493
     §2.2), is refused; a number with a fraction or an exponent is a float literal and stays read
     (since 2026-10-22; before, integers of 8,192 bits were read, and an integer literal longer than
     the interpreter's `sys.get_int_max_str_digits()`, 4,300 digits by default in CPython, was
     refused). The reader's input and string limits (8 MiB,
     1,000,000 characters) do not bind here: the receipt's own budget refuses any string over
     1,000,000 characters, the compact included, before a root is computed, so such a slot is
     refused, never folded. It refuses what that module would accept beyond RFC 8259: `NaN`,
     `Infinity` and `-Infinity`, a number that overflows to an infinite double, a leading UTF-8 byte
     order mark, and UTF-16 or UTF-32 text, so a header in one of these forms is not folded (since
     2026-10-22; before, these headers were read and folded);
   - that object has `"alg": "ES256"`;
   - its signature segment is strict base64url in the same sense and decodes to 64 bytes `R‖S`
     (big-endian) with `⌊n / 2⌋ < S < n`.

   A folded slot gets its signature segment replaced with the base64url, unpadded, of `R‖(n − S)`.
   Every other slot, and every other byte of the compact, stays as it is. So a slot whose header
   segment is padded, whose header carries a duplicate key, or whose header is in one of the forms
   the reader refuses, is not folded, and its two spellings keep two roots. A bundle that carries
   such a slot fails verification too, because verification reads the header with the same
   decoders. The fold does not depend on the verdict: a slot whose
   header and signature decode as above is folded whether or not its signature verifies.
3. The root is the SHA-256 of the RFC 8785 (JCS) serialization of the result.

This form exists only to compute the root. The bundle itself is never rewritten: a Key Binding
JWT's `sd_hash` covers the issuer JWT exactly as presented, so the foreign issuer's bytes travel as
they came. A `receipt` anchor that an earlier proofbundle version stamped over a bundle with a high
`s` in one of those signatures does not match this root. The identity of a `pb1.` token
(`hf_evals.receipt_token_identity`) is this root of the bundle it carries.
`tests/test_es256_signature_has_one_identity.py` follows these three steps with its own code.

## Schema

Each `anchors[]` entry:

```jsonc
{
  "type": "rfc3161-tsa" | "opentimestamps" | "<a registered extension name>",
  "target": "receipt" | "preRegistration" | "statement",
  "canonicalRoot": "<base64 of the target's canonical root>",
  "proof": "<base64 of the type-specific proof>",
  "anchoredAt": "<RFC 3339 Z, INFORMATIVE only>",
  "frozen": { /* OPTIONAL type-specific material bundled at emit time, e.g. the TSA cert chain */ }
}
```

`anchoredAt` is informative — the trusted time comes from the proof, never from this field.

**Privacy.** An anchor publishes only a **digest / Merkle root** (the `canonicalRoot`) and its
type-specific `proof` — never the target's payload. A `statement` anchor timestamps the SHA-256 of the
signed payload bytes, so a decision predicate's contents (input digests, policy id, verdict, the
not-checked set) are committed-to without the anchor itself revealing any of them.

## Verify contract (fail-closed)

- **Missing / empty `anchors` → SKIP**, not FAIL. This matches in-toto's Monotonic Principle: deny only
  when an attestation is present and wrong, not when it is absent.
- **Present → fail-closed.** A root mismatch, an unknown `type`, or a broken proof is a **FAIL**, never
  a silent pass. A verifier that raises is treated as FAIL.
- `verify --require-anchor` turns "no verifying anchor" into a FAIL — a relying-party gate OVER the
  crypto result (exit 3 when unmet, distinct from a crypto failure exit 1, exactly like `--policy`).
  `--anchor-type <type>` narrows it to a specific type; `--allow-pending` also accepts a **pending**
  anchor (weaker). Without the flag the receipt's anchors are not evaluated at all (default unchanged).
- Anchoring **writes a new file**. A network error while stamping never corrupts the local receipt.

## Built-in types

### Trust model (WP-A1) — trust comes from the relying party, never the bundle

Since revision 2026-07-11, an anchor's TRUST comes ONLY from the relying party, never from the bundle.
The `frozen` block is producer-controlled **evidence** (reported as `frozenEvidence`), never a trust
source: a malicious producer could freeze its OWN self-signed TSA root, or a self-committed backdated
Bitcoin block header, and self-certify a **backdated** timestamp. So a confirmed verdict requires the
relying party to supply the matching trust material out of band:

- `rfc3161-tsa`: `verify --trusted-tsa-root <PATH>` (repeatable, DER or PEM), or policy
  `anchors.trusted_tsa_roots`.
- `opentimestamps`: `verify --bitcoin-header <HEIGHT:MERKLEROOT_HEX>` (internal byte order, from your own
  Bitcoin node), or policy `anchors.bitcoin_block_headers`.

Without it a time anchor is `needs_rp_trust` (ok=False) and `--require-anchor` is **unmet → exit 3**,
never a silent pass. Per-entry results carry `rp_trusted` / `needs_rp_trust` / `frozenEvidence`. The
frozen material still travels with the receipt (TSA rotation evidence) and is reported — only its role as
a trust source is gone.

### `rfc3161-tsa`

An RFC 3161 timestamp token from a Time-Stamping Authority. Verification is **offline** (Trail of Bits
`rfc3161-client`, `VerifierBuilder`) against a TSA root certificate the **relying party supplies**
(`--trusted-tsa-root` / policy `anchors.trusted_tsa_roots`), NOT the anchor's own `frozen` root. The
producer still freezes the chain as EVIDENCE (a TSA can rotate its certificate — FreeTSA rotated in March
2026 — and the frozen intermediates/tsa-cert are path-building material validated up to the RP root), but
the trust anchor is the relying party's root. Since 7.0.1 proofbundle builds the path from the
signer's certificate to that root itself, after the library's check: a root that travels in the token or in
`frozen` ends no path, and every certificate of the signer's serial number that comes with the token or in
`frozen` needs a path of its own. Suggested TSAs: the Sigstore TSA
(`https://timestamp.sigstore.dev/api/v1/timestamp`) and FreeTSA as a second, independent anchor.

**What a path is asked (since 7.0.1).** Each step is a signature that verifies under the key of a CA certificate
valid at the token's `gen_time`. That certificate may sign certificates, allows the length of the path (a self-issued
certificate, the form a CA changes its key with, is not counted) and, if it limits its purposes, names time stamping
or any purpose; its subject is encoded exactly as the issuer in the certificate below it (RFC 5280, Section 4.1.2.6);
its key is not one SPEC section 4b refuses. This is a subset of RFC 5280, on purpose and fail-closed: a CA
certificate, your root included, with a critical extension other than basicConstraints, keyUsage, extendedKeyUsage and
certificatePolicies is refused, because the check does not process it (nameConstraints, policyConstraints and
inhibitAnyPolicy are the known cases), and so is one with an extension the certificate library cannot parse, critical or
not; neither certificate policies nor revocation are evaluated. SHA-1 as the
signature hash of a certificate still verifies, for archived tokens, and MD5 does not. Of your roots, those whose
fields the certificate library can read, that are valid at `gen_time` and whose key is not refused take part; a policy
file, `--trusted-tsa-root` and a Sigstore trusted root that hold a certificate with a refused key, or one the
certificate library cannot read, are refused as a whole when they are loaded. A certificate only the timestamp library
cannot read is loaded; a check that hands it to that library fails, also when another root in the same call is good. In
the Sigstore adapter another TSA entry of the trusted root can still verify the timestamp. The path has at most eight issuers, your root included, and the search asks at
most 64 candidate issuers. A second certificate with the signer's serial number, in the token or in the anchor, has to
pass the same checks.

**Verification time (cert expiration).** The chain is validated at the token's own `gen_time`, not at
the current wall clock — a token therefore stays re-verifiable after the TSA certificate has expired or
rotated, and a certificate that was not valid at `gen_time` fails closed. **Policy OID.** By default no
TSA policy OID is pinned. A relying party who cares which TSA policy issued the timestamp pins it via
`anchors.trusted_tsa_policy_oids`, or the producer declares a stricter-only `frozen.policyOid`; a token
whose `TSTInfo.policy` differs then fails closed (a malformed OID string fails closed too).

**RFC 3161 as a first-class legal second anchor (the eIDAS hedge).** RFC 3161 is not a lesser cousin of
OpenTimestamps, it is the complementary trade-off: centralized and trust-bearing (you trust the TSA) but
immediate (no wait for a Bitcoin confirmation) and legally recognized. A timestamp from an eIDAS
QUALIFIED Time-Stamping Authority (profile ETSI EN 319 422, RFC 5816) carries a legal presumption of the
date and time it shows under eIDAS (Regulation 910/2014, Article 41), recognized across EU Member States.
So a receipt can carry BOTH anchors: OpenTimestamps for the neutral, trust-minimized, offline-verifiable
Bitcoin existence proof, and a qualified RFC 3161 token for an immediate, legally recognized second
opinion. They complement each other; neither replaces the other, and neither proves anything about the
correctness of the timestamped content. The anchor registry stays open and fail-closed: an unknown anchor
`type` is a FAIL, so adding a legal TSA anchor never weakens the verify contract.

### `opentimestamps`

An OpenTimestamps proof anchored in the Bitcoin blockchain. Honest lifecycle: a fresh stamp goes to
public calendars and is initially **PENDING** (a pending proof is a WARN / its own status, never a
full-strength anchor). `ots upgrade` embeds the Bitcoin block-header path; only then is the proof
self-contained. Verifying an upgraded proof needs no calendar, but it needs the block's `hashMerkleRoot`
for the attested height — the **relying party** supplies it (`--bitcoin-header` / policy
`anchors.bitcoin_block_headers`) from their own **local (pruned) Bitcoin node**, never the bundle's frozen
header. There is no documented "header-file instead of a node" mode, and we do not claim one. Doc wording
to reuse verbatim: *"offline verifiable given a local (pruned) Bitcoin node; no calendar or account needed
for verification."*

**Byte-order warning (for reimplementers).** A frozen `bitcoinBlockHeaderMerkleRootsByHeight` maps a
block height to that block's `hashMerkleRoot` in **internal byte order**, as serialised in the
block header. The verbose Bitcoin Core RPC and most explorers display the bytes in reverse order.
See [Getting a trusted Bitcoin header](#getting-a-trusted-bitcoin-header-for-verification-wp-c)
for the conversion. Byte order says nothing about whether the source is trusted.

**Library vs client (do not confuse the two).** The `[anchors]` extra installs the OpenTimestamps
`opentimestamps` LIBRARY (`python-opentimestamps`, the consensus-critical `opentimestamps.core`
modules), pinned on the 0.4.x line. The separate `opentimestamps-client` CLI tool is a DIFFERENT PyPI
package on the 0.7.x line and is not a dependency of proofbundle. proofbundle only needs the library to
deserialize and classify a proof; the actual stamping and the `ots upgrade` network step are done by the
client (or your own tooling) out of band.

#### The proof format and the verdict, exactly

The verdict of an `opentimestamps` proof against a target root `R` (the 32 bytes the proof must commit
to, for a receipt its content root) is read from the detached proof file alone, offline, in four steps.

1. **The file.** A proof longer than 65,536 bytes is `over_budget`, before any byte is parsed. The file is
   the 31 magic bytes `00 4f 70 65 6e 54 69 6d 65 73 74 61 6d 70 73 00 00 50 72 6f 6f 66 00 bf 89 e2 e8
   84 e8 92 94`; the major version, a varuint that must be 1; one file-hash tag, `08` (SHA-256, 32 bytes),
   `02` (SHA-1, 20 bytes) or `03` (RIPEMD-160, 20 bytes); the file digest of that length; one timestamp
   over that digest; and nothing after it. A varuint is unsigned LEB128 (seven bits per byte, the least
   significant group first, the high bit set on every byte but the last); varbytes are a varuint length
   followed by that many bytes.
2. **The timestamp tree.** A timestamp over a message `m` is a sequence of entries in which every entry
   but the last is preceded by the byte `ff`. An entry that starts with `00` is an attestation on `m`: an
   8-byte tag and a varbytes payload of at most 8,192 bytes. Any other first byte is an operation, and
   the entry continues with the timestamp over the operation's result: `f0` append and `f1` prepend carry
   a varbytes argument of 1 to 4,096 bytes and concatenate it after or before `m`; `08` SHA-256, `02`
   SHA-1, `03` RIPEMD-160, `67` Keccak-256, `f2` byte reversal and `f3` lowercase hex encoding take no
   argument. An operation whose input or result is longer than 4,096 bytes (for `f3`, an input longer
   than 2,048), an unknown operation tag, a nesting deeper than 256 timestamps, a file that ends early or
   has bytes after its timestamp is `malformed`.
3. **The attestations.** Tag `05 88 96 0d 73 d7 19 01` is a Bitcoin block-header attestation: its
   payload is exactly one varuint, the block height, and the message it sits on is that block's
   `hashMerkleRoot` in internal byte order. Tag `83 df e3 0d 2e f9 0c 8e` is a pending attestation: its
   payload is exactly one varbytes calendar URI of at most 1,000 bytes, each of them a letter, a digit or
   one of `- . _ / :`. Tags `06 86 9a 0d 73 d7 1b 45` (Litecoin) and `30 fe 80 87 b5 c7 ea d7` (Ethereum)
   carry exactly one varuint height and decide nothing here. A payload of these four kinds that does not
   have its shape is `malformed`; any other tag is read and decides nothing.
4. **The verdict**, in this order. The file digest is not `R`: `unbound`. No Bitcoin attestation anywhere
   in the tree: `pending` when a pending attestation exists, else `empty`. The relying party supplied no
   block header (a map from height to `hashMerkleRoot` hex, `--bitcoin-header` or the policy's
   `anchors.bitcoin_block_headers`; an empty map is none): `needs_rp_trust`. Otherwise each Bitcoin attestation whose height
   the map covers is compared: its message equal to the supplied root, with at least one of the hash
   operations `08`, `02`, `03` on the path from the file digest down to it, is `confirmed`. When none
   confirms, the status is `null_op` when a matching attestation had no such hash operation on its path,
   else `block_mismatch` when a covered root differs, else `bad_header` when a supplied root is not hex,
   else `upgraded_unverified`. Only the roots at the heights of Bitcoin attestations are read; a root at
   another height decides nothing, and an empty root leaves its height uncovered. A root is hex when it
   is two-digit pairs of `0-9`, `a-f`, `A-F`, with ASCII white space allowed before, after and between
   the pairs; an odd count of digits or any other character is not hex. A root that is hex is compared
   by the bytes it spells, whatever their number, so a short one is a differing root. The CLI's
   `--bitcoin-header` and the policy loader refuse a height that is not ASCII digits and a root that is
   not 64 hex digits, the CLI after stripping the white space around each, both as malformed (exit 2)
   before any verdict, so `bad_header` arises only where a caller of the library supplies the map itself. Only
   `confirmed` is a verifying anchor, `pending` satisfies `--require-anchor` only with `--allow-pending`,
   and the bundle's own `frozen` headers never enter this step.

### OTS lifecycle at the CLI, and calendar independence

The `proofbundle anchor` group turns the honest OTS lifecycle into a small offline toolset. The stamp and
the `ots upgrade` step are network and time gated (a Bitcoin confirmation takes time), so they live in the
OpenTimestamps client; proofbundle owns the two steps that need no calendar:

```bash
# 1. (out of band) stamp and, after a Bitcoin confirmation, upgrade with the OpenTimestamps client:
#    ots stamp receipt.canonical-root ; ... wait ... ; ots upgrade receipt.canonical-root.ots
# 2. bundle the UPGRADED proof into a self-contained, calendar-independent evidence pack:
proofbundle anchor upgrade --proof proof.ots --target-file target.bytes --out pack.json
# 3. verify the pack OFFLINE, BOUND to the target you mean, against a relying-party Bitcoin header:
#    exactly one of --target-file (the bytes the proof must commit to) or --expected-root (its base64 root)
#    is REQUIRED; the pack's self-declared canonicalRoot is compared to it before the proof is even read.
proofbundle anchor verify-pack pack.json --target-file target.bytes \
    --bitcoin-header 800000:<MERKLEROOT_HEX_INTERNAL_ORDER>
# transparency, no crypto trust: show the lifecycle state and which calendars carry a proof:
proofbundle anchor inspect proof.ots
```

Exit contract: `anchor upgrade` exits 3 (never a fake pass) on a still-PENDING proof and writes no pack;
`anchor verify-pack` exits 0 confirmed, 3 pending or upgraded-without-a-relying-party-header (honest
not-pass), 1 hard fail (unbound / block mismatch / **target mismatch** / malformed pack), 2 malformed input
(**including neither or both of `--target-file` / `--expected-root`**). A calendar outage
or a calendar defunding therefore affects only STAMPING availability, never the verifiability of a proof
that is already upgraded: `verify-pack` opens no socket, and it never trusts the pack's own bundled header
(a producer could self-commit a backdated one), only a header the relying party supplies.

**A pack's `canonicalRoot` is self-declared, so `verify-pack` now REQUIRES a target to bind it to.**
Just as a self-fabricated Chia tree passes level i (see `chia-datalayer/v1` below), a self-fabricated OTS
pack must not be read as proof of time on its own. In `anchor verify-pack` the `canonicalRoot` is taken
from the pack verbatim, so it is producer testimony, not a binding to any receipt. Three defences apply.
First (Nachtrag 32, 6.2.0, breaking), `verify-pack` demands exactly one of `--target-file` or
`--expected-root`: it computes or decodes that root **independently** of the pack and refuses, before the
OpenTimestamps proof is even read, any pack whose `canonicalRoot` does not equal it (`target_mismatch`, exit
1). A timestamp over a root nobody named proves nothing about your evidence, so a bare `verify-pack` with no
target is no longer accepted (exit 2). Second, `verify-pack` refuses a **Null-Op** pack: a
`BitcoinBlockHeaderAttestation` planted directly on the
`canonicalRoot` with no cryptographic op chain (leaf equals root) is not a real Bitcoin timestamp, so it is
reported `null_op` and is never `confirmed`, even when its attested value equals the relying-party header a
producer supplies. Third, for a receipt the relying party must still bind the anchor to the receipt's own
recomputed root: `verify-pack --target-file/--expected-root` binds the proof to a root YOU name, but
`proofbundle verify --require-anchor` is what cross-checks the anchor's `canonicalRoot` against the root it
recomputes from the receipt itself, so the target you pass is the receipt's root and not merely asserted. Use
`--require-anchor` for
a trust decision; treat a bare `verify-pack` as a lifecycle and header check, not as an existence proof.

### Calendar transparency and running your own calendar (WP-B)

The default OpenTimestamps configuration submits to three calendar endpoints across at least two
independent operators (`a`/`b.pool.opentimestamps.org` operated by OpenTimestamps and
`a.pool.eternitywall.com` operated by Eternity Wall), and requires at least two to reply, so any single
calendar can be down with no effect.

**Embedded vs declared (No-Fake, adversarial deep audit 2026-07-16, corrected 2026-07-17).** `anchor inspect` and
the evidence pack surface two calendar classes split by FIELD PROVENANCE, but NEITHER is cryptographic
redundancy evidence. The redundancy count is not a cryptographic guarantee: the ONLY cryptographic
guarantees are the structural binding of the proof to the canonical root and the Bitcoin confirmation
against a relying-party header.

- `provenCalendars` / `operatorRedundancy` are read from the PROOF ITSELF (its retained pending
  attestations). They are embedded IN the proof bytes but UNVERIFIED: a `PendingAttestation` URI is
  unauthenticated and can be constructed offline by a producer, so `operatorRedundancy` is a transparency
  hint, not audit evidence. An UPGRADED proof that retains no pending attestation honestly shows
  `operatorRedundancy: 0`: after upgrade the calendar dependency is discharged and which calendars carried
  the stamp is no longer recoverable from the proof.
- `declaredCalendars` are producer testimony recorded verbatim with `declaredCalendarsVerified: false`.
  They are documentation only, are NOT audit evidence, and never count toward operator redundancy (a
  producer could list calendars it never used). The only difference from `provenCalendars` is where the
  field comes from, the proof bytes versus a CLI flag; both are unverified.

`operatorRedundancy` counts distinct INDEPENDENT operators, because two URLs on one operator are one point
of failure, not two. **Heuristic blind spot (documented, not hidden).** The operator label is a
bare-hostname heuristic, not a verified-independent-entity claim: an unknown host falls back to its last
two labels, which does not know the public-suffix boundary, so a ccSLD host like `cal.example.co.uk`
collapses to `co.uk` (and `example.com.au` to `com.au`) and two genuinely independent operators under one
ccSLD would be undercounted as one. Treat it as a transparency hint; for a real independence claim, pin
the operators you trust (an optional `tldextract` dependency would resolve the boundary and is deliberately
not added, keeping this a heuristic).

A relying party who does not want to depend on the public calendars can run or pin their own. The
OpenTimestamps client reads a calendar allowlist (its `--calendar` flags and its `otsclient` config), and
a private or curated calendar server is the `opentimestamps-server` package pointed at your own Bitcoin
node. Record the calendars you used with `anchor upgrade --calendar-declared <url>` for documentation, but
they are stored as unverified testimony (`declaredCalendarsVerified: false`), never presented as redundancy
evidence. proofbundle imposes no calendar; it records the ones you declare and proves only what the proof
carries.

### Getting a trusted Bitcoin header for verification (WP-C)

Confirming an upgraded proof needs the attested block's Merkle root, and that value is the last trust
assumption. Three honest ways to obtain it, strongest first:

- **Your own (pruned) Bitcoin node.** Get the hash at the attested height from the active chain
  of your validated node. For that hash, `bitcoin-cli getblockheader <hash>` returns a JSON object.
  Convert its 64 hexadecimal digits in `merkleroot` to internal order with
  `bytes.fromhex(merkleroot)[::-1].hex()` in Python. Alternatively, decode the hex result of
  `bitcoin-cli getblockheader <hash> false` to an 80 byte header and use `header[36:68].hex()`
  directly. Both methods must give the same 32 bytes. Apply any required confirmation depth
  separately. A pruned node retains block headers.
- **A trusted checkpoint you ship.** A relying party may bundle a small, offline set of height to
  Merkle-root pairs curated ahead of time. This trades the node for whoever curated the checkpoint, which
  is why we surface it as an explicit assumption rather than hiding it.
- **Several independent explorers, cross-checked.** Reading the same height from more than one public
  explorer and requiring agreement is a weaker fallback (explorers can collude or err); reverse the
  displayed big-endian root to internal order before use.

The bundle's own frozen header is never a substitute for any of these: it is producer-controlled evidence,
reported as `frozenEvidence`, never trusted.

## Extension mechanism — bring your own anchor type

A third party can ship an anchor `type` without changing proofbundle:

```python
from proofbundle.anchors import register_anchor_type

def verify_my_anchor(proof: bytes, canonical_root: bytes, *, frozen: dict, now):
    # Return {"ok": bool, "detail": str}. MUST be fail-closed: return ok=False on any doubt,
    # never raise for an ordinary bad proof. `canonical_root` is already matched to the target;
    # your job is to prove `proof` anchors exactly those bytes at/for a time.
    ...
    return {"ok": True, "detail": "verified against <authority>"}

register_anchor_type("my-org/timebeacon/v1", verify_my_anchor)
```

The contract: a `type` that is REGISTERED, a fail-closed verify callable, and the
canonicalRoot ↔ target binding enforced by the layer for you. The layer reads the returned dict only
by exact types, and runs none of its objects' code while doing so: a key counts only as a plain `str`,
`ok` and the other flags only as the exact `True`, `status` and `detail` only as a `str`, and a
`trustedTime` only as a dict of `str` keys holding JSON scalars, with a non-empty `source`. `warn` is read in
the direction that grants nothing: beside `ok` True any `warn` but `False` (or none) makes the anchor pending,
never full, and beside any other `ok` only the exact `True` makes it pending. The name is an identifier, not a
grammar — `verify_anchor` asks whether the string is a key of the registry, and neither it nor the
bundle schema checks its shape. `<org>/<name>/vN` is a RECOMMENDED form for a new name and nothing
more. Not one of the type names this project itself ships has that shape, and the two built-ins
are the check a reader can run on this page: `rfc3161-tsa` and `opentimestamps` carry no slash at
all, so no `<org>/<name>/vN` reading survives them, and a verifier enforcing the form would reject
the anchors this implementation emits. The first-party extension names are in SPEC §7i, which
lists them in full. Third-party types are welcome as
extensions with credit — see in-toto/attestation#565 and the reference-implementation tracking issue.

## First-party extension — `chia-datalayer/v1` (EXPERIMENTAL, the `[chia]` extra)

The first anchor type we ship as a first-party extension, to dogfood the interface above. It is
**experimental, optional, never a default**, and never part of the in-toto proposal narrative. It anchors a
canonical root as a key in a public Chia DataLayer store whose root is published on-chain.

**Three-level honesty — read this before trusting a `chia-datalayer` anchor.** The three levels prove
strictly different things; the word "offline verifiable" applies to **level i only**:

- **Level i — `merkle` (offline, no Chia software).** The anchor's `canonicalRoot` IS the DataLayer key.
  Pure SHA-256 checks the raw key equals `canonicalRoot` and hashes (`sha256(0x01‖key)`) to `key_clvm_hash`,
  recomputes the leaf `sha256(0x02 ‖ key_clvm_hash ‖ value_clvm_hash)`, and ascends `inclusion_layers` to the
  `published_root` (each layer's `combined_hash` must be self-consistent). This proves **only** "`canonicalRoot`
  is a key included under `published_root`". It does **NOT** prove the chain binding, and it does **NOT** prove
  `published_root` is on-chain (a self-fabricated tree passes level i — that is what levels ii/iii are for).
  Because the key carries the binding, an unrelated (even genuine) proof for a different key cannot be
  relabelled to this target. This is the level `proofbundle verify` runs; `=> OK` here means Merkle-consistent,
  nothing more. Registered verifier: `anchors_chia.verify_chia_datalayer`. Because level i is not external
  time evidence, the verifier reports it as **`warn`** (`ok=True, warn=True`), the same way an un-upgraded
  OpenTimestamps proof reports PENDING: it aggregates as WARN, never a clean PASS, and it does **not**
  satisfy `--require-anchor` (which demands a full anchor, gated on `ok and not warn`). A relying party who
  needs the chain binding runs level ii/iii.
- **Level ii — `chain-binding (light)` (needs a Chia light wallet).** Confirms `coin_id` exists with the
  expected singleton puzzle hash and that `published_root` is the current (unspent) root, plus its block
  height and timestamp. Requires Chia software → **SKIP** with a clear reason when unavailable, never FAIL,
  never a silent PASS.
- **Level iii — `chain-binding (own full node)`.** Full guarantee against your own node.

**Forbidden claims** (enforced by `tests/test_anchors_chia_claims.py`): "trustless" or "on-chain proven" for level i/ii without
the node-trust caveat; any "greener chain" comparison; any XCH price/cost claim in shipped docs. Root-update
cost is an observation (~0–0.001 XCH), never a price claim.

**Writing** an anchor (`anchors_chia_add.anchor_add` / `export_anchor`) needs the `[chia]` extra + a
reachable, cert-authed **local** DataLayer node (never expose the RPC); a network/node failure raises
cleanly and writes nothing partial. **Verifying** offline needs neither — the honesty of the extension must
never depend on the extra. The anchor is versioned (`chia-datalayer/v1`); a wire change becomes `v2`.

**Worked examples** (pinned by a verdict regression test in `tests/test_anchors_chia.py`, so a wire change
that flips them turns CI red): `examples/anchors/chia-datalayer-valid.json` (a real DataLayer proof that
verifies at level i) and `examples/anchors/chia-datalayer-invalid-root.json` (the same proof with a tampered
`published_root`, which MUST reject).

**Hard limit (documented, not hidden).** There is no per-tooling-exportable weight proof and no per-coin
Merkle-against-header via RPC, so a fully trustless "this root-coin was in the heaviest chain at height H"
proof from a file alone is **not producible with standard tooling** — the practical trust anchor is a full
node (run your own and no third-party trust remains). Closing that gap with a standalone weight-proof
verifier is **Paket 4**, a
separate, grant-eligible work package ("to our knowledge no such tool exists"), tracked as a roadmap issue,
deliberately not built in this pass.

**Protocol transitions.** Before relying on a Chia network upgrade, check the
[activation record](https://docs.chia.net/chia-blockchain/consensus/forks/)
for the intended network. Keep the store ID, generation, coin ID, proof,
block reference and verification policy for each observation. Recheck
historical evidence across the activation boundary against a validated
chain view. A planned change to block signatures establishes neither
post-quantum authorisation of a store update nor the time of a receipt.

**Operational scope.** Verify the connected network independently before
writing. The network label in an exported proof is not a network selector.
Choose a fee for the actual spend and current inclusion policy. Disabling
the confirmation wait still submits the update.
