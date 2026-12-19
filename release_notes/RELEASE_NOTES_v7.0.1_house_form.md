<div align="center">

<img alt="proofbundle" src="https://raw.githubusercontent.com/b7n0de/proofbundle/v7.0.1/assets/proofbundle-hase-pluesch-kopf-512.png" width="140">

<h1>proofbundle 7.0.1</h1>

[![PyPI 7.0.1](https://img.shields.io/badge/PyPI-7.0.1-D6248A.svg)](https://pypi.org/project/proofbundle/7.0.1/) [![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.21110642.svg)](https://doi.org/10.5281/zenodo.21110642)

**Portable evidence for AI work, verifiable offline. Integrity, not truth**

</div>

7.0.1 is a security release following 7.0.0. The Ed25519 check refuses public keys of small and of mixed order and signatures whose S is at or above L.

> [!IMPORTANT]
> Every release from 0.1.0 to 7.0.0 is affected, and signatures under such keys that verified there now fail. Check [Before you upgrade](#before-you-upgrade) and the [CHANGELOG](https://github.com/b7n0de/proofbundle/blob/v7.0.1/CHANGELOG.md) before upgrading.

## Before you upgrade

| If your code | In 7.0.1 | Use instead |
|---|---|---|
| verifies an Ed25519 signature under a key of small or of mixed order, a non-canonical key or with S at or above L | the signature does not verify | a key of order L, as standard key generation makes it |
| pins a key of mixed order in a trust policy, a log or witness vkey, a Trust Pack or an AGT key | refused when it is loaded | the key of order L that the signer holds |
| reads `receipt_not_verified` from the statement check for a receipt key that is not exactly 32 octets | `input_error` | treat `input_error` as malformed input |

A signature made under an ordinary key verifies as before.

## Install

```sh
python -m pip install --upgrade proofbundle==7.0.1
```

Python 3.10 or newer. Installation and downloads use the network. proofbundle checks receipts offline with the required local files and trust material.

## What is new

### Highlights in short

- **Small-order keys.** The bare Ed25519 check refuses the identity point and every other key of small order.
- **Mixed-order keys.** A key of mixed order is refused where it is pinned and where a signature is checked.
- **One decision.** The package, the Rust checker and the standalone verifiers decide by one rule.
- **Statement check.** The input error of the receipt procedure is its own outcome.

## Check it yourself

Use the checksums and build provenance of v7.0.1 to check the downloaded files, as described in [RELEASE.md](https://github.com/b7n0de/proofbundle/blob/v7.0.1/RELEASE.md#verifying-a-published-release-anyone).

A valid signature binds the signed content to the signing key. It does not make a reported result true.

[CHANGELOG](https://github.com/b7n0de/proofbundle/blob/v7.0.1/CHANGELOG.md) · [Known limitations for 7.0.1](https://github.com/b7n0de/proofbundle/blob/v7.0.1/docs/residual_risk/RESTRISIKO_701.md) · [proofbundle.dev](https://proofbundle.dev)

## Technical details

<details>
<summary>The full release notes of v7.0.1, unchanged</summary>

**A security release following 7.0.0: the Ed25519 check of the package refuses a public key that is not of order L and a signature whose S is at or above L, in the bare primitive, where a key is pinned, in `pb_verify_rs` and in the standalone verifiers of the repository.** Every release tag from 0.1.0 to 7.0.0 is affected. In 7.0.0 `signature.verify_ed25519` accepted the identity point as public key with the signature R = identity, S = 0 for every message, and a key of mixed order verified where a key is pinned. 7.0.1 applies the profile of draft-gruszka-audit-decision-receipts-14, Section 3.2 step 3, by one decision. It also returns `input_error` from the statement check for the input error of the receipt procedure, and the release workflow takes the release page from the tag. A signature made under an ordinary key verifies as before; the CHANGELOG names each changed answer.

```
python -m pip install --upgrade proofbundle==7.0.1
```

## Highlights

- **The bare Ed25519 primitive refuses the small-order class.** Until 7.0.0 `signature.verify_ed25519` answered True for the key `01` followed by 31 zero bytes with R = identity, S = 0 for every message, and for signatures made with no private key under each of the fourteen 32-byte spellings of the eight points of small order. 7.0.1 refuses a non-canonical encoding of the key or of R, a key of small order and a signature whose S is at or above L before the library checks the equation, and a key that is not of order L after it.
- **A key of mixed order is refused where it is pinned.** Until 7.0.0 the trust-anchor paths refused keys of small order but not a key of mixed order, so a signature the holder of the secret made under such a key verified in `dsse.verify_envelope`, `decision verify`, the bundle's own key, a witness cosignature and `pb_verify_rs`, and two mixed-order variants of one key met a quorum. `signature.ed25519_trust_anchor_weakness` now answers `mixed-order`, and every place that takes a trusted key refuses such a key at load.
- **One decision for the package, the Rust verifier and the standalone verifiers.** `signature._ed25519_profile_verdict` decides for the package; `pb_verify_rs` has one check where four sites called the library themselves; the six standalone verifiers of the repository carry a vendored copy that `tests/test_vendored_ed25519_profile.py` pins to `signature.py`.

## Verify this release yourself

Use the checksums and build provenance to check the downloaded files. To check the signed pre-tag audit receipt, use a clone at the source commit identified by the build attestation. The commands, prerequisites and limits are in [Verifying a published release](https://github.com/b7n0de/proofbundle/blob/959be415b659331823853b0007e8de31d8225228/RELEASE.md#verifying-a-published-release-anyone).

## What a receipt still does not prove

A valid signature binds the signed content to the signing key. It does not make a reported result true.

The signature of a bundle covers its payload; the root, the tree size and the leaf index of its `merkle` block are not under it. A bundle that passes the other checks still passes without an `--expected-tree-size` and without a `--trusted-checkpoint`; its pass then says that the key signed this payload and that the payload hashes to a leaf under the stated root. It does not say that the size or the index is that of a log.

The negative list of [What proofbundle does not claim](https://github.com/b7n0de/proofbundle/blob/959be415b659331823853b0007e8de31d8225228/docs/NON_CLAIMS.md) stands for this release as for 7.0.0. A receipt does not prove the semantic truth of a result, fairness, safety, generalization, the right threshold or metric, or that a model or dataset is what its name suggests, and it does not replace an audit, in-toto, SLSA or a transparency log. A verified decision receipt is not an authorization token and does not prove that a decision was correct or that an action happened.

The experimental module `proofbundle.renewal` still departs from RFC 4998 in two points, and in a third it follows it only under a stamp policy. `renew_hashtree` does not hash the data again under the new hash algorithm (Section 5.2, step 2); it covers the earlier timestamps and the data digests as the caller supplies them. `verify_sequence` does not check that all timestamps of a chain use the same hash algorithm (Section 5.1). That each earlier timestamp was valid at the time of the next one (Section 5.3, step 2) is checked only with a `stamp_policy`; without one, `verify_sequence` checks at most the signature of the newest timestamp, as before, and says so in `renewal:older_stamps_unchecked`. A sequence verified without a stamp policy is not evidence that every earlier timestamp was valid at its time, and no verified sequence is evidence that the data is bound under the newest hash algorithm.

Three limits of this release stand beside these. The dependency audit of the Rust cross-verifier lists RUSTSEC-2026-0620 as an exception with a review date of 2026-12-29: the advisory is not fixed in this release, and the CI checks on every run why it does not apply. By a named exception of RELEASE.md the mutation run over all operators does not run for 7.0.1; in its place a run covers the operators of the Ed25519 profile and every operator whose target the change touches, against the release candidate, and at the commit these notes describe that run is pending. The 24-hour fuzz soak runs beside the release, and the record of known limitations names it as a residual risk until its result is recorded.

## Measured on the reference machine

The budget cost axis was measured on the reference machine on 2026-12-19 using the code at d4107960a708. The record identifies the run as a reference measurement (`ist_referenzmessung=true`). All 12 expected axes and all 7 expected combinations passed, and no axis was skipped. The recorded calibration factor `maschinenfaktor_schnellstes_ende` is 1.0, and the timing-limit setting is `latte_aus_der_klammer=schnellstes_ende`. No file under `src/`, `tools/` or `scripts/` differs between d4107960a708 and the commit these notes describe. These results apply to the listed axes and combinations, not to every reader or input. The measurement record is not part of the tree these notes describe; its sha256 digest is 36cebde4426689ee82ba21342f2b6c5dd8401a38b85d1eb5ed8c8e9958f56972.

## Details

<details>
<summary>All 4 entries, one line each, as in the CHANGELOG</summary>

### Security

- **`signature.verify_ed25519` refuses the small-order class: the identity point as public key no longer verifies the signature R = identity, S = 0 for every message, and no other point of small order, no non-canonical encoding, no mixed-order key and no `S` at or above `L` verifies either.** Measured on 7.0.0 (2026-12-17, generated vectors, an independent RFC 8032 oracle): the bare primitive answered True for the key `01` followed by 31 zero bytes with R = identity, S = 0 for every message, and for signatures made with no private key under each of the fourteen 32-byte spellings of the eight points of small order, the non-canonical ones (y = p, p + 1) included. `verify_ed25519_pinned` and every trust-anchor path already refused those keys (SPEC section 4b), but none of them refused a mixed-order key (a point of order L plus a torsion component): a signature the holder of the secret made under such a key verified in `dsse.verify_envelope`, `decision verify` (crypto step), the bundle's own key and a witness cosignature, and in `pb_verify_rs verify-dsse` and `verify-bundle` (measured), and so in every other carrier that reaches `verify_ed25519_pinned`, where draft-gruszka-audit-decision-receipts-14, Section 3.2 step 3, requires that "multiplying it by L MUST give the identity point". The profile now sits in one place, `signature._ed25519_profile_refusal`, which `verify_ed25519` applies, so `verify_ed25519_pinned` and every caller of either inherit it: S below L; a canonical key that is not of small order and has order L; a canonical R; and the cofactorless equation, which the library checks (with A and R of order L the cofactored and the cofactorless equation accept the same signatures). `signed_eval_receipt` no longer keeps its own copy of the point decoder and the order-L test: it reads them from `signature`, so the profile of its draft (Section 4.4) and the primitive decide by the same code. The Rust verifier has one check, `ed25519_signatur_gilt`, where four sites (five on the hybrid branch) each called `verify` of the library themselves. Behaviour change: **the 12-vector corpus of "Taming the Many EdDSAs" is now refused in full by `verify_ed25519`**, where the backing library accepts {0,1,2,3,11}; the library's own envelope stays pinned by `tests/test_ed25519_semantics.py`. SPEC.md sections 4a and 4b say so. A quorum met by two mixed-order variants of one key is no longer met. A mixed-order key is also refused where it is pinned: `signature.ed25519_trust_anchor_weakness` answers `mixed-order` for a key that decodes as a point and is not of order L (one scalar multiplication, cached per key), and every place that takes a trusted key reads that answer with the reason of `TRUST_ANCHOR_REFUSAL`: the trust-policy loader, C2SP log and witness vkeys, trust-pack keys, the AGT keys, the bundle's own key and the producers that write a key for someone to trust, and `pb_verify_rs` at its pin load; a key that is no point of the curve at all is not named (it verifies nothing: the profile requires a point of order L, which does not rest on the library). Behaviour change: a policy or vkey that pins a mixed-order key is refused at load and no longer loads and then verifies nothing. `verify_ed25519_pinned` asks only the cheap part of that rule, so a signature that does not verify costs what it did before there; every pin load and the bundle's own key ask the whole rule, which costs about 2 ms for a key not seen before and nothing while its answer is in the cache of 1024 keys (a key that was evicted pays again, and a key that is no point is decoded again each time, about 0.2 ms). The decision now sits in one function, `signature._ed25519_profile_verdict` (cheap refusals, the library's equation, the order-L rule of the key, in that order). The six standalone verifiers of the repository, which must not import the package (`docs/scitt/statement_identification/package/verify.py`, `examples/vcon_ai_agent_receipts/check_example.py`, `examples/revocation_receipt/verify_revocation.py`, `plugins/proofbundle/pilot/signer_service.py`, `tools/scitt_ccf_datahash_vector/mint_indefinite.py` and `nachrechnen.py`), carry a vendored copy of that decision and no longer hand a signature to the library alone; `tests/test_vendored_ed25519_profile.py` pins each copy to `signature.py` (the code outside the docstring, by syntax tree and by text), so a change on either side turns a test red. `examples/revocation_receipt/verify_revocation.py` no longer keeps a second set of point arithmetic. Tests: `tests/test_ed25519_small_order_profile.py`, `tests/test_standalone_verifiers_use_the_one_check.py` and `tests/test_vendored_ed25519_profile.py` (red before, green after).

### Changed

- **The statement check propagates the input error of the receipt procedure as its own outcome.** When step 5 runs the receipt procedure and it reports the input error of a receipt key that is not exactly 32 octets, `receipt_cose.check_statement` now returns `input_error`, no status of Section 5.2.2 of the mappings draft and never accepted; until now it returned `receipt_not_verified`, the status of a receipt that fails a step, with the error named in its detail.
- **The release page is the reviewed house-form file of the tag, and the run reads it back from GitHub.** The page of 7.0.0 was swapped by hand after the release. From the next release `release.yml` takes `release_notes/RELEASE_NOTES_v<version>_house_form.md` from the commit of the tag with `git show`, holds it to the house form with the technical text rendered in the same run, records the digest of that file as the job output `notes-sha256` and gives exactly that file to the draft. The check runs in a job of its own, `check-release-page`, whose permissions are `contents: read` alone, so the parser it installs from the index runs next to no OIDC token; `build-and-attest` needs that job, reads the page again with `git show`, holds it to the digest the check recorded and runs no package code for the page. The rule that every other job needs the job of the gate names this job as its one exception: a job the gate job needs, read as a closed surface: it runs on a GitHub-hosted Ubuntu runner, can only read, requests no OIDC token, has no `env`, uses no action but the pinned checkout and setup-python with their named inputs and takes no expression but the output of a step it has, so no context such as `github` or `secrets` reaches it. Its checkout action still receives the read-only token of the job, as every checkout does; that limit is named in the workflow. Every job of `release.yml` that can write or request an OIDC token, and the workflow around those jobs, is held, with its name, by a digest of its YAML nodes, each value with its type, its quoting and its text before resolution, to the state recorded in review; a job name that stands twice is a finding, and so is any control, format or separator character but tab and line feed in the workflow source, where two YAML readers could read the same text apart, so any change to one of them is a finding of the tests until the record changes with it; the code of a script or of a pinned action such a job runs, and what earlier steps leave on the runner, are not held. A new job `check-draft-page` reads the draft page through the API before anything is uploaded. `publish-release` reads the page of the tag again, holds it to the recorded digest and sends it in the same PATCH that ends the draft, so a draft changed after its read cannot go public with its changed text; then it reads the published page back. Both reads use `scripts/release_page_matches_notes.py`, which compares the stored body with the recorded digest and binds the release object to this repository, the release id and the tag. `publish-pypi` needs `check-draft-page`. Once the draft step is reached, two steps of its job report a failed or cancelled draft step; after a build that succeeded, `orphan-draft-notice` reports a failed later job. `scripts/release_orphan_notice.py` says what it reads in the releases of the repository, a draft or a published release by its id, none, or that the listing could not be read, and the release of the run read directly by its id; what it did not read is NOT MEASURED, a listed release of the tag whose repository it cannot read, an entry without a readable tag, an empty tag and a draft state that is no boolean included. Neither notice-script step is explicitly passed the GitHub API token; the step in `build-and-attest` can request an OIDC token under that job's permissions. Before, a draft whose asset upload failed was left unreported, and a published release whose read-back failed was reported as not published. A version without the house-form file stops before the draft. `tests/test_the_release_page_is_the_file_of_the_tag.py` holds the check, the workflow and three classes from the review of an earlier local gate: a technical block quoted in a fence never makes a page pass, a page of another repository, release or tag never passes, and the second read is compared with the recorded digest, never with the first read. Cases marked RUN execute the shell of the read-back, publishing and notice steps against a fake `gh`.
- **The release workflow reads the rendered release page against the template of the house form before the draft.** The page of 7.0.0 went out with a lead paragraph of 1664 characters and without the head of the README; no check of the release chain held the page to that form. `scripts/release_text_hygiene.py --house-form`, which needs `--version`, `--readme`, `--technical-text` and `--changelog`, reads the head line by line against the template its comment block THE RELEASE PAGE IN THE FORM OF THE README writes out, and refuses every line that is not the kind the template expects at that place. It also checks the version in the title, the badges, the house command and the image, the tagline of the README, the box and the table of a break (a major release by its release segment, or a break the CHANGELOG section of the version records under a bold label outside code), one to five single-line highlights of one sentence each (the end of the bold keyword read with the escape rules and the code spans of Markdown, the tagline as one run of bold, from the tokens of the parser; the tagline, a keyword, a sentence, a line of text and a cell of the upgrade table each hold at least one ASCII letter or digit), a line that is the limit of a signature in the words of the README or the release notes, the tag as a segment of the path of every link into the repository, table cells as Markdown reads them, including escaped bars and rows without a closing bar, bold, code, headings and Markdown links read with the CommonMark parser `markdown-it-py` (a URL in code is no link; `markdown-it-py` is now in the `dev` and `test` extras and installed by hash in the job `check-release-page` of `release.yml`), a bare URL bounded by the autolink rules of GitHub and the `href` of an HTML anchor read as links, a link into the repository read from its host and path, the tags of the collapsed text read in their order (the sanitizer of GitHub and its other extensions are not modelled), the technical text collapsed byte for byte with the disclosure as the last line, and the limits of 3500 code points for the head and 400 for a line of text, list item or table cell. `release.yml` renders the technical text on its own, passes the CHANGELOG and runs the check on `/tmp/release_notes.md`, the file the draft publishes, which is the house-form file of the tag (next entry). `tests/fixtures/release_page_v7.0.0/RELEASE_NOTES_v7.0.0_house_form.md` holds the page of 7.0.0 in this form, byte for byte the text its review released. `tests/test_release_page_house_form.py` holds the old page red, that page green and the cases it names; the check reads the form, not the truth of a sentence. `scripts/check_version_and_changelog.py` declares the house-form page of the source version as a place that moves with the version, for its install line and its URLs at the tag, as it declares the notes of the source version.

</details>

[Full changelog](https://github.com/b7n0de/proofbundle/blob/959be415b659331823853b0007e8de31d8225228/CHANGELOG.md) · [Known limitations for 7.0.1](https://github.com/b7n0de/proofbundle/blob/959be415b659331823853b0007e8de31d8225228/docs/residual_risk/RESTRISIKO_701.md) · [Earlier risk record](https://github.com/b7n0de/proofbundle/blob/959be415b659331823853b0007e8de31d8225228/docs/residual_risk/RESTRISIKO_700.md) · [Release scope](https://github.com/b7n0de/proofbundle/blob/959be415b659331823853b0007e8de31d8225228/docs/release_scope/7.0.1.md) · [proofbundle.dev](https://proofbundle.dev)

The plugins under `plugins/` are not part of this package. They are released on their own, with release notes of their own.

Assisted by little helpers.

</details>

Assisted by little helpers.
