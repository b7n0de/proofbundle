# Release checklist

**What happens before and after a proofbundle release, and how anyone can check one.** This page is for maintainers who cut a release and for anyone who wants to verify one. The artifact on PyPI is the exact artifact the release workflow attested. The last section says what the verification commands establish and what they do not.

proofbundle ships supply-chain provenance for itself (the same idea the tool verifies). The one
non-negotiable invariant: **the artifact published to PyPI is the exact artifact that was
attested** — the release workflow builds once, attests those bytes, and gates the PyPI upload on
a sha256 match. This checklist covers the human steps around that.

## Release gate (answer this before asking for the Owner-GO)

**No calendar, no cadence, no waiting period.** A release happens when it can answer the questions
below, not because a date arrived. What is slowed down is vagueness, not speed — whoever can answer
this list today releases today.

Every line is checkable by someone else. "I think so" is not an answer.

- [ ] **A written scope list exists** for this version: what is in, and what is explicitly out, with
      one reason per line. For a PATCH the reason must survive the SemVer question: no semantic
      change, no new obligation, no changed behaviour at a public interface. The public interface is
      the four surfaces named in [COMPATIBILITY.md](COMPATIBILITY.md#what-counts-as-the-public-interface):
      the Python API, the CLI with the meaning of its exit codes, the emitted bytes, and the
      verification verdict. A fix that rejects input the specification already called invalid is a
      fix and not a break, and so is a fix that corrects a time verdict to what the specification
      already states, as COMPATIBILITY.md says for both; both may ship in a PATCH. Their scope line and their
      CHANGELOG entry say so explicitly, because from the outside a stricter check and a break look
      identical. In doubt, leave it out and say so in the list. Scope lists live in
      `docs/release_scope/<version>.md`.
- [ ] **`scripts/check_version_and_changelog.py --repo .` is green.** Source (`pyproject.toml`),
      the two derived files and the tracked prose places state the version being released. PyPI and
      the project page cannot state it before the upload, so `--external --require-external` is
      answered after the publish (see *Per release*), not here. Measured on a local probe of 6.5.0
      on 2026-10-31: with PyPI at 6.4.0 the external check reports `ABWEICHUNG` and fails.
- [ ] **No security-relevant work exists only locally**, in a stash or under `/tmp`. Measure it, do
      not remember it: `git stash list` plus `git branch -r --contains <sha>` per entry.
      `git rev-list --all --not --remotes` alone is NOT sufficient — it only sees `refs/stash`, i.e.
      `stash@{0}`; older stash entries live in that ref's reflog and stay invisible to it.
- [ ] **The CHANGELOG entry says explicitly whether semantics change.** For a PATCH the expected
      sentence is that they do not.
- [ ] **An adversarial deep-gate run holds a valid verdict on exactly this digest.** A verdict for an earlier digest is not a verdict for this one. The release workflow runs `scripts/pre_tag_audit_gate.py --strict` to verify the signed pre-tag receipt; that check does not by itself establish a deep-gate verdict.

**Named exception for 7.0.0 only** (owner choice A on card OA-84f7f513bb, 2026-12-07): before requesting the Owner-GO for signing, identify the single release candidate and verify the conditions below for it. For that candidate, this deep-gate line may be answered by the exception record instead of a valid deep-gate verdict. The Owner-GO, if given, must identify that same candidate; otherwise this exception does not apply. The record must identify run 15 and provide evidence of its FIX_FIRST result, fixes K57 to K63, and their independent risk-level S review with no P0 or P1 finding. If the FIX_FIRST result or its required evidence has not yet been produced and verified, the release is blocked. Every open P2 or P3 finding must be recorded as a named limit, with an identifier, a plain-language sentence and a finding location, both in section 16.5 of the release plan and in `docs/residual_risk/RESTRISIKO_700.md`. Any open or new P0 or P1 blocks the release. A second freeze is outside this exception and requires a new owner decision. No `WITHSTANDS_DEEPGATE` verdict is to be written in for this exception.

The signed pre-tag receipt, its verification by `scripts/pre_tag_audit_gate.py --strict` and every other release requirement remain unchanged and mandatory. This exception does not change that script. References elsewhere on this page to a deep-gate verdict do not assert that this candidate has one.

- [ ] **Every digest the signed pre-tag receipt names resolves at the commit that will be tagged**
      (since 6.6.1). The audit output is a tracked file whose raw bytes have the receipt's
      `audit_output_digest`: copy the file that `scripts/pre_tag_receipt.py --audit-output-file`
      wrote to `audit_artifacts/<XYZ>/pre_tag_audit_output_vX.Y.Z.txt`, byte for byte, and commit it
      with the receipt, as a plain file (mode 100644). That one path, and only the receipt of the version the tree declares in `pyproject.toml` (a receipt of another version stays in the digest), is left out of the tree digest, and so are the three readiness evidence files of `MUTABLE_EVIDENCE_RELS` (`audit_artifacts/360/fuzz_soak_latest.json`, `rust_differential_matrix.json`, `budget_axis_latest.json`), which are bound by their own signatures and candidate block as the audit matrix checks them, not by their bytes and modes in the tree; the output only while the receipt beside it
      names its bytes, attests the tree without it and a key of the trust anchor signed it, so the receipt keeps binding the tree it measured, and an output with other
      bytes breaks that binding (owner choice A on card OA-71c0d50067). Then
      `python3 scripts/audit_output_aufloesbar.py --repo . --version X.Y.Z` exits 0. The tree and the gate source are recomputed from the commit, as a reader outside
      does it: `python -I scripts/verify_pre_tag_receipt.py --commit <sha> --version X.Y.Z` exits 0
      (see *Verifying a published release* for its preconditions). `release.yml` runs the second check
      before the pre-tag gate and the first right after it, before the build. For 6.6.0 the audit output was not
      tracked when the tag was set; an outside reader found the gap and pull request 538 closed it
      afterwards. Named, not closed (owner choice A on card OA-a37f73df22): the receipt itself
      stays out of the tree digest and only the canonical form of its signed fields is signed, so
      its JSON can be reformatted, or a second copy put under the other allowed name, which changes
      the committed tree without moving the digest it binds or a verdict; and the outside verifier
      compares the files once and then loads them from disk, and the gate and the step start later
      as their own processes, so a writer in the same job between a comparison and a load is not
      caught.
- [ ] **The budget cost axis was measured ON THE REFERENCE MACHINE and the artifact says so.**
      Owner card `OA-dc37e26295` (2026-09-08) took this axis out of the CI verdict: a runner is
      roughly twice as slow as the reference machine, its factor runs into the derived cap (1.925 on
      the KOMBI surface), and what comes out there is a statement about the machine, not about the
      code. On a build host the axis is therefore skipped VISIBLY, with the measured machine factor
      as the reason. That is only half a decision — the other half is this line, and without it the
      axis would be silent in CI and unevidenced in the bundle, i.e. nowhere.
      Run `python3 scripts/budget_axis_measurement.py` on the reference machine and check the
      artifact it writes (`audit_artifacts/360/budget_axis_latest.json`):
      `ist_referenzmessung` must be `true` (no build-host marker was set), `bauhost_marke` empty,
      `achsen_uebersprungen` must be `0` — an abstention is not a pass — and `ok` must be `true`.
      `maschinenfaktor_schnellstes_ende` says how far the measuring machine stood from the
      recording; `latte_aus_der_klammer` says which lath position was in force (`schnellstes_ende`
      since `OA-133b901337`). Both numbers belong in the release notes, because the same measured
      seconds mean different verdicts under the two positions.
      Honest limit, stated rather than glossed: this artifact is written and checked by hand today.
      `scripts/audit_candidate_matrix.py` knows the soak and the differential artifact, not this
      one — so nothing yet notices if it is simply not produced. Until it is wired there, this
      checklist line IS the mechanism, and a checklist line is a person, not a gate.
- [ ] **The external surfaces that must follow are named**, each with who pulls it: at minimum PyPI,
      the README badge, the project page (version *and* the "checked on" line), and the description
      of any open upstream pull request that states the version.

The Owner-GO is asked for after this list is answered, not before. The release itself is a one-way
door; the list is what makes it a decision instead of a habit.

## Release ordering (the tag comes last)

The order below is the convention, not a suggestion. A release is a fact about `main` (or a
`release/*` branch), never about an open feature branch.

1. **Land the code first.** Feature/fix branch → PR → **the Owner merges** to `main`. For a stable
   patch on an older line, merge to `release/v1.9.x` first, then merge that branch back into `main`
   so the two never diverge. **Fork the branch from `main` (or `release/v1.9.x`), never from a release
   tag** — a tag-based branch predates every later `## [Unreleased]` CHANGELOG section and re-conflicts
   on `CHANGELOG.md` on every PR (this happened twice on 2026-07-05 with branches cut from `v1.9.1`).
   A non-blocking CI check (`scripts/branch_base_check.py`) warns when a PR forks from a tag. See
   [CONTRIBUTING.md](CONTRIBUTING.md#branch-base-fork-from-main-never-from-a-release-tag).
2. **Tag the merged commit on the target branch — never the open feature branch.** Check out the
   merged `main` (or `release/*`) HEAD, confirm its CI is green, then `git tag -a vX.Y.Z` there and
   push the tag. Tagging an unmerged feature branch opens a window in which the release workflow
   ships a version to PyPI that `main` does not yet contain: an outside installer gets bytes the
   canonical branch cannot reproduce. This happened once, on **2026-07-05** (v1.9.2 was tagged from
   `stabilize-v1-public-trust` and released to PyPI before PR #8 merged). It is documented here as a
   one-time exception under explicit Owner-GO and is **excluded going forward** — the existing
   v1.9.2 tag is history and is left untouched.
3. **The release workflow runs from the tag.** `release.yml` builds once, attests those bytes, and
   gates the PyPI upload on the sha256 match (the invariant above). Release-notes automation and the
   GitHub Release page are populated after the workflow succeeds, from the tagged commit.

## One-time setup (before the first tag)

- [ ] Configure PyPI **Trusted Publishing**: pypi.org → the `proofbundle` project → Settings →
      Publishing → add publisher `b7n0de/proofbundle`, workflow `release.yml`, environment `pypi`.
- [ ] The GitHub **`pypi` Environment** (repo Settings → Environments → `pypi`) admits only tags
      `v*` and has **no required reviewer** (read on 2026-11-20). Pushing a `v*` tag therefore
      publishes to PyPI, makes the GitHub Release public, moves Latest and mints the Zenodo DOI with no
      further approval. The tag push is the release decision: it comes only after the owner's GO on the
      release plan and the signature on the signing machine.
- [ ] Enable **branch protection** on `main`: required CI (`test`, `crypto-floor`, `mutation`),
      required review, no force-push. Consider required signed commits.
- [ ] Verify the README assets exist (`assets/b7n0de-hase-logo.png`, `-dark.png` — the Hase lockup the
      README links; plus `demo.svg`) — the repo references them; a release with broken image links reads
      as abandonment. (They ship today; the old `b7n0de-logo.svg`/`-dark.svg` are kept as a fallback.)
- [ ] Turn the aspirational badges (PyPI version, Python versions, Downloads, SLSA, PEP 740) live
      only AFTER the first successful publish (they render broken/false before that).

## Beta / pre-release (any future pre-release line)

Historical note: the 2.0.0b1–b3 line shipped this way until **2.0.0 final** (2026-07-09).
The `[experimental]` extra now ships with normal final releases.
This checklist tracks the version currently being prepared (current: 7.0.1).
The checklist below is the convention for any FUTURE pre-release: `pip install proofbundle` never
pulls a PEP 440 pre-release, so the current stable stays the default while a preview stabilizes.

- [ ] Version string is the **PyPI** form, never the SemVer hyphen form: publish `2.0.0b1`
      (alpha `2.0.0a1`, rc `2.0.0rc1`) — `2.0.0-beta.1` is invalid on PyPI (PEP 440).
- [ ] The experimental bridge is behind the `[experimental]` extra AND under
      `proofbundle.experimental` (import-warns) — double-gated.
- [ ] Rehearse on TestPyPI, then tag the **merged** `main` HEAD (see *Release ordering*):
      `git tag -a v2.0.0b1 && git push --tags` (the hardened release workflow builds once + attests ==
      publishes, same as stable).
- [ ] Announce as a preview; invite the external audit before promoting toward `2.0.0`.
- [ ] `pip install --pre "proofbundle[experimental]==2.0.0b1" && python examples/experimental_enclave.py`
      from a clean env → exit 0.

## Per release

The version bump, changelog, and doc edits happen **on the branch, inside the PR** — the tag comes
after the merge (see *Release ordering* above).

- [ ] Bump `version` in `pyproject.toml`, `__version__` in `src/proofbundle/__init__.py` **and**
      `version:` in `CITATION.cff` (all three must match — `scripts/check_version_and_changelog.py`
      and the release-integrity CI job enforce the three-file single-sourcing).
- [ ] Update `CHANGELOG.md` (Keep-a-Changelog + SemVer; note any breaking change explicitly).
- [ ] README.md deliberately hard-codes no test-count or version strings (live badges + CI output are the source); only touch README claims that the release genuinely changes.
- [ ] `make all` green locally (lint + typecheck + tests); `make tamper-demo` exits 0;
      `make mutation` reports all operators killed (documented-equivalent survivor excepted).
      **N20, named residual risk: this criterion has a THIRD state and the line above names two.** Killed and survived are not exhaustive — a run that does not finish reports neither, and a gate that cannot produce a verdict is not the same as a gate that produced a clean one. Read `NICHT MESSBAR` as its own outcome and treat it as unmet, never as passed.
- [ ] Open the PR; confirm the CI matrix is green on all supported Pythons **and** the
      `crypto-floor` job; **the Owner merges** the PR to the target branch (`main`, or `release/*`
      then merge-back).
- [ ] Pre-tag adversarial audit (`docs/PRE_TAG_AUDIT.md`): run the six-lens internal audit on the release candidate and land the real record as `audit_artifacts/<XYZ>/*.md`. The `scripts/pre_tag_audit_gate.py --strict` step in `release.yml` verifies the signed pre-tag receipt; it does not by itself establish that the six-lens record exists. The version-coupled F7 test requires the record as soon as the version is bumped, so the audit belongs in the release-prep PR, not after the merge.
- [ ] On the **merged** target-branch HEAD (never the feature branch), confirm CI is green, then
      `git tag -a vX.Y.Z` there and push the tag; `release.yml` refuses a lightweight tag.
      **From 6.6.1 the tag falls in UTC on the date its `## [X.Y.Z] - YYYY-MM-DD` section names.**
      `release.yml` runs `scripts/check_version_and_changelog.py --tag vX.Y.Z` before the build, and
      its check 8 compares the tagger date of the annotated tag, in UTC, with that heading in the
      tree the tag points to. The signed receipt binds that tree, so the date is set when the
      candidate is prepared, and the release plan names the day of the tag in UTC.
- [ ] Watch the `build-and-attest` job: note the printed attested wheel/sdist sha256.
- [ ] There is no approval prompt: the `pypi` environment has no required reviewer, so the tag push
      above already publishes (see *One-time setup*).
- [ ] Confirm the `publish-pypi` **digest gate** passed (published == attested) in the job log.
- [ ] **After any run that did not end green, read the releases of the tag on GitHub yourself.** The notice
      steps of `release.yml` report what they find in the releases they read, when they run: after the draft
      step was reached, or after a build that succeeded. Whether this run made a draft they find is not
      measured, and a run that is forced to stop or loses its runner reports nothing.
      `gh api "repos/b7n0de/proofbundle/releases?per_page=100" --jq '.[] | select(.tag_name == "vX.Y.Z") | {id, draft}'`
      lists every release of the tag among the newest 100 with its id and draft state. A draft is discarded by its
      id, never by its tag, and a published release is not deleted.
- [ ] After publish: verify the PyPI page shows the **PEP 740 attestation**, and that the wheel's
      sha256 on PyPI equals the attested subject digest and the `SHA256SUMS` on the GitHub Release.
- [ ] `pip install proofbundle==X.Y.Z && proofbundle demo` from a clean environment → exit 0.
- [ ] After publish, once the project page follows,
      `scripts/check_version_and_changelog.py --external --require-external` is green. Source, the
      two derived files, the tracked prose places, PyPI and the project page all state the same
      version. `--require-external` is deliberate: "we could not reach it" must block, because
      this is the moment the number is read from outside.

## Verifying a published release (anyone)

```bash
pip download proofbundle==X.Y.Z --no-deps -d /tmp/pb
sha256sum /tmp/pb/*            # compare against the GitHub Release SHA256SUMS
# or, with SHA256SUMS downloaded next to the artifacts, let the tool do the comparing.
# --ignore-missing is required, not cosmetic: the command above fetches only the WHEEL, while
# SHA256SUMS lists the wheel AND the sdist, so a plain `-c` reports the sdist line as
# "No such file or directory / FAILED" on a perfectly good download. Measured, both failure
# modes still fail: a wrong digest exits 1, and an empty directory exits 1 with
# "no file was verified" — it does not pass silently when there is nothing to check.
( cd /tmp/pb && sha256sum --ignore-missing -c SHA256SUMS )
# to check both artifacts, fetch the sdist as well:
#   pip download proofbundle==X.Y.Z --no-deps --no-binary :all: -d /tmp/pb
gh attestation verify /tmp/pb/proofbundle-X.Y.Z-py3-none-any.whl --repo b7n0de/proofbundle
```

### What these commands establish, and what they do not

They establish two things and leave a third open. Stated here rather than in a footnote, because
this is the page where a reader decides they have checked the release.

**Established.** The bytes you downloaded are the bytes listed in `SHA256SUMS`, and
`gh attestation verify` shows that this wheel was built by this repository's release workflow from
a specific commit, signed through Sigstore with a short-lived keyless certificate. The publish step
additionally refuses to upload anything whose digest differs from the attested subject, so the
artifact on PyPI is the artifact that was attested.

**Not established: that an adversarial audit holds a verdict for that commit.** The release workflow runs `scripts/pre_tag_audit_gate.py --strict`, which verifies an ed25519-signed pre-tag receipt bound to the tree digest. That check does not by itself establish an independent deep-gate verdict. For 7.0.0, the named exception in the release gate above applies only under its stated conditions. The receipt is **not something you receive** with the installed package: it lives in `audit_artifacts/` in the repository, which `MANIFEST.in` deliberately prunes from the sdist, and it is not among the release assets. Its trust root is a public key committed in the same repository whose release you are assessing.

The audit gate is a control we run on ourselves, and the receipt is evidence for us.

Be precise about what is missing, because it is not the arithmetic. If you clone the repository you *can* check the receipt's signature. It is an ordinary ed25519 verification against a key in the tree. What you cannot establish from that signature alone is an independent authority behind the receipt: the key is published by the same party whose release the receipt concerns, so verifying it tells you that the holder of that key signed the receipt, and nothing further about an independent deep-gate verdict. For the 7.0.0 candidate covered by the named exception, the exception does not require such a verdict, and the receipt's signature alone does not establish one. And if you only installed from PyPI, you never received the receipt at all.

"You can check the signature" is a command, not a promise. From a clone, at the commit that
`gh attestation verify` names as the source of the wheel:

```bash
git clone https://github.com/b7n0de/proofbundle && cd proofbundle
git checkout <the source commit named by the attestation>
python -I scripts/verify_pre_tag_receipt.py --commit <that commit> --version X.Y.Z
```

It reads the receipt, the pinned key and the gate source **from the commit**, never from the
working tree, takes the tree digest over the checked-out commit with the same library the release
gate uses, and verifies the ed25519 signature. Exit 0 means: the holder of the pinned key signed a
receipt over exactly this tree and this version, and the receipt records an audit run that exited 0.
Exit 1 means it did not — no receipt in the commit, a receipt made for another commit, or a receipt
whose signature is right and whose subject is not this tree; each is a contract with a test that
plants the defect. Exit 2 means the question could not be measured: the checkout is not at the named
commit, or it carries local modifications or untracked files under `scripts/` or `src/`, or a path
there is of another type than the commit names (a directory replaced by a symbolic link). The second
refusal exists because the verifier code runs from your checkout, not from the commit — a review
measured that one uncommitted edit to the receipt library turned a garbage receipt into a pass while
`HEAD` stayed put — so the script refuses to judge from code that nobody pinned. The limit of the
previous paragraph is printed with every verdict, the passing one included, because the script and
the library it calls are themselves files of the tree they verify.

A bytecode cache next to the sources is not code the verifier runs. Python would execute a
`.pyc` under `__pycache__` in place of an unmodified `.py` whose header it matches, and git never
lists ignored paths, so the checkout guard above cannot see one. The verifier therefore points
Python's cache at a fresh temporary directory for the whole run: nothing under the judged tree's
`__pycache__` is read or written. What stays trusted, and is not measured: the interpreter you
run and its standard library.

`-I` runs Python in isolated mode: it reads no `PYTHONPATH` and does not put the script's directory
on the import path. Python runs the startup files of its installation (`.pth` files, `sitecustomize`)
before the verifier's first line, `-I` included, so three things are yours to establish before you
start it: the `python` you run is installed outside the clone, the clone does not lie inside that
interpreter's installation, and no startup file of that interpreter names a directory of the clone
or a directory that contains it. The third does not follow from the first two: a `.pth` path line
in an outside virtual environment puts the clone on the search path at start, and a
`sitecustomize.py` of the clone then runs before the first line, `-I` included (an external review
measured this); a line naming the parent of a clone called `sitecustomize` makes Python import the
clone itself as that package (Codex measured this). A check inside the verifier runs
only after that, so it cannot replace these preconditions; what it refuses with exit 2 is what it
can still see. That is a virtual environment created inside the clone, a clone placed in the
environment's own site directory or rooted at a directory under the interpreter such as
`lib-dynload` (any clone that shares a directory with the interpreter's installation, in either
direction), and, under `-I`, a run whose search path at start already named a directory of the
clone or a directory that contains it. The verifier also refuses a clone whose own git configuration names a program for git to
run from the families the script lists (a `filter`, `diff` or `merge` driver, `core.fsmonitor`,
`core.hooksPath`, an ssh, proxy, pager, editor or credential command, a remote's transport program,
a difftool or mergetool command, a shell alias), a partial clone, whose object reads would fetch
through a transport its configuration names, and a clone whose effective attributes, as git
resolves them from the checkout's `.gitattributes` files, `.git/info/attributes` and macros, name a
`filter`, `diff` or `merge` driver git does not ship for a committed file (a gitlink is not asked), a driver named `set`, `unset` or
`unspecified` included; an index that does not list exactly the commit's files, and a warning git
prints while reading the attributes, refuse too. That the listed families are every program
git can be configured to run is not shown. A directory under `scripts/` or `src/` that cannot be listed refuses the measurement too.
Without `-I` the verifier still takes every directory of the checkout off its import path before its
next import, and it refuses with exit 2 a run in which a module of the checkout was already loaded at
start, such as a `sitecustomize.py` reached through `PYTHONPATH`. Code that runs before the first
line and then hides itself is beyond what a check inside the script can see. Run the script of the
clone you verify: its code is compared with the commit only there, so a script started from another
checkout against `--repo` is refused with exit 2.

This is the same boundary the project states about its own gate: provenance-shaped, not provenance. It is written here so that "I verified the release" means what it actually means: the artifact's origin and bytes are verifiable by you today, while the signed pre-tag receipt rests on a key trusted by this repository and does not by itself establish an independent audit verdict. For the 7.0.0 candidate covered by the named exception, no deep-gate verdict is required under that exception.

## Named exceptions for 7.0.1 only

Owner choice A on card OA-666ef3becb (2026-12-18). 7.0.1 is a security release, prepared while its fix was not public. For that single candidate the lines of this page named below are answered as stated there. Every other requirement stays unchanged and mandatory, among them a deep-gate run on the digest of the candidate, the signed pre-tag receipt and its verification by `scripts/pre_tag_audit_gate.py --strict`. `docs/residual_risk/RESTRISIKO_701.md` names each exception.

- (i) **Work that exists only locally.** The candidate and its fix exist only in a local branch until the owner's release GO and become visible with the pull request that lands them. Every other stash entry and local branch is checked as the line on local work asks.
- (ii) **Mutation run.** `make mutation` does not run over the whole operator list for this release. The operators of the Ed25519 profile and every operator whose target the change of 7.0.1 touched before the first audit ran against commit 89652b13; each was killed. This run does not measure the later changes that close the findings of the first audit run (owner choice A on card OA-6f71a162df, 2026-12-23) and of the fourth (owner choice A on card OA-7e271b4f01, 2026-12-24), nor the update of the Rust libraries (owner choice A on card OA-267d93a263, 2026-12-24). The run over all operators is the first item of the next cycle.
- (iii) **Order of the signing act.** The pre-tag receipt and the readiness evidence of the short soak and the Rust differential are measured on the candidate with unsigned bodies and signed in one act afterwards, as for 7.0.0.
- (iv) **The audit report after the gate.** Owner choice A on card OA-e0533f133d (2026-12-19). The deep gate runs on the candidate commit that carries the signed findings register, and the commit after it adds the report of that run under `audit_artifacts/701/` (the report as Markdown and the table of `audit_artifacts/701/README.md`). The verdict of the run holds for that later commit only when `git diff --name-only <gated commit> <later commit>` lists files directly under `audit_artifacts/701/` whose names end in `.md`, and no other path; any other path in that list leaves the later commit without a verdict. The digest exceptions of the release gate above are unchanged by this.
- (v) **The deep-gate verdict without the signature of the audit runner.** Proposed exception of 2026-12-23, extended on 2026-12-24, subject to the owner's explicit acceptance on the signing card. A full deep-gate verdict needs the signature of a separate account, the audit runner, which derives every part of the run from files in the examined tree: the deterministic pre-sweep, the replay of the class ledger, the test with a planted defect, the answers of the reviewers and the record of their votes. This repository does not carry those files. Measured on 2026-12-23 at the preparation commit 89652b13: the runner answers with strength PARTIAL and reports none of the five parts as passed. This exception covers exactly one state. In that state every other part that the protocol of the run lists was measured and passed, no finding at P0 was confirmed or left undecided, no finding at P1 was confirmed or left undecided unless the rule below counts it as P2 (where the stage is disputed, the higher one counts), every confirmed or undecided finding at P2 or P3, including every confirmed or undecided finding at P1 that the rule counts as P2, is named in the report and on that card, and the signature of the runner is the only gap, recorded as not measured with the reason above. The rule is the owner's choice of 2026-12-24, made before the run it applies to started: a finding at P1 counts as P2 only if all of the following holds. The owner's go for that run names this rule before the first lens starts, and it is not changed after that. The reproducer of the finding, run in the closed cage of that run, ended with `REPRODUCED` both at the gated commit and at the published 7.0.0. And each of the three jurors answered that the finding lets no false record through: no path answers valid, exits 0 or reports ok where it has to refuse, no foreign code runs, and no gate leaves an open finding out of its count. A missing vote or a missing answer keeps the finding at P1. A finding at P0 is never counted lower. For each confirmed or undecided finding at P1 that this rule counts as P2, the report and that card give its original stage P1 and the reason for counting it as P2 beside its name, and it is to be fixed in the next release. The verdict of a run in that state is `PARTIAL_GATE_NO_WITHSTANDS`, not `WITHSTANDS_DEEPGATE`. The run gives that verdict before the report and that card exist, so the verdict alone does not show that the conditions of this exception are met. For this one candidate that record may answer the deep-gate line above in place of a valid verdict, only after the owner accepted this exception by name, together with the SHA-256 of the result of that run, on the card for the signing act, which states what is missing and what was measured. The signed commit is then the immediate child of the gated commit. It adds one or more files of mode `100644` directly under `audit_artifacts/701/`, with names of ASCII letters, digits, dots, underscores and hyphens that begin with a letter or a digit and end in `.md`, and it changes nothing else except, at most, the content of `audit_artifacts/701/README.md` when that file has mode `100644` both before and after the change. In the Markdown files under `audit_artifacts/701/` at the signed commit, after lowercasing each file and collapsing each run of Unicode whitespace to one space, the substring `gate result`, including inside longer words and across line breaks, must occur exactly once in total. That one occurrence stands in one of the added files, in a line of its own that reads, with the two values filled in, `` Gate result: `PARTIAL_GATE_NO_WITHSTANDS` at commit `<gated commit>`, SHA-256 of the result `<SHA-256>`. Not measured: the signature of the audit runner (`DEEP-GATE-WITHOUT-RUNNER-SIGNATURE-01`, exception (v) in RELEASE.md). `` All these conditions are necessary. The check that runs before the signature may refuse more than they name, and what it refuses is not signed. Without that acceptance, and with any other gap, the deep-gate line blocks the release. For you this means that 7.0.1 may still carry a defect at P1 that 7.0.0 carries, too; the report names each confirmed or undecided finding at P1 that the rule counts as P2. The deep-gate result will lack the audit runner's confirmation; you can still check the checksums, the build provenance and the signed pre-tag receipt independently of that signature. The signature is planned for the next release.
