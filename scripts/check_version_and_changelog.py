#!/usr/bin/env python3
"""check_version_and_changelog.py — release-integrity gate for proofbundle.

Closes the "merged but never released / version drift" class (the M2 security fix and the 811-vs-817
typo both sat unreleased on main because nothing enforced this). Eight checks:

  1. VERSION SINGLE-SOURCING: pyproject.toml, src/proofbundle/__init__.py and CITATION.cff MUST agree.
  2. CHANGELOG DOCUMENTS THE VERSION: the current version has a `## [<version>]` section in CHANGELOG.md,
     and that section opens with text before its first subsection (see `check_changelog_opening`).
  3. POST-TAG DRIFT (the M2 catcher): if there are non-trivial commits since the last release tag AND the
     version was NOT bumped past that tag, CHANGELOG.md MUST carry an `## [Unreleased]` section — otherwise
     work is sitting on main undelivered with no changelog trace. Git-gated: skipped (with a note) when git
     history / tags are unavailable (e.g. a shallow checkout without tags), never a false failure.
  4. TRACKED PROSE PLACES: every place that states the *current* version in prose (see _TRACKED_PLACES)
     MUST state the source version. A place whose anchor phrase has vanished is a failure too, not a
     silent pass — a gate that stops finding its anchor stops gating.
  5. EXTERNAL SURFACES (opt-in, --external): PyPI and the project page must state the same version.
  6. UNDECLARED PLACES: a tracked file that states a *current* version while not being a declared
     place in _TRACKED_PLACES is a finding. Check 4 can only watch what someone remembered to
     declare; a new sentence that starts claiming the current release is invisible to it, and the
     place nobody declared is exactly the one that goes stale. Historical forms ("since X.Y.Z",
     "as of X.Y.Z") do not match — only claim shapes that mean "this is the current release".
  7. VERSION-BOUND LINKS: a README link that names an artefact of the release (its audit directory,
     its residual-risk record, its pre-tag receipt, its release scope) names the artefact of the
     source version, in the part of the link the tag does not carry (see `_VERSIONSGEBUNDENE_VERWEISE`).
  8. THE TAG FALLS ON THE DATE OF ITS SECTION: where the clone holds the annotated tag v<version>, its
     tagger date in UTC is the date of the `## [<version>] - YYYY-MM-DD` heading in the tree the tag
     points to. `--tag <name>` makes it mandatory, as release.yml runs it (see `check_tag_date`).

EVERY NUMBER NAMES ITS OBJECT AND ITS SOURCE. Not "version 0.49.1" but "markdownlint-cli 0.49.1,
read from package.json". A bare number is real and still says nothing: on 2026-08-07 a single day
produced a library version reported as a CLI version, a bundling threshold read from the wrong call,
and an exit code that belonged to `tail`. Each number was correct about something other than the
thing it was named for. The output below therefore always carries the object a number describes and
the file it was read from. (The example deliberately uses a foreign tool's version: an illustration
that spells out this project's current release would itself become a place that goes stale.)

WHAT THIS DOES NOT TOUCH, deliberately: historical statements. "since v3.7.0", "as of v3.7.0" and old
CHANGELOG headings record *when* something became true. Bumping them would turn a fact into a lie, so
they are not in _TRACKED_PLACES and must never be added to it.

THREE STATES, not two. An external surface that cannot be reached is `NICHT MESSBAR` — it is neither a
pass nor a failure. Without --require-external it does not fail the run, and it never counts as green:
the summary line says what was actually verified. --require-external turns not-measurable into a
failure and belongs in the release checklist, where "we could not look" must block.

Exit 0 = OK, 1 = violation. stdlib only; checks 1-4 and 6-8 are offline, check 5 needs the network
and only runs when asked.

Usage: python3 scripts/check_version_and_changelog.py [--repo <path>] [--tag <name>] [--external]
       [--require-external]
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

# Commit-subject prefixes that do NOT require a changelog entry (docs/tooling/meta).
_TRIVIAL_PREFIX = re.compile(r"^(chore|ci|docs|test|style|build|refactor|merge)\b", re.IGNORECASE)

# EINE Regel fuer beide Stellen dieser Datei, und der Name sagt jetzt, was sie kann.
#
# WARUM SIE SICH GEAENDERT HAT: das alte Muster war reines SemVer und konnte eine
# PEP-440-Post-Release nicht ausdruecken. Aus "5.1.0.post1" las es "5.1.0" und verglich das gegen
# die (korrekt gelesene) volle Quellversion — FAIL in BEIDE Richtungen, gemessen 04.09.2026: die
# Dokumente sagen 5.1.0 -> FAIL, sie sagen 5.1.0.post1 -> AUCH FAIL. Ein Tor, das eine gueltige
# Versionsform strukturell nicht bestehen kann, ist keine Pruefung, sondern eine Sperre.
#
# ABGEDECKT sind die PEP-440-Formen, die dieses Projekt wirklich fuehrt: die drei Zahlen, dazu
# optional eine Vorabversion (a/b/rc + Zahl, RELEASE.md dokumentiert 2.0.0b1), eine Post-Release
# (.postN) und eine Entwicklungsfassung (.devN). Die ZAHL nach dem Suffix ist PFLICHT — "5.1.0.post"
# ohne sie ist keine Version, und ein Muster, das sie optional macht, wuerde Tippfehler durchwinken.
_SEMVER = (r"([0-9]+\.[0-9]+\.[0-9]+"
           r"(?:\.?(?:a|b|rc)[0-9]+)?"
           r"(?:\.post[0-9]+)?"
           r"(?:\.dev[0-9]+)?)"
           # KEIN alphanumerisches Zeichen danach. Ohne diese Grenze las das Muster aus
           # "proofbundle 5.1.0b7n0de.com" die Zeichenfolge "5.1.0b7" — es hielt den ANFANG
           # UNSERES EIGENEN Markennamens fuer eine Beta-Nummer. Gemessen 04.09.2026 von einer
           # Gegenlese-Linse; im Bestand heute kein Vorkommen, aber ausgerechnet diese Marke
           # beginnt mit "b" plus Ziffer. Die Grenze verwirft solche Treffer ganz, statt einen
           # verstuemmelten zu liefern: eine halbe Version ist schlimmer als keine.
           r"(?![0-9A-Za-z])")

# Check 4 — prose that states the CURRENT version and must therefore track the source.
# Each entry: (path, anchor regex with one capture group, human description of the anchor).
# Only add a place here if it means "this is the current release". Never add a "since"/"as of"
# statement: those are history, and a gate that bumps history manufactures false claims.
#
# README.md IS DECLARED, by an owner decision on 2026-09-23. Check 6 found its four release claims
# and asked for exactly this choice: declare them, reword them, or name an exception. Declared, they
# are kept current by Check 4 at every bump instead of being reported as undeclared.
#
# EACH ANCHOR NAMES THIS PROJECT, not just a shape. Check 4 reads every match in the file and
# demands the source version of each, so an anchor as wide as the Check 6 shape would demand that
# `pip install <another package>==<its version>` be raised to this release. The shape asks "is this
# a release claim?"; the anchor asks "is this OUR release claim?".
#
# THE HEADLINE CARRIES THE VERSION TWICE, as link text and in the tag URL, and the anchor captures
# both. Bound to the URL alone, a headline raised halfway (new URL, old text) would read as current,
# and the front page would name one release while linking to another.
#
# THE PROPERTY IS "README PINS NO RELEASE OF THIS PROJECT BUT THE CURRENT ONE", in whatever form.
# Three review lenses on 2026-09-25 showed why it is stated that way and not as a list of
# instruction forms. The first found that an unbound install anchor turned a prose sentence
# recalling an older command red. Binding the anchors to the start of an instruction line then
# traded that false red for a silent miss: a stale `- pip install`, `pip3`, `sudo pip`,
# `pip install -U`, `pipx`, `poetry add`, `py -m pip` or table-cell instruction next to a raised
# canonical line matched no anchor, and Check 6 reads an older number as history. Each round closed
# the forms the last lens named, and the next lens named more. A list of forms does not close; a
# property does, and a silent miss costs more than a loud red.
#
# So every pinned reference to this project in README.md must name the current release: a
# `proofbundle==X.Y.Z` pin in whatever command it stands, a URL into this repository at tag
# `vX.Y.Z`, and a link to a release tag. A sentence that recalls an older release with a pin turns
# red at the next bump, and the remedy is to reword it, for example by linking the changelog,
# never to raise it. That keeps the rule above: history is not bumped, it is simply not written as a
# pin on the front page.
#
# CASE DOES NOT DECIDE, and neither does a trailing slash (Codex on PR 266, 2026-09-25). pip reads
# distribution names without regard to case and GitHub reads owner and repository the same way, so
# `pip install ProofBundle==X` pins this project as much as the lower-case form does; the anchors
# ignore case. A URL that ends at the tag, `…/tree/vX.Y.Z`, is pinned as much as one that goes on
# into a path; the version pattern's own boundary ends the match, not a slash.
#
# THE HOST AND THE PATH ARE READ, NOT LISTED (Codex on PR 266, round three, 2026-09-25, three
# measured findings). The URL anchor named the path shapes it knew, `blob`, `tree`, `raw` and the
# tag root, so `releases/download/vX/…` and `archive/refs/tags/vX.tar.gz` pinned an old release
# unseen; it matched from `github.com` on, so `notgithub.com/b7n0de/proofbundle/tree/vX` turned the
# gate red over a foreign domain; and the pin anchor allowed no space inside the extras, so
# `proofbundle[eval, docs]==X`, which pip accepts, was not a pin to it. Three more shapes would be
# the fourth round of the same list. So the three pieces below state the property instead, and
# Check 4 and Check 6 share them rather than each keeping a copy:
#
#   _REPO_HOST     the URL authority of the one host that serves this repository's release pages,
#                  github.com (optionally `www.`, optionally `:port`), not a host name anywhere in a
#                  string: at a token boundary (start, space, bracket, quote), optionally `scheme://`
#                  or a scheme-relative `//`, optionally a userinfo `name@` inside that authority.
#                  The content hosts raw.githubusercontent.com and codeload.github.com serve files
#                  and archives, never a release page; they are read by `_REPO_AT_TAG` below.
#   _REPO_AT_TAG   a reference to this repository AT A REF POSITION of its route: after `blob/`,
#                  `tree/`, `raw/`, `commit(s)/`, `releases/tag/`, `releases/download/`, `archive/`,
#                  `compare/`, codeload's `tar.gz/` and `zip/`, `refs/tags/`, directly after the
#                  repository on raw.githubusercontent.com, or a VCS reference `.git@`. The version is
#                  that whole ref segment, optionally followed by an archive suffix, so
#                  `blob/main/docs/v6.1.0-notes.md` is a file on `main`, not a pinned release.
#   _PROJECT_PIN   this project's name, optional extras with any content, and an operator that pins:
#                  `==`, `===`, or `~=`, which admits only the patch releases of the named one.
#
# ROUND FOUR (Codex, 2026-09-25, measured): the first host boundary only refused a name character
# before the host, so `https://example.com/github.com/b7n0de/proofbundle/tree/vX` matched inside
# the foreign site's path; and the path rule took the first segment beginning with `v` anywhere,
# so a file named after a release on `main` read as a pinned tag. Both now bind the position the
# URL grammar gives them, not a spelling found somewhere in the string.
#
# NOT COVERED, and said so: a range that excludes the current release without pinning one
# (`proofbundle<6.2`) is a constraint rather than a pin, and reading it would need a version
# comparator this gate does not carry. A `compare/A...B` URL is read at its first ref only.
#
# ROUND FIVE (Codex, 2026-09-25, measured): a scheme-relative URL `//github.com/...` has the same
# authority and was not seen, because the boundary wanted `://`; it now follows `//`. And the ref
# position was one optional route for every host, so `github.com/b7n0de/proofbundle/vX/docs` read
# as a pinned tag although GitHub selects no ref there. Each host now has the routes its own URL
# grammar gives: github.com a route (or a VCS `@`), raw.githubusercontent.com the ref directly after
# the repository (or under `refs/tags/`), codeload.github.com an archive route.
#
# ROUND SIX (Codex, 2026-09-25, measured): round five accepted ANY `//` and any `@` as the start of
# an authority, so `https://example.com/path//github.com/b7n0de/proofbundle/tree/vX` and a path
# segment `/@github.com/...` read as this repository although github.com stays inside the foreign
# site's path. A `//` or `@` is a delimiter shape, not an authority. The authority now starts where
# the URL grammar starts one: a token boundary, then an optional `scheme:`, then `//`, then an
# optional userinfo that contains neither `/` nor `@`. A URL inside another URL's query (`?u=//…`)
# does not start at a token boundary and is part of the foreign URL. The prefix is consumed, not
# looked behind, because a scheme has no fixed width; it captures nothing, so group 1 stays the
# version.
_AUTORITAET = (r"(?<![^\s(<\[\"'`])"
               r"(?:(?:[A-Za-z][A-Za-z0-9+.\-]*:)?//(?:[^/?#\s@]*@)?)?")
#: An explicit port is part of the authority too (Codex round seven, measured:
#: `https://github.com:443/b7n0de/proofbundle/tree/vX` pinned an old release unseen).
_PORT = r"(?::[0-9]{1,5})?"
#: ROUND EIGHT (Codex, 2026-09-25, measured): the release-link anchor reused a three-host authority,
#: so `raw.githubusercontent.com/b7n0de/proofbundle/releases/tag/vX` read as a release link, where on
#: the raw host `releases` stands at the REF position and `/tag/vX` is a file path. A release page
#: exists on one host only. And a userinfo may not run across `?` or `#`: those end the authority, so
#: `https://example.com?next=user@github.com/...` is query data of example.com, not a GitHub URL.
_REPO_HOST = (_AUTORITAET + r"(?:www\.)?github\.com" + _PORT + "/")
_REPO_AT_TAG = (_AUTORITAET + r"(?:"
                r"(?:www\.)?github\.com" + _PORT + r"/b7n0de/proofbundle(?:(?:\.git)?@|/(?:blob|tree|raw|commits?"
                r"|releases/tag|releases/download|compare|archive(?:/refs/tags)?)/)"
                r"|raw\.githubusercontent\.com" + _PORT + r"/b7n0de/proofbundle/(?:refs/tags/)?"
                r"|codeload\.github\.com" + _PORT + r"/b7n0de/proofbundle/(?:legacy\.)?(?:tar\.gz|zip)/(?:refs/tags/)?"
                r")v")
#: The ref segment ends where the version ends. EVERY pattern that reads a version at a ref position
#: of a URL ends with `_REF_ENDE` (Codex round nine: the two release-tag patterns did not, and
#: `…/releases/tag/vX-notes` read as release X). What ends it is decided by what could CONTINUE the
#: ref, not by what looks like punctuation (Codex round ten, measured: `git check-ref-format` accepts
#: `refs/tags/v6.1.0,notes`, and the comma counted as an end, so a different tag read as 6.1.0):
#:
#: 1. a character git forbids in a ref name (whitespace and control, `~ ^ : ? * [ \`), or one the URL
#:    uses as structure (`/`, `#`). It cannot continue the ref, so it always ends it.
#: 2. a character that closes the text around a URL: `)` of a Markdown link, `]` of a link label,
#:    `<` and `>` of an HTML tag or an autolink, the quote of an attribute, the backtick of a code
#:    span, `|` of a table cell. Git allows each of them in a ref name, so a tag that continues the
#:    version with one of them directly is read as that version. THIS IS THE LIMIT, and its direction
#:    is loud: a red finding, never a silent pass. The other reading would pass
#:    `<a href="…/vX">` and `[x](…/vX)` unseen, and those pin the release.
#: 3. prose punctuation git allows (`.`, `,`, `;`, `!`) ends the ref only as a TRAILING run, that is
#:    when a closer, whitespace or the end of the text follows. `vX,notes` continues the ref.
#:
#: WHERE THE TEXT IS AMBIGUOUS, THE READING IS THE LOUD ONE (Codex round eleven, measured:
#: `[notes](…/vX,)` selects the tag `vX,`, which git accepts). A run before a closer is prose in
#: `(see …/vX,)` and part of the link destination in `[notes](…/vX,)`; the two differ only in what
#: stands BEFORE the URL, and a reading of that context would need a second capture per pattern. So
#: both read as the version: a red finding over an unusual tag name, never a silent pass over a
#: sentence. Where the text is not ambiguous (`vX,notes`: no sentence continues a word that way),
#: the name continues. The full stop is not part of the question, a ref name cannot end with it.
#:
#: Also an archive suffix and the dots of a compare range.
_SCHLIESSER = r"[)\]<>'\"`|]"
_REF_ENDE = (r"(?=[/#\s\x00-\x1f\x7f~^:?*\[\\]|" + _SCHLIESSER
             + r"|\.(?:tar\.gz|zip)\b|\.{2,3}|[.,;!]+(?:\s|" + _SCHLIESSER + r"|$)|$)")
_PROJECT_PIN = r"(?<![\w.-])proofbundle(?:\s*\[[^\]\n]*\])?\s*(?:={2,3}|~=)\s*v?"
#: A pin ends where its version ends: `==6.1.0.0` and `==6.1.0-post1` are other spellings, and a
#: shape that stopped at `6.1.0` read them as that release (round twelve, measured by the new cases).
#: EVERY pattern that reads a version at a pin position ends with it (Codex round thirteen: the README
#: anchor did not, captured `6.1.0` out of `==6.1.0.0`, and Check 6 then blanked the declared text
#: before its uncomparable-pin shape could see it).
#: Round fourteen: a RUN of separators continues the spelling too (`6.1.0..foo`, `6.1.0--foo`,
#: `6.1.0.+local`); only a separator run followed by the end, whitespace or punctuation ends a pin.
_PIN_ENDE = r"(?![.!+_-]+[0-9A-Za-z])"

# THE LIMIT, stated because a lens executed it: the anchors trust that a matching line is a visible
# one. A correct copy of the headline hidden in an HTML comment, next to a visible headline reworded
# into another form, passes both checks. That is concealment rather than drift, and no anchor over
# the text can tell a rendered line from an unrendered one.
_TRACKED_PLACES = [
    ("RELEASE.md", re.compile(r"current:\s*v?" + _SEMVER), "the `(current: X.Y.Z)` note"),
    ("docs/readiness_pack/PROGRESS.md",
     re.compile(r"current release:\s*v?" + _SEMVER), "the `(current release: X.Y.Z)` note"),
    ("README.md",
     re.compile(r"(?m)^\*\*\[v?" + _SEMVER
                + r"\]\(https://github\.com/b7n0de/proofbundle/releases/tag/v?" + _SEMVER + r"\)",
                re.IGNORECASE),
     "the release headline `**[vX.Y.Z](…/releases/tag/vX.Y.Z)`, link text and tag URL"),
    ("README.md",
     re.compile(_PROJECT_PIN + _SEMVER + _PIN_ENDE, re.IGNORECASE),
     "every `proofbundle==X.Y.Z` pin, in whatever command it stands"),
    ("README.md",
     re.compile(_REPO_AT_TAG + _SEMVER + _REF_ENDE, re.IGNORECASE),
     "every URL into this repository pinned to a release tag `vX.Y.Z`"),
    ("README.md",
     re.compile(_REPO_HOST + r"b7n0de/proofbundle/releases/tag/v?" + _SEMVER + _REF_ENDE,
                re.IGNORECASE),
     "every link to a release tag of this project"),
]

# Check 7 — README links that name an artefact OF the release, in a part of the link the tag does not
# carry. Check 4 keeps every tag `vX.Y.Z` in README.md current; the same links name the audit directory
# and the residual-risk record by the release's short number (640 for 6.4.0), the pre-tag receipt by
# both, and the release scope by its file name. The dry run of 6.5.0 (finding K5) raised every tag and
# left `audit_artifacts/640/README.md`, `RESTRISIKO_640.md` and `docs/release_scope/6.4.0.md` behind
# them, and the gate stayed green: the front page would have sent a reader to the audit of the previous
# release under the tag of the new one.
#
# Each entry: (description, pattern, the role of each capture group in order). A role "kurz" is
# compared with the short number of the source version, "version" with the source version itself.
# THE EARLIER RISK RECORD IS NOT HERE: it names the previous release on purpose. A form that is absent
# is no finding, because the synthetic trees of this gate's tests carry none of them;
# tests/test_the_readme_links_name_the_artefacts_of_the_release.py holds the real README to carrying
# each form, so a reworded link is noticed rather than unwatched.
_VERSIONSGEBUNDENE_VERWEISE = [
    ("the audit link `[Audit status and limits](…/audit_artifacts/NNN/README.md)`",
     re.compile(r"\[Audit status and limits\]\([^)\s]*/audit_artifacts/([0-9]+)/README\.md\)",
                re.IGNORECASE),
     ("kurz",)),
    ("the risk record `[Known limitations for X.Y.Z](…/RESTRISIKO_NNN.md)` or `[Residual risks for …]`",
     re.compile(r"\[(?:Known limitations|Residual risks) for v?" + _SEMVER
                + r"\]\([^)\s]*/RESTRISIKO_([0-9]+)\.md\)", re.IGNORECASE),
     ("version", "kurz")),
    ("the pre-tag receipt `audit_artifacts/NNN/pre_tag_receipt_vX.Y.Z.json`",
     re.compile(r"audit_artifacts/([0-9]+)/pre_tag_receipt_v" + _SEMVER + r"\.json"),
     ("kurz", "version")),
    ("the release-scope link `[Release scope](…/docs/release_scope/X.Y.Z.md)` or `[Deferred work]`",
     re.compile(r"\[(?:Release scope|Deferred work)\]\([^)\s]*/docs/release_scope/" + _SEMVER + r"\.md",
                re.IGNORECASE),
     ("version",)),
]

# Check 6 — shapes that mean "this IS the current release". Deliberately narrow: "since X.Y.Z" and
# "as of X.Y.Z" record history and must never match, or the sweep would demand that facts be bumped.
_CURRENT_CLAIM = re.compile(
    r"(?:current|latest)(?:\s+(?:release|version))?\s*:?\s*v?" + _SEMVER, re.IGNORECASE)

# A CLAIM IS NOT A WORD. Measured 2026-09-23 against README.md at origin/main: it states the
# current release in SEVEN lines and FOUR shapes, and `_CURRENT_CLAIM` matched none of them,
# because not one carries the word "current" or "latest". Their forms, with the version written
# as a placeholder — see the paragraph below on why this comment may not spell it out:
#
#     **[vX.Y.Z](…/releases/tag/vX.Y.Z) · Beta · …**
#     python -m pip install proofbundle==X.Y.Z
#     https://raw.githubusercontent.com/b7n0de/proofbundle/vX.Y.Z/examples/example_bundle.json
#
# AND THIS COMMENT ALMOST BECAME THE DEFECT IT DESCRIBES. Written with the real version in the
# examples, the first run of the new rule reported TWO findings: README.md — the intended one —
# and this file, line 101. The sweep cannot tell a claim from a quotation of one, and the module
# head already says why that matters: an illustration that spells out this project's own release
# becomes a place that goes stale. The existing example above obeys that rule by using a foreign
# tool's version; this one obeys it with placeholders. No carve-out for this file: a checker that
# exempts itself stops checking the file most likely to quote claims.
#
# Check 6 exists precisely so that "the place nobody declared" cannot go stale unwatched — and it
# was watching for one sentence form while the most consequential statements in the project's
# front page used three others. Bump the version and leave this file alone, and the gate stays
# green while the README still tells a reader to install the old release.
#
# NAMED SHAPES, NOT ONE BIG PATTERN: the finding then says WHICH kind of claim it found, and the
# reader knows whether to bump it, declare it, or reword it. One fused regex would report a hit
# and leave that question open.
#
# THE PRICE IS MEASURED, because a sweep that floods gets switched off: over every tracked file
# outside the excluded prefixes, these three shapes hit FOUR times, all of them in README.md.
# That is the file the finding is about. Those four lines are declared places now (see
# _TRACKED_PLACES), so on the real tree this sweep reports none of them and Check 4 keeps them.
#
# WHAT IS DELIBERATELY NOT HERE: a bare mention like `docs/release_scope/6.1.0.md` names a
# document, and `since v6.1.0` records history. Neither says "this is the release you get", and a
# gate that demanded they be bumped would manufacture false claims — the rule the module head
# states and this addition keeps.
# THE SHAPE ALONE CLAIMS NOTHING — the number decides. Found 2026-09-23 by a cross-reading lens,
# with executed counter-examples:
#
#   "pip uninstall package==<older release>"              an instruction to REMOVE
#   "[<older release> release notes](…/releases/tag/…)"    a citation of HISTORY
#   ".../package/v<older release>/examples/…"              the same as a raw URL
#
# (Placeholders here too, for the same reason as above: with the numbers spelled out, the sweep
# reported these three comment lines. An example that spells out the shape IS the shape.)
#
# The first version reported all three. For the second and third, **both offered remedies would be
# wrong**: declaring one would make a correct historical statement get raised to the current
# release in future, turning a fact into a lie, exactly the damage the module head warns about.
# Rewording would rewrite correct history for no reason.
#
# THE DISTINCTION THAT CARRIES: a WORD such as "current" claims currency on its own, whatever
# number stands beside it, so a line "current release: <older release>" is a STALE currency claim
# and belongs in a report. A SHAPE claims it only when the number is the current one; if an older
# one stands there, it is history.
#
# (This example is a placeholder as well, because the rule caught it on its own first run: with a
# spelled-out number the sweep reported this very line. The word-based shape fires independently of
# the number, which is the point, so it cannot tell a quotation from a claim. Third case of the
# same class in one day.)
#
# Each shape therefore carries a `nur_aktuelle` field. Check 6 reports a shape line only when its
# number equals the source version — then it is an undeclared currency claim that goes stale at the
# next bump. What happens to a DECLARED place afterwards is Check 4's job: it keeps that one
# current. The division of labour was already there; my first version walked past it.
#
# `\binstall` with a word boundary, because `install\s+` otherwise matches the tail of
# `uninstall` — measured against "pip uninstall proofbundle==6.0.0", which was reported as a
# currency claim.
#
# EACH SHAPE NAMES THIS PROJECT, and the install word may stand anywhere before the pin (Codex on
# PR 266, 2026-09-25, both measured). A shape that named no project reported `pip install
# otherpackage==X` whenever X happened to equal this release, and a tag link or URL of another
# repository the same way. An install shape that wanted the pin as the next token after `install`
# missed `pip install --upgrade proofbundle==X`, `-U` and a second package before the pin.
#
# THE SAME THREE PIECES AS CHECK 4 (round three): the URL shapes wanted a host of their own and had
# none, so they reported any site with this repository's path in it, and they listed the path forms
# Check 4 listed. Both read `_REPO_HOST`, `_REPO_AT_TAG` and `_PROJECT_PIN` now.
#
# A PIN STANDS IN MORE PLACES THAN AN INSTALL COMMAND (Codex round twelve, measured): the shape
# wanted `install` before the pin, so `poetry add` and `uv add` with the pin were no claim, and
# neither was a requirement file holding only `proofbundle==X`. The command word is `install` or
# `add` now, and a requirement file (pip's `-r` format, see `_ANFORDERUNGSDATEI`) has a shape of
# its own: a line that IS the pin. A bare pin in prose stays what it was, a mention, because it
# does not tell a reader to install anything.
#
# And a pin whose version this gate cannot compare as text is a finding of its own. PEP 440 reads
# `==06.01.00` and `==6.1` as the current release; the gate runs on a bare interpreter without
# `packaging` (release-integrity.yml installs nothing), and a comparison it cannot make it reports,
# rather than letting a current pin pass as history. The fix it asks for is the three-number form.
#: Round fourteen: `add` is a package command only after a tool that has one, and no command reaches
#: across a shell control operator (`git add notes; echo proofbundle==X` is two commands, and
#: "please add the text proofbundle==X" is prose).
#: Round fifteen: a tool takes global options before its command (`uv --no-cache add`, `uv [OPTIONS]
#: <COMMAND>`), so `add` may stand anywhere after the tool within the same command.
#: Round sixteen (R4, after the budget): `add` must be the tool's SUBCOMMAND, so only options, each
#: with an optional value, may stand between the tool and it. `uv run echo add ...` selects `run`,
#: and `add` there is an argument of `echo`.
_WERKZEUG_OPTION = r"""\s+-[^\s;&|]+(?:\s+(?!-)(?:'[^'\n]*'|"[^"\n]*"|[^\s;&|'"]+))?"""
_PIN_BEFEHL = (r"(?:\binstall\b|\b(?:poetry|uv|pdm|rye|pipenv|hatch|conda)(?:" + _WERKZEUG_OPTION
               + r")*\s+add\b)[^\n;&|]*?")
_KANONISCHE_VERSION = (r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
                       r"(?:\.?(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?"
                       r"(?![0-9A-Za-z])" + _PIN_ENDE)   # one end rule for pins, not two copies
_UNVERGLEICHBAR = r"(?!" + _KANONISCHE_VERSION + r")([0-9][0-9A-Za-z.!+_-]*[0-9A-Za-z]|[0-9])"
_PIN_BESCHREIBUNG = ("a pin of this project to a version (an install or add command, a requirement "
                     "line) — a reader acts on it, so it goes stale the moment the version moves")
_UNVERGLEICHBAR_BESCHREIBUNG = (
    "a pin of this project in a version spelling the gate does not compare (leading zeros, fewer or "
    "more than three release numbers, another suffix form) — PEP 440 may read it as the current "
    "release, so it is reported instead of passed; write the three-number form")
_CLAIM_SHAPES = [
    ("project pin", re.compile(_PIN_BEFEHL + _PROJECT_PIN + _SEMVER + _PIN_ENDE, re.IGNORECASE), True,
     _PIN_BESCHREIBUNG),
    ("pin the gate cannot compare",
     re.compile(_PIN_BEFEHL + _PROJECT_PIN + _UNVERGLEICHBAR, re.IGNORECASE), False,
     _UNVERGLEICHBAR_BESCHREIBUNG),
    ("release tag link",
     re.compile(_REPO_HOST + r"b7n0de/proofbundle/releases/tag/v?" + _SEMVER + _REF_ENDE,
                re.IGNORECASE),
     True, "a link to a release tag, presented as the release this project is at"),
    ("version-pinned URL", re.compile(_REPO_AT_TAG + _SEMVER + _REF_ENDE, re.IGNORECASE), True,
     "a URL pinned to a version tag — it keeps serving the old content after a bump"),
    ("current/latest phrase", _CURRENT_CLAIM, False,
     "a sentence stating the current release in words — the wording claims currency whatever "
     "number follows, so a stale one is a finding too"),
]
#: A requirement file in pip's `-r` format: there a line that starts with the pin IS an instruction.
#: Round fourteen: pip reads `-r <file>` under any name, so the house reads what the ecosystem names
#: that way: a file whose name carries `requirements` or `constraints` (`dev-requirements.txt`), and
#: any `.txt`/`.in` below a `requirements/` or `constraints/` directory, at any depth.
_ANFORDERUNGSDATEI = re.compile(r"(?:^|/)(?:[^/]*(?:requirements|constraints)[^/]*|"
                                r"(?:requirements|constraints)/(?:[^/]+/)*[^/]+)\.(?:txt|in)$")
_ANFORDERUNGS_FORMEN = [
    ("project pin", re.compile(r"^\s*" + _PROJECT_PIN + _SEMVER + _PIN_ENDE, re.IGNORECASE), True,
     _PIN_BESCHREIBUNG),
    ("pin the gate cannot compare", re.compile(r"^\s*" + _PROJECT_PIN + _UNVERGLEICHBAR,
                                               re.IGNORECASE), False, _UNVERGLEICHBAR_BESCHREIBUNG),
]


def _formen_fuer(rel: str) -> list:
    """The claim shapes that apply to one tracked file: every file has `_CLAIM_SHAPES`, a
    requirement file also its own line form."""
    return (_ANFORDERUNGS_FORMEN + _CLAIM_SHAPES) if _ANFORDERUNGSDATEI.search(rel) else _CLAIM_SHAPES
# Not swept: test fixtures state wrong versions ON PURPOSE, and audit artifacts are frozen history.
# Signed receipts are frozen too: a version inside one cannot be kept current without breaking its
# signature, so a finding there would ask for a remedy that does not exist. They are also exactly
# what release-integrity.yml does not run for, and a gate that reads files its only runner skips
# gives a verdict that depends on what else happened to change in the same push.
_SWEEP_EXCLUDE_PREFIXES = ("tests/", "audit_artifacts/", "receipts/")

_PYPI_JSON = "https://pypi.org/pypi/proofbundle/json"
_PROJECT_PAGE = "https://b7n0de.com/proofbundle/"
# The page states the published version as `PyPI latest <code>X.Y.Z</code>` (and `PyPI-latest` in the
# German string table). Every occurrence must agree: one translated string left behind is exactly the
# drift this checks for.
_PAGE_VERSION = re.compile(r"PyPI[- ]latest\s*<code>\s*" + _SEMVER + r"\s*</code>", re.IGNORECASE)

NICHT_MESSBAR = "NICHT MESSBAR"


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8") if p.is_file() else ""


def _pyproject_version(repo: Path) -> str | None:
    m = re.search(r'(?m)^\s*version\s*=\s*["\']([0-9]+\.[0-9]+\.[0-9]+[^"\']*)["\']', _read(repo / "pyproject.toml"))
    return m.group(1) if m else None


def _init_version(repo: Path) -> str | None:
    m = re.search(r'(?m)^\s*__version__\s*=\s*["\']([0-9]+\.[0-9]+\.[0-9]+[^"\']*)["\']',
                  _read(repo / "src" / "proofbundle" / "__init__.py"))
    return m.group(1) if m else None


def _citation_version(repo: Path) -> str | None:
    """The TOP-LEVEL `version:` of CITATION.cff, bound to the structure and not to the order.

    The first version of this allowed leading whitespace and took the first match. CITATION.cff
    carries two version keys: the top-level one, which is the package version, and an INDENTED one
    inside the identifiers block, which names the revision an older DOI was deposited for.
    Measured 2026-09-20: line 18 `version: 6.1.0` and line 40 `    version: 6.0.0`. The reader
    returned the right one only because line 18 comes first, and no test constructed a file where
    it does not. Reorder the blocks, or add an older revision above, and a release gate would read
    a historical number as the version being shipped.

    A top-level key has no indentation, and that is the property rather than the position.
    """
    m = re.search(r'(?m)^version\s*:\s*["\']?([0-9]+\.[0-9]+\.[0-9]+[^"\'\s]*)',
                  _read(repo / "CITATION.cff"))
    return m.group(1) if m else None


def _source_version(repo: Path) -> tuple[str | None, str]:
    """The source version AND the file it was read from.

    Returned together on purpose: a version without its origin is the defect class this gate exists
    to catch. Callers must not re-derive the number separately — that is how two call sites end up
    reporting different values for "the version".
    """
    for datei, leser in (("pyproject.toml", _pyproject_version),
                         ("src/proofbundle/__init__.py", _init_version),
                         ("CITATION.cff", _citation_version)):
        v = leser(repo)
        if v:
            return v, datei
    return None, "no source file carried a version"


def _changelog_headings(repo: Path) -> list[str]:
    # Every `## [x.y.z]` or `## [Unreleased]` heading, in file order. An ATX heading needs a space or a tab after its
    # hashes; `\s` would also take U+2028 or a no-break space, white space in the Unicode database of the
    # interpreter, and `*` no space at all (fifth reading of 2026-11-01).
    return re.findall(r"(?m)^##[ \t]+\[([^\]]+)\]", _read(repo / "CHANGELOG.md"))


def check_changelog_opening(repo: Path, version: str) -> list[str]:
    """The `## [<version>]` section opens with text before its first subsection.

    RELEASE.md asks in its release gate that the CHANGELOG entry says explicitly whether semantics
    change. Check 2 held only that the heading exists. The dry run of 6.5.0 (finding K6) renamed
    `## [Unreleased]` to the release heading the way a release preparation does, the heading stood
    directly over `### Added`, and the gate stayed green.

    WHAT IS HELD, AND WHAT IS NOT. Whether the opening says the right thing about semantics is a
    reading, not a pattern. What the gate can hold is that the section of the version opens with
    text at all, as the 6.4.0 entry does. Only the section of the version being released is read:
    an older section is history, and an `[Unreleased]` block may open with a subsection because it
    is not an entry yet.
    """
    # CommonMark ends a line at LF, CR or CRLF only; str.splitlines also splits at U+2028, U+2029 and U+0085.
    zeilen = re.split(r"\r\n|\r|\n", _read(repo / "CHANGELOG.md"))
    kopf = re.compile(r"^##[ \t]+\[" + re.escape(version) + r"\]")   # the same heading as `_changelog_headings`
    verdeckt = _lines_in_code_or_comments(zeilen)
    starts = [i for i, zeile in enumerate(zeilen) if i not in verdeckt and kopf.match(zeile)]
    if not starts:
        return []                         # check 2 reports the missing section itself
    if len(starts) > 1:
        # Which of the sections is the entry cannot be read off; judging the first one passed over the other.
        return [f"CHANGELOG.md: the `## [{version}]` heading stands twice (lines "
                f"{', '.join(str(i + 1) for i in starts)}); keep one section for the version."]
    if _opens_with_a_paragraph(zeilen[starts[0] + 1:]):
        return []
    return [f"CHANGELOG.md: the `## [{version}]` section opens with no text before its first "
            f"subsection or the next heading. RELEASE.md asks the entry to say explicitly whether "
            f"semantics change; write that opening paragraph above the first `###`."]


# The date of a release heading, read as the plugin pin test reads it (`_DATED` there): ` - YYYY-MM-DD`, optionally a
# note in brackets as the older headings carry it (`## [5.1.0] - 2026-08-31 (the profile ... · MINOR)`), nothing else.
# Blanks and tabs only, for the reason `_changelog_headings` gives.
_DATIERT = re.compile(r"[ \t]+-[ \t]+([0-9]{4})-([0-9]{2})-([0-9]{2})(?:[ \t]+\(.*\))?[ \t]*")
# The tagger line of a tag object: identity, seconds since the epoch, the offset of the tagger's clock.
_TAGGER = re.compile(r"^tagger .*> ([0-9]+) ([+-][0-9]{4})$")


def _git_bytes(repo: Path, *args: str) -> tuple[int, bytes]:
    try:
        r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, timeout=15)
        return r.returncode, r.stdout
    except Exception:  # noqa: BLE001
        return 1, b""


def check_tag_date(repo: Path, version: str, tag: str | None = None) -> tuple[list[str], list[str], str | None]:
    """Check 8: the tag of the release falls on the date its CHANGELOG section names, in UTC (finding A8-1).

    Returns the problems, the notes and, when the dates agree, the line the summary names.

    WHY. CHANGELOG.md names a date in every release heading. Nothing compared it with the day the tag
    fell: on the tree of 6.5.0 (heading `2026-11-08`) a local annotated tag dated 2026-11-06 left this gate at
    exit 0, and release.yml read the section but not its date. Read on 2026-11-07 over the tags v5.0.0 to
    v6.4.0 of this repository, eight of the nine with a section fell in UTC on another day than its date, and
    v5.1.0.post1 has no section.

    WHICH DATE. The tagger date of the annotated tag, in UTC. It is part of the tag object, so every run over
    the same tag reads the same day, a rerun of the release workflow on a later day included, and a tag set
    shortly before midnight is not judged by when a runner picked it up. The clock of the run is named in a
    note when it differs, not judged. UTC, because the offset in the tag is the tagger's clock and the heading
    names no zone.

    WHICH SECTION. The `## [<version>]` heading in CHANGELOG.md of the commit the tag points to, read the way
    `check_changelog_opening` finds it. A later commit that moves the date does not repair a tag that fell on
    another day.

    TWO MODES. With `tag` (release.yml passes `$GITHUB_REF_NAME`) the check is mandatory: the tag must name
    the source version, exist and be annotated. Without it, the tag v<version> is read when the clone holds
    it; before the tag there is nothing to compare, and a lightweight tag is noted, not judged, since
    release.yml refuses one on its own and the post-tag drift cases of this gate set lightweight tags.
    """
    pflicht = tag is not None
    name = (tag[len("refs/tags/"):] if tag.startswith("refs/tags/") else tag) if tag is not None else f"v{version}"
    if pflicht and name != f"v{version}":
        return ([f"check 8: the release names tag {name}, but the source version is {version}; a tag of "
                 f"another version cannot be compared with the section `## [{version}]`."], [], None)
    ref = f"refs/tags/{name}"

    def offen(grund: str) -> tuple[list[str], list[str], str | None]:
        if pflicht:
            return [f"check 8: {grund}; the date of the release cannot be compared with CHANGELOG.md."], [], None
        return [], [f"check 8 (tag date) not judged: {grund}."], None

    rc, _ = _git(repo, "rev-parse", "-q", "--verify", ref)
    if rc != 0:
        if pflicht:
            return offen(f"no tag {name} in this clone")
        return [], [f"check 8 (tag date) not applicable: no tag {name} in this clone, nothing to compare "
                    f"before the tag."], None
    rc, typ = _git(repo, "cat-file", "-t", ref)
    if rc != 0 or typ != "tag":
        return offen(f"{name} is a {typ or 'unreadable object'}, not an annotated tag, and carries no tagger date")

    rc, roh = _git_bytes(repo, "cat-file", "tag", ref)
    kopf = roh.split(b"\n\n", 1)[0].decode("utf-8", "replace").split("\n")
    felder = {zeile.split(" ", 1)[0]: zeile for zeile in kopf if " " in zeile}
    ziel = felder.get("object", "").partition(" ")[2]
    if rc != 0 or felder.get("type") != "type commit" or not ziel:
        return [f"check 8: tag {name} does not point at a commit ({felder.get('type', 'no type line')}); "
                f"the tree whose CHANGELOG.md names its date cannot be read."], [], None
    m = _TAGGER.match(felder.get("tagger", ""))
    if not m:
        return [f"check 8: tag {name} carries no readable tagger line, so the day it fell cannot be read."], [], None
    gefallen = datetime.datetime.fromtimestamp(int(m.group(1)), tz=datetime.timezone.utc)

    rc, inhalt = _git_bytes(repo, "show", f"{ziel}:CHANGELOG.md")
    if rc != 0:
        return [f"check 8: the tree of tag {name} ({ziel[:12]}) carries no CHANGELOG.md."], [], None
    zeilen = re.split(r"\r\n|\r|\n", inhalt.decode("utf-8", "replace"))
    kopfzeile = re.compile(r"^##[ \t]+\[" + re.escape(version) + r"\](.*)$")
    verdeckt = _lines_in_code_or_comments(zeilen)
    treffer = [(i, mm) for i, zeile in enumerate(zeilen) if i not in verdeckt and (mm := kopfzeile.match(zeile))]
    wo = f"CHANGELOG.md of {name} ({ziel[:12]})"
    if not treffer:
        return [f"check 8: {wo} carries no `## [{version}]` section, so there is no date the tag could fall on; "
                f"a version still under `## [Unreleased]` is not released."], [], None
    if len(treffer) > 1:
        return [f"check 8: {wo} carries the `## [{version}]` heading {len(treffer)} times (lines "
                f"{', '.join(str(i + 1) for i, _ in treffer)}); which date holds cannot be read off."], [], None
    zeile_nr, mm = treffer[0]
    d = _DATIERT.fullmatch(mm.group(1))
    if not d:
        return [f"check 8: the heading `{zeilen[zeile_nr].strip()}` in {wo}, line {zeile_nr + 1}, names no date "
                f"in the form ` - YYYY-MM-DD`; the tag {name} has no date to fall on."], [], None
    try:
        datum = datetime.date(int(d.group(1)), int(d.group(2)), int(d.group(3)))
    except ValueError:
        return [f"check 8: the heading `{zeilen[zeile_nr].strip()}` in {wo}, line {zeile_nr + 1}, names no "
                f"calendar date."], [], None

    hinweise: list[str] = []
    if pflicht:
        heute = datetime.datetime.now(datetime.timezone.utc).date()
        if heute != datum:
            hinweise.append(f"check 8: the clock of this run reads {heute.isoformat()} UTC and the section names "
                            f"{datum.isoformat()}; only the tagger date of {name} is judged.")
    if gefallen.date() != datum:
        return [f"check 8: tag {name} fell on {gefallen.date().isoformat()} UTC (tagger date "
                f"{gefallen.isoformat().replace('+00:00', 'Z')}), but `## [{version}]` in {wo}, line "
                f"{zeile_nr + 1}, names {datum.isoformat()}. Set the tag on {datum.isoformat()} UTC, or move the "
                f"date of the section to the day of the tag in a commit before the tag."], hinweise, None
    return [], hinweise, f"tag {name} falls on {datum.isoformat()} UTC, the date of its section"


# CommonMark (0.31.2) and GitHub's table extension, read line by line for the start of a section. A PARAGRAPH IS
# RECOGNISED FOR WHAT IT IS, not as whatever no other pattern matched: the first form of this check passed a list, a
# block quote and an HTML block as an opening because none of its five patterns named them (readings of 2026-11-01).
# Since the third reading the opening is the narrow form `_OPENING` below, and no pattern of the other blocks is read.
_THEMATIC_BREAK = re.compile(r"^ {0,3}([-*_])(?:[ \t]*\1){2,}[ \t]*$")
_LINK_REFERENCE = re.compile(
    r"^ {0,3}\[(?=[^\]]*\S)(?:[^\[\]\\]|\\.){1,999}\]:[ \t]*(?:<[^<>\n]*>|[^\s<]\S*)"
    r"(?:[ \t]+(?:\"[^\"]*\"|'[^']*'|\([^()]*\)))?[ \t]*$")
_FENCE_OPEN = re.compile(r"^ {0,3}(?:(`{3,})[^`]*|(~{3,}).*)$")
_SETEXT_UNDERLINE = re.compile(r"^ {0,3}(?:=+|-+)[ \t]*$")
_TABLE_DELIMITER = re.compile(r"^ {0,3}\|?[ \t]*:?-+:?[ \t]*(?:\|[ \t]*:?-+:?[ \t]*)*\|?[ \t]*$")


def _fence_closes(zeile: str, zeichen: str, laenge: int) -> bool:
    """A closing fence: the opening's character, at least as many, and nothing but blanks after them."""
    return re.match(r"^ {0,3}" + re.escape(zeichen) + "{" + str(laenge) + r",}[ \t]*$", zeile) is not None


#: THE OPENING IS A NARROW FORM, AND EVERYTHING ELSE IS A FINDING (third reading of 2026-11-01, sol-pro, three P1, and
#: the owner's answer on its card). Three readings found the next edge of a hand-made CommonMark reader each time, in
#: both directions. A line opens the section only when it starts, after at most three spaces and no tab, with a letter
#: or a digit that begins no list item. Such a line can open no other block. Its price is named: an opening that starts
#: with markup, a bracket or a quotation mark is a finding although it renders as a paragraph.
_OPENING = re.compile(r"^ {0,3}(?![0-9]{1,9}[.)](?:[ \t]|$))[^\W_]")


def _indent(zeile: str) -> int:
    """The columns of the leading blanks, with a tab to the next multiple of four, as CommonMark counts them."""
    spalte = 0
    for c in zeile:
        if c == " ":
            spalte += 1
        elif c == "\t":
            spalte += 4 - spalte % 4
        else:
            break
    return spalte


def _lines_in_code_or_comments(zeilen: list[str]) -> set[int]:
    """The indices of the lines inside a fenced code block or an HTML comment, fence and comment lines included."""
    drin: set[int] = set()
    i, n = 0, len(zeilen)
    while i < n:
        zaun = _FENCE_OPEN.match(zeilen[i])
        if zaun:
            zeichen = (zaun.group(1) or zaun.group(2))[0]
            laenge = len(zaun.group(1) or zaun.group(2))
            j = i + 1
            while j < n and not _fence_closes(zeilen[j], zeichen, laenge):
                j += 1
            drin.update(range(i, min(j, n - 1) + 1))
            i = j + 1
            continue
        # At most three spaces, as for every block start: with four the line is code, and `<!--` opens no comment. Only
        # spaces count; a no-break space before it makes the line paragraph text (fourth reading of 2026-11-01, P1).
        if re.match(r" {0,3}<!--", zeilen[i]):
            j = i
            while j < n and "-->" not in zeilen[j]:
                j += 1
            drin.update(range(i, min(j, n - 1) + 1))
            i = j + 1
            continue
        i += 1
    return drin


def _opens_with_a_paragraph(zeilen: list[str]) -> bool:
    """Whether the first block of a section, up to its next heading, is a paragraph.

    Passed over: blank lines (spaces and tabs only, a no-break space is text), HTML comments that start after at most
    three spaces, fenced code with its content (closed by a fence of the same character, at least as long, followed
    only by blanks), indented code (four columns or more, a tab counted to the next multiple of four), and thematic
    breaks and valid link reference definitions where a blank line ends them. The next line that is none of these must
    have the narrow form `_OPENING`, no setext underline may stand in its paragraph up to the next blank line, and no
    table delimiter may follow it. Any other line is a finding, a paragraph that starts with markup included
    (`_OPENING` names that price), and so is a link reference right above the opening (fourth reading of 2026-11-01,
    two P1, and the owner's answer A: a break or a reference a line runs on into can be part of a setext heading)."""
    verdeckt = _lines_in_code_or_comments(zeilen)
    for i, zeile in enumerate(zeilen):
        if i in verdeckt or not zeile.strip(" \t"):
            continue
        frei = i + 1 >= len(zeilen) or not zeilen[i + 1].strip(" \t")
        if (_THEMATIC_BREAK.match(zeile) or _LINK_REFERENCE.match(zeile)) and frei:
            continue                      # passed over only where a blank line ends it: no line runs on into it
        if _indent(zeile) >= 4:
            continue                      # indented code: at the start of a section no paragraph runs on into it
        if not _OPENING.match(zeile):
            return False
        folgt = zeilen[i + 1] if i + 1 < len(zeilen) else ""
        j = i + 1
        while j < len(zeilen) and zeilen[j].strip(" \t"):
            if _SETEXT_UNDERLINE.match(zeilen[j]):
                return False              # a setext underline anywhere before the next blank line makes a heading
            j += 1
        if "|" in zeile and "|" in folgt and _TABLE_DELIMITER.match(folgt):
            return False                  # a table header with its delimiter row
        return True
    return False


def _git(repo: Path, *args: str) -> tuple[int, str]:
    try:
        r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=15)
        return r.returncode, r.stdout.strip()
    except Exception:  # noqa: BLE001
        return 1, ""


_RELEASE_TAG_GLOB = "v[0-9]*"
_RELEASE_TAG_RE = re.compile(r"^v?[0-9]+\.[0-9]+\.[0-9]+")


def _last_release_tag(repo: Path) -> tuple[str | None, str]:
    """The most recent RELEASE tag reachable from HEAD, plus a reason when there is none.

    WHY THIS IS NOT `git describe --tags`: measured in this repo on 2026-08-07, that returned
    `corpus-review-2026-07-25-iter10` — a review tag. `_semver_tuple` reads it as (0, 0, 0), so any
    real version compares as "bumped past it", and check 3 passed while a non-trivial commit sat
    undelivered with no `## [Unreleased]` section. The check did not fail; it stopped applying, and
    silence looked exactly like agreement. A gate anchored on "the latest tag" is anchored on
    whatever anyone tagged last.

    Three states, not two: a release tag, no tags at all, or tags that exist but none of them is a
    release. The third is reported in its own words instead of being folded into the second.
    """
    rc, raw = _git(repo, "describe", "--tags", "--abbrev=0", "--match", _RELEASE_TAG_GLOB)
    if rc == 0 and raw and _RELEASE_TAG_RE.match(raw):
        return raw, ""
    rc_any, any_tag = _git(repo, "describe", "--tags", "--abbrev=0")
    if rc_any != 0 or not any_tag:
        return None, "no git tags available"
    return None, (f"tags exist but none is a release tag reachable from HEAD "
                  f"(latest reachable tag: {any_tag})")


def _semver_tuple(v: str) -> tuple:
    """Vergleichsschluessel nach PEP 440. Zwei Gegenlese-Linsen haben die erste Fassung widerlegt.

    FUND 1, die Vorabphasen. Sie bekamen ALLE denselben Rang und wurden nur nach ihrer Nummer
    geordnet. Gemessen: `_semver_tuple("1.0.0b1") == _semver_tuple("1.0.0rc1")` — identisch, also
    nicht unterscheidbar — und `_semver_tuple("2.0.0a3") > _semver_tuple("2.0.0b1")`, was falsch
    ist: JEDE Alpha liegt vor JEDER Beta. Nicht hypothetisch, RELEASE.md dokumentiert echte
    2.0.0b1/b2/b3-Tags dieses Projekts.

    FUND 2, zusammengesetzte Suffixe. `5.1.0.post1.dev2` ergab dasselbe wie `5.1.0.post1`, das
    zweite Suffix fiel weg — die `elif`-Kette nahm das erste und verwarf den Rest.

    DIE ORDNUNG, die PEP 440 verlangt, und sie ist nicht symmetrisch:
        X.Y.Z.devN  <  X.Y.ZaN.devM  <  X.Y.ZaN  <  X.Y.ZbN  <  X.Y.ZrcN
                    <  X.Y.Z  <  X.Y.Z.postN
    Zwei Asymmetrien tragen das: FEHLT die Vorabversion, sortiert das NACH allen Vorabversionen
    (die Freigabe kommt zuletzt) — ausser wenn nur eine Entwicklungsfassung da ist, dann DAVOR.
    Und ein fehlendes `dev` sortiert NACH einem vorhandenen. Wer beide Faelle mit derselben Null
    belegt, dreht die Ordnung an genau diesen Stellen um.
    """
    _VOR, _NACH = -(10 ** 9), 10 ** 9
    core = v.split("-")[0].split("+")[0]
    m = re.match(r"^([0-9]+)\.([0-9]+)\.([0-9]+)"
                 r"(?:\.?(a|b|rc)([0-9]+))?"
                 r"(?:\.post([0-9]+))?"
                 r"(?:\.dev([0-9]+))?$", core)
    if not m:
        # UNVERAENDERT fuer alles, was keine Version ist (Review-Tags etwa). Die Zahl der Glieder
        # muss trotzdem stimmen, sonst sind Treffer und Fallback nicht vergleichbar.
        parts = core.split(".")
        haupt = tuple(int(x) if x.isdigit() else 0 for x in (parts + ["0", "0", "0"])[:3])
        return haupt + (_NACH, 0, _VOR, _NACH)
    haupt = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    vorab, post, dev = m.group(4), m.group(6), m.group(7)
    if vorab is not None:
        vorab_key = ({"a": 0, "b": 1, "rc": 2}[vorab], int(m.group(5)))
    elif post is None and dev is not None:
        vorab_key = (_VOR, 0)          # eine reine Entwicklungsfassung liegt VOR jeder Vorabversion
    else:
        vorab_key = (_NACH, 0)         # keine Vorabversion heisst: die Freigabe selbst, sie kommt zuletzt
    post_key = _VOR if post is None else int(post)
    dev_key = _NACH if dev is None else int(dev)
    return haupt + vorab_key + (post_key, dev_key)


def check(repo: Path, nicht_gemessen: list[tuple[int, str]] | None = None, tag: str | None = None,
          gemessen: list[str] | None = None) -> list[str]:
    """The problems of checks 1 to 4 and 6 to 8. `nicht_gemessen`, when given, receives (check, reason)
    for each check that could not look, so the summary line names it instead of claiming it. `tag` is
    the release tag of `--tag`, and `gemessen` receives the line check 8 names when the dates agree."""
    problems: list[str] = []
    pv, iv, cv = _pyproject_version(repo), _init_version(repo), _citation_version(repo)

    # 1. Single-sourcing
    if not pv:
        problems.append("pyproject.toml [project].version not found")
    versions = {"pyproject": pv, "__init__": iv, "CITATION.cff": cv}
    distinct = {v for v in versions.values() if v}
    if len(distinct) > 1:
        problems.append(f"version disagreement across sources: {versions}")

    version, herkunft = _source_version(repo)
    headings = _changelog_headings(repo)

    # 2. CHANGELOG documents the current version
    if version and version not in headings:
        problems.append(f"CHANGELOG.md has no `## [{version}]` section for the current version "
                        f"(headings seen: {headings[:5]})")
    elif version:
        problems.extend(check_changelog_opening(repo, version))

    # 3. Post-tag drift (M2 catcher), git-gated
    last_tag_raw, tag_note = _last_release_tag(repo)
    if not last_tag_raw:
        print(f"check_version_and_changelog: NOTE post-tag-drift check skipped ({tag_note})")
        if nicht_gemessen is not None:
            nicht_gemessen.append((3, f"post-tag drift ({tag_note})"))
    else:
        last_tag = last_tag_raw.lstrip("v")
        rc2, log = _git(repo, "log", "--format=%s", f"{last_tag_raw}..HEAD")
        nontrivial = [s for s in log.splitlines() if s.strip() and not _TRIVIAL_PREFIX.match(s.strip())]
        version_bumped = bool(version) and _semver_tuple(version) > _semver_tuple(last_tag)
        has_unreleased = any(h.strip().lower() == "unreleased" for h in headings)
        if nontrivial and not version_bumped and not has_unreleased:
            problems.append(
                f"{len(nontrivial)} non-trivial commit(s) since tag {last_tag_raw} but the version was not bumped "
                f"and CHANGELOG.md has no `## [Unreleased]` section — undelivered work with no changelog trace "
                f"(e.g. {nontrivial[:3]})")

    # 4. Tracked prose places state the current version
    # 6. Places that state a current version without being declared
    # 7. README links name the artefacts of the current version
    if version:
        problems.extend(check_tracked_places(repo, version, herkunft))
        problems.extend(check_undeclared_places(repo, nicht_gemessen=nicht_gemessen))
        problems.extend(check_version_bound_links(repo, version, herkunft))

    # 8. The tag falls on the date of its section
    if version:
        tag_probleme, tag_hinweise, tag_urteil = check_tag_date(repo, version, tag)
        problems.extend(tag_probleme)
        for hinweis in tag_hinweise:
            print(f"check_version_and_changelog: NOTE {hinweis}")
        if tag_urteil and gemessen is not None:
            gemessen.append(tag_urteil)
    elif tag is not None:
        problems.append(f"check 8: --tag {tag} was given, but no source version was found to compare it with.")
    return problems


def check_version_bound_links(repo: Path, version: str, herkunft: str = "the source file") -> list[str]:
    """Every README link of `_VERSIONSGEBUNDENE_VERWEISE` names the artefact of `version`.

    The short number is read from the three release numbers of the version (`6.4.0` gives `640`), the
    form the audit directories and the residual-risk records of this repository carry."""
    text = _read(repo / "README.md")
    kern = re.match(r"([0-9]+)\.([0-9]+)\.([0-9]+)", version)
    if not text or not kern:
        return []
    soll = {"kurz": "".join(kern.groups()), "version": version}
    problems: list[str] = []
    for beschreibung, muster, rollen in _VERSIONSGEBUNDENE_VERWEISE:
        for treffer in muster.finditer(text):
            for rolle, wert in zip(rollen, treffer.groups()):
                if wert != soll[rolle]:
                    nr = text.count("\n", 0, treffer.start()) + 1
                    problems.append(
                        f"README.md:{nr}: {beschreibung} names {wert!r}, but the source version is "
                        f"{version}, read from {herkunft}, so it names {soll[rolle]!r}. The tag of the "
                        f"link moves with the release; this part of it has to move with it.")
    return problems


def _tracked_files(repo: Path) -> list[str] | None:
    """Tracked files only. An untracked scratch file is not a claim this repo makes — reading one as
    a repo statement is the same defect this gate reports about numbers.

    READ WITH -z (2026-09-26, measured in a throwaway repository). Without it git quotes a path
    that holds a byte outside ASCII (`"docs/pr\\303\\274fung.md"`), that name opens no file, and
    the file was skipped as unreadable: a current-release claim in `docs/plain.md` was reported,
    the same claim in `docs/prüfung.md` was not. With -z git writes every path as it is.

    AND AS BYTES, decoded the way Python decodes a file name. Through `_git`, which decodes as text,
    a name that is not UTF-8 raised in the decoder, `_git` turned that into an empty answer, and the
    sweep read no file at all; the quoted form had kept that from happening, because it is ASCII.

    NONE WHEN GIT DOES NOT LIST, NOT AN EMPTY LIST (counter-reading of pull request 375, F9, P2).
    An empty answer read as "no tracked file", Check 6 swept nothing, and the run printed OK with
    "no undeclared place claiming a current version" over a tree it never read. None is the
    NICHT MESSBAR signal, as in the sibling `audit_output_aufloesbar._tracked_files`."""
    try:
        r = subprocess.run(["git", "-C", str(repo), "ls-files", "-z"], capture_output=True, timeout=15)
    except Exception:  # noqa: BLE001
        return None
    if r.returncode != 0:
        return None
    return [os.fsdecode(pfad) for pfad in r.stdout.split(b"\0") if pfad]


#: Line-continuation markers of the shells an install instruction is written for: POSIX shells
#: (`\`) and cmd.exe (`^`). A backtick at the end of a line is PowerShell's marker too, but in
#: Markdown it closes inline code, and joining every such line would join prose; it is not read.
_FORTSETZUNG = ("\\", "^")


def _ohne_quotierte_trenner(zeile: str) -> str:
    """The line with every `;`, `&` and `|` the shell does not read as an operator replaced by `_`:
    inside single or double quotes, or escaped with a backslash. Same length, so every position of a
    match still points into the original line (round sixteen, R4: `uv --directory 'foo&bar' add ...`
    was cut at the quoted ampersand, and the pin behind it was never read)."""
    aus: list[str] = []
    quote = None
    i = 0
    while i < len(zeile):
        c = zeile[i]
        if c == "\\" and quote != "'" and i + 1 < len(zeile):
            n = zeile[i + 1]
            aus.append(c)
            aus.append("_" if n in ";&|" else n)
            i += 2
            continue
        if quote is None:
            if c in ("'", '"'):
                quote = c
            aus.append(c)
        elif c == quote:
            quote = None
            aus.append(c)
        else:
            aus.append("_" if c in ";&|" else c)
        i += 1
    return "".join(aus)


def _logische_zeilen(text: str):
    """Physical lines joined into the instructions they form, each with its first line number.

    Codex on PR 266, round four, measured: `python -m pip install \\` on one line and
    `proofbundle==X` on the next is one instruction, and the sweep read it line by line, so
    the install shape never saw the pin. A continued line is joined to the next with a space.
    (The example carries X, not the release: with the release spelled out, the pin shape of
    round twelve reported this very docstring.)
    """
    puffer: list[str] = []
    start = 0
    for nr, zeile in enumerate(text.splitlines(), 1):
        if not puffer:
            start = nr
        if _setzt_fort(zeile):
            puffer.append(zeile.rstrip("\r")[:-1])
            continue
        puffer.append(zeile)
        yield start, " ".join(puffer)
        puffer = []
    if puffer:
        yield start, " ".join(puffer)


def _setzt_fort(zeile: str) -> bool:
    """Does this physical line continue the instruction onto the next, as the shell reads it?

    Round five (Codex, measured): the first version joined on any trailing marker. A shell does not:
    two backslashes are one literal backslash, a backslash followed by a space escapes the space and
    not the newline, and a backslash inside a `#` comment is part of the comment. cmd.exe reads `^^`
    as a literal caret the same way. So the marker must be the very last character, in an odd run,
    and a backslash must not stand in a comment.
    """
    z = zeile.rstrip("\r")
    for zeichen in _FORTSETZUNG:
        lauf = len(z) - len(z.rstrip(zeichen))
        if lauf % 2 == 1:
            return not (zeichen == "\\" and _kommentar_beginnt(z))
    return False


#: Characters after which a POSIX shell starts a new word even without a space: the control and
#: redirection operators. A `#` right after one of them begins a comment (`cmd;# note`).
_WORTGRENZE = frozenset(";&|()<>")


def _kommentar_beginnt(z: str) -> bool:
    """Does a comment begin on this line, as a POSIX shell reads it?

    Round six (Codex, 2026-09-25, measured): the first reading took every `#` after a space for a
    comment, so `echo " # "; python -m pip install \\` did not continue, although the `#` stands in
    quotes and the shell joins the next line; and it took a `#` after an operator for part of a
    word, so `cmd;# note \\` joined a line the shell never reads. The comment marker is a lexical
    fact, not a spelling: a `#` begins a comment only outside quotes, unescaped, at the start of a
    word, and a word starts at the beginning of the line, after unquoted whitespace, or after an
    operator. This reads quotes and backslash escapes as the shell does; it does not expand
    anything.

    NOT MODELLED, and the direction of the error is chosen (Codex round seven): a command
    substitution, `$(...)` or backticks, is lexed recursively by the shell, so a `#` inside
    `"$(cmd # note \\"` starts a comment there. This reader keeps the outer quote state and reads that
    `#` as text, so it may JOIN a line the shell keeps apart. That errs loud, never silent: a joined
    line can at most produce a finding to look at, and a real pin on the next line stays in the joined
    text. The opposite error, a comment read where the shell reads text, would hide a pin, and the
    module head already says which of the two costs more.
    """
    einfach = doppelt = False
    wortanfang = True
    i = 0
    while i < len(z):
        c = z[i]
        if einfach:
            if c == "'":
                einfach = False
        elif doppelt:
            if c == "\\":
                i += 1                    # the escaped character cannot close the quote
            elif c == '"':
                doppelt = False
        elif c == "\\":
            i += 2                        # an escaped character is part of a word, never a marker
            wortanfang = False
            continue
        elif c == "'":
            einfach = True
        elif c == '"':
            doppelt = True
        elif c == "#" and wortanfang:
            return True
        wortanfang = not (einfach or doppelt) and (c.isspace() or c in _WORTGRENZE)
        i += 1
    return False


#: THE NOTES OF THE SOURCE VERSION ARE A DECLARED PLACE FOR THE PROJECT PIN, while they exist. From
#: 6.2.1 the release page opens with the install line of its own version, so Check 6 read the rendered
#: notes as a place nobody declared. The file is named after its version and rendered from a source
#: the renderer binds to that version (`render_release.lade`), so the place moves with the version by
#: construction. It is declared here and not in `_TRACKED_PLACES`, whose entries are fixed file names
#: and fail when the file is missing: the notes arrive one commit after the bump. Only the notes of the
#: SOURCE version are declared; the notes of another version stay swept like any other file.
#: THE PAGE OF THE SOURCE VERSION IN THE HOUSE FORM IS ONE AS WELL (2026-12-12). It carries the install line of its version
#: and, as the house form asks, links and the image of the repository at the tag of its version
#: (`release_notes/RELEASE_NOTES_v<version>_house_form.md`, checked by `release_text_hygiene.py --house-form`). Declared
#: are exactly those two shapes in exactly that file of the source version; after a bump its numbers are older and read as
#: history, as for the notes above.
def _versionsgebundene_stellen(repo: Path, version: str | None) -> list:
    if not version:
        return []
    stellen = []
    rel = f"release_notes/RELEASE_NOTES_v{version}.md"
    if (repo / rel).is_file():
        stellen.append((rel, re.compile(_PROJECT_PIN + _SEMVER + _PIN_ENDE, re.IGNORECASE),
                        "every `proofbundle==X.Y.Z` pin in the release notes of the source version"))
    haus = f"release_notes/RELEASE_NOTES_v{version}_house_form.md"
    if (repo / haus).is_file():
        stellen += [(haus, re.compile(_PROJECT_PIN + _SEMVER + _PIN_ENDE, re.IGNORECASE),
                     "every `proofbundle==X.Y.Z` pin in the house-form page of the source version"),
                    (haus, re.compile(_REPO_AT_TAG + _SEMVER + _REF_ENDE, re.IGNORECASE),
                     "every URL at the tag of the source version in the house-form page of the source version")]
    return stellen


def check_undeclared_places(repo: Path, version: str | None = None,
                            nicht_gemessen: list[tuple[int, str]] | None = None) -> list[str]:
    """Find "this is the current release" claims outside _TRACKED_PLACES.

    Check 4 watches the places somebody declared. This one watches for places nobody did: a sentence
    that starts stating the current release is, from that moment, a place that can go stale, and
    nothing was looking at it. The finding asks for a decision (declare it, or reword it), because a
    sweep cannot know whether a claim is meant to be current.

    `version` is the source version; without it, it is read here. It decides the shape-based
    patterns (see `_CLAIM_SHAPES`): a shape carrying an OLDER number cites history and is not a
    finding.
    """
    if version is None:
        version, _ = _source_version(repo)
    # A DECLARATION COVERS ONE PATTERN, NOT A WHOLE FILE.
    #
    # FOUND 2026-09-23 by a cross-reading lens, by execution rather than by guess: this used to read
    # `declared = {rel for rel, _, _ in _TRACKED_PLACES}` with `if rel in declared: continue` below
    # it. Declaring a file for ONE pattern took it out of this sweep ENTIRELY.
    #
    # The lens measured that on the nearest case: declare README.md for the tag link — exactly the
    # remedy my own owner card offers as option A — and `check_undeclared_places` afterwards returns
    # NOTHING, although three further places of the same class stand unchanged in the same file.
    # Check 4 then checks only the one declared pattern; the three siblings are unobserved from that
    # moment on.
    #
    # That is WORSE than the starting state: undetected before, permanently silenced by a
    # declaration afterwards — and the sweep reported quiet.
    #
    # From now on a declaration covers the TEXT its anchor matches and nothing else. The first
    # version of this fix covered the whole LINE, and Codex measured on PR 266 what that hides: a
    # README line `current release: <older> — pip install proofbundle==<current>` reported nothing,
    # because the valid declared pin skipped the line before the stale word claim was read. The
    # matched text is blanked, and the rest of the line is swept like any other.
    declared_patterns: dict[str, list] = {}
    for rel_d, pattern_d, _ in _TRACKED_PLACES + _versionsgebundene_stellen(repo, version):
        declared_patterns.setdefault(rel_d, []).append(pattern_d)
    problems: list[str] = []
    dateien = _tracked_files(repo)
    if dateien is None:
        # A TREE WITHOUT GIT IS NOT MEASURABLE, A CHECKOUT GIT CANNOT LIST IS A FAILURE (counter-
        # reading of pull request 375, F9). An unpacked tree has no tracked files to ask about, and
        # this gate says so as it does for Check 3. A checkout that carries `.git` and still gets no
        # list (a refused ownership, a broken index) is a measurement that failed, and it fails.
        if (repo / ".git").exists():
            return [f"{repo}: check 6 is {NICHT_MESSBAR}: `git ls-files` did not list the tracked "
                    f"files of this checkout, so no file was swept for an undeclared current-version "
                    f"claim"]
        print("check_version_and_changelog: NOTE undeclared-places check skipped (no git repository)")
        if nicht_gemessen is not None:
            nicht_gemessen.append((6, "undeclared places (no git repository)"))
        return problems
    for rel in dateien:
        if rel.startswith(_SWEEP_EXCLUDE_PREFIXES):
            continue
        angemeldet = declared_patterns.get(rel, [])
        p = repo / rel
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue                      # binary or unreadable: no claim to read, not a failure
        gefunden = False
        for nr, zeile in _logische_zeilen(text):
            # The TEXT a declared anchor matches is covered: Check 4 keeps that one current. It is
            # blanked with spaces of the same length, and the rest of the line is swept.
            for anker in angemeldet:
                zeile = anker.sub(lambda m: " " * len(m.group(0)), zeile)
            maskiert = _ohne_quotierte_trenner(zeile)
            for form, muster, nur_aktuelle, beschreibung in _formen_fuer(rel):
                # EVERY match of the line, not the first: an older pin before a current one on the
                # same line is history, and the current one behind it is still a claim.
                treffer = next((m for m in muster.finditer(maskiert)
                                if not (nur_aktuelle and version and m.group(1) != version)), None)
                if not treffer:
                    continue
                problems.append(
                    f"{rel}:{nr}: states a current version ({treffer.group(1)}) as a {form} — "
                    f"{beschreibung} — in \"{zeile[treffer.start():treffer.end()].strip()}\", but is not a declared "
                    f"place. Either add it to _TRACKED_PLACES so it is kept current, or reword it "
                    f"so it does not claim to be.")
                gefunden = True
                break
            if gefunden:
                break                     # one finding per file is enough to force the decision
    return problems


def check_tracked_places(repo: Path, version: str, herkunft: str = "the source file") -> list[str]:
    """Every declared "this is the current release" statement must name `version`.

    A missing file or a vanished anchor phrase is a failure, not a pass: if the sentence was
    reworded, nobody is checking that place any more and the gate would go quietly blind.
    """
    problems: list[str] = []
    for rel, pattern, beschreibung in _TRACKED_PLACES + _versionsgebundene_stellen(repo, version):
        path = repo / rel
        if not path.is_file():
            problems.append(f"{rel}: tracked version place is missing (expected {beschreibung})")
            continue
        # An anchor with two captures (the README headline) yields pairs; every captured number is
        # a statement of the version, so each one is compared, not only the first.
        found = [v for hit in pattern.findall(_read(path))
                 for v in (hit if isinstance(hit, tuple) else (hit,))]
        if not found:
            problems.append(
                f"{rel}: {beschreibung} was not found — the anchor moved or was reworded, so this "
                f"place is no longer being checked. Fix the file or update _TRACKED_PLACES.")
            continue
        wrong = sorted({v for v in found if v != version})
        if wrong:
            problems.append(f"{rel}: {beschreibung} states {wrong} but the source version is "
                            f"{version}, read from {herkunft}")
    return problems


def _fetch(url: str, timeout: float) -> str | None:
    """Fetch a URL as text. None on ANY failure — unreachable is a state, not an exception."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "proofbundle-version-gate"})
        with urllib.request.urlopen(req, timeout=timeout) as r:   # noqa: S310 (fixed https URLs)
            return r.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return None


def check_external(version: str, timeout: float = 15.0,
                   herkunft: str = "the source file") -> list[tuple[str, str, str]]:
    """Compare the source version against PyPI and the project page.

    Returns (surface, state, detail) with state in {"OK", "ABWEICHUNG", NICHT_MESSBAR}.
    Never raises: a network that is down must not decide a release question by accident.
    """
    ergebnisse: list[tuple[str, str, str]] = []

    roh = _fetch(_PYPI_JSON, timeout)
    if roh is None:
        ergebnisse.append(("PyPI", NICHT_MESSBAR, f"{_PYPI_JSON} not reachable"))
    else:
        try:
            veroeffentlicht = json.loads(roh)["info"]["version"]
        except (ValueError, KeyError, TypeError):
            ergebnisse.append(("PyPI", NICHT_MESSBAR, "response was not the expected JSON shape"))
        else:
            ergebnisse.append(("PyPI", "OK" if veroeffentlicht == version else "ABWEICHUNG",
                               f"PyPI states {veroeffentlicht} (published sdist/wheel version), "
                               f"source states {version}, read from {herkunft}"))

    seite = _fetch(_PROJECT_PAGE, timeout)
    if seite is None:
        ergebnisse.append(("project page", NICHT_MESSBAR, f"{_PROJECT_PAGE} not reachable"))
    else:
        genannt = sorted(set(_PAGE_VERSION.findall(seite)))
        if not genannt:
            # Also NICHT MESSBAR, not a pass: an empty body (a redirect that was not followed, or a
            # reworded page) must never read as agreement.
            ergebnisse.append(("project page", NICHT_MESSBAR,
                               "no `PyPI latest <code>X.Y.Z</code>` statement found on the page"))
        elif genannt == [version]:
            ergebnisse.append(("project page", "OK",
                               f"page states {version} as `PyPI latest`, matching {version} "
                               f"read from {herkunft}"))
        else:
            ergebnisse.append(("project page", "ABWEICHUNG",
                               f"page states {genannt} as `PyPI latest`, source states {version}, "
                               f"read from {herkunft}"))
    return ergebnisse


def main() -> int:
    # A path is read as git names it (-z, os.fsdecode), so a name that is not UTF-8 carries
    # surrogates, and a strict stdout raised on one with exit 1, the exit code of a finding
    # (measured 2026-09-26 on all four path readers). Backslash escapes instead: in JSON they are
    # the escape of the same code point, so the name reads back as it was.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    ap = argparse.ArgumentParser(description="proofbundle release-integrity gate")
    ap.add_argument("--repo", default=".", help="repo root (default: cwd)")
    ap.add_argument("--external", action="store_true",
                    help="also compare against PyPI and the project page (needs the network)")
    ap.add_argument("--require-external", action="store_true",
                    help="with --external: treat NICHT MESSBAR as a failure (for the release checklist)")
    ap.add_argument("--timeout", type=float, default=15.0, help="per-request timeout for --external")
    ap.add_argument("--tag", default=None,
                    help="the release tag (release.yml passes $GITHUB_REF_NAME): it must exist, be annotated, "
                         "name the source version and fall in UTC on the date of its CHANGELOG section")
    a = ap.parse_args()
    repo = Path(a.repo).resolve()
    intern_offen: list[tuple[int, str]] = []
    tag_gemessen: list[str] = []
    problems = check(repo, intern_offen, a.tag, tag_gemessen)

    version, herkunft = _source_version(repo)

    aussen: list[tuple[str, str, str]] = []
    if a.external or a.require_external:
        if not version:
            problems.append("cannot check external surfaces: no source version found")
        else:
            aussen = check_external(version, a.timeout, herkunft)
            print("external surfaces:")
            for name, state, detail in aussen:
                print(f"  - {name}: {state} ({detail})")
            for name, state, detail in aussen:
                if state == "ABWEICHUNG":
                    problems.append(f"{name} disagrees with the source version: {detail}")
                elif state == NICHT_MESSBAR and a.require_external:
                    problems.append(f"{name} is {NICHT_MESSBAR} and --require-external was given: {detail}")

    if problems:
        print("check_version_and_changelog: FAIL")
        for p in problems:
            print(f"  - {p}")
        return 1

    # The number names its object and its source, here too: an OK line that does not say WHICH
    # version was verified leaves the reader to assume one.
    quelle = f"source version {version}, read from {herkunft}"
    # ONLY WHAT WAS LOOKED AT (counter-reading of pull request 375, F9): the line named Checks 3 and
    # 6 as passed when they had been skipped, and a reader of the summary takes it as the verdict.
    offen_nr = {nr for nr, _ in intern_offen}
    teile = ["single-sourced across pyproject.toml/__init__.py/CITATION.cff",
             "tracked places current", "changelog carries the section",
             "README links name the artefacts of this version"]
    if 3 not in offen_nr:
        teile.append("no undelivered post-tag drift")
    if 6 not in offen_nr:
        teile.append("no undeclared place claiming a current version")
    teile.extend(tag_gemessen)
    geprueft = ", ".join(teile)
    if intern_offen:
        geprueft += (f". NOT measured ({NICHT_MESSBAR}): "
                     + "; ".join(f"check {nr}, {grund}" for nr, grund in intern_offen))
    if not aussen:
        print(f"check_version_and_changelog: OK — {quelle}; {geprueft}. "
              f"External surfaces NOT checked (neither --external nor --require-external given).")
    elif any(s == NICHT_MESSBAR for _, s, _ in aussen):
        offen = ", ".join(n for n, s, _ in aussen if s == NICHT_MESSBAR)
        print(f"check_version_and_changelog: OK — {quelle}; {geprueft}. "
              f"NOT verified ({NICHT_MESSBAR}): {offen}.")
    else:
        print(f"check_version_and_changelog: OK — {quelle}; {geprueft}; external surfaces agree.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
