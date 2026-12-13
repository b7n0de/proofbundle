#!/usr/bin/env python3
# BETRIEBSART: ci · release.yml calls it in check-draft-page and publish-release
"""The release page GitHub stores is the checked notes file of the tag, byte for byte, read back after it was written.

WHY THIS EXISTS. Until 7.0.0 the page went out as the rendered technical text, and the page in the house form had to be put
in by hand afterwards; the owner made the swap of 7.0.0 the last one by hand (13 December 2026). From the next release the
release workflow gives the draft the checked file of the tag and reads the page back twice, after the draft is created and
after it is published. This script is that comparison. It reads the release object as the REST API returns it, from a file
(`gh api repos/<repo>/releases/<id> > page.json`), and compares its `body`, encoded as UTF-8, with the expected bytes: a
notes file, or a sha256 that an earlier job recorded from that file.

WHAT IT BINDS. A body that matches proves nothing about a page of another repository, release or tag, so the object must
name all three as expected: its API url is `https://api.github.com/repos/<repo>/releases/<id>`, its page url lies under
`https://github.com/<repo>/releases/`, its `id` is the release id and its `tag_name` the tag. With `--expect-draft` its
draft state is held as well.

WHAT IT REFUSES. Exit 1 for every difference and for every answer it cannot read: an object that is not JSON or not an
object, a body that is absent, null, not text or empty, an empty notes file, a digest that is not 64 lowercase hex digits.
An empty body never matches, even an empty file. It reads only its arguments and the two files they name, writes nothing
and keeps no state, so two runs on the same inputs give the same answer. No network, no token, standard library only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

_HEX64 = re.compile(r"[0-9a-f]{64}")


def befunde(release: object, repo: str, release_id: str, tag: str, erwartet: str, entwurf: "bool | None") -> list:
    """Every reason the release object is not the expected page; an empty list when it is."""
    if not isinstance(release, dict):
        return [f"the answer is {type(release).__name__}, not a release object"]
    funde = []
    if release.get("url") != f"https://api.github.com/repos/{repo}/releases/{release_id}":
        funde.append(f"the API url {release.get('url')!r} is not the release {release_id} of {repo}")
    html = release.get("html_url")
    if not (isinstance(html, str) and html.startswith(f"https://github.com/{repo}/releases/")):
        funde.append(f"the page url {html!r} does not lie under the releases of {repo}")
    if str(release.get("id")) != str(release_id):
        funde.append(f"the release id is {release.get('id')!r}, not {release_id}")
    if release.get("tag_name") != tag:
        funde.append(f"the tag is {release.get('tag_name')!r}, not {tag}")
    if entwurf is not None and release.get("draft") is not entwurf:
        funde.append(f"the release is {'a draft' if release.get('draft') is True else 'not a draft'}, "
                     f"expected {'a draft' if entwurf else 'a published release'}")
    body = release.get("body")
    if not isinstance(body, str) or not body:
        funde.append(f"the page has no text ({type(body).__name__}{', empty' if body == '' else ''})")
    else:
        ist = hashlib.sha256(body.encode("utf-8")).hexdigest()
        print(f"page body sha256 {ist} ({len(body.encode('utf-8'))} bytes)")
        if ist != erwartet:
            funde.append(f"the page body has sha256 {ist}, the checked notes have {erwartet}")
    return funde


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--release-json", type=Path, required=True, help="the release object as `gh api` returned it")
    p.add_argument("--repo", required=True, help="owner/name the page must belong to")
    p.add_argument("--release-id", required=True, help="the id of the release the run created")
    p.add_argument("--tag", required=True, help="the tag the release must carry")
    q = p.add_mutually_exclusive_group(required=True)
    q.add_argument("--notes-file", type=Path, help="the checked notes file the page must be, byte for byte")
    q.add_argument("--expect-sha256", help="the sha256 recorded from that file by an earlier job")
    p.add_argument("--expect-draft", choices=("true", "false"), default=None)
    a = p.parse_args(argv)

    if a.notes_file is not None:
        try:
            notes = a.notes_file.read_bytes()
        except OSError as fehler:
            print(f"REFUSED: the notes file {a.notes_file} cannot be read ({type(fehler).__name__})")
            return 1
        if not notes:
            print(f"REFUSED: the notes file {a.notes_file} is empty; an empty page is no page")
            return 1
        erwartet = hashlib.sha256(notes).hexdigest()
    else:
        erwartet = a.expect_sha256
        if not _HEX64.fullmatch(erwartet or ""):
            print(f"REFUSED: the expected digest {erwartet!r} is not 64 lowercase hex digits")
            return 1
    print(f"checked notes sha256 {erwartet}")
    try:
        release = json.loads(a.release_json.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as fehler:
        print(f"REFUSED: the release object {a.release_json} cannot be read ({type(fehler).__name__})")
        return 1
    entwurf = None if a.expect_draft is None else a.expect_draft == "true"
    funde = befunde(release, a.repo, a.release_id, a.tag, erwartet, entwurf)
    if funde:
        print(f"REFUSED: the page of {a.tag} is not the checked notes ({len(funde)} finding(s)):")
        for f in funde:
            print(f"  - {f}")
        return 1
    print(f"OK: the page of {a.tag} (release {a.release_id} of {a.repo}) is the checked notes, byte for byte")
    return 0


if __name__ == "__main__":
    sys.exit(main())
