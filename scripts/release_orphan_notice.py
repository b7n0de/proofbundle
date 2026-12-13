#!/usr/bin/env python3
# BETRIEBSART: ci · release.yml calls it in orphan-draft-notice
"""Say what a failed release run left behind on GitHub, measured on the releases of the repository, not inferred.

WHY THIS EXISTS. The notice used to read the results of the jobs and say "the draft was NOT published, no DOI". Two cases
made that sentence wrong or absent (Codex, reading r1 of the release page from the tag, 13 December 2026):
- the draft step creates the draft and then uploads its assets; when an upload fails, build-and-attest fails, the notice
  required its success and stayed silent, and the action names no release id, so the draft lay there unreported;
- when publish-release fails after its PATCH, for example in the read-back of the published page, the release IS public,
  and the notice still said it was not.
So the notice reads the releases of the repository (`gh api repos/<repo>/releases?per_page=100`, newest first, drafts
included with write access) and reports what carries the tag: each draft by its id, each published release by its id, or
that none does. A listing it cannot read is said to be NOT MEASURED, never "nothing lies".

LIMITS. It sees the newest 100 releases of the repository; a draft of this run is the newest, so it is among them. The
results of the jobs are printed as they came and decide nothing. It always exits 0: the run is already red where it
failed, and this job only has to say what is there. It reads its arguments and the one file they name, writes nothing,
no network, standard library only.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def lies_liste(roh: bytes) -> "list | None":
    """The listing as a list of objects, or None when it is not one."""
    try:
        daten = json.loads(roh.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(daten, list) or not all(isinstance(r, dict) for r in daten):
        return None
    return daten


def meldung(liste: "list | None", repo: str, tag: str, release_id: str, ergebnisse: str) -> list:
    """The annotation lines for the log of the run, in the order they are printed."""
    vorn = f"{ergebnisse}." if ergebnisse else "The job results were not given."
    if liste is None:
        return [f"::warning title=Release state not readable::{vorn} The releases of {repo} could not be read, so whether a "
                f"draft or a published release of {tag} exists is NOT MEASURED. Look at the releases of the repository "
                f"before running again or deleting anything."]
    api = f"https://api.github.com/repos/{repo}/releases/"
    eigene = [r for r in liste if r.get("tag_name") == tag and str(r.get("url", "")).startswith(api)]
    entwuerfe = [str(r.get("id")) for r in eigene if r.get("draft") is True]
    oeffentlich = [str(r.get("id")) for r in eigene if r.get("draft") is False]
    unklar = [str(r.get("id")) for r in eigene if r.get("draft") not in (True, False)]
    zeilen = []
    if entwuerfe:
        zeilen.append(f"::warning title=A draft is left behind::{vorn} The draft release {tag} (id {', '.join(entwuerfe)}) "
                      f"is not published: no DOI, no public release. Fix the cause and run again, or discard the draft by "
                      f"its id: gh api -X DELETE repos/{repo}/releases/{entwuerfe[0]}")
    if oeffentlich:
        zeilen.append(f"::warning title=The release is published, a later step failed::{vorn} The release {tag} (id "
                      f"{', '.join(oeffentlich)}) IS public, so its DOI may be minted. The failure lies after publishing, "
                      f"for example in the read-back of the published page. Do not delete it; read the log of "
                      f"publish-release.")
    if unklar:
        zeilen.append(f"::warning title=Release state not readable::{vorn} The release {tag} (id {', '.join(unklar)}) "
                      f"names no draft state; whether it is public is NOT MEASURED.")
    if not eigene:
        zeilen.append(f"::notice title=No release of this tag::{vorn} No release of {repo} with the tag {tag} among the "
                      f"newest {len(liste)} releases; the run stopped before a draft was made.")
    if release_id and release_id not in entwuerfe + oeffentlich + unklar:
        zeilen.append(f"::warning title=The release of this run is not listed::The run named the release id {release_id}, "
                      f"which the listing does not show with the tag {tag}.")
    return zeilen


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--releases-json", type=Path, required=True, help="the listing as `gh api` returned it, or an empty file")
    p.add_argument("--repo", required=True, help="owner/name")
    p.add_argument("--tag", required=True)
    p.add_argument("--release-id", default="", help="the id build-and-attest named, empty when it named none")
    p.add_argument("--results", default="", help="the job results, printed as they came")
    a = p.parse_args(argv)
    try:
        roh = a.releases_json.read_bytes()
    except OSError:
        roh = b""
    for zeile in meldung(lies_liste(roh), a.repo, a.tag, a.release_id.strip(), a.results.strip()):
        print(zeile)
    return 0


if __name__ == "__main__":
    sys.exit(main())
